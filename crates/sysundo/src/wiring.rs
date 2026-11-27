//! Dependency-injection container (`AppContext`) and merge seams for S1 / S3 / S4.
//!
//! S5 wires `sysundo-app` (windows, clipboard, processes, deskcrew log bridge) and the real
//! named-pipe `BrokerClient` end-to-end against `sysundo-core` traits. At merge time, S1/S3/S4
//! concrete types plug directly into the annotated `MERGE SEAM` sites below without touching CLI,
//! rendering, hooks, doctor, or MCP code.

use crate::broker_client::{BrokerClient, NamedPipeBrokerClient};
use crate::cli::{BrokerAction, TierArg};
use crate::doctor::{DoctorReport, StatusReport, collect_doctor, collect_status};
use crate::planner::{CorePlanner, JournalRecord, PlanBuildOutput, Planner};
use crate::tiered::TieredSource;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use sysundo_core::ids::{Clock, SystemClock, next_id};
use sysundo_core::model::Kind;
use sysundo_core::store::FsStore;
use sysundo_fs::{FsRestorer, FsSource, PipeSnapshotReader, default_protected_scopes};
use sysundo_reg::{PipeSnapshotRegReader, RegRestorer, RegSource};
use sysundo_app::{
    ClipboardLayer, DeskcrewLogEntry, ProcessLayer, WindowLayer, current_parent_pid,
    deskcrew::{
        default_deskcrew_dir, detect_deskcrew_actor, read_deskcrew_entries_since,
        read_deskcrew_sessions,
    },
    processes::enumerate_win32_processes,
};
use sysundo_core::model::{Actor, Checkpoint, Plan, Scope, StepReport, Tier};
use sysundo_core::protocol::{Request, Response};
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

/// Seam for `sysundo broker install | uninstall | run` (implemented by S3 in `sysundo-broker`).
pub trait BrokerServiceOps {
    fn dispatch(&self, action: BrokerAction) -> Result<String>;
}

/// The real `SysundoBroker` service lifecycle from `sysundo-broker`, with `sysundo-snap` as its
/// snapshot backend. `install` relaunches elevated (UAC) when needed; `run` is what the service
/// control manager starts.
#[derive(Default, Debug, Clone, Copy)]
pub struct WindowsBrokerServiceOps;

impl BrokerServiceOps for WindowsBrokerServiceOps {
    fn dispatch(&self, action: BrokerAction) -> Result<String> {
        match action {
            BrokerAction::Install => sysundo_broker::install()
                .map(|()| format!("installed and started the {} service", sysundo_broker::SERVICE_NAME)),
            BrokerAction::Uninstall => sysundo_broker::uninstall()
                .map(|()| format!("stopped and removed the {} service", sysundo_broker::SERVICE_NAME)),
            BrokerAction::Run => {
                sysundo_broker::set_service_backend_factory(sysundo_broker::default_backend);
                sysundo_broker::run().map(|()| "broker stopped".to_string())
            }
        }
    }
}

/// Refuses every service action; used by tests so they can never install a service.
#[cfg(test)]
#[derive(Default, Debug, Clone, Copy)]
pub struct StubBrokerServiceOps;

#[cfg(test)]
impl BrokerServiceOps for StubBrokerServiceOps {
    fn dispatch(&self, _action: BrokerAction) -> Result<String> {
        Err("broker service actions are disabled in tests".into())
    }
}

/// Options for creating a checkpoint.
#[derive(Clone, Debug, Default)]
pub struct CheckpointOpts {
    pub name: Option<String>,
    pub agent: Option<String>,
    pub pids: Vec<u32>,
    pub force_snapshot: bool,
    pub tier: Option<TierArg>,
}

/// Default store path `%USERPROFILE%\.sysundo`.
pub fn default_store_dir() -> Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .ok_or_else(|| "USERPROFILE is not set; pass --store <DIR>".to_string())?;
    Ok(home.join(".sysundo"))
}

/// Central wired runtime used by both the CLI and the MCP stdio server.
pub struct AppContext {
    pub store_dir: PathBuf,
    pub store: Arc<dyn Store>,
    /// Concrete store for journal and size queries that are not on the `Store` trait.
    pub fs_store: Arc<FsStore>,
    pub sources: Vec<Box<dyn ChangeSource>>,
    pub restorers: Vec<Box<dyn Restorer>>,
    pub planner: Box<dyn Planner>,
    pub broker: Arc<dyn BrokerClient>,
    pub broker_service: Box<dyn BrokerServiceOps>,
    pub tier_arg: TierArg,
    pub deskcrew_dir: Option<PathBuf>,
}

impl AppContext {
    /// Wire the default runtime: S1 store + planner, S4 filesystem/registry layers (Tier A
    /// locally, Tier B through the broker), S5 app-state layers, S3 broker client and service.
    #[allow(dead_code)]
    pub fn open_default(store_dir: PathBuf, tier_arg: TierArg) -> Result<Self> {
        Self::open_with_options(store_dir, tier_arg, false)
    }

    /// Wire the default runtime with explicit options (e.g. `--no-redo` forwarded to FS/Reg restorers).
    pub fn open_with_options(store_dir: PathBuf, tier_arg: TierArg, no_redo: bool) -> Result<Self> {
        let fs_store = Arc::new(FsStore::open(store_dir.clone())?);
        let store: Arc<dyn Store> = fs_store.clone();
        let broker: Arc<dyn BrokerClient> = Arc::new(NamedPipeBrokerClient::default());

        let agent_cwds: Vec<PathBuf> = std::env::current_dir().into_iter().collect();
        let fs_local = FsSource::new(fs_store.clone(), default_protected_scopes(&agent_cwds));
        let reg_local = RegSource::hkcu(fs_store.clone());

        let sources: Vec<Box<dyn ChangeSource>> = vec![
            Box::new(TieredSource::new(Kind::Fs, Box::new(fs_local), broker.clone())),
            Box::new(TieredSource::new(Kind::Reg, Box::new(reg_local), broker.clone())),
            Box::new(WindowLayer::new(store.clone())),
            Box::new(ClipboardLayer::new(store.clone())),
            Box::new(ProcessLayer::new(store.clone())),
        ];
        let restorers: Vec<Box<dyn Restorer>> = vec![
            Box::new(
                FsRestorer::new(fs_store.clone())
                    .with_snapshot_reader(Arc::new(PipeSnapshotReader::default()))
                    .with_no_redo(no_redo),
            ),
            Box::new(
                RegRestorer::new(fs_store.clone())
                    .with_snapshot_reader(Arc::new(PipeSnapshotRegReader::default()))
                    .with_no_redo(no_redo),
            ),
            Box::new(WindowLayer::new(store.clone())),
            Box::new(ClipboardLayer::new(store.clone())),
            Box::new(ProcessLayer::new(store.clone())),
        ];

        Ok(Self {
            store_dir,
            store,
            fs_store,
            sources,
            restorers,
            planner: Box::new(CorePlanner),
            broker,
            broker_service: Box::new(WindowsBrokerServiceOps),
            tier_arg,
            deskcrew_dir: default_deskcrew_dir(),
        })
    }

    /// Resolve effective tier (`A` or `B`) based on `--tier` and broker reachability.
    pub fn resolve_tier(&self, override_tier: Option<TierArg>) -> Result<Tier> {
        match override_tier.unwrap_or(self.tier_arg) {
            TierArg::A => Ok(Tier::A),
            TierArg::B => {
                if self.broker.is_reachable() {
                    Ok(Tier::B)
                } else {
                    Err("Tier B requested, but broker is not reachable (install with `sysundo broker install` or pass `--tier a`)".into())
                }
            }
            TierArg::Auto => {
                if self.broker.is_reachable() {
                    Ok(Tier::B)
                } else {
                    Ok(Tier::A)
                }
            }
        }
    }

    /// Create and save a checkpoint across all wired layers (plus broker in Tier B).
    pub fn create_checkpoint(&self, opts: CheckpointOpts) -> Result<Checkpoint> {
        let tier = self.resolve_tier(opts.tier)?;
        let mut actors = Vec::new();

        if let Some(agent) = opts.agent.filter(|a| !a.trim().is_empty()) {
            let pids = if opts.pids.is_empty() {
                current_parent_pid().into_iter().collect()
            } else {
                opts.pids
            };
            actors.push(Actor {
                name: agent,
                pids,
                session: std::env::var("DESKCREW_SESSION").ok(),
            });
        }

        // Read-only deskcrew session detection: register deskcrew PID when a session is active.
        let env_deskcrew = std::env::var("DESKCREW_SESSION").ok();
        let dc_sessions = self
            .deskcrew_dir
            .as_deref()
            .map(read_deskcrew_sessions)
            .unwrap_or_default();
        if env_deskcrew.is_some() || !dc_sessions.is_empty() {
            let procs = enumerate_win32_processes().unwrap_or_default();
            if let Some(dc_actor) =
                detect_deskcrew_actor(env_deskcrew.as_deref(), &dc_sessions, &procs)
            {
                if !actors.iter().any(|a| a.name == dc_actor.name) {
                    actors.push(dc_actor);
                }
            }
        }

        let mut checkpoint = if tier == Tier::B {
            match self.broker.request(&Request::Checkpoint {
                name: opts.name.clone(),
                actors: actors.clone(),
                force_snapshot: opts.force_snapshot,
            })? {
                Response::Checkpoint(mut cp) => {
                    if cp.id.is_empty() {
                        cp.id = next_id();
                    }
                    cp
                }
                Response::Error(msg) => return Err(format!("broker checkpoint failed: {msg}")),
                other => return Err(format!("unexpected broker response: {other:?}")),
            }
        } else {
            Checkpoint {
                id: next_id(),
                name: opts.name,
                at_ms: SystemClock.now_ms(),
                tier: Tier::A,
                actors,
                marks: Vec::new(),
                snapshots: Vec::new(),
                manifests: Vec::new(),
                registry: None,
                app_state: None,
            }
        };

        for src in &self.sources {
            src.capture(&mut checkpoint)?;
        }

        self.store.save_checkpoint(&checkpoint)?;
        Ok(checkpoint)
    }

    /// Resolve a checkpoint by ID, by name (newest match), or default to the latest checkpoint.
    pub fn resolve_checkpoint(&self, selector: Option<&str>) -> Result<Checkpoint> {
        let cps = self.store.checkpoints()?;
        if cps.is_empty() {
            return Err("no checkpoints found; create one first with `sysundo checkpoint`".into());
        }
        match selector {
            None => Ok(cps.into_iter().last().expect("non-empty")),
            Some(sel) => cps
                .iter()
                .rev()
                .find(|cp| cp.id == sel || cp.name.as_deref() == Some(sel))
                .cloned()
                .ok_or_else(|| format!("checkpoint `{sel}` not found")),
        }
    }

    /// Build and persist a preview plan without modifying any target.
    pub fn preview_undo(
        &self,
        checkpoint_selector: Option<&str>,
        scope: &Scope,
    ) -> Result<PlanBuildOutput> {
        let checkpoint = self.resolve_checkpoint(checkpoint_selector)?;
        let dc_entries = self.read_deskcrew_entries(checkpoint.at_ms);

        let src_refs: Vec<&dyn ChangeSource> = self.sources.iter().map(|s| s.as_ref()).collect();
        let rest_refs: Vec<&dyn Restorer> = self.restorers.iter().map(|r| r.as_ref()).collect();

        let output =
            self.planner
                .build_plan(&checkpoint, &src_refs, &rest_refs, scope, &dc_entries)?;
        self.store.save_plan(&output.plan)?;
        Ok(output)
    }

    /// Apply a saved plan by ID (re-checking every step's fingerprint).
    pub fn apply_saved_plan(&self, plan_id: &str, scope: &Scope) -> Result<(Plan, Vec<StepReport>)> {
        let plan = self.store.load_plan(plan_id)?;
        let rest_refs: Vec<&dyn Restorer> = self.restorers.iter().map(|r| r.as_ref()).collect();
        let reports = self
            .planner
            .apply_plan(&plan, &rest_refs, self.store.as_ref(), scope)?;
        Ok((plan, reports))
    }

    /// Build a redo plan for a previously applied undo (defaults to the most recent undo).
    pub fn preview_redo(&self, plan_id: Option<&str>) -> Result<Plan> {
        let records = self.journal_records()?;
        if records.is_empty() {
            return Err("no applied undos found in journal to redo".into());
        }
        let rec = match plan_id {
            Some(id) => records
                .iter()
                .rev()
                .find(|r| r.plan_id == id)
                .ok_or_else(|| format!("no applied journal record found for plan `{id}`"))?,
            None => records.last().expect("non-empty"),
        };

        let rest_refs: Vec<&dyn Restorer> = self.restorers.iter().map(|r| r.as_ref()).collect();
        let redo_plan = self
            .planner
            .build_redo_plan(rec, &rest_refs, self.store.as_ref())?;
        self.store.save_plan(&redo_plan)?;
        Ok(redo_plan)
    }

    pub fn journal_records(&self) -> Result<Vec<JournalRecord>> {
        Ok(JournalRecord::from_entries(self.fs_store.journal_entries()?))
    }

    pub fn store_size_bytes(&self) -> u64 {
        self.fs_store.total_size().unwrap_or(0)
    }

    pub fn status(&self) -> Result<StatusReport> {
        let cps = self.store.checkpoints()?;
        let latest = cps.last().map(|cp| match &cp.name {
            Some(n) => format!("{} ({n})", cp.id),
            None => cp.id.clone(),
        });
        Ok(collect_status(
            &self.store_dir,
            self.store_size_bytes(),
            cps.len(),
            latest,
            self.broker.as_ref(),
        ))
    }

    pub fn doctor(&self) -> Result<DoctorReport> {
        let st = self.status()?;
        Ok(collect_doctor(st, &self.store_dir))
    }

    fn read_deskcrew_entries(&self, since_ms: u128) -> Vec<DeskcrewLogEntry> {
        let Some(dir) = self.deskcrew_dir.as_deref() else {
            return Vec::new();
        };
        read_deskcrew_entries_since(dir, since_ms)
    }
}

/// Convenience helper for tests: build an `AppContext` backed by a temp `FsStore` and
/// custom `ChangeSource`/`Restorer`/`BrokerClient` implementations.
#[cfg(test)]
pub fn test_context(
    store_dir: &Path,
    sources: Vec<Box<dyn ChangeSource>>,
    restorers: Vec<Box<dyn Restorer>>,
    broker: Box<dyn BrokerClient>,
) -> AppContext {
    let fs_store = Arc::new(FsStore::open(store_dir.to_path_buf()).unwrap());
    let store: Arc<dyn Store> = fs_store.clone();
    AppContext {
        store_dir: store_dir.to_path_buf(),
        store,
        fs_store,
        sources,
        restorers,
        planner: Box::new(CorePlanner),
        broker: Arc::from(broker),
        broker_service: Box::new(StubBrokerServiceOps),
        tier_arg: TierArg::Auto,
        deskcrew_dir: None,
    }
}
