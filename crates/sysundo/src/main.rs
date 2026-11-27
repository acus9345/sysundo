#![cfg(windows)]
//! S5b. CLI, MCP stdio server, hook installers, status/doctor, and Tier A/B wiring.

mod broker_client;
mod cli;
mod doctor;
mod hooks;
mod mcp;
mod planner;
mod render;
mod tiered;
mod wiring;

use clap::Parser;
use cli::{Cli, Commands, HooksAction};
use doctor::{render_doctor, render_status};
use render::{
    SafeHistoryView, SafePlanView, SafeStepReportView, format_bytes, render_apply_reports,
    render_history, render_plan_table,
};
use serde_json::json;
use std::io;
use std::process::ExitCode;
use sysundo_core::model::Scope;
use wiring::{AppContext, CheckpointOpts, default_store_dir};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sysundo: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    // The service runs as LocalSystem: handle broker lifecycle before opening a per-user store.
    if let Commands::Broker { action } = &cli.command {
        println!("{}", wiring::BrokerServiceOps::dispatch(&wiring::WindowsBrokerServiceOps, *action)?);
        return Ok(());
    }
    let store_dir = match cli.store {
        Some(dir) => dir,
        None => default_store_dir()?,
    };
    let no_redo = matches!(cli.command, Commands::Undo { no_redo: true, .. });
    let ctx = AppContext::open_with_options(store_dir, cli.tier, no_redo)?;

    // Cheap retention check on CLI startup (never print to stdout on `mcp`). Uses a grace window
    // for unreferenced blobs so concurrent in-flight checkpoints/applies cannot lose new blobs.
    if !matches!(cli.command, Commands::Mcp | Commands::Gc | Commands::Broker { .. }) {
        let _ = ctx.fs_store.gc_background();
    }

    match cli.command {
        Commands::Checkpoint {
            name,
            agent,
            pids,
            force_snapshot,
        } => {
            let cp = ctx.create_checkpoint(CheckpointOpts {
                name,
                agent,
                pids,
                force_snapshot,
                tier: None,
            })?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cp).map_err(|e| e.to_string())?
                );
            } else {
                let label = cp
                    .name
                    .as_deref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                println!("Checkpoint {}{label} saved [tier {:?}]", cp.id, cp.tier);
            }
        }

        Commands::History { n } => {
            let cps = ctx.store.checkpoints()?;
            let recs = ctx.journal_records()?;
            if cli.json {
                let view = SafeHistoryView::from_history(&cps, &recs, n);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_history(&cps, &recs, n));
            }
        }

        Commands::Undo {
            to,
            plan,
            apply,
            all,
            actor,
            only,
            kinds,
            force,
            close_new,
            no_redo: _no_redo_wired_in_context,
        } => {
            let scope = Scope {
                all,
                force,
                actor,
                only,
                kinds: kinds.into_iter().map(Into::into).collect(),
                close_new,
            };

            if let Some(plan_id) = plan {
                if apply {
                    let (loaded, reports) = ctx.apply_saved_plan(&plan_id, &scope)?;
                    emit_apply_output(cli.json, &loaded.id, &reports)?;
                } else {
                    let loaded = ctx.store.load_plan(&plan_id)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&SafePlanView::from_plan(&loaded))
                                .map_err(|e| e.to_string())?
                        );
                    } else {
                        print!(
                            "{}",
                            render_plan_table(&planner::PlanBuildOutput {
                                plan: loaded,
                                filtered_unattributed: 0,
                                filtered_other: 0,
                            })
                        );
                    }
                }
            } else {
                let output = ctx.preview_undo(to.as_deref(), &scope)?;
                if apply {
                    let (loaded, reports) = ctx.apply_saved_plan(&output.plan.id, &scope)?;
                    emit_apply_output(cli.json, &loaded.id, &reports)?;
                } else if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&SafePlanView::from_output(&output))
                            .map_err(|e| e.to_string())?
                    );
                } else {
                    print!("{}", render_plan_table(&output));
                }
            }
        }

        Commands::Redo { plan, apply, force } => {
            let redo_plan = ctx.preview_redo(plan.as_deref())?;
            if apply {
                let scope = Scope {
                    all: true,
                    force,
                    actor: None,
                    only: Vec::new(),
                    kinds: Vec::new(),
                    close_new: false,
                };
                let (loaded, reports) = ctx.apply_saved_plan(&redo_plan.id, &scope)?;
                emit_apply_output(cli.json, &loaded.id, &reports)?;
            } else if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&SafePlanView::from_plan(&redo_plan))
                        .map_err(|e| e.to_string())?
                );
            } else {
                print!(
                    "{}",
                    render_plan_table(&planner::PlanBuildOutput {
                        plan: redo_plan,
                        filtered_unattributed: 0,
                        filtered_other: 0,
                    })
                );
            }
        }

        Commands::Status => {
            let st = ctx.status()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_status(&st));
            }
        }

        Commands::Doctor => {
            let doc = ctx.doctor()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_doctor(&doc));
            }
        }

        Commands::Gc => {
            let freed = ctx.store.gc()?;
            let size = ctx.store_size_bytes();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "freed_bytes": freed,
                        "store_bytes": size
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "GC complete: freed {}, store size now {}",
                    format_bytes(freed),
                    format_bytes(size)
                );
            }
        }

        Commands::Broker { action } => {
            let msg = ctx.broker_service.dispatch(action)?;
            println!("{msg}");
        }

        Commands::Hooks { action } => match action {
            HooksAction::Install {
                target,
                dry_run,
                config,
            } => {
                let path = match config {
                    Some(p) => p,
                    None => hooks::default_config_path(target)?,
                };
                let res = hooks::install_hooks(target, &path, dry_run)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "Hooks install ({}, {}){}:",
                        res.target,
                        res.config_path,
                        if res.dry_run { " [dry-run]" } else { "" }
                    );
                    print!("{}", res.diff);
                }
            }
        },

        Commands::Mcp => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            mcp::run_mcp_io(stdin.lock(), stdout.lock(), &ctx)?;
        }
    }

    Ok(())
}

fn emit_apply_output(
    as_json: bool,
    plan_id: &str,
    reports: &[sysundo_core::model::StepReport],
) -> Result<(), String> {
    if as_json {
        let views: Vec<SafeStepReportView> = reports
            .iter()
            .map(SafeStepReportView::from_report)
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "plan_id": plan_id,
                "reports": views
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", render_apply_reports(plan_id, reports));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_client::BrokerClient;
    use crate::wiring::test_context;
    use std::sync::{Arc, Mutex};
    use sysundo_app::{
        ClipboardBackend, ClipboardEntry, ClipboardLayer, ClipboardPayload, WindowBackend,
        WindowLayer, WindowRecord, clipboard::ClipboardFormat, clipboard::ClipboardRead,
    };
    use sysundo_core::model::{StepOutcome, Target, Tier};
    use sysundo_core::protocol::{BrokerStatus, Request, Response};
    use tempfile::tempdir;

    struct OfflineBroker;
    impl BrokerClient for OfflineBroker {
        fn request(&self, _req: &Request) -> Result<Response, String> {
            Err("offline".into())
        }
    }

    struct OnlineBroker;
    impl BrokerClient for OnlineBroker {
        fn request(&self, req: &Request) -> Result<Response, String> {
            match req {
                Request::Hello { version } => Ok(Response::Hello {
                    version: *version,
                    broker_version: "0.1.0-test".into(),
                }),
                Request::Status => Ok(Response::Status(BrokerStatus {
                    etw_running: true,
                    volumes: vec![r"C:\".into()],
                    own_snapshots: 2,
                    diff_area: vec![(r"C:\".into(), 1024, 2048, 4096)],
                })),
                _ => Ok(Response::Ok),
            }
        }
    }

    struct FakeWindowBackend {
        wins: Arc<Mutex<Vec<WindowRecord>>>,
    }
    impl WindowBackend for FakeWindowBackend {
        fn list_windows(&self) -> sysundo_core::traits::Result<Vec<WindowRecord>> {
            Ok(self.wins.lock().unwrap().clone())
        }
        fn is_user_actively_using(&self, _i: &str, _c: &str, _t: &str) -> bool {
            false
        }
        fn place_window_background(
            &self,
            image: &str,
            class: &str,
            title: &str,
            rect: (i32, i32, i32, i32),
            show_cmd: u32,
        ) -> Result<(), String> {
            let mut w = self.wins.lock().unwrap();
            let rec = w
                .iter_mut()
                .find(|r| r.image == image && r.class == class && r.title == title)
                .ok_or_else(|| "missing".to_string())?;
            rec.rect = rect;
            rec.show_cmd = show_cmd;
            Ok(())
        }
    }

    struct FakeClipBackend {
        state: Arc<Mutex<ClipboardRead>>,
    }
    impl ClipboardBackend for FakeClipBackend {
        fn read(&self) -> sysundo_core::traits::Result<ClipboardRead> {
            Ok(self.state.lock().unwrap().clone())
        }
        fn write(&self, payload: &ClipboardPayload) -> sysundo_core::traits::Result<()> {
            *self.state.lock().unwrap() = ClipboardRead::Ok(payload.clone());
            Ok(())
        }
    }

    fn text_cb(s: &str) -> ClipboardRead {
        ClipboardRead::Ok(ClipboardPayload {
            entries: vec![ClipboardEntry {
                format: ClipboardFormat::Text,
                bytes: s.as_bytes().to_vec(),
            }],
        })
    }

    #[test]
    fn end_to_end_tier_a_checkpoint_preview_apply_drift_and_redo() {
        let dir = tempdir().unwrap();
        let store = Arc::new(sysundo_core::store::FsStore::open(dir.path().to_path_buf()).unwrap());
        let wins = Arc::new(Mutex::new(vec![WindowRecord {
            image: "notepad.exe".into(),
            class: "Notepad".into(),
            title: "Draft - Notepad".into(),
            rect: (10, 20, 610, 420),
            show_cmd: 1,
        }]));
        let clip = Arc::new(Mutex::new(text_cb("before-agent")));

        let mut ctx = test_context(
            dir.path(),
            vec![
                Box::new(WindowLayer::with_backend(
                    store.clone(),
                    Box::new(FakeWindowBackend { wins: wins.clone() }),
                )),
                Box::new(ClipboardLayer::with_backend(
                    store.clone(),
                    Box::new(FakeClipBackend {
                        state: clip.clone(),
                    }),
                )),
            ],
            vec![
                Box::new(WindowLayer::with_backend(
                    store.clone(),
                    Box::new(FakeWindowBackend { wins: wins.clone() }),
                )),
                Box::new(ClipboardLayer::with_backend(
                    store.clone(),
                    Box::new(FakeClipBackend {
                        state: clip.clone(),
                    }),
                )),
            ],
            Box::new(OfflineBroker),
        );
        ctx.store = store.clone();
        ctx.fs_store = store;

        // 1. Checkpoint in Tier A.
        let cp = ctx
            .create_checkpoint(CheckpointOpts {
                name: Some("start".into()),
                agent: Some("claude".into()),
                pids: vec![1234],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cp.tier, Tier::A);

        // 2. Simulate agent moving window + changing clipboard.
        wins.lock().unwrap()[0].rect = (400, 400, 900, 800);
        *clip.lock().unwrap() = text_cb("after-agent");

        // 3. Default preview without `--all` hides unattributed Tier A changes and prints hint.
        let hidden = ctx.preview_undo(Some("start"), &Scope::default()).unwrap();
        assert_eq!(hidden.plan.steps.len(), 0);
        assert_eq!(hidden.filtered_unattributed, 2);

        // 4. Preview with `--all` includes both steps.
        let all_scope = Scope {
            all: true,
            ..Default::default()
        };
        let preview = ctx.preview_undo(Some("start"), &all_scope).unwrap();
        assert_eq!(preview.plan.steps.len(), 2);

        // 5. Drift check: mutate clipboard after preview -> apply refuses clipboard, restores window.
        *clip.lock().unwrap() = text_cb("edited-after-preview");
        let (_, reports) = ctx.apply_saved_plan(&preview.plan.id, &all_scope).unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].outcome, StepOutcome::Done); // window restored
        assert!(matches!(reports[1].outcome, StepOutcome::Refused(ref r) if r.contains("changed since preview")));
        assert_eq!(wins.lock().unwrap()[0].rect, (10, 20, 610, 420));

        // 6. Redo puts the window back to the post-agent position.
        let redo_plan = ctx.preview_redo(Some(&preview.plan.id)).unwrap();
        assert_eq!(redo_plan.steps.len(), 1);
        assert!(matches!(redo_plan.steps[0].change.target, Target::Window { .. }));
        let (_, redo_reports) = ctx.apply_saved_plan(&redo_plan.id, &all_scope).unwrap();
        assert_eq!(redo_reports[0].outcome, StepOutcome::Done);
        assert_eq!(wins.lock().unwrap()[0].rect, (400, 400, 900, 800));
    }

    #[test]
    fn status_and_doctor_reflect_broker_reachability() {
        let dir = tempdir().unwrap();
        let ctx_off = test_context(dir.path(), vec![], vec![], Box::new(OfflineBroker));
        let st_off = ctx_off.status().unwrap();
        assert_eq!(st_off.active_tier, Tier::A);
        assert!(!st_off.broker_reachable);

        let ctx_on = test_context(dir.path(), vec![], vec![], Box::new(OnlineBroker));
        let st_on = ctx_on.status().unwrap();
        assert_eq!(st_on.active_tier, Tier::B);
        assert!(st_on.broker_reachable);
        assert_eq!(st_on.broker_version.as_deref(), Some("0.1.0-test"));
        assert!(render_status(&st_on).contains("VSS diff"));

        let doc = ctx_on.doctor().unwrap();
        assert!(doc.store_writable);
        let rendered = render_doctor(&doc);
        assert!(rendered.contains("Diagnostics:"));
        assert!(rendered.contains("VSS service:"));
    }

    #[test]
    fn cli_pipeline_checkpoint_gc_background_preview_apply_redo() {
        use sysundo_fs::{FsRestorer, FsSource};

        let store_dir = tempdir().unwrap();
        let work_dir = tempdir().unwrap();
        let file_path = work_dir.path().join("notes.txt");
        std::fs::write(&file_path, b"v1-before-agent").unwrap();

        let store =
            Arc::new(sysundo_core::store::FsStore::open(store_dir.path().to_path_buf()).unwrap());
        let wins = Arc::new(Mutex::new(vec![WindowRecord {
            image: "notepad.exe".into(),
            class: "Notepad".into(),
            title: "Doc - Notepad".into(),
            rect: (10, 10, 510, 410),
            show_cmd: 1,
        }]));
        let clip = Arc::new(Mutex::new(text_cb("clip-before")));

        let mut ctx = test_context(
            store_dir.path(),
            vec![
                Box::new(FsSource::new(store.clone(), vec![work_dir.path().to_path_buf()])),
                Box::new(WindowLayer::with_backend(
                    store.clone(),
                    Box::new(FakeWindowBackend { wins: wins.clone() }),
                )),
                Box::new(ClipboardLayer::with_backend(
                    store.clone(),
                    Box::new(FakeClipBackend { state: clip.clone() }),
                )),
            ],
            vec![
                Box::new(FsRestorer::new(store.clone())),
                Box::new(WindowLayer::with_backend(
                    store.clone(),
                    Box::new(FakeWindowBackend { wins: wins.clone() }),
                )),
                Box::new(ClipboardLayer::with_backend(
                    store.clone(),
                    Box::new(FakeClipBackend { state: clip.clone() }),
                )),
            ],
            Box::new(OfflineBroker),
        );
        ctx.store = store.clone();
        ctx.fs_store = store.clone();

        // 1. Checkpoint.
        let cp = ctx
            .create_checkpoint(CheckpointOpts {
                name: Some("e2e".into()),
                agent: Some("claude".into()),
                pids: vec![1111],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cp.tier, Tier::A);

        // 2. Simulate agent edits across file, window, and clipboard.
        std::fs::write(&file_path, b"v2-after-agent").unwrap();
        wins.lock().unwrap()[0].rect = (200, 200, 800, 700);
        *clip.lock().unwrap() = text_cb("clip-after");

        // 3. Run startup `gc_background()` (must NOT delete indirect blobs like manifest/app_state/clipboard).
        ctx.fs_store.gc_background().unwrap();

        // 4. Preview.
        let all_scope = Scope {
            all: true,
            ..Default::default()
        };
        let preview = ctx.preview_undo(Some("e2e"), &all_scope).unwrap();
        assert_eq!(preview.plan.steps.len(), 3);

        // 5. Run `gc_background()` again before apply, then apply saved plan.
        ctx.fs_store.gc_background().unwrap();
        let (_, apply_reports) = ctx.apply_saved_plan(&preview.plan.id, &all_scope).unwrap();
        assert_eq!(apply_reports.len(), 3);
        assert!(apply_reports.iter().all(|r| r.outcome == StepOutcome::Done));
        assert_eq!(std::fs::read(&file_path).unwrap(), b"v1-before-agent");
        assert_eq!(wins.lock().unwrap()[0].rect, (10, 10, 510, 410));
        assert_eq!(*clip.lock().unwrap(), text_cb("clip-before"));

        // 6. Verify privacy-safe history view works after apply.
        let cps = ctx.store.checkpoints().unwrap();
        let recs = ctx.journal_records().unwrap();
        let hist = SafeHistoryView::from_history(&cps, &recs, 10);
        assert_eq!(hist.checkpoints.len(), 1);
        assert_eq!(hist.applied.len(), 1);
        assert_eq!(hist.applied[0].done, 3);

        // 7. Run `gc_background()` before redo, then preview + apply redo.
        ctx.fs_store.gc_background().unwrap();
        let redo_plan = ctx.preview_redo(Some(&preview.plan.id)).unwrap();
        assert_eq!(redo_plan.steps.len(), 3);
        // Verify phase order: File (1) -> Window (5) -> Clipboard (6).
        assert!(matches!(redo_plan.steps[0].change.target, Target::File { .. }));
        assert!(matches!(redo_plan.steps[1].change.target, Target::Window { .. }));
        assert_eq!(redo_plan.steps[2].change.target, Target::Clipboard);

        let (_, redo_reports) = ctx.apply_saved_plan(&redo_plan.id, &all_scope).unwrap();
        assert_eq!(redo_reports.len(), 3);
        assert!(redo_reports.iter().all(|r| r.outcome == StepOutcome::Done));
        assert_eq!(std::fs::read(&file_path).unwrap(), b"v2-after-agent");
        assert_eq!(wins.lock().unwrap()[0].rect, (200, 200, 800, 700));
        assert_eq!(*clip.lock().unwrap(), text_cb("clip-after"));
    }
}
