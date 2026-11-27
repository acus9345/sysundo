//! S3a. Real-time ETW session (Kernel-Process, Kernel-File, Kernel-Registry) inside the broker:
//! process trees for registered actors, per-target attribution (Agent / Other / Mixed), and
//! crash-safe periodic persistence every 5 seconds.
//! See spec `docs/SPEC.md` §S3.

pub mod events;
pub mod normalize;
pub mod parser;
pub mod persist;
#[cfg(windows)]
pub mod session;
pub mod tracker;

pub use events::EtwEvent;
pub use normalize::{normalize_file_key, parse_nt_registry_path, ParsedRegPath, VolumeMap};
pub use persist::{load_snapshot, save_snapshot_atomic, PersistenceHandle, DEFAULT_PERSIST_INTERVAL};
pub use tracker::{AttributionTracker, ProcessRecord, TrackerConfig, TrackerSnapshot};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sysundo_core::model::{Actor, Attribution, Change, Id};

/// High-level controller combining [`AttributionTracker`], periodic persistence, and an optional
/// live Windows ETW session.
pub struct EtwController {
    tracker: Arc<Mutex<AttributionTracker>>,
    persister: Option<PersistenceHandle>,
    #[cfg(windows)]
    session: Option<session::EtwSession>,
}

impl EtwController {
    /// Create a controller in offline/synthetic mode (used by unit tests and when ETW is disabled).
    pub fn new_offline(config: TrackerConfig) -> Self {
        Self {
            tracker: Arc::new(Mutex::new(AttributionTracker::new(config))),
            persister: None,
            #[cfg(windows)]
            session: None,
        }
    }

    /// Create a controller backed by crash-safe persistence at `persist_path`.
    /// Loads any existing persisted attribution snapshot if present.
    pub fn with_persistence(
        config: TrackerConfig,
        persist_path: PathBuf,
        interval: Duration,
    ) -> Result<Self, String> {
        let tracker = match load_snapshot(&persist_path)? {
            Some(snap) => AttributionTracker::from_snapshot(config, snap),
            None => AttributionTracker::new(config),
        };
        let tracker = Arc::new(Mutex::new(tracker));
        let persister = PersistenceHandle::start(Arc::clone(&tracker), persist_path, interval)?;
        Ok(Self {
            tracker,
            persister: Some(persister),
            #[cfg(windows)]
            session: None,
        })
    }

    /// Start the live Windows ETW session (requires elevation / LocalSystem).
    #[cfg(windows)]
    pub fn start_live_etw(&mut self, session_name: impl Into<String>) -> Result<(), String> {
        if self.is_etw_running() {
            return Ok(());
        }
        let s = session::EtwSession::start(session_name, Arc::clone(&self.tracker))?;
        self.session = Some(s);
        Ok(())
    }

    pub fn is_etw_running(&self) -> bool {
        #[cfg(windows)]
        {
            self.session.as_ref().is_some_and(|s| s.is_running())
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    pub fn tracker(&self) -> Arc<Mutex<AttributionTracker>> {
        Arc::clone(&self.tracker)
    }

    pub fn start_checkpoint(&self, id: Id, started_ms: u128, actors: Vec<Actor>) {
        if let Ok(mut g) = self.tracker.lock() {
            g.start_checkpoint(id, started_ms, actors);
        }
    }

    pub fn register_actor(&self, checkpoint_id: &str, actor: Actor) -> Result<(), String> {
        let mut g = self.tracker.lock().map_err(|_| "ETW tracker lock poisoned".to_string())?;
        g.register_actor(checkpoint_id, actor)
    }

    pub fn on_event(&self, event: EtwEvent) {
        if let Ok(mut g) = self.tracker.lock() {
            g.on_event(event);
        }
    }

    pub fn attribute_file(&self, checkpoint_id: &str, path: &Path) -> Attribution {
        self.tracker
            .lock()
            .map(|g| g.attribute_file(checkpoint_id, path))
            .unwrap_or(Attribution::Unattributed)
    }

    pub fn reg_changes(
        &self,
        checkpoint_id: &str,
        caller_sid: Option<&str>,
    ) -> Result<Vec<Change>, String> {
        let g = self.tracker.lock().map_err(|_| "ETW tracker lock poisoned".to_string())?;
        g.reg_changes(checkpoint_id, caller_sid)
    }

    pub fn has_checkpoint(&self, checkpoint_id: &str) -> bool {
        self.tracker.lock().map(|g| g.has_checkpoint(checkpoint_id)).unwrap_or(false)
    }

    /// Stop live ETW (if running) and flush the persistence thread cleanly.
    pub fn shutdown(&mut self) {
        #[cfg(windows)]
        if let Some(s) = self.session.take() {
            s.stop();
        }
        if let Some(p) = self.persister.take() {
            p.stop();
        }
    }
}

impl Drop for EtwController {
    fn drop(&mut self) {
        self.shutdown();
    }
}
