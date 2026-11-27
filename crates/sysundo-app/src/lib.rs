#![cfg(windows)]
//! S5a. Window layout (`EnumWindows` + `GetWindowPlacement`), clipboard formats, processes started
//! since the checkpoint, and read-only deskcrew log bridge.
//!
//! Window restores strictly follow ADR-008: background-only (`SetWindowPlacement` with no-activate
//! show command + `SetWindowPos(SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS)`), never
//! calling `SetForegroundWindow`, and skipping any window the user is actively using.
//! Process restores never terminate processes — only `WM_CLOSE` when `--close-new` is requested,
//! and denylisted processes (`sing-box.exe`, `proxy-tray.exe`, `multica.exe`, `deskcrew.exe`, etc.)
//! are never touched.

pub mod clipboard;
pub mod deskcrew;
pub mod processes;
pub mod windows;

pub use clipboard::{
    ClipboardBackend, ClipboardEntry, ClipboardLayer, ClipboardMeta, ClipboardPayload,
    Win32ClipboardBackend,
};
pub use deskcrew::{
    DeskcrewLogEntry, DeskcrewSession, detect_deskcrew_actor, enrich_attribution,
    parse_iso_utc_ms, parse_log_line, parse_log_since, read_deskcrew_entries_since,
    read_deskcrew_sessions,
};
pub use processes::{
    CloseError, ProcessBackend, ProcessLayer, ProcessRecord, Win32ProcessBackend,
    current_parent_pid,
};
pub use windows::{
    ADR008_USER_ACTIVE_MS, WindowBackend, WindowLayer, WindowRecord, Win32WindowBackend,
};

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use sysundo_core::model::{BlobHash, Checkpoint};
use sysundo_core::traits::{Result, Store};

/// Combined app-state snapshot stored in `checkpoint.app_state` as a JSON blob.
///
/// Each `sysundo-app` layer (`WindowLayer`, `ClipboardLayer`, `ProcessLayer`) merges its own
/// section into this struct during `ChangeSource::capture`, so layers compose cleanly regardless
/// of execution order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStateSnapshot {
    pub windows: Vec<WindowRecord>,
    pub clipboard: Option<ClipboardMeta>,
    pub processes: Vec<ProcessRecord>,
    pub deskcrew_session: Option<String>,
}

/// Load the existing `AppStateSnapshot` from `checkpoint.app_state`, or return a default empty one.
pub fn load_app_state(store: &dyn Store, checkpoint: &Checkpoint) -> Result<AppStateSnapshot> {
    match &checkpoint.app_state {
        Some(hash) => {
            let bytes = store.get(hash)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| format!("failed to decode app_state blob {hash}: {e}"))
        }
        None => Ok(AppStateSnapshot::default()),
    }
}

/// Persist `snapshot` into `store` and update `checkpoint.app_state`.
pub fn save_app_state(
    store: &dyn Store,
    checkpoint: &mut Checkpoint,
    snapshot: &AppStateSnapshot,
) -> Result<BlobHash> {
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|e| format!("failed to encode app_state snapshot: {e}"))?;
    let hash = store.put(&bytes)?;
    checkpoint.app_state = Some(hash.clone());
    Ok(hash)
}

pub(crate) fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clipboard::{ClipboardFormat, ClipboardRead};
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use sysundo_core::model::{Plan, StepReport, Tier};
    use sysundo_core::traits::ChangeSource;

    struct MemStore(Mutex<HashMap<String, Vec<u8>>>);
    impl Store for MemStore {
        fn put(&self, bytes: &[u8]) -> Result<BlobHash> {
            let mut m = self.0.lock().unwrap();
            let k = format!("b{}", m.len());
            m.insert(k.clone(), bytes.to_vec());
            Ok(k)
        }
        fn put_file(&self, _: &Path) -> Result<BlobHash> {
            unimplemented!()
        }
        fn get(&self, h: &str) -> Result<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(h)
                .cloned()
                .ok_or_else(|| format!("missing {h}"))
        }
        fn save_checkpoint(&self, _: &Checkpoint) -> Result<()> {
            Ok(())
        }
        fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
            Ok(vec![])
        }
        fn save_plan(&self, _: &Plan) -> Result<()> {
            Ok(())
        }
        fn load_plan(&self, _: &str) -> Result<Plan> {
            Err("none".into())
        }
        fn record(&self, _: &Plan, _: &[StepReport]) -> Result<()> {
            Ok(())
        }
        fn gc(&self) -> Result<u64> {
            Ok(0)
        }
    }

    struct StaticWindows;
    impl WindowBackend for StaticWindows {
        fn list_windows(&self) -> Result<Vec<WindowRecord>> {
            Ok(vec![WindowRecord {
                image: "notepad.exe".into(),
                class: "Notepad".into(),
                title: "Doc".into(),
                rect: (0, 0, 500, 400),
                show_cmd: 1,
            }])
        }
        fn is_user_actively_using(&self, _: &str, _: &str, _: &str) -> bool {
            false
        }
        fn place_window_background(&self, _: &str, _: &str, _: &str, _: (i32, i32, i32, i32), _: u32) -> std::result::Result<(), String> {
            Ok(())
        }
    }

    struct StaticClipboard;
    impl ClipboardBackend for StaticClipboard {
        fn read(&self) -> Result<ClipboardRead> {
            Ok(ClipboardRead::Ok(ClipboardPayload {
                entries: vec![ClipboardEntry {
                    format: ClipboardFormat::Text,
                    bytes: b"hello".to_vec(),
                }],
            }))
        }
        fn write(&self, _: &ClipboardPayload) -> Result<()> {
            Ok(())
        }
    }

    struct StaticProcs;
    impl ProcessBackend for StaticProcs {
        fn list_processes(&self) -> Result<Vec<ProcessRecord>> {
            Ok(vec![ProcessRecord {
                pid: 42,
                parent_pid: 1,
                image: "notepad.exe".into(),
                creation_time: Some(12345),
            }])
        }
        fn verify_and_post_wm_close(
            &self,
            _: u32,
            _: &str,
            _: Option<u64>,
        ) -> std::result::Result<usize, CloseError> {
            Ok(1)
        }
    }

    #[test]
    fn all_three_layers_compose_into_one_app_state_blob() {
        let store: Arc<dyn Store> = Arc::new(MemStore(Mutex::new(HashMap::new())));
        let win = WindowLayer::with_backend(store.clone(), Box::new(StaticWindows));
        let cb = ClipboardLayer::with_backend(store.clone(), Box::new(StaticClipboard));
        let pr = ProcessLayer::with_backend(store.clone(), Box::new(StaticProcs), 999);

        let mut cp = Checkpoint {
            id: "cp-compose".into(),
            name: None,
            at_ms: 1,
            tier: Tier::A,
            actors: vec![],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        };

        win.capture(&mut cp).unwrap();
        cb.capture(&mut cp).unwrap();
        pr.capture(&mut cp).unwrap();

        let state = load_app_state(store.as_ref(), &cp).unwrap();
        assert_eq!(state.windows.len(), 1);
        assert!(state.clipboard.is_some());
        assert_eq!(state.processes.len(), 1);
    }
}
