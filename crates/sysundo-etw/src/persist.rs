//! Crash-safe periodic persistence of the ETW attribution map (every 5 s when dirty).
use crate::tracker::{AttributionTracker, TrackerSnapshot, SNAPSHOT_FORMAT_VERSION};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Default persistence interval from `docs/SPEC.md` §S3.
pub const DEFAULT_PERSIST_INTERVAL: Duration = Duration::from_secs(5);

/// Atomically persist `snapshot` to `path` via a temp file in the same directory + sync + rename.
pub fn save_snapshot_atomic(path: &Path, snapshot: &TrackerSnapshot) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create attribution dir {}: {e}", parent.display()))?;
        }
    }
    let bytes = serde_json::to_vec(snapshot)
        .map_err(|e| format!("serialize attribution snapshot: {e}"))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attribution.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));

    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create temp attribution file {}: {e}", tmp_path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write temp attribution file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync temp attribution file {}: {e}", tmp_path.display()))?;
    }

    replace_file(&tmp_path, path)?;
    Ok(())
}

/// Replace `dst` with `src` atomically on Windows (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)`),
/// falling back to `fs::rename` on non-Windows.
#[cfg(windows)]
fn replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: Both pointers are NUL-terminated UTF-16 strings valid for the duration of the call.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(src);
        return Err(format!("atomic replace {} -> {}: {err}", src.display(), dst.display()));
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    fs::rename(src, dst)
        .map_err(|e| format!("rename {} -> {}: {e}", src.display(), dst.display()))
}

/// Load a persisted attribution snapshot if the file exists.
/// Returns `Ok(None)` if the file does not exist yet.
pub fn load_snapshot(path: &Path) -> Result<Option<TrackerSnapshot>, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read attribution snapshot {}: {e}", path.display())),
    };
    let snap: TrackerSnapshot = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse attribution snapshot {}: {e}", path.display()))?;
    if snap.version != SNAPSHOT_FORMAT_VERSION {
        return Err(format!(
            "unsupported attribution snapshot version {} (expected {SNAPSHOT_FORMAT_VERSION})",
            snap.version
        ));
    }
    Ok(Some(snap))
}

/// Background worker that flushes dirty attribution state to disk every `interval` (default 5 s)
/// and once more on graceful shutdown.
pub struct PersistenceHandle {
    stop: Arc<(Mutex<bool>, Condvar)>,
    had_error: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PersistenceHandle {
    pub fn start(
        tracker: Arc<Mutex<AttributionTracker>>,
        path: PathBuf,
        interval: Duration,
    ) -> Result<Self, String> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_bg = Arc::clone(&stop);
        let had_error = Arc::new(AtomicBool::new(false));
        let err_bg = Arc::clone(&had_error);

        let join = thread::Builder::new()
            .name("sysundo-etw-persist".to_string())
            .spawn(move || {
                loop {
                    let (lock, cvar) = &*stop_bg;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) = cvar
                        .wait_timeout_while(guard, interval, |stopped| !*stopped)
                        .unwrap_or_else(|e| e.into_inner());
                    let exiting = *guard;
                    drop(guard);

                    flush_if_dirty(&tracker, &path, &err_bg);
                    if exiting {
                        break;
                    }
                }
            })
            .map_err(|e| format!("spawn attribution persistence thread: {e}"))?;

        Ok(Self { stop, had_error, join: Some(join) })
    }

    pub fn had_error(&self) -> bool {
        self.had_error.load(Ordering::Relaxed)
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        let (lock, cvar) = &*self.stop;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PersistenceHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn flush_if_dirty(
    tracker: &Arc<Mutex<AttributionTracker>>,
    path: &Path,
    had_error: &AtomicBool,
) {
    let snapshot = {
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.is_dirty() {
            return;
        }
        let snap = guard.snapshot();
        guard.clear_dirty();
        snap
    };
    if save_snapshot_atomic(path, &snapshot).is_err() {
        had_error.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EtwEvent;
    use crate::tracker::TrackerConfig;
    use std::path::Path;
    use sysundo_core::model::{Actor, Attribution};

    #[test]
    fn atomic_save_and_reload_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "sysundo-etw-persist-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("attribution.json");

        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 42,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 10,
        });
        tracker.start_checkpoint(
            "cp-persist".to_string(),
            50,
            vec![Actor { name: "claude".to_string(), pids: vec![42], session: None }],
        );
        tracker.on_event(EtwEvent::FileWrite {
            pid: 42,
            path: PathBuf::from(r"C:\work\saved.txt"),
            timestamp_ms: 60,
        });

        save_snapshot_atomic(&path, &tracker.snapshot()).unwrap();
        let loaded = load_snapshot(&path).unwrap().expect("snapshot exists");
        let restored = AttributionTracker::from_snapshot(TrackerConfig::default(), loaded);

        assert_eq!(
            restored.attribute_file("cp-persist", Path::new(r"C:\work\saved.txt")),
            Attribution::Agent { actors: vec!["claude".to_string()] }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_persister_flushes_on_stop() {
        let dir = std::env::temp_dir().join(format!(
            "sysundo-etw-bg-persist-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("attribution.json");

        let tracker = Arc::new(Mutex::new(AttributionTracker::new(TrackerConfig::default())));
        let handle =
            PersistenceHandle::start(Arc::clone(&tracker), path.clone(), Duration::from_secs(60))
                .unwrap();

        {
            let mut g = tracker.lock().unwrap();
            g.start_checkpoint("cp-bg".to_string(), 100, vec![]);
        }
        handle.stop();

        let loaded = load_snapshot(&path).unwrap().expect("flushed on stop");
        assert_eq!(loaded.checkpoints.len(), 1);
        assert_eq!(loaded.checkpoints[0].id, "cp-bg");

        let _ = fs::remove_dir_all(&dir);
    }
}
