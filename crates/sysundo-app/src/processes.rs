//! Process list snapshot, diffing, and graceful `WM_CLOSE` (only with `--close-new`).
//!
//! Safety rules:
//! - Sysundo NEVER terminates a process (`TerminateProcess` is never called).
//! - `--close-new` only posts `WM_CLOSE` to top-level windows of newly started processes.
//! - Denylisted processes (`sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`, `multica.exe`,
//!   `deskcrew.exe`) are NEVER closed.
//! - PID-reuse TOCTOU protection: each `ProcessRecord` captures the process `creation_time`
//!   (`GetProcessTimes`), `fingerprint` embeds it, and `verify_and_post_wm_close` holds an open
//!   `PROCESS_QUERY_LIMITED_INFORMATION` handle across image + creation-time verification and
//!   `PostMessageW(WM_CLOSE)` so Windows cannot reassign the PID in between.

use crate::{load_app_state, now_ms, save_app_state};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use sysundo_core::denylist;
use sysundo_core::model::{
    Attribution, Change, ChangeKind, Checkpoint, Class, Fingerprint, Kind, PlanStep, RestoreAction,
    StepOutcome, StepReport, Target,
};
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

/// Running process snapshot entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub image: String,
    /// Process creation timestamp (`FILETIME` 100 ns ticks since 1601-01-01 UTC) from
    /// `GetProcessTimes`, used to detect PID reuse.
    #[serde(default)]
    pub creation_time: Option<u64>,
}

/// Outcome error for `ProcessBackend::verify_and_post_wm_close`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseError {
    /// Expected safety refusal (process exited, PID reused, denylisted, no visible windows).
    Refused(String),
    /// Unexpected OS failure.
    Failed(String),
}

/// Abstract OS backend for process listing and graceful `WM_CLOSE` posting.
pub trait ProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessRecord>>;
    /// Verify `pid` still matches `expected_image` and `expected_creation_time` while holding a
    /// `PROCESS_QUERY_LIMITED_INFORMATION` handle across verification and `PostMessageW(WM_CLOSE)`,
    /// returning the count of windows messaged. Must NEVER terminate a process.
    fn verify_and_post_wm_close(
        &self,
        pid: u32,
        expected_image: &str,
        expected_creation_time: Option<u64>,
    ) -> std::result::Result<usize, CloseError>;
}

/// RAII wrapper for a Win32 `HANDLE` that closes it on drop.
struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if !self.0.is_null() {
            // SAFETY: handle is valid and uniquely owned by this guard.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Production Win32 process backend using Toolhelp32 + `GetProcessTimes` + handle-pinned
/// `PostMessageW(WM_CLOSE)`.
#[derive(Default, Debug, Clone, Copy)]
pub struct Win32ProcessBackend;

impl ProcessBackend for Win32ProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessRecord>> {
        enumerate_win32_processes()
    }

    fn verify_and_post_wm_close(
        &self,
        pid: u32,
        expected_image: &str,
        expected_creation_time: Option<u64>,
    ) -> std::result::Result<usize, CloseError> {
        use windows_sys::core::BOOL;
        use windows_sys::Win32::Foundation::{FILETIME, HWND, LPARAM};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
        };

        const STILL_ACTIVE: u32 = 259;

        // Hold an open handle to `pid` across verification AND `PostMessageW(WM_CLOSE)` so the
        // Windows kernel cannot recycle the PID to another process while we send messages.
        // SAFETY: handle is checked for null and wrapped in `OwnedHandle`.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(CloseError::Refused(
                "process already exited or cannot be opened".into(),
            ));
        }
        let _guard = OwnedHandle(handle);

        // 1. Confirm process is still running.
        let mut exit_code: u32 = 0;
        // SAFETY: `_guard` keeps `handle` open and valid.
        if unsafe { GetExitCodeProcess(handle, &mut exit_code) } == 0 {
            return Err(CloseError::Failed("GetExitCodeProcess failed".into()));
        }
        if exit_code != STILL_ACTIVE {
            return Err(CloseError::Refused("process already exited".into()));
        }

        // 2. Verify live image name and re-check denylist while handle is held.
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        // SAFETY: `buf` is valid UTF-16 output storage of length `size`.
        let ok_name = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok_name == 0 || size == 0 {
            return Err(CloseError::Refused(
                "could not verify process image name".into(),
            ));
        }
        let full = String::from_utf16_lossy(&buf[..size as usize]);
        let actual_image = full.rsplit(['\\', '/']).next().unwrap_or(&full);
        if denylist::process_denied(actual_image) {
            return Err(CloseError::Refused("denied: protected process".into()));
        }
        if !actual_image.eq_ignore_ascii_case(expected_image) {
            return Err(CloseError::Refused(
                "PID reused by a different process image".into(),
            ));
        }

        // 3. Verify creation time via `GetProcessTimes` while handle is held.
        let mut ct = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit_t = ct;
        let mut kernel_t = ct;
        let mut user_t = ct;
        // SAFETY: all four `FILETIME` pointers are valid stack locals and `handle` is open.
        if unsafe { GetProcessTimes(handle, &mut ct, &mut exit_t, &mut kernel_t, &mut user_t) } == 0
        {
            return Err(CloseError::Refused(
                "could not verify process creation time".into(),
            ));
        }
        let actual_ct = filetime_to_u64(ct);
        if let Some(expected_ct) = expected_creation_time {
            if actual_ct != expected_ct {
                return Err(CloseError::Refused(
                    "PID reused: process creation time changed".into(),
                ));
            }
        }

        // 4. While `_guard` still pins `pid`, post `WM_CLOSE` to visible top-level windows.
        struct State {
            target_pid: u32,
            posted: usize,
        }

        unsafe extern "system" fn close_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let st = unsafe { &mut *(lparam as *mut State) };
            unsafe {
                if IsWindowVisible(hwnd) == 0 {
                    return 1;
                }
                let mut wpid: u32 = 0;
                GetWindowThreadProcessId(hwnd, &mut wpid);
                if wpid == st.target_pid && PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0 {
                    st.posted += 1;
                }
            }
            1
        }

        let mut state = State {
            target_pid: pid,
            posted: 0,
        };
        // SAFETY: `state` outlives the synchronous `EnumWindows` invocation, and `_guard`
        // remains open throughout.
        unsafe {
            EnumWindows(Some(close_proc), (&mut state as *mut State) as LPARAM);
        }

        if state.posted == 0 {
            return Err(CloseError::Refused(
                "process has no visible windows to send WM_CLOSE (never kills)".into(),
            ));
        }
        Ok(state.posted)
    }
}

fn filetime_to_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn query_process_creation_time(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    // SAFETY: handle is wrapped in `OwnedHandle` so it is always closed.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let _guard = OwnedHandle(handle);

    let mut ct = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit_t = ct;
    let mut kernel_t = ct;
    let mut user_t = ct;
    // SAFETY: valid `FILETIME` pointers and open handle.
    let ok = unsafe { GetProcessTimes(handle, &mut ct, &mut exit_t, &mut kernel_t, &mut user_t) };
    (ok != 0).then(|| filetime_to_u64(ct))
}

/// Enumerate running processes using `CreateToolhelp32Snapshot` and record `creation_time`.
pub fn enumerate_win32_processes() -> Result<Vec<ProcessRecord>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: snapshot handle is validated against `INVALID_HANDLE_VALUE` and always closed.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Err("CreateToolhelp32Snapshot failed".into());
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut out = Vec::new();
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let image = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                let pid = entry.th32ProcessID;
                let creation_time = query_process_creation_time(pid);
                out.push(ProcessRecord {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    image,
                    creation_time,
                });
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        Ok(out)
    }
}

/// Look up the parent PID of the current process (used when `--agent` is passed without `--pid`).
pub fn current_parent_pid() -> Option<u32> {
    let my_pid = std::process::id();
    enumerate_win32_processes()
        .ok()?
        .into_iter()
        .find(|p| p.pid == my_pid)
        .map(|p| p.parent_pid)
        .filter(|&ppid| ppid != 0)
}

fn format_process_fingerprint(pid: u32, image: &str, creation_time: Option<u64>) -> Fingerprint {
    match creation_time {
        Some(ct) => Fingerprint::Value(format!("pid:{pid}:{}:{ct}", image.to_lowercase())),
        None => Fingerprint::Value(format!("pid:{pid}:{}", image.to_lowercase())),
    }
}

/// Extract `creation_time` from a process fingerprint formatted as `pid:<pid>:<image>:<ct>`.
fn parse_fingerprint_creation_time(fp: &Fingerprint, pid: u32, image: &str) -> Option<u64> {
    let Fingerprint::Value(text) = fp else {
        return None;
    };
    let prefix = format!("pid:{pid}:{}:", image.to_lowercase());
    text.strip_prefix(&prefix)?.parse::<u64>().ok()
}

/// `ChangeSource` + `Restorer` for `Kind::Processes`.
pub struct ProcessLayer {
    store: Arc<dyn Store>,
    backend: Box<dyn ProcessBackend>,
    self_pid: u32,
}

impl ProcessLayer {
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self::with_backend(store, Box::new(Win32ProcessBackend), std::process::id())
    }

    pub fn with_backend(
        store: Arc<dyn Store>,
        backend: Box<dyn ProcessBackend>,
        self_pid: u32,
    ) -> Self {
        Self {
            store,
            backend,
            self_pid,
        }
    }
}

impl ChangeSource for ProcessLayer {
    fn kind(&self) -> Kind {
        Kind::Processes
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        let mut state = load_app_state(self.store.as_ref(), checkpoint)?;
        state.processes = self.backend.list_processes()?;
        save_app_state(self.store.as_ref(), checkpoint, &state)?;
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let state = load_app_state(self.store.as_ref(), checkpoint)?;
        if state.processes.is_empty() {
            return Ok(Vec::new());
        }

        let baseline: HashSet<(u32, String, Option<u64>)> = state
            .processes
            .iter()
            .map(|p| (p.pid, p.image.to_lowercase(), p.creation_time))
            .collect();

        let current = self.backend.list_processes()?;
        let ts = now_ms();
        let mut changes = Vec::new();
        for proc_rec in current {
            if proc_rec.pid == 0 || proc_rec.pid == self.self_pid {
                continue;
            }
            if baseline.contains(&(
                proc_rec.pid,
                proc_rec.image.to_lowercase(),
                proc_rec.creation_time,
            )) {
                continue;
            }
            if denylist::process_denied(&proc_rec.image) {
                continue;
            }
            changes.push(Change {
                target: Target::Process {
                    pid: proc_rec.pid,
                    image: proc_rec.image,
                },
                kind: ChangeKind::StateChanged,
                attribution: Attribution::Unattributed,
                first_ms: ts,
                last_ms: ts,
                drift_before_checkpoint: false,
            });
        }
        Ok(changes)
    }
}

impl Restorer for ProcessLayer {
    fn kind(&self) -> Kind {
        Kind::Processes
    }

    fn plan_step(&self, _checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
        let Target::Process { pid, image } = &change.target else {
            return Err("ProcessLayer received non-process target".into());
        };

        let now = self.fingerprint(&change.target)?;
        if denylist::process_denied(image) {
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None("denied: protected process (ADR-006/runtime)".into()),
                now,
                blocked: Some("denied: protected process".into()),
            });
        }

        Ok(PlanStep {
            change: change.clone(),
            action: RestoreAction::CloseWindows,
            class: Class::BestEffort,
            now,
            blocked: if *pid == self.self_pid {
                Some("refusing to close sysundo itself".into())
            } else {
                None
            },
        })
    }

    fn fingerprint(&self, target: &Target) -> Result<Fingerprint> {
        let Target::Process { pid, image } = target else {
            return Ok(Fingerprint::Unknown);
        };
        let list = self.backend.list_processes()?;
        if let Some(rec) = list
            .iter()
            .find(|p| p.pid == *pid && p.image.eq_ignore_ascii_case(image))
        {
            Ok(format_process_fingerprint(*pid, image, rec.creation_time))
        } else {
            Ok(Fingerprint::Absent)
        }
    }

    fn apply(&self, step: &PlanStep) -> StepReport {
        let Target::Process { pid, image } = &step.change.target else {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Failed("non-process target".into()),
                redo: None,
            };
        };

        if denylist::process_denied(image) {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused("denied: protected process".into()),
                redo: None,
            };
        }

        if *pid == self.self_pid {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused("cannot close sysundo itself".into()),
                redo: None,
            };
        }

        if step.action != RestoreAction::CloseWindows {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused("unsupported action for process".into()),
                redo: None,
            };
        }

        let expected_ct = parse_fingerprint_creation_time(&step.now, *pid, image);

        match self
            .backend
            .verify_and_post_wm_close(*pid, image, expected_ct)
        {
            Ok(0) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused(
                    "process has no visible windows to send WM_CLOSE (never kills)".into(),
                ),
                redo: None,
            },
            Ok(_) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Done,
                redo: None,
            },
            Err(CloseError::Refused(reason)) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused(reason),
                redo: None,
            },
            Err(CloseError::Failed(reason)) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Failed(reason),
                redo: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use sysundo_core::model::{Plan, Tier};

    struct MemStore {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
    }
    impl MemStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                blobs: Mutex::new(HashMap::new()),
            })
        }
    }
    impl Store for MemStore {
        fn put(&self, bytes: &[u8]) -> Result<String> {
            let mut blobs = self.blobs.lock().unwrap();
            let id = format!("proc-{}", blobs.len());
            blobs.insert(id.clone(), bytes.to_vec());
            Ok(id)
        }
        fn put_file(&self, _path: &Path) -> Result<String> {
            unimplemented!()
        }
        fn get(&self, hash: &str) -> Result<Vec<u8>> {
            self.blobs
                .lock()
                .unwrap()
                .get(hash)
                .cloned()
                .ok_or_else(|| format!("missing {hash}"))
        }
        fn save_checkpoint(&self, _cp: &Checkpoint) -> Result<()> {
            Ok(())
        }
        fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
            Ok(vec![])
        }
        fn save_plan(&self, _plan: &Plan) -> Result<()> {
            Ok(())
        }
        fn load_plan(&self, _id: &str) -> Result<Plan> {
            Err("none".into())
        }
        fn record(&self, _plan: &Plan, _reports: &[StepReport]) -> Result<()> {
            Ok(())
        }
        fn gc(&self) -> Result<u64> {
            Ok(0)
        }
    }

    struct MockProcBackend {
        procs: Arc<Mutex<Vec<ProcessRecord>>>,
        closed_pids: Arc<Mutex<Vec<u32>>>,
    }

    impl ProcessBackend for MockProcBackend {
        fn list_processes(&self) -> Result<Vec<ProcessRecord>> {
            Ok(self.procs.lock().unwrap().clone())
        }

        fn verify_and_post_wm_close(
            &self,
            pid: u32,
            expected_image: &str,
            expected_creation_time: Option<u64>,
        ) -> std::result::Result<usize, CloseError> {
            let procs = self.procs.lock().unwrap();
            let Some(rec) = procs.iter().find(|p| p.pid == pid) else {
                return Err(CloseError::Refused("process exited".into()));
            };
            if !rec.image.eq_ignore_ascii_case(expected_image) {
                return Err(CloseError::Refused("PID reused by different image".into()));
            }
            if let Some(exp_ct) = expected_creation_time {
                if rec.creation_time != Some(exp_ct) {
                    return Err(CloseError::Refused(
                        "PID reused: creation time mismatch".into(),
                    ));
                }
            }
            self.closed_pids.lock().unwrap().push(pid);
            Ok(1)
        }
    }

    fn blank_cp() -> Checkpoint {
        Checkpoint {
            id: "cp-1".into(),
            name: None,
            at_ms: 100,
            tier: Tier::A,
            actors: vec![],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        }
    }

    #[test]
    fn detects_new_processes_and_protects_denylist() {
        let store = MemStore::new();
        let procs = Arc::new(Mutex::new(vec![ProcessRecord {
            pid: 100,
            parent_pid: 4,
            image: "explorer.exe".into(),
            creation_time: Some(1_000),
        }]));
        let closed = Arc::new(Mutex::new(Vec::new()));

        let layer = ProcessLayer::with_backend(
            store,
            Box::new(MockProcBackend {
                procs: procs.clone(),
                closed_pids: closed.clone(),
            }),
            999,
        );

        let mut cp = blank_cp();
        layer.capture(&mut cp).unwrap();

        // Spawn notepad.exe (allowed) and proxy-tray.exe (ADR-006 denied) and multica.exe (denied).
        procs.lock().unwrap().push(ProcessRecord {
            pid: 200,
            parent_pid: 100,
            image: "notepad.exe".into(),
            creation_time: Some(2_000),
        });
        procs.lock().unwrap().push(ProcessRecord {
            pid: 201,
            parent_pid: 100,
            image: "proxy-tray.exe".into(),
            creation_time: Some(2_001),
        });
        procs.lock().unwrap().push(ProcessRecord {
            pid: 202,
            parent_pid: 100,
            image: "multica.exe".into(),
            creation_time: Some(2_002),
        });

        let changes = layer.changes(&cp).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].target,
            Target::Process {
                pid: 200,
                image: "notepad.exe".into()
            }
        );

        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.action, RestoreAction::CloseWindows);
        assert_eq!(step.now, Fingerprint::Value("pid:200:notepad.exe:2000".into()));
        let report = layer.apply(&step);
        assert_eq!(report.outcome, StepOutcome::Done);
        assert_eq!(*closed.lock().unwrap(), vec![200]);

        // Even if someone manually constructs a step targeting proxy-tray.exe, apply refuses it.
        let evil_step = PlanStep {
            change: Change {
                target: Target::Process {
                    pid: 201,
                    image: "proxy-tray.exe".into(),
                },
                kind: ChangeKind::StateChanged,
                attribution: Attribution::Unattributed,
                first_ms: 0,
                last_ms: 0,
                drift_before_checkpoint: false,
            },
            action: RestoreAction::CloseWindows,
            class: Class::BestEffort,
            now: Fingerprint::Unknown,
            blocked: None,
        };
        let refused = layer.apply(&evil_step);
        assert!(matches!(refused.outcome, StepOutcome::Refused(_)));
        assert_eq!(*closed.lock().unwrap(), vec![200]);
    }

    #[test]
    fn pid_reuse_with_same_image_changes_fingerprint_and_is_refused() {
        let store = MemStore::new();
        let procs = Arc::new(Mutex::new(vec![ProcessRecord {
            pid: 100,
            parent_pid: 4,
            image: "explorer.exe".into(),
            creation_time: Some(1_000),
        }]));
        let closed = Arc::new(Mutex::new(Vec::new()));

        let layer = ProcessLayer::with_backend(
            store,
            Box::new(MockProcBackend {
                procs: procs.clone(),
                closed_pids: closed.clone(),
            }),
            999,
        );

        let mut cp = blank_cp();
        layer.capture(&mut cp).unwrap();

        // Spawn notepad.exe with PID 300 at creation_time 5_000 and plan closing it.
        procs.lock().unwrap().push(ProcessRecord {
            pid: 300,
            parent_pid: 100,
            image: "notepad.exe".into(),
            creation_time: Some(5_000),
        });
        let changes = layer.changes(&cp).unwrap();
        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.now, Fingerprint::Value("pid:300:notepad.exe:5000".into()));

        // Simulate PID 300 exiting and a brand-new notepad.exe reusing PID 300 at creation_time 9_999.
        procs.lock().unwrap()[1].creation_time = Some(9_999);

        // Fingerprint detects the PID reuse.
        let fp_after = layer.fingerprint(&changes[0].target).unwrap();
        assert_ne!(fp_after, step.now);
        assert_eq!(fp_after, Fingerprint::Value("pid:300:notepad.exe:9999".into()));

        // Direct apply ALSO refuses because `verify_and_post_wm_close` checks creation_time.
        let report = layer.apply(&step);
        assert!(
            matches!(report.outcome, StepOutcome::Refused(ref r) if r.contains("creation time"))
        );
        assert!(closed.lock().unwrap().is_empty());
    }
}
