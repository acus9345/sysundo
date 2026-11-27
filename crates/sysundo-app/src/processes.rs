//! Process list snapshot, diffing, and graceful `WM_CLOSE` (only with `--close-new`).
//!
//! Safety rules:
//! - Sysundo NEVER terminates a process (`TerminateProcess` is never called).
//! - `--close-new` only posts `WM_CLOSE` to top-level windows of newly started processes.
//! - Denylisted processes (`sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`, `multica.exe`,
//!   `deskcrew.exe`) are NEVER closed.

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
}

/// Abstract OS backend for process listing and graceful `WM_CLOSE` posting.
pub trait ProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessRecord>>;
    /// Post `WM_CLOSE` to top-level windows belonging to `pid` (returns count of windows messaged).
    /// Must NEVER terminate a process.
    fn post_wm_close(&self, pid: u32) -> std::result::Result<usize, String>;
}

/// Production Win32 process backend using Toolhelp32 + `PostMessageW(WM_CLOSE)`.
#[derive(Default, Debug, Clone, Copy)]
pub struct Win32ProcessBackend;

impl ProcessBackend for Win32ProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessRecord>> {
        enumerate_win32_processes()
    }

    fn post_wm_close(&self, pid: u32) -> std::result::Result<usize, String> {
        use windows_sys::core::BOOL;
        use windows_sys::Win32::Foundation::{HWND, LPARAM};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
        };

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
        // SAFETY: `state` outlives the synchronous `EnumWindows` invocation.
        unsafe {
            EnumWindows(Some(close_proc), (&mut state as *mut State) as LPARAM);
        }
        Ok(state.posted)
    }
}

/// Enumerate running processes using `CreateToolhelp32Snapshot`.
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
                out.push(ProcessRecord {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    image,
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

        let baseline_pids: HashSet<(u32, String)> = state
            .processes
            .iter()
            .map(|p| (p.pid, p.image.to_lowercase()))
            .collect();

        let current = self.backend.list_processes()?;
        let ts = now_ms();
        let mut changes = Vec::new();
        for proc_rec in current {
            if proc_rec.pid == 0 || proc_rec.pid == self.self_pid {
                continue;
            }
            if baseline_pids.contains(&(proc_rec.pid, proc_rec.image.to_lowercase())) {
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
        if list
            .iter()
            .any(|p| p.pid == *pid && p.image.eq_ignore_ascii_case(image))
        {
            Ok(Fingerprint::Value(format!(
                "pid:{pid}:{}",
                image.to_lowercase()
            )))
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

        // Verify the PID still belongs to the same image before sending WM_CLOSE (guard PID reuse).
        match self.backend.list_processes() {
            Ok(list)
                if list
                    .iter()
                    .any(|p| p.pid == *pid && p.image.eq_ignore_ascii_case(image)) => {}
            Ok(_) => {
                return StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Refused("process already exited or PID reused".into()),
                    redo: None,
                };
            }
            Err(e) => {
                return StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Failed(e),
                    redo: None,
                };
            }
        }

        match self.backend.post_wm_close(*pid) {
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
            Err(reason) => StepReport {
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
        fn post_wm_close(&self, pid: u32) -> std::result::Result<usize, String> {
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
        });
        procs.lock().unwrap().push(ProcessRecord {
            pid: 201,
            parent_pid: 100,
            image: "proxy-tray.exe".into(),
        });
        procs.lock().unwrap().push(ProcessRecord {
            pid: 202,
            parent_pid: 100,
            image: "multica.exe".into(),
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
}
