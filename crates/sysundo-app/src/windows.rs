//! Top-level window layout capture and ADR-008 compliant background-only restore.
//!
//! Safety rules (ADR-008):
//! - Restores use `SetWindowPlacement` (with non-activating show commands `SW_SHOWNOACTIVATE` /
//!   `SW_SHOWMINNOACTIVE`) and `SetWindowPos(SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS)`.
//! - NEVER calls `SetForegroundWindow`, `BringWindowToTop`, or input injection.
//! - Skips any window that is currently the foreground window while the user had mouse/keyboard
//!   input within the last 5 seconds (`GetLastInputInfo`).
//! - Never captures or restores denylisted processes (`sing-box.exe`, `proxy-tray.exe`, etc.).

use crate::{load_app_state, now_ms, save_app_state};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use sysundo_core::denylist;
use sysundo_core::model::{
    Attribution, Change, ChangeKind, Checkpoint, Class, Fingerprint, Kind, PlanStep, PreImage,
    RestoreAction, StepOutcome, StepReport, Target,
};
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

/// ADR-008: if the user gave input within the last 5 seconds while a window is in the foreground,
/// that window belongs to the person and sysundo refuses to move it.
pub const ADR008_USER_ACTIVE_MS: u64 = 5_000;

/// Shell/system window classes that are never meaningful user windows to capture or restore.
const IGNORED_CLASSES: &[&str] = &[
    "Progman",
    "WorkerW",
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Windows.UI.Core.CoreWindow",
    "ApplicationFrameWindow",
    "IME",
    "MSCTFIME UI",
];

/// Captured placement of a single top-level window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRecord {
    pub image: String,
    pub class: String,
    pub title: String,
    /// `(left, top, right, bottom)` normal position rect.
    pub rect: (i32, i32, i32, i32),
    /// `WINDOWPLACEMENT.showCmd` (`SW_SHOWNORMAL=1`, `SW_SHOWMINIMIZED=2`, `SW_SHOWMAXIMIZED=3`).
    pub show_cmd: u32,
}

impl WindowRecord {
    pub fn target(&self) -> Target {
        Target::Window {
            image: self.image.clone(),
            class: self.class.clone(),
            title: self.title.clone(),
        }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let (l, t, r, b) = self.rect;
        Fingerprint::Value(format!("{l},{t},{r},{b}:{}", self.show_cmd))
    }

    fn key(&self) -> (&str, &str, &str) {
        (&self.image, &self.class, &self.title)
    }
}

/// Abstract OS backend for window enumeration and background placement (enables hermetic unit tests).
pub trait WindowBackend {
    fn list_windows(&self) -> Result<Vec<WindowRecord>>;
    /// Returns true if the target window is currently the foreground window AND the user had
    /// keyboard/mouse input within `ADR008_USER_ACTIVE_MS`.
    fn is_user_actively_using(&self, image: &str, class: &str, title: &str) -> bool;
    /// Move/resize the matching window strictly in the background without activating it.
    fn place_window_background(
        &self,
        image: &str,
        class: &str,
        title: &str,
        rect: (i32, i32, i32, i32),
        show_cmd: u32,
    ) -> std::result::Result<(), String>;
}

/// Production Win32 implementation using `EnumWindows`, `GetWindowPlacement`, `GetLastInputInfo`,
/// `SetWindowPlacement`, and `SetWindowPos(SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS)`.
#[derive(Default, Debug, Clone, Copy)]
pub struct Win32WindowBackend;

impl Win32WindowBackend {
    fn find_matching_hwnd(image: &str, class: &str, title: &str) -> Option<isize> {
        let list = enumerate_win32_windows();
        list.into_iter()
            .find(|(_, rec)| rec.image == image && rec.class == class && rec.title == title)
            .map(|(hwnd, _)| hwnd)
    }
}

impl WindowBackend for Win32WindowBackend {
    fn list_windows(&self) -> Result<Vec<WindowRecord>> {
        Ok(enumerate_win32_windows()
            .into_iter()
            .map(|(_, rec)| rec)
            .collect())
    }

    fn is_user_actively_using(&self, image: &str, class: &str, title: &str) -> bool {
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

        let Some(target_hwnd) = Self::find_matching_hwnd(image, class, title) else {
            return false;
        };

        // SAFETY: `GetForegroundWindow` and `GetTickCount` take no pointers; `LASTINPUTINFO` is
        // zero-initialized with `cbSize` set to its exact size.
        unsafe {
            let fg = GetForegroundWindow() as isize;
            if fg == 0 || fg != target_hwnd {
                return false;
            }
            let mut lii = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut lii) == 0 {
                // Fail closed per ADR-008: if we cannot read input recency on the foreground
                // window, assume the user is using it.
                return true;
            }
            let now = GetTickCount();
            let idle_ms = u64::from(now.wrapping_sub(lii.dwTime));
            idle_ms < ADR008_USER_ACTIVE_MS
        }
    }

    fn place_window_background(
        &self,
        image: &str,
        class: &str,
        title: &str,
        rect: (i32, i32, i32, i32),
        show_cmd: u32,
    ) -> std::result::Result<(), String> {
        use windows_sys::Win32::Foundation::{HWND, RECT};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowPlacement, SW_MINIMIZE, SW_SHOWMINIMIZED, SW_SHOWMINNOACTIVE,
            SW_SHOWNOACTIVATE, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOZORDER,
            SetWindowPlacement, SetWindowPos, WINDOWPLACEMENT,
        };

        let hwnd = Self::find_matching_hwnd(image, class, title)
            .ok_or_else(|| "window no longer exists".to_string())? as HWND;

        // Strictly non-activating show commands only (ADR-008: never activate a window).
        let bg_show_cmd = match show_cmd as i32 {
            SW_SHOWMINIMIZED | SW_MINIMIZE => SW_SHOWMINNOACTIVE as u32,
            _ => SW_SHOWNOACTIVATE as u32,
        };

        let (left, top, right, bottom) = rect;
        let width = (right - left).max(1);
        let height = (bottom - top).max(1);

        // SAFETY: `WINDOWPLACEMENT` has `length` initialized to its struct size; `hwnd` was
        // obtained from `EnumWindows` and Win32 validates stale HWNDs gracefully.
        unsafe {
            let mut wp: WINDOWPLACEMENT = std::mem::zeroed();
            wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
            if GetWindowPlacement(hwnd, &mut wp) == 0 {
                return Err("GetWindowPlacement failed".into());
            }
            wp.rcNormalPosition = RECT {
                left,
                top,
                right,
                bottom,
            };
            wp.showCmd = bg_show_cmd;

            if SetWindowPlacement(hwnd, &wp) == 0 {
                return Err("SetWindowPlacement failed".into());
            }

            // For normal (non-minimized, non-maximized) windows, also issue an explicit
            // background-only SetWindowPos so coordinates take effect without activating.
            if bg_show_cmd == SW_SHOWNOACTIVATE as u32 {
                let flags = SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS;
                if SetWindowPos(hwnd, std::ptr::null_mut(), left, top, width, height, flags) == 0 {
                    return Err("SetWindowPos failed".into());
                }
            }
        }
        Ok(())
    }
}

fn enumerate_win32_windows() -> Vec<(isize, WindowRecord)> {
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GWL_EXSTYLE, GetClassNameW, GetWindow, GetWindowLongW,
        GetWindowPlacement, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible, WINDOWPLACEMENT, WS_EX_TOOLWINDOW,
    };

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let out = unsafe { &mut *(lparam as *mut Vec<(isize, WindowRecord)>) };

        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            if !GetWindow(hwnd, GW_OWNER).is_null() {
                return 1;
            }
            let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
            if (ex_style & WS_EX_TOOLWINDOW) != 0 {
                return 1;
            }

            // Skip cloaked (hidden virtual-desktop or background UWP) windows.
            let mut cloaked: u32 = 0;
            let hr = DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED as u32,
                (&mut cloaked as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            if hr == 0 && cloaked != 0 {
                return 1;
            }

            let title_len = GetWindowTextLengthW(hwnd);
            if title_len <= 0 {
                return 1;
            }
            let mut title_buf = vec![0u16; (title_len as usize) + 1];
            let got = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
            if got <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&title_buf[..got as usize]);

            let mut class_buf = [0u16; 256];
            let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
            let class = if class_len > 0 {
                String::from_utf16_lossy(&class_buf[..class_len as usize])
            } else {
                String::new()
            };
            if IGNORED_CLASSES.iter().any(|c| *c == class) {
                return 1;
            }

            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return 1;
            }
            let Some(image) = process_image_basename(pid) else {
                return 1;
            };
            if denylist::process_denied(&image) {
                return 1;
            }

            let mut wp: WINDOWPLACEMENT = std::mem::zeroed();
            wp.length = std::mem::size_of::<WINDOWPLACEMENT>() as u32;
            if GetWindowPlacement(hwnd, &mut wp) == 0 {
                return 1;
            }
            let r = wp.rcNormalPosition;
            if r.right <= r.left || r.bottom <= r.top {
                return 1;
            }

            out.push((
                hwnd as isize,
                WindowRecord {
                    image,
                    class,
                    title,
                    rect: (r.left, r.top, r.right, r.bottom),
                    show_cmd: wp.showCmd,
                },
            ));
        }
        1
    }

    let mut results: Vec<(isize, WindowRecord)> = Vec::new();
    // SAFETY: `results` lives for the entire synchronous duration of `EnumWindows`.
    unsafe {
        EnumWindows(Some(enum_proc), (&mut results as *mut Vec<_>) as LPARAM);
    }
    results
}

pub(crate) fn process_image_basename(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    // SAFETY: handle is closed immediately after querying the image name.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..size as usize]);
        let name = full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string();
        Some(name)
    }
}

/// `ChangeSource` + `Restorer` for `Kind::Windows`.
pub struct WindowLayer {
    store: Arc<dyn Store>,
    backend: Box<dyn WindowBackend>,
}

impl WindowLayer {
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self::with_backend(store, Box::new(Win32WindowBackend))
    }

    pub fn with_backend(store: Arc<dyn Store>, backend: Box<dyn WindowBackend>) -> Self {
        Self { store, backend }
    }
}

impl ChangeSource for WindowLayer {
    fn kind(&self) -> Kind {
        Kind::Windows
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        let mut state = load_app_state(self.store.as_ref(), checkpoint)?;
        let windows: Vec<WindowRecord> = self
            .backend
            .list_windows()?
            .into_iter()
            .filter(|w| !denylist::process_denied(&w.image))
            .collect();
        state.windows = windows;
        save_app_state(self.store.as_ref(), checkpoint, &state)?;
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let state = load_app_state(self.store.as_ref(), checkpoint)?;
        if state.windows.is_empty() {
            return Ok(Vec::new());
        }

        let current = self.backend.list_windows()?;
        let current_map: HashMap<(&str, &str, &str), &WindowRecord> =
            current.iter().map(|w| (w.key(), w)).collect();

        let ts = now_ms();
        let mut changes = Vec::new();
        for saved in &state.windows {
            if denylist::process_denied(&saved.image) {
                continue;
            }
            if let Some(live) = current_map.get(&saved.key()) {
                if live.rect != saved.rect || live.show_cmd != saved.show_cmd {
                    changes.push(Change {
                        target: saved.target(),
                        kind: ChangeKind::StateChanged,
                        attribution: Attribution::Unattributed,
                        first_ms: ts,
                        last_ms: ts,
                        drift_before_checkpoint: false,
                    });
                }
            }
        }
        Ok(changes)
    }
}

impl Restorer for WindowLayer {
    fn kind(&self) -> Kind {
        Kind::Windows
    }

    fn plan_step(&self, checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
        let Target::Window {
            image,
            class,
            title,
        } = &change.target
        else {
            return Err("WindowLayer received non-window target".into());
        };

        if denylist::process_denied(image) {
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None("denied: protected process".into()),
                now: Fingerprint::Unknown,
                blocked: Some("denied: protected process".into()),
            });
        }

        let state = load_app_state(self.store.as_ref(), checkpoint)?;
        let saved = state
            .windows
            .iter()
            .find(|w| w.image == *image && w.class == *class && w.title == *title);

        let now = self.fingerprint(&change.target)?;
        match saved {
            Some(rec) => Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::PlaceWindow {
                    rect: rec.rect,
                    show_cmd: rec.show_cmd,
                },
                class: Class::BestEffort,
                now,
                blocked: None,
            }),
            None => Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None("window not present in checkpoint".into()),
                now,
                blocked: Some("window not present in checkpoint".into()),
            }),
        }
    }

    fn fingerprint(&self, target: &Target) -> Result<Fingerprint> {
        let Target::Window {
            image,
            class,
            title,
        } = target
        else {
            return Ok(Fingerprint::Unknown);
        };
        let live = self.backend.list_windows()?;
        match live
            .iter()
            .find(|w| w.image == *image && w.class == *class && w.title == *title)
        {
            Some(rec) => Ok(rec.fingerprint()),
            None => Ok(Fingerprint::Absent),
        }
    }

    fn apply(&self, step: &PlanStep) -> StepReport {
        let Target::Window {
            image,
            class,
            title,
        } = &step.change.target
        else {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Failed("non-window target".into()),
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

        let RestoreAction::PlaceWindow { rect, show_cmd } = step.action else {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused("unsupported action for window".into()),
                redo: None,
            };
        };

        // ADR-008: never touch the window the person is currently using.
        if self.backend.is_user_actively_using(image, class, title) {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused(
                    "ADR-008: skipped foreground window with recent user input".into(),
                ),
                redo: None,
            };
        }

        // Capture current placement for redo before moving.
        let redo = self
            .backend
            .list_windows()
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|w| w.image == *image && w.class == *class && w.title == *title)
            })
            .and_then(|rec| serde_json::to_vec(&rec).ok())
            .and_then(|bytes| self.store.put(&bytes).ok())
            .map(PreImage::Blob);

        match self
            .backend
            .place_window_background(image, class, title, rect, show_cmd)
        {
            Ok(()) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Done,
                redo,
            },
            Err(reason) => StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Refused(reason),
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

    type PlacementCall = ((i32, i32, i32, i32), u32);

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
            let id = format!("blob-{}", blobs.len());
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
                .ok_or_else(|| format!("missing blob {hash}"))
        }
        fn save_checkpoint(&self, _cp: &Checkpoint) -> Result<()> {
            Ok(())
        }
        fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
            Ok(Vec::new())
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

    struct MockWindowBackend {
        windows: Arc<Mutex<Vec<WindowRecord>>>,
        active_title: Arc<Mutex<Option<String>>>,
        placed: Arc<Mutex<Vec<PlacementCall>>>,
    }

    impl WindowBackend for MockWindowBackend {
        fn list_windows(&self) -> Result<Vec<WindowRecord>> {
            Ok(self.windows.lock().unwrap().clone())
        }
        fn is_user_actively_using(&self, _image: &str, _class: &str, title: &str) -> bool {
            self.active_title.lock().unwrap().as_deref() == Some(title)
        }
        fn place_window_background(
            &self,
            image: &str,
            class: &str,
            title: &str,
            rect: (i32, i32, i32, i32),
            show_cmd: u32,
        ) -> std::result::Result<(), String> {
            let mut wins = self.windows.lock().unwrap();
            let w = wins
                .iter_mut()
                .find(|w| w.image == image && w.class == class && w.title == title)
                .ok_or_else(|| "window gone".to_string())?;
            w.rect = rect;
            w.show_cmd = show_cmd;
            self.placed.lock().unwrap().push((rect, show_cmd));
            Ok(())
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
    fn captures_diffs_and_restores_window_in_background() {
        let store = MemStore::new();
        let windows = Arc::new(Mutex::new(vec![
            WindowRecord {
                image: "notepad.exe".into(),
                class: "Notepad".into(),
                title: "Notes - Notepad".into(),
                rect: (100, 100, 900, 700),
                show_cmd: 1,
            },
            // ADR-006 protected process must be ignored.
            WindowRecord {
                image: "proxy-tray.exe".into(),
                class: "Tray".into(),
                title: "Proxy".into(),
                rect: (0, 0, 200, 200),
                show_cmd: 1,
            },
        ]));
        let active_title = Arc::new(Mutex::new(None));
        let placed = Arc::new(Mutex::new(Vec::new()));

        let layer = WindowLayer::with_backend(
            store,
            Box::new(MockWindowBackend {
                windows: windows.clone(),
                active_title: active_title.clone(),
                placed: placed.clone(),
            }),
        );

        let mut cp = blank_cp();
        layer.capture(&mut cp).unwrap();
        assert!(layer.changes(&cp).unwrap().is_empty());

        // Move both windows.
        windows.lock().unwrap()[0].rect = (300, 300, 1000, 800);
        windows.lock().unwrap()[1].rect = (50, 50, 250, 250);

        let changes = layer.changes(&cp).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].target,
            Target::Window {
                image: "notepad.exe".into(),
                class: "Notepad".into(),
                title: "Notes - Notepad".into(),
            }
        );

        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.class, Class::BestEffort);
        assert_eq!(
            step.action,
            RestoreAction::PlaceWindow {
                rect: (100, 100, 900, 700),
                show_cmd: 1
            }
        );

        // ADR-008: when user is actively using this window, restore is refused!
        *active_title.lock().unwrap() = Some("Notes - Notepad".into());
        let refused = layer.apply(&step);
        assert!(matches!(refused.outcome, StepOutcome::Refused(ref r) if r.contains("ADR-008")));
        assert!(placed.lock().unwrap().is_empty());

        // Once user switches away, restore succeeds and records redo state.
        *active_title.lock().unwrap() = None;
        let done = layer.apply(&step);
        assert_eq!(done.outcome, StepOutcome::Done);
        assert!(done.redo.is_some());
        assert_eq!(windows.lock().unwrap()[0].rect, (100, 100, 900, 700));
    }
}
