//! Windows service lifecycle (`windows-service` crate): `install`, `uninstall`, `run`, and
//! foreground mode (`start_foreground`).
//!
//! Security hardening (CR #1):
//! - `install` copies the broker executable into the admin-only path
//!   `C:\ProgramData\sysundo\bin\sysundo.exe` (DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GXGR;;;AU)`)
//!   and registers THAT path as the `LocalSystem` service binary — never a user-writable
//!   `current_exe()` path.
//! - Re-running `install` when `SysundoBroker` already exists cleanly stops the running service,
//!   replaces `C:\ProgramData\sysundo\bin\sysundo.exe` (retrying briefly while the stopped service
//!   releases its image mapping), updates the service configuration, and starts it back up.
//! - Unelevated `install` / `uninstall` relaunch via `ShellExecuteExW` (`runas` +
//!   `SEE_MASK_NOCLOSEPROCESS`), wait for the elevated child process to exit, and propagate any
//!   non-zero exit code or UAC cancellation.
#![cfg(windows)]

use crate::backend::{SnapshotBackend, StubSnapshotBackend};
use crate::handler::{BrokerState, DEFAULT_CHECKPOINTS_FILE};
use crate::hive::{
    cleanup_orphaned_hive_mounts, cleanup_stale_staged_hives, DEFAULT_HIVE_STAGING_DIR,
};
use crate::pipe::{PipeServer, PipeServerConfig};
use crate::security::{
    apply_protected_dacl_to_handle, create_secure_dir, is_elevated, verify_handle_owner_is_admin,
    OwnedHandle, SecurityDescriptorGuard, SessionPolicy, BROKER_BIN_SDDL,
};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysundo_etw::session::DEFAULT_SESSION_NAME;
use sysundo_etw::{EtwController, TrackerConfig, VolumeMap, DEFAULT_PERSIST_INTERVAL};
use windows_service::service::{
    Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "SysundoBroker";
pub const SERVICE_DISPLAY_NAME: &str = "Sysundo Elevated Snapshot Broker";
pub const SERVICE_DESCRIPTION: &str =
    "Read-only elevated helper for sysundo (VSS snapshots, USN journal, ETW attribution).";
pub const DEFAULT_STATE_DIR: &str = r"C:\ProgramData\sysundo";
pub const DEFAULT_BIN_DIR: &str = r"C:\ProgramData\sysundo\bin";
pub const INSTALLED_BROKER_EXE: &str = r"C:\ProgramData\sysundo\bin\sysundo.exe";
pub const DEFAULT_ATTRIBUTION_FILE: &str = r"C:\ProgramData\sysundo\attribution.json";

/// Optional factory registered by the binary (`sysundo`) to plug `sysundo-snap` into the
/// Windows service entrypoint. Defaults to [`StubSnapshotBackend`].
type BackendFactory = Arc<dyn Fn() -> Arc<dyn SnapshotBackend> + Send + Sync>;

static SERVICE_BACKEND_FACTORY: OnceLock<BackendFactory> = OnceLock::new();

/// Register a concrete [`SnapshotBackend`] constructor before calling [`run`].
pub fn set_service_backend_factory<F>(factory: F)
where
    F: Fn() -> Arc<dyn SnapshotBackend> + Send + Sync + 'static,
{
    let _ = SERVICE_BACKEND_FACTORY.set(Arc::new(factory));
}

fn create_backend() -> Arc<dyn SnapshotBackend> {
    if let Some(factory) = SERVICE_BACKEND_FACTORY.get() {
        factory()
    } else {
        Arc::new(StubSnapshotBackend)
    }
}

/// Install (or upgrade in-place) the `SysundoBroker` LocalSystem Windows service.
///
/// If the current process is not elevated, relaunches `<current_exe> broker install` with the
/// `runas` verb via `ShellExecuteExW`, waits for the elevated child to finish, and checks its
/// exit code.
pub fn install() -> Result<(), String> {
    if !is_elevated()? {
        return relaunch_elevated("broker install");
    }
    install_elevated()
}

fn install_elevated() -> Result<(), String> {
    create_secure_dir(Path::new(DEFAULT_STATE_DIR), true)?;
    create_secure_dir(Path::new(DEFAULT_HIVE_STAGING_DIR), true)?;
    create_secure_dir(Path::new(DEFAULT_BIN_DIR), true)?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("open Service Control Manager: {e}"))?;

    // If `SysundoBroker` is already installed, stop it cleanly BEFORE replacing the binary so
    // Windows releases the active image mapping on `C:\ProgramData\sysundo\bin\sysundo.exe`
    // (avoids `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED` on in-place upgrades).
    let existing_service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::STOP
                | ServiceAccess::START
                | ServiceAccess::CHANGE_CONFIG,
        )
        .ok();
    if let Some(ref svc) = existing_service {
        stop_service_and_wait(svc, Duration::from_secs(15))?;
    }

    let current_exe =
        std::env::current_exe().map_err(|e| format!("resolve current executable path: {e}"))?;
    let installed_exe =
        install_binary_to(&current_exe, Path::new(DEFAULT_BIN_DIR), "sysundo.exe", true)?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: installed_exe,
        launch_arguments: vec![OsString::from("broker"), OsString::from("run")],
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match existing_service {
        Some(svc) => {
            svc.change_config(&info)
                .map_err(|e| format!("update service {SERVICE_NAME} configuration: {e}"))?;
            svc
        }
        None => manager
            .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
            .map_err(|e| format!("create service {SERVICE_NAME}: {e}"))?,
    };

    let _ = service.set_description(SERVICE_DESCRIPTION);
    service
        .start(&[] as &[&std::ffi::OsStr])
        .map_err(|e| format!("start service {SERVICE_NAME}: {e}"))?;
    Ok(())
}

/// Stop `service` if it is not already stopped and wait up to `timeout` for `ServiceState::Stopped`.
fn stop_service_and_wait(service: &Service, timeout: Duration) -> Result<(), String> {
    let status = service
        .query_status()
        .map_err(|e| format!("query status of service {SERVICE_NAME}: {e}"))?;
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    if status.current_state != ServiceState::StopPending {
        service
            .stop()
            .map_err(|e| format!("stop service {SERVICE_NAME}: {e}"))?;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match service.query_status() {
            Ok(st) if st.current_state == ServiceState::Stopped => return Ok(()),
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    Err(format!(
        "timed out after {}s waiting for service {SERVICE_NAME} to stop",
        timeout.as_secs()
    ))
}

/// Safely stage `src_exe` into `dst_dir\dst_name` (non-reparse `CREATE_NEW` temp file + atomic
/// `MoveFileExW` + protected `BROKER_BIN_SDDL` when `restrict_acl` is true).
pub(crate) fn install_binary_to(
    src_exe: &Path,
    dst_dir: &Path,
    dst_name: &str,
    restrict_acl: bool,
) -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileAttributesW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_WRITE, FILE_SHARE_READ, INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, READ_CONTROL, WRITE_DAC,
    };

    static BIN_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

    create_secure_dir(dst_dir, restrict_acl)?;
    let dst_path = dst_dir.join(dst_name);

    // Reject if destination already exists as a reparse point or directory.
    let dst_w: Vec<u16> = dst_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: `dst_w` is NUL-terminated.
    let existing_attrs = unsafe { GetFileAttributesW(dst_w.as_ptr()) };
    if existing_attrs != INVALID_FILE_ATTRIBUTES {
        if (existing_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!("refused: {} is a reparse point / symlink", dst_path.display()));
        }
        if (existing_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(format!("refused: {} is a directory", dst_path.display()));
        }
    }

    // If we are already running from the exact installed destination, just ensure DACL is locked.
    let same_path = fs::canonicalize(src_exe)
        .ok()
        .zip(fs::canonicalize(&dst_path).ok())
        .is_some_and(|(a, b)| a == b);

    if !same_path {
        let mut reader = fs::File::open(src_exe)
            .map_err(|e| format!("open source executable {}: {e}", src_exe.display()))?;

        let seq = BIN_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dst_dir.join(format!(".{dst_name}.tmp.{}.{seq}", std::process::id()));
        let tmp_w: Vec<u16> =
            tmp_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

        let sd = if restrict_acl {
            Some(SecurityDescriptorGuard::from_sddl(BROKER_BIN_SDDL)?)
        } else {
            None
        };
        let sa = sd.as_ref().map(|g| g.security_attributes());

        // SAFETY: `tmp_w` is NUL-terminated; `sa` points to live `sd` if present.
        let handle = unsafe {
            CreateFileW(
                tmp_w.as_ptr(),
                FILE_GENERIC_WRITE | WRITE_DAC | READ_CONTROL,
                0,
                sa.as_ref().map_or(null(), |s| s as *const _),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "create staged broker binary {}: {}",
                tmp_path.display(),
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        if restrict_acl {
            apply_protected_dacl_to_handle(owned.raw(), BROKER_BIN_SDDL)?;
        }
        let raw = owned.raw();
        std::mem::forget(owned);
        {
            // SAFETY: `raw` is an exclusively owned valid file handle.
            let mut writer = unsafe { fs::File::from_raw_handle(raw) };
            if let Err(e) = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all()) {
                drop(writer);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "copy broker binary {} -> {}: {e}",
                    src_exe.display(),
                    tmp_path.display()
                ));
            }
        }

        // Retry briefly on sharing/access errors in case a just-stopped service process is still
        // releasing its executable image section in the kernel.
        let mut last_err = None;
        for attempt in 0..15u32 {
            // SAFETY: Both pointers are NUL-terminated UTF-16 paths.
            let ok = unsafe {
                MoveFileExW(
                    tmp_w.as_ptr(),
                    dst_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok != 0 {
                last_err = None;
                break;
            }
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            last_err = Some(err);
            if (code == ERROR_SHARING_VIOLATION || code == ERROR_ACCESS_DENIED) && attempt < 14 {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            break;
        }
        if let Some(err) = last_err {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "install broker binary {} -> {}: {err}",
                tmp_path.display(),
                dst_path.display()
            ));
        }
    }

    if restrict_acl {
        // Re-verify non-reparse handle and enforce protected `BROKER_BIN_SDDL` on final binary.
        // When reinstalling directly from the already-installed binary (`same_path == true`),
        // Windows holds a read/execute mapping on the image so `FILE_SHARE_READ` is required.
        let share_mode = if same_path { FILE_SHARE_READ } else { 0 };
        // SAFETY: `dst_w` is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                dst_w.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                share_mode,
                null(),
                windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "open installed broker binary {} for ACL enforcement: {}",
                dst_path.display(),
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        verify_handle_owner_is_admin(owned.raw(), &dst_path)?;
        apply_protected_dacl_to_handle(owned.raw(), BROKER_BIN_SDDL)?;
    }

    Ok(dst_path)
}

/// Stop and remove the `SysundoBroker` Windows service.
///
/// If the current process is not elevated, relaunches `<current_exe> broker uninstall` with
/// `runas` via `ShellExecuteExW` and waits for the elevated child to exit.
pub fn uninstall() -> Result<(), String> {
    if !is_elevated()? {
        return relaunch_elevated("broker uninstall");
    }
    uninstall_elevated()
}

fn uninstall_elevated() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open Service Control Manager: {e}"))?;

    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        )
        .map_err(|e| format!("open service {SERVICE_NAME}: {e}"))?;

    let _ = stop_service_and_wait(&service, Duration::from_secs(15));

    service
        .delete()
        .map_err(|e| format!("delete service {SERVICE_NAME}: {e}"))?;

    // Best-effort cleanup of installed broker binary (ignored if currently running from it).
    let _ = fs::remove_file(INSTALLED_BROKER_EXE);
    Ok(())
}

/// Relaunch the current binary elevated using `ShellExecuteExW` (`"runas"` +
/// `SEE_MASK_NOCLOSEPROCESS`), wait for the elevated child process to exit, and return an error
/// if UAC is cancelled or the elevated command exits with a non-zero status.
pub fn relaunch_elevated(arguments: &str) -> Result<(), String> {
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let args_w: Vec<u16> = arguments.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: Plain Win32 struct initialized with `cbSize`.
    let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
    sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = exe_w.as_ptr();
    sei.lpParameters = args_w.as_ptr();
    sei.lpDirectory = null();
    sei.nShow = SW_SHOWNORMAL;

    // SAFETY: All pointers inside `sei` reference live NUL-terminated UTF-16 vectors.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err(format!(
            "UAC elevation via ShellExecuteExW(runas) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let proc_handle = OwnedHandle::new(sei.hProcess)
        .map_err(|_| "ShellExecuteExW(runas) did not return a process handle".to_string())?;

    // SAFETY: `proc_handle` is a valid process handle from `ShellExecuteExW`.
    let wait = unsafe { WaitForSingleObject(proc_handle.raw(), INFINITE) };
    if wait != WAIT_OBJECT_0 {
        return Err(format!(
            "WaitForSingleObject on elevated process failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut exit_code: u32 = 1;
    // SAFETY: `proc_handle` is a completed process handle.
    if unsafe { GetExitCodeProcess(proc_handle.raw(), &mut exit_code) } == 0 {
        return Err(format!(
            "GetExitCodeProcess on elevated process failed: {}",
            io::Error::last_os_error()
        ));
    }
    if exit_code != 0 {
        return Err(format!("elevated `sysundo {arguments}` failed with exit code {exit_code}"));
    }
    Ok(())
}

/// Entrypoint invoked by `sysundo broker run` when launched by Windows SCM.
pub fn run() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("service_dispatcher::start({SERVICE_NAME}): {e}"))
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    let _ = run_service_loop();
}

fn run_service_loop() -> Result<(), String> {
    let shutdown_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let shutdown_handler = Arc::clone(&shutdown_signal);

    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let (lock, cvar) = &*shutdown_handler;
                if let Ok(mut stopped) = lock.lock() {
                    *stopped = true;
                    cvar.notify_all();
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .map_err(|e| format!("register service control handler: {e}"))?;

    let set_state = |state: ServiceState, exit_code: u32| {
        let controls = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };

    set_state(ServiceState::StartPending, 0);

    let volumes = VolumeMap::from_system();
    let tracker_config = TrackerConfig {
        watched_volumes: volumes.fixed_drives().clone(),
        ..Default::default()
    };

    if let Err(e) = create_secure_dir(Path::new(DEFAULT_STATE_DIR), true)
        .and_then(|_| create_secure_dir(Path::new(DEFAULT_HIVE_STAGING_DIR), true))
    {
        set_state(ServiceState::Stopped, 1);
        return Err(e);
    }

    // Best-effort startup cleanup of any `HKLM\sysundo_snap_*` mount keys or staged hive files
    // orphaned by an earlier crash or power loss.
    let _ = cleanup_orphaned_hive_mounts();
    let _ = cleanup_stale_staged_hives(Path::new(DEFAULT_HIVE_STAGING_DIR));

    let mut etw_ctrl = EtwController::with_persistence(
        tracker_config,
        Path::new(DEFAULT_ATTRIBUTION_FILE).to_path_buf(),
        DEFAULT_PERSIST_INTERVAL,
    )
    .unwrap_or_else(|_| EtwController::new_offline(TrackerConfig::default()));

    // Start live ETW (best-effort so the broker still answers `Status` if ETW fails to start).
    let _ = etw_ctrl.start_live_etw(DEFAULT_SESSION_NAME);

    let etw = Arc::new(Mutex::new(etw_ctrl));
    let backend = create_backend();
    let broker_state = match BrokerState::new(backend, Arc::clone(&etw))
        .with_checkpoints_file(PathBuf::from(DEFAULT_CHECKPOINTS_FILE), true)
    {
        Ok(st) => Arc::new(st),
        Err(e) => {
            set_state(ServiceState::Stopped, 1);
            return Err(e);
        }
    };

    let pipe_cfg = PipeServerConfig {
        session_policy: SessionPolicy::ActiveConsoleOrServer,
        ..Default::default()
    };

    let server = match PipeServer::start(pipe_cfg, broker_state) {
        Ok(s) => s,
        Err(e) => {
            set_state(ServiceState::Stopped, 1);
            return Err(e);
        }
    };

    set_state(ServiceState::Running, 0);

    // Block until SCM sends Stop or Shutdown.
    let (lock, cvar) = &*shutdown_signal;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = cvar
        .wait_while(guard, |stopped| !*stopped)
        .unwrap_or_else(|e| e.into_inner());

    set_state(ServiceState::StopPending, 0);
    server.shutdown();
    if let Ok(mut e) = etw.lock() {
        e.shutdown();
    }
    set_state(ServiceState::Stopped, 0);
    Ok(())
}

/// Start the broker pipe server in the foreground (without Windows SCM) for debugging or tests.
pub fn start_foreground(
    config: PipeServerConfig,
    state: Arc<BrokerState>,
) -> Result<PipeServer, String> {
    PipeServer::start(config, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_binary_to_copies_atomically_and_is_idempotent() {
        let base = std::env::temp_dir().join(format!(
            "sysundo-bin-stage-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let dst_dir = base.join("bin");
        fs::create_dir_all(&src_dir).unwrap();

        let src_exe = src_dir.join("sysundo.exe");
        let bytes = b"MZ-fake-broker-binary-payload-v1";
        fs::write(&src_exe, bytes).unwrap();

        let installed = install_binary_to(&src_exe, &dst_dir, "sysundo.exe", false).unwrap();
        assert_eq!(installed, dst_dir.join("sysundo.exe"));
        assert_eq!(fs::read(&installed).unwrap(), bytes);

        // Re-running with `src == dst` succeeds cleanly (idempotent).
        let again = install_binary_to(&installed, &dst_dir, "sysundo.exe", false).unwrap();
        assert_eq!(again, installed);

        // Overwriting with an updated binary replaces atomically.
        let bytes_v2 = b"MZ-fake-broker-binary-payload-v2-updated";
        fs::write(&src_exe, bytes_v2).unwrap();
        install_binary_to(&src_exe, &dst_dir, "sysundo.exe", false).unwrap();
        assert_eq!(fs::read(&installed).unwrap(), bytes_v2);

        let _ = fs::remove_dir_all(&base);
    }
}
