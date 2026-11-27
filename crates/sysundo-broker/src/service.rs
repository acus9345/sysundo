//! Windows service lifecycle (`windows-service` crate): `install`, `uninstall`, `run`, and
//! foreground mode (`run_foreground`).
//!
//! - `install` checks elevation; if unelevated, relaunches the current executable with the
//!   Windows `runas` verb (UAC prompt). When elevated, installs a LocalSystem service running
//!   `<exe> broker run`.
//! - `uninstall` stops and deletes the service (relaunching with `runas` if unelevated).
//! - `run` registers with Windows SCM via `service_dispatcher::start` and runs the named pipe
//!   server + ETW session until `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN`.
#![cfg(windows)]

use crate::backend::{SnapshotBackend, StubSnapshotBackend};
use crate::handler::BrokerState;
use crate::hive::DEFAULT_HIVE_STAGING_DIR;
use crate::pipe::{PipeServer, PipeServerConfig};
use crate::security::{create_secure_dir, is_elevated, SessionPolicy};
use std::ffi::OsString;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysundo_etw::session::DEFAULT_SESSION_NAME;
use sysundo_etw::{EtwController, TrackerConfig, VolumeMap, DEFAULT_PERSIST_INTERVAL};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "SysundoBroker";
pub const SERVICE_DISPLAY_NAME: &str = "Sysundo Elevated Snapshot Broker";
pub const SERVICE_DESCRIPTION: &str =
    "Read-only elevated helper for sysundo (VSS snapshots, USN journal, ETW attribution).";
pub const DEFAULT_STATE_DIR: &str = r"C:\ProgramData\sysundo";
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

/// Install the `SysundoBroker` LocalSystem Windows service.
///
/// If the current process is not elevated, relaunches `<current_exe> broker install` with the
/// `runas` verb to trigger a UAC elevation prompt.
pub fn install() -> Result<(), String> {
    if !is_elevated()? {
        return relaunch_elevated("broker install");
    }
    install_elevated()
}

fn install_elevated() -> Result<(), String> {
    create_secure_dir(Path::new(DEFAULT_STATE_DIR), true)?;
    create_secure_dir(Path::new(DEFAULT_HIVE_STAGING_DIR), true)?;

    let exe_path =
        std::env::current_exe().map_err(|e| format!("resolve current executable path: {e}"))?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("open Service Control Manager: {e}"))?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("broker"), OsString::from("run")],
        dependencies: Vec::new(),
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(|e| format!("create service {SERVICE_NAME}: {e}"))?;

    let _ = service.set_description(SERVICE_DESCRIPTION);
    service
        .start(&[] as &[&std::ffi::OsStr])
        .map_err(|e| format!("start service {SERVICE_NAME}: {e}"))?;
    Ok(())
}

/// Stop and remove the `SysundoBroker` Windows service.
///
/// If the current process is not elevated, relaunches `<current_exe> broker uninstall` with
/// `runas` (UAC prompt).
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

    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                match service.query_status() {
                    Ok(st) if st.current_state == ServiceState::Stopped => break,
                    _ => std::thread::sleep(Duration::from_millis(250)),
                }
            }
        }
    }

    service
        .delete()
        .map_err(|e| format!("delete service {SERVICE_NAME}: {e}"))?;
    Ok(())
}

/// Relaunch the current binary elevated using `ShellExecuteW` with the `"runas"` verb (UAC).
pub fn relaunch_elevated(arguments: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let args_w: Vec<u16> = arguments.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: All pointers are NUL-terminated UTF-16 strings valid for the call.
    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            args_w.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc as isize) <= 32 {
        return Err(format!("UAC elevation via ShellExecuteW(runas) failed (code {})", rc as isize));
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

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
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

    let _ = create_secure_dir(Path::new(DEFAULT_STATE_DIR), true);
    let _ = create_secure_dir(Path::new(DEFAULT_HIVE_STAGING_DIR), true);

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
    let broker_state = Arc::new(BrokerState::new(backend, Arc::clone(&etw)));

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
