//! Read-only system status and diagnostics (`sysundo status`, `sysundo doctor`).
//!
//! Strictly read-only: queries Windows SCM service status (`VSS`), fixed NTFS volumes,
//! broker named-pipe reachability, store disk usage, and deskcrew log presence without ever
//! mutating services, VSS shadow storage, or registry.

use crate::broker_client::BrokerClient;
use crate::render::{format_bytes, format_tier};
use serde::Serialize;
use std::path::{Path, PathBuf};
use sysundo_core::model::Tier;
use sysundo_core::protocol::{BrokerStatus, Request, Response};
use sysundo_core::retention::{
    MAX_AGE_DAYS, MAX_OWN_SNAPSHOTS, MAX_PRE_IMAGE_BYTES, MAX_STORE_BYTES,
};

#[derive(Clone, Debug, Serialize)]
pub struct VolumeDiag {
    pub root: String,
    pub filesystem: String,
    pub usn_status: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatusReport {
    pub active_tier: Tier,
    pub broker_reachable: bool,
    pub broker_version: Option<String>,
    pub broker_status: Option<BrokerStatus>,
    pub store_path: String,
    pub store_bytes: u64,
    pub store_cap_bytes: u64,
    pub checkpoint_count: usize,
    pub latest_checkpoint: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub status: StatusReport,
    pub store_writable: bool,
    pub vss_service_state: String,
    pub volumes: Vec<VolumeDiag>,
    pub deskcrew_log_present: bool,
    pub retention: RetentionSummary,
}

#[derive(Clone, Debug, Serialize)]
pub struct RetentionSummary {
    pub max_age_days: u64,
    pub max_store_bytes: u64,
    pub max_pre_image_bytes: u64,
    pub max_own_snapshots: usize,
}

pub fn collect_status(
    store_dir: &Path,
    store_bytes: u64,
    checkpoint_count: usize,
    latest_checkpoint: Option<String>,
    broker: &dyn BrokerClient,
) -> StatusReport {
    let (broker_reachable, broker_version, broker_status) = match broker.hello() {
        Ok((_, ver)) => {
            let st = match broker.request(&Request::Status) {
                Ok(Response::Status(s)) => Some(s),
                _ => None,
            };
            (true, Some(ver), st)
        }
        Err(_) => (false, None, None),
    };

    StatusReport {
        active_tier: if broker_reachable { Tier::B } else { Tier::A },
        broker_reachable,
        broker_version,
        broker_status,
        store_path: store_dir.to_string_lossy().into_owned(),
        store_bytes,
        store_cap_bytes: MAX_STORE_BYTES,
        checkpoint_count,
        latest_checkpoint,
    }
}

pub fn collect_doctor(status: StatusReport, store_dir: &Path) -> DoctorReport {
    let store_writable = check_dir_writable(store_dir);
    let vss_service_state = query_vss_service_state();
    let volumes = probe_fixed_volumes(status.broker_reachable);
    let deskcrew_log_present = sysundo_app::deskcrew::default_deskcrew_dir()
        .map(|d| d.join("log.txt").is_file())
        .unwrap_or(false);

    DoctorReport {
        status,
        store_writable,
        vss_service_state,
        volumes,
        deskcrew_log_present,
        retention: RetentionSummary {
            max_age_days: MAX_AGE_DAYS,
            max_store_bytes: MAX_STORE_BYTES,
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
            max_own_snapshots: MAX_OWN_SNAPSHOTS,
        },
    }
}

pub fn render_status(st: &StatusReport) -> String {
    let mut out = String::new();
    use std::fmt::Write;
    let _ = writeln!(out, "Tier:        {}", format_tier(st.active_tier));
    let _ = writeln!(
        out,
        "Broker:      {}",
        if st.broker_reachable {
            format!(
                "reachable (v{})",
                st.broker_version.as_deref().unwrap_or("unknown")
            )
        } else {
            "not reachable (Tier A fallback; install with `sysundo broker install`)".into()
        }
    );
    let _ = writeln!(
        out,
        "Store:       {} ({} / {})",
        st.store_path,
        format_bytes(st.store_bytes),
        format_bytes(st.store_cap_bytes)
    );
    let _ = writeln!(
        out,
        "Checkpoints: {} (latest: {})",
        st.checkpoint_count,
        st.latest_checkpoint.as_deref().unwrap_or("none")
    );
    if let Some(bs) = &st.broker_status {
        let _ = writeln!(
            out,
            "ETW:         {}",
            if bs.etw_running { "running" } else { "stopped" }
        );
        let _ = writeln!(
            out,
            "Snapshots:   {} / {} own",
            bs.own_snapshots, MAX_OWN_SNAPSHOTS
        );
        for (vol, used, alloc, max) in &bs.diff_area {
            let _ = writeln!(
                out,
                "VSS diff {}: used {}, allocated {}, max {}",
                vol,
                format_bytes(*used),
                format_bytes(*alloc),
                format_bytes(*max)
            );
        }
    }
    out
}

pub fn render_doctor(doc: &DoctorReport) -> String {
    let mut out = render_status(&doc.status);
    use std::fmt::Write;
    let _ = writeln!(out, "\nDiagnostics:");
    let _ = writeln!(
        out,
        "  Store writable: {}",
        if doc.store_writable { "ok" } else { "NO" }
    );
    let _ = writeln!(out, "  VSS service:    {}", doc.vss_service_state);
    let _ = writeln!(
        out,
        "  Deskcrew log:   {}",
        if doc.deskcrew_log_present {
            "detected (~/.deskcrew/log.txt)"
        } else {
            "not found"
        }
    );
    let _ = writeln!(
        out,
        "  Retention:      {} days, {} store cap, {} max blob, {} max own snapshots",
        doc.retention.max_age_days,
        format_bytes(doc.retention.max_store_bytes),
        format_bytes(doc.retention.max_pre_image_bytes),
        doc.retention.max_own_snapshots
    );
    let _ = writeln!(out, "  Fixed volumes:");
    if doc.volumes.is_empty() {
        let _ = writeln!(out, "    (none detected)");
    } else {
        for v in &doc.volumes {
            let _ = writeln!(out, "    {}  fs={}  usn={}", v.root, v.filesystem, v.usn_status);
        }
    }
    out
}

fn check_dir_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe: PathBuf = dir.join(format!(".doctor-probe-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Read-only query of Windows `VSS` service state via SCM (`SC_MANAGER_CONNECT` +
/// `SERVICE_QUERY_STATUS`). Never starts, stops, or modifies the service.
fn query_vss_service_state() -> String {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING,
        SERVICE_STOPPED,
    };

    let svc_name: Vec<u16> = "VSS\0".encode_utf16().collect();
    // SAFETY: read-only SCM handle opened and closed within this function.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "unknown (cannot open SCM)".into();
        }
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "unknown (cannot query VSS)".into();
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let ok = QueryServiceStatus(svc, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return "unknown (QueryServiceStatus failed)".into();
        }
        match status.dwCurrentState {
            SERVICE_RUNNING => "running",
            SERVICE_STOPPED => "stopped (on-demand)",
            SERVICE_START_PENDING => "start pending",
            SERVICE_STOP_PENDING => "stop pending",
            SERVICE_PAUSED => "paused",
            SERVICE_PAUSE_PENDING => "pause pending",
            SERVICE_CONTINUE_PENDING => "continue pending",
            _ => "unknown",
        }
        .into()
    }
}

/// Enumerate fixed volumes and check NTFS + read-only USN journal availability.
fn probe_fixed_volumes(broker_reachable: bool) -> Vec<VolumeDiag> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_QUERY_USN_JOURNAL;

    const DRIVE_FIXED: u32 = 3;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;

    let mut buf = [0u16; 512];
    // SAFETY: `buf` length matches buffer size passed to `GetLogicalDriveStringsW`.
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut start = 0usize;
    while start < len {
        let Some(rel_nul) = buf[start..len].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_nul == 0 {
            break;
        }
        let slice = &buf[start..start + rel_nul + 1];
        start += rel_nul + 1;

        let root_str = String::from_utf16_lossy(&slice[..slice.len() - 1]);
        // SAFETY: `slice` is null-terminated UTF-16 drive root like `C:\`.
        let dtype = unsafe { GetDriveTypeW(slice.as_ptr()) };
        if dtype != DRIVE_FIXED {
            continue;
        }

        let mut fs_buf = [0u16; 64];
        // SAFETY: `slice` is null-terminated; `fs_buf` size passed matches array length.
        let fs_ok = unsafe {
            GetVolumeInformationW(
                slice.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        let filesystem = if fs_ok != 0 {
            let nul = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
            String::from_utf16_lossy(&fs_buf[..nul])
        } else {
            "unknown".into()
        };

        let usn_status = if !filesystem.eq_ignore_ascii_case("NTFS") {
            resolve_usn_status(false, false, false, broker_reachable).into()
        } else {
            let letter = root_str.trim_end_matches('\\');
            let vol_path = volume_device_utf16(letter);
            // SAFETY: `vol_path` is NUL-terminated UTF-16; opening volume handle read-only for
            // `FSCTL_QUERY_USN_JOURNAL`, then closing immediately.
            let (opened, active) = unsafe {
                let h = CreateFileW(
                    vol_path.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    (false, false)
                } else {
                    let mut journal_data = [0u8; 64];
                    let mut returned: u32 = 0;
                    let ok = DeviceIoControl(
                        h,
                        FSCTL_QUERY_USN_JOURNAL,
                        std::ptr::null(),
                        0,
                        journal_data.as_mut_ptr().cast(),
                        journal_data.len() as u32,
                        &mut returned,
                        std::ptr::null_mut(),
                    );
                    CloseHandle(h);
                    (true, ok != 0)
                }
            };
            resolve_usn_status(true, opened, active, broker_reachable).into()
        };

        out.push(VolumeDiag {
            root: root_str,
            filesystem,
            usn_status,
        });
    }
    out
}

fn resolve_usn_status(
    is_ntfs: bool,
    opened_locally: bool,
    local_usn_active: bool,
    broker_reachable: bool,
) -> &'static str {
    if !is_ntfs {
        return "unsupported (not NTFS)";
    }
    if local_usn_active {
        return "active";
    }
    if broker_reachable {
        return "via broker";
    }
    if opened_locally {
        "requires broker (or inactive)"
    } else {
        "requires broker (elevated)"
    }
}

/// Build a NUL-terminated UTF-16 Win32 volume device path like `\\.\C:`.
fn volume_device_utf16(letter: &str) -> Vec<u16> {
    format!(r"\\.\{letter}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_device_utf16_is_nul_terminated_without_literal_backslash_zero() {
        let wide = volume_device_utf16("C:");
        assert_eq!(wide.last().copied(), Some(0));
        let text = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(text, r"\\.\C:");
        assert!(!text.contains(r"\0"));
    }

    #[test]
    fn resolve_usn_status_reports_via_broker_when_tier_b_reachable() {
        assert_eq!(resolve_usn_status(false, false, false, true), "unsupported (not NTFS)");
        assert_eq!(resolve_usn_status(true, true, true, true), "active");
        assert_eq!(resolve_usn_status(true, true, false, true), "via broker");
        assert_eq!(resolve_usn_status(true, false, false, true), "via broker");
        assert_eq!(
            resolve_usn_status(true, true, false, false),
            "requires broker (or inactive)"
        );
        assert_eq!(
            resolve_usn_status(true, false, false, false),
            "requires broker (elevated)"
        );
    }
}
