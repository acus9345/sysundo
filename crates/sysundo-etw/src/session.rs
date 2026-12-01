//! Real-time Windows ETW session (`StartTraceW` / `EnableTraceEx2` / `OpenTraceW` / `ProcessTrace`)
//! subscribing to Kernel-Process, Kernel-File, and Kernel-Registry providers.
#![cfg(windows)]

use crate::normalize::VolumeMap;
use crate::parser::{filetime_to_unix_ms, EtwDecoder, KernelProvider};
use crate::tracker::{AttributionTracker, ProcessRecord};
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_HEADER_FLAG_64_BIT_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const DEFAULT_SESSION_NAME: &str = "sysundo-broker-etw";

/// `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` — Microsoft-Windows-Kernel-Process
const GUID_KERNEL_PROCESS: GUID = GUID {
    data1: 0x22FB_2CD6,
    data2: 0x0E7B,
    data3: 0x422B,
    data4: [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
};

/// `{EDD08927-9CC4-4E65-B970-C2560FB5C289}` — Microsoft-Windows-Kernel-File
const GUID_KERNEL_FILE: GUID = GUID {
    data1: 0xEDD0_8927,
    data2: 0x9CC4,
    data3: 0x4E65,
    data4: [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
};

/// `{70EB4F03-C1DE-4F73-A051-33D13D5413BD}` — Microsoft-Windows-Kernel-Registry
const GUID_KERNEL_REGISTRY: GUID = GUID {
    data1: 0x70EB_4F03,
    data2: 0xC1DE,
    data3: 0x4F73,
    data4: [0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD],
};

const KEYWORD_PROCESS: u64 = 0x10;
const KEYWORD_FILE: u64 = 0x1FB0;
/// `CloseKey (0x0001) | SetValueKey (0x0100) | DeleteValueKey (0x0200)
/// | CreateKey (0x1000) | OpenKey (0x2000) | DeleteKey (0x4000)`
const KEYWORD_REGISTRY: u64 = 0x7301;

/// Enumerate currently running processes via `CreateToolhelp32Snapshot` so the attribution
/// tracker knows parent-child relationships that existed before the ETW session started.
pub fn snapshot_running_processes() -> Result<Vec<ProcessRecord>, String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    // SAFETY: Standard Toolhelp32 process enumeration.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Err(format!("CreateToolhelp32Snapshot failed: {}", std::io::Error::last_os_error()));
    }

    let mut procs = Vec::new();
    // SAFETY: `PROCESSENTRY32W` is a plain C struct initialized with its `dwSize`.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    // SAFETY: `snap` is a valid Toolhelp handle and `entry.dwSize` is initialized.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while ok {
        let nul = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let image = String::from_utf16_lossy(&entry.szExeFile[..nul]);
        procs.push(ProcessRecord {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            image,
            alive: true,
            started_ms: now_ms,
            exited_ms: None,
            synthetic: false,
        });
        // SAFETY: `snap` is valid and `entry` is initialized.
        ok = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }

    // SAFETY: `snap` is a valid handle returned by `CreateToolhelp32Snapshot`.
    unsafe { CloseHandle(snap) };
    Ok(procs)
}

struct CallbackContext {
    decoder: EtwDecoder,
    tracker: Arc<Mutex<AttributionTracker>>,
    stopping: Arc<AtomicBool>,
}

/// Live real-time ETW trace session running its `ProcessTrace` consumer on a background thread.
pub struct EtwSession {
    session_name: String,
    running: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl EtwSession {
    /// Start a real-time ETW trace session (requires Administrator / LocalSystem privileges).
    pub fn start(
        session_name: impl Into<String>,
        tracker: Arc<Mutex<AttributionTracker>>,
    ) -> Result<Self, String> {
        let session_name = session_name.into();
        let name_wide: Vec<u16> =
            session_name.encode_utf16().chain(std::iter::once(0)).collect();

        // Seed existing processes first so parent/child trees are complete immediately.
        if let Ok(procs) = snapshot_running_processes() {
            if let Ok(mut g) = tracker.lock() {
                g.seed_processes(procs);
            }
        }

        // Stop any stale session left over from a previous crash.
        let _ = stop_trace_by_name(&name_wide);

        let mut prop_buf = build_properties_buffer(&name_wide);
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

        // SAFETY: `prop_buf` is properly sized and aligned for `EVENT_TRACE_PROPERTIES` followed
        // by the session name; `name_wide` is NUL-terminated.
        let mut status = unsafe {
            StartTraceW(
                &mut session_handle,
                name_wide.as_ptr(),
                prop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };
        if status == ERROR_ALREADY_EXISTS {
            let _ = stop_trace_by_name(&name_wide);
            prop_buf = build_properties_buffer(&name_wide);
            // SAFETY: Same preconditions as above.
            status = unsafe {
                StartTraceW(
                    &mut session_handle,
                    name_wide.as_ptr(),
                    prop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
        }
        if status != ERROR_SUCCESS {
            return Err(format!("StartTraceW({session_name}) failed with Win32 error {status}"));
        }

        // Enable the three kernel providers on the session.
        if let Err(e) = enable_provider(session_handle, &GUID_KERNEL_PROCESS, KEYWORD_PROCESS)
            .and_then(|_| enable_provider(session_handle, &GUID_KERNEL_FILE, KEYWORD_FILE))
            .and_then(|_| enable_provider(session_handle, &GUID_KERNEL_REGISTRY, KEYWORD_REGISTRY))
        {
            let _ = stop_trace_by_name(&name_wide);
            return Err(e);
        }

        let running = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let running_bg = Arc::clone(&running);
        let stopping_bg = Arc::clone(&stopping);
        let volumes = VolumeMap::from_system();

        let join = thread::Builder::new()
            .name("sysundo-etw-consumer".to_string())
            .spawn(move || {
                let mut ctx = Box::new(CallbackContext {
                    decoder: EtwDecoder::new(volumes),
                    tracker,
                    stopping: Arc::clone(&stopping_bg),
                });
                let mut name_mut = name_wide;
                // SAFETY: `EVENT_TRACE_LOGFILEW` is a plain Win32 struct.
                let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
                logfile.LoggerName = name_mut.as_mut_ptr();
                logfile.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);
                logfile.Context = (&mut *ctx as *mut CallbackContext).cast();

                // SAFETY: `logfile` references live `name_mut` and pinned `ctx` for the full
                // lifetime of `ProcessTrace` below.
                let trace_handle = unsafe { OpenTraceW(&mut logfile) };
                if trace_handle.Value != u64::MAX {
                    let handles = [trace_handle];
                    // SAFETY: `handles` contains a valid trace handle; `ctx` stays alive until
                    // `ProcessTrace` returns.
                    unsafe {
                        let _ = ProcessTrace(
                            handles.as_ptr(),
                            1,
                            std::ptr::null(),
                            std::ptr::null(),
                        );
                        let _ = CloseTrace(trace_handle);
                    }
                }
                drop(ctx);
                running_bg.store(false, Ordering::SeqCst);
            })
            .map_err(|e| {
                let name_stop: Vec<u16> =
                    session_name.encode_utf16().chain(std::iter::once(0)).collect();
                let _ = stop_trace_by_name(&name_stop);
                format!("spawn ETW consumer thread: {e}")
            })?;

        Ok(Self { session_name, running, stopping, join: Some(join) })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        let name_wide: Vec<u16> =
            self.session_name.encode_utf16().chain(std::iter::once(0)).collect();
        let _ = stop_trace_by_name(&name_wide);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
        self.running.store(false, Ordering::SeqCst);
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn build_properties_buffer(name_wide: &[u16]) -> Vec<u64> {
    let header_bytes = size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = std::mem::size_of_val(name_wide);
    let total_bytes = header_bytes + name_bytes + 64;
    let total_u64 = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; total_u64];

    // SAFETY: `buf` is 8-byte aligned and larger than `EVENT_TRACE_PROPERTIES`.
    let props = unsafe { &mut *buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
    props.Wnode.BufferSize = (total_u64 * size_of::<u64>()) as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC / system clock
    props.BufferSize = 64; // 64 KiB per ETW buffer
    props.MinimumBuffers = 8;
    props.MaximumBuffers = 64;
    props.FlushTimer = 1; // 1 second flush
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = header_bytes as u32;
    buf
}

fn enable_provider(
    session_handle: CONTROLTRACE_HANDLE,
    guid: &GUID,
    keywords: u64,
) -> Result<(), String> {
    // SAFETY: Plain Win32 struct.
    let mut params: ENABLE_TRACE_PARAMETERS = unsafe { zeroed() };
    params.Version = 2; // ENABLE_TRACE_PARAMETERS_VERSION_2

    // SAFETY: `session_handle` is valid, `guid` and `params` are valid pointers.
    let status = unsafe {
        EnableTraceEx2(
            session_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            &params,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("EnableTraceEx2 failed with Win32 error {status}"));
    }
    Ok(())
}

fn stop_trace_by_name(name_wide: &[u16]) -> Result<(), String> {
    let mut prop_buf = build_properties_buffer(name_wide);
    // SAFETY: `prop_buf` is properly sized/aligned and `name_wide` is NUL-terminated.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name_wide.as_ptr(),
            prop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("ControlTraceW(STOP) returned {status}"))
    }
}

/// Best-effort lookup of a live process's full image path via `QueryFullProcessImageNameW`
/// so short-lived or out-of-order ETW events still capture an executable basename instead of
/// falling back to `pid:<N>`.
pub fn query_process_image(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: Read-only limited process query handle, closed immediately below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is valid and `buf` holds `len` u16 elements.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `handle` was returned by `OpenProcess`.
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW invokes this callback with a valid `EVENT_RECORD` whose `UserContext` is our
    // pinned `CallbackContext` created in `EtwSession::start`.
    let rec = unsafe { &*record };
    if rec.UserContext.is_null() {
        return;
    }
    // SAFETY: `ProcessTrace` calls the callback sequentially on the single consumer thread, so
    // exclusive mutable access to `CallbackContext` is upheld.
    let ctx = unsafe { &mut *rec.UserContext.cast::<CallbackContext>() };
    if ctx.stopping.load(Ordering::Relaxed) {
        return;
    }

    let provider = if guid_eq(&rec.EventHeader.ProviderId, &GUID_KERNEL_PROCESS) {
        KernelProvider::Process
    } else if guid_eq(&rec.EventHeader.ProviderId, &GUID_KERNEL_FILE) {
        KernelProvider::File
    } else if guid_eq(&rec.EventHeader.ProviderId, &GUID_KERNEL_REGISTRY) {
        KernelProvider::Registry
    } else {
        return;
    };

    let payload = if rec.UserData.is_null() || rec.UserDataLength == 0 {
        &[][..]
    } else {
        // SAFETY: `UserData` points to `UserDataLength` readable bytes for this callback call.
        unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), rec.UserDataLength as usize) }
    };

    let ptr_size = if (rec.EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER as u16) != 0 {
        8
    } else {
        4
    };
    let timestamp_ms = filetime_to_unix_ms(rec.EventHeader.TimeStamp);
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let version = rec.EventHeader.EventDescriptor.Version;
    let header_pid = rec.EventHeader.ProcessId;

    if let Some(ev) =
        ctx.decoder.decode(provider, event_id, version, header_pid, timestamp_ms, ptr_size, payload)
    {
        // If a mutation arrives for a PID whose image name is not yet known (e.g. out-of-order
        // ETW buffers), resolve it live via `QueryFullProcessImageNameW` outside the mutex.
        if let Some((pid, ts)) = ev.mutation_pid_and_ts() {
            if !crate::parser::is_kernel_system_pid(pid) {
                let needs_image = ctx
                    .tracker
                    .lock()
                    .map(|g| !g.has_process_image(pid))
                    .unwrap_or(false);
                if needs_image {
                    if let Some(img) = query_process_image(pid) {
                        if let Ok(mut tracker) = ctx.tracker.lock() {
                            tracker.remember_process_image(pid, &img, ts);
                        }
                    }
                }
            }
        }
        if let Ok(mut tracker) = ctx.tracker.lock() {
            tracker.on_event(ev);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolhelp_process_snapshot_finds_current_process() {
        let procs = snapshot_running_processes().expect("toolhelp snapshot");
        let me = std::process::id();
        assert!(procs.iter().any(|p| p.pid == me), "current pid {me} not found");
    }

    #[test]
    fn query_process_image_resolves_current_process_and_ignores_system_pids() {
        assert_eq!(query_process_image(0), None);
        assert_eq!(query_process_image(4), None);
        let me = query_process_image(std::process::id()).expect("resolve current process image");
        assert!(me.to_ascii_lowercase().ends_with(".exe"), "got: {me}");
    }
}
