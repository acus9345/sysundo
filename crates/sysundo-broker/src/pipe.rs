//! Windows Named Pipe server (`\\.\pipe\sysundo-broker`) and matching [`BrokerClient`].
//!
//! Security controls enforced on every connection:
//! - Protected DACL (`SY` + `BA` + interactive user SID / `IU` without `FILE_CREATE_PIPE_INSTANCE`)
//! - `PIPE_REJECT_REMOTE_CLIENTS` on every `CreateNamedPipeW` call
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` on the initial server instance (anti-squatting)
//! - Same-session verification via `GetNamedPipeClientSessionId`
//! - Bounded concurrent client connections
#![cfg(windows)]

use crate::framing::{read_message, write_message, FrameError};
use crate::handler::{handle_request, BrokerState, CallerContext};
use crate::security::{
    build_pipe_dacl_sddl, capture_impersonation_token, get_token_profile_dir, get_token_user_sid,
    verify_client_session, ImpersonationGuard, OwnedHandle, SecurityDescriptorGuard, SessionPolicy,
};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use sysundo_core::protocol::{Request, Response, PIPE_NAME};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
const DEFAULT_MAX_CONCURRENT_CLIENTS: usize = 32;

/// Access mask requested by [`BrokerClient`]: read/write data + attributes + synchronize,
/// matching the least-privilege pipe DACL (no `FILE_CREATE_PIPE_INSTANCE` required).
const CLIENT_PIPE_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;

#[derive(Clone, Debug)]
pub struct PipeServerConfig {
    pub pipe_name: String,
    /// Optional explicit interactive user SID (`S-1-5-21-...`); `None` uses `IU` (Interactive Users).
    pub allowed_user_sid: Option<String>,
    pub session_policy: SessionPolicy,
    pub max_concurrent_clients: usize,
}

impl Default for PipeServerConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_string(),
            allowed_user_sid: None,
            session_policy: SessionPolicy::ActiveConsoleOrServer,
            max_concurrent_clients: DEFAULT_MAX_CONCURRENT_CLIENTS,
        }
    }
}

/// Running named-pipe server handle with graceful shutdown.
pub struct PipeServer {
    pipe_name: String,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PipeServer {
    /// Start listening on `config.pipe_name` in a background accept loop.
    ///
    /// Creates the very first pipe instance synchronously before returning so callers (and tests)
    /// know the pipe is immediately connectable upon `Ok(...)`.
    pub fn start(config: PipeServerConfig, state: Arc<BrokerState>) -> Result<Self, String> {
        let sddl = build_pipe_dacl_sddl(config.allowed_user_sid.as_deref())?;
        // Validate SDDL upfront and create the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`.
        let first_pipe = create_pipe_instance(&config.pipe_name, &sddl, true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let pipe_name = config.pipe_name.clone();
        let active_clients = Arc::new(AtomicUsize::new(0));

        let join = thread::Builder::new()
            .name("sysundo-broker-accept".to_string())
            .spawn(move || {
                let mut next_pipe = Some(first_pipe);
                while !stop_bg.load(Ordering::Acquire) {
                    let pipe = match next_pipe.take() {
                        Some(p) => p,
                        None => match create_pipe_instance(&config.pipe_name, &sddl, false) {
                            Ok(p) => p,
                            Err(_) => {
                                thread::sleep(std::time::Duration::from_millis(50));
                                continue;
                            }
                        },
                    };

                    // SAFETY: `pipe` is a valid server-side named pipe handle.
                    let connected = unsafe { ConnectNamedPipe(pipe.raw(), null_mut()) };
                    if connected == 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                            // Keep a live pipe instance open so the pipe name never hits 0
                            // instances (eliminates any transient pipe-squatting window).
                            next_pipe = Some(pipe);
                            continue;
                        }
                    }

                    if stop_bg.load(Ordering::Acquire) {
                        // SAFETY: Valid connected pipe handle.
                        unsafe { DisconnectNamedPipe(pipe.raw()) };
                        break;
                    }

                    // Pre-create the next listening instance BEFORE handing off or disconnecting
                    // `pipe` so at least one server instance is always open.
                    if let Ok(fresh) = create_pipe_instance(&config.pipe_name, &sddl, false) {
                        next_pipe = Some(fresh);
                    }

                    let current = active_clients.fetch_add(1, Ordering::AcqRel);
                    if current >= config.max_concurrent_clients {
                        active_clients.fetch_sub(1, Ordering::AcqRel);
                        // SAFETY: Valid connected pipe handle.
                        unsafe { DisconnectNamedPipe(pipe.raw()) };
                        continue;
                    }

                    let state_cl = Arc::clone(&state);
                    let active_cl = Arc::clone(&active_clients);
                    let stop_cl = Arc::clone(&stop_bg);
                    let policy = config.session_policy;
                    let _ = thread::Builder::new()
                        .name("sysundo-broker-client".to_string())
                        .spawn(move || {
                            serve_client(pipe, &state_cl, policy, &stop_cl);
                            active_cl.fetch_sub(1, Ordering::AcqRel);
                        });
                }
            })
            .map_err(|e| format!("spawn pipe accept thread: {e}"))?;

        Ok(Self { pipe_name, stop, join: Some(join) })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Signal shutdown, wake a blocked `ConnectNamedPipe`, and join the accept thread.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            // Open and immediately close a dummy client connection to unblock `ConnectNamedPipe`.
            let _ = open_client_pipe_handle(&self.pipe_name);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn create_pipe_instance(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> Result<OwnedHandle, String> {
    let sd = SecurityDescriptorGuard::from_sddl(sddl)?;
    let sa = sd.security_attributes();
    let name_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

    // SAFETY: `name_w` is NUL-terminated and `sa` references live `sd`.
    let handle = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &sa,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!(
            "CreateNamedPipeW({pipe_name}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    OwnedHandle::new(handle)
}

fn serve_client(
    pipe: OwnedHandle,
    state: &BrokerState,
    policy: SessionPolicy,
    stop: &AtomicBool,
) {
    let session_id = match verify_client_session(pipe.raw(), policy) {
        Ok(id) => id,
        Err(_) => {
            // SAFETY: Valid connected pipe handle.
            unsafe { DisconnectNamedPipe(pipe.raw()) };
            return;
        }
    };

    let mut stream = PipeStream::new(pipe.raw());
    let mut cached_token: Option<OwnedHandle> = None;
    let mut cached_sid: Option<String> = None;
    let mut cached_profile: Option<PathBuf> = None;

    while !stop.load(Ordering::Acquire) {
        let req: Request = match read_message(&mut stream) {
            Ok(Some(r)) => r,
            Ok(None) => break, // clean disconnect
            Err(FrameError::Io(e))
                if matches!(
                    e.raw_os_error().map(|c| c as u32),
                    Some(ERROR_BROKEN_PIPE) | Some(ERROR_NO_DATA)
                ) =>
            {
                break;
            }
            Err(e) => {
                let _ = write_message(&mut stream, &Response::Error(format!("protocol error: {e}")));
                break;
            }
        };

        // Capture authenticated caller token/SID/profile after the first frame has arrived
        // (Win32 requires at least one byte read before `ImpersonateNamedPipeClient`).
        // Fail closed: refuse clients whose impersonation token or SID cannot be obtained
        // (e.g. a client connecting with `SECURITY_ANONYMOUS`).
        if cached_token.is_none() {
            let auth = ImpersonationGuard::begin(pipe.raw()).and_then(|_imp| {
                let tok = capture_impersonation_token()?;
                let sid = get_token_user_sid(tok.raw())?;
                let profile = get_token_profile_dir(tok.raw()).ok();
                Ok((tok, sid, profile))
            });
            match auth {
                Ok((tok, sid, profile)) => {
                    cached_token = Some(tok);
                    cached_sid = Some(sid);
                    cached_profile = profile;
                }
                Err(e) => {
                    let _ = write_message(
                        &mut stream,
                        &Response::Error(format!("refused: caller authentication failed ({e})")),
                    );
                    break;
                }
            }
        }

        let caller = CallerContext {
            pipe_handle: Some(pipe.raw()),
            client_token: cached_token.as_ref().map(|t| t.raw()),
            client_sid: cached_sid.clone(),
            client_profile_dir: cached_profile.clone(),
            client_session_id: session_id,
        };

        if handle_request(state, &caller, req, &mut stream).is_err() {
            break;
        }
    }

    // SAFETY: Flush and disconnect cleanly before closing the handle.
    unsafe {
        FlushFileBuffers(pipe.raw());
        DisconnectNamedPipe(pipe.raw());
    }
}

/// Non-owning `Read`/`Write` adapter over a Win32 named pipe `HANDLE`.
struct PipeStream {
    handle: HANDLE,
}

impl PipeStream {
    fn new(handle: HANDLE) -> Self {
        Self { handle }
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        let mut read_bytes: u32 = 0;
        // SAFETY: `buf` is valid for `to_read` writable bytes; `self.handle` is an open pipe.
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                to_read,
                &mut read_bytes,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(read_bytes as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_write = buf.len().min(u32::MAX as usize) as u32;
        let mut written: u32 = 0;
        // SAFETY: `buf` is valid for `to_write` readable bytes; `self.handle` is an open pipe.
        let ok = unsafe {
            WriteFile(
                self.handle,
                buf.as_ptr(),
                to_write,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn open_client_pipe_handle(pipe_name: &str) -> Result<OwnedHandle, String> {
    let name_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `name_w` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            CLIENT_PIPE_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!(
            "connect to broker pipe {pipe_name} failed: {}",
            io::Error::last_os_error()
        ));
    }
    OwnedHandle::new(handle)
}

/// Metadata returned before streamed file bytes for [`BrokerClient::read_snapshot_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotFileMeta {
    pub size: u64,
    pub attributes: u32,
    pub created: i64,
    pub modified: i64,
}

/// Synchronous named-pipe client for `sysundo` CLI (`S5`) and tests.
pub struct BrokerClient {
    handle: OwnedHandle,
}

impl BrokerClient {
    pub fn connect_default() -> Result<Self, String> {
        Self::connect(PIPE_NAME)
    }

    pub fn connect(pipe_name: &str) -> Result<Self, String> {
        let handle = open_client_pipe_handle(pipe_name)?;
        Ok(Self { handle })
    }

    /// Send one request and read a single [`Response`] frame.
    pub fn request(&mut self, req: &Request) -> Result<Response, String> {
        let mut stream = PipeStream::new(self.handle.raw());
        write_message(&mut stream, req).map_err(|e| format!("send request: {e}"))?;
        read_message(&mut stream)
            .map_err(|e| format!("read response: {e}"))?
            .ok_or_else(|| "broker closed pipe unexpectedly".to_string())
    }

    /// Request a snapshot file and collect its `FileMeta` + streamed `Chunk`s.
    pub fn read_snapshot_file(
        &mut self,
        snapshot: impl Into<String>,
        path: PathBuf,
    ) -> Result<(SnapshotFileMeta, Vec<u8>), String> {
        let mut stream = PipeStream::new(self.handle.raw());
        let req = Request::ReadSnapshotFile { snapshot: snapshot.into(), path };
        write_message(&mut stream, &req).map_err(|e| format!("send ReadSnapshotFile: {e}"))?;

        let first: Response = read_message(&mut stream)
            .map_err(|e| format!("read FileMeta: {e}"))?
            .ok_or_else(|| "broker closed pipe before FileMeta".to_string())?;

        let meta = match first {
            Response::FileMeta { size, attributes, created, modified } => {
                SnapshotFileMeta { size, attributes, created, modified }
            }
            Response::Error(msg) => return Err(msg),
            other => return Err(format!("unexpected response to ReadSnapshotFile: {other:?}")),
        };

        let mut data = Vec::with_capacity(meta.size.min(16 * 1024 * 1024) as usize);
        loop {
            let chunk: Response = read_message(&mut stream)
                .map_err(|e| format!("read Chunk: {e}"))?
                .ok_or_else(|| "broker closed pipe mid-stream".to_string())?;
            match chunk {
                Response::Chunk { bytes, last } => {
                    data.extend_from_slice(&bytes);
                    if last {
                        break;
                    }
                }
                Response::Error(msg) => return Err(msg),
                other => return Err(format!("unexpected chunk response: {other:?}")),
            }
        }
        Ok((meta, data))
    }
}
