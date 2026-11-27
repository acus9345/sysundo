//! Seam for reading registry key values from Tier B snapshot hives via the elevated broker.

use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use sysundo_core::model::{Hive, RegData};
use sysundo_core::protocol::{MAX_MESSAGE_BYTES, PIPE_NAME, Request, Response};
use sysundo_core::traits::Result;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, OPEN_EXISTING,
};
use windows::core::PCWSTR;

/// Least-privilege client access mask for `\\.\pipe\sysundo-broker`:
/// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE`
/// (`0x0012019b`), intentionally omitting `FILE_CREATE_PIPE_INSTANCE` (`0x0004`) so unelevated
/// clients match the broker pipe DACL.
pub const CLIENT_PIPE_ACCESS: u32 = 0x0012_019b;

/// Abstracts reading registry values from a Tier B VSS snapshot hive (implemented by the broker
/// client or mocked in tests).
pub trait SnapshotRegReader: Send + Sync {
    /// Read all values under `(hive, key)` in `snapshot`.
    /// Returns `Ok(None)` if the key did not exist in the snapshot hive.
    fn read_snapshot_key(
        &self,
        snapshot: &str,
        hive: Hive,
        key: &str,
    ) -> Result<Option<Vec<(String, RegData)>>>;
}

/// Default reader for Tier A (no broker connected).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSnapshotRegReader;

impl SnapshotRegReader for NoSnapshotRegReader {
    fn read_snapshot_key(
        &self,
        _snapshot: &str,
        _hive: Hive,
        _key: &str,
    ) -> Result<Option<Vec<(String, RegData)>>> {
        Err("broker unavailable: cannot read snapshot registry hive".to_string())
    }
}

/// Direct named-pipe client speaking `sysundo_core::protocol::Request::ReadSnapshotKey` over
/// `\\.\pipe\sysundo-broker` (or a custom pipe name for testing).
#[derive(Clone, Debug)]
pub struct PipeSnapshotRegReader {
    pipe_name: String,
}

impl Default for PipeSnapshotRegReader {
    fn default() -> Self {
        Self::new(PIPE_NAME)
    }
}

impl PipeSnapshotRegReader {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }
}

impl SnapshotRegReader for PipeSnapshotRegReader {
    fn read_snapshot_key(
        &self,
        snapshot: &str,
        hive: Hive,
        key: &str,
    ) -> Result<Option<Vec<(String, RegData)>>> {
        if let Some(why) = sysundo_core::denylist::reg_denied(hive, key) {
            return Err(format!("denied: {why}"));
        }
        let mut pipe = open_client_pipe(&self.pipe_name)?;

        let req = Request::ReadSnapshotKey {
            snapshot: snapshot.to_string(),
            hive,
            key: key.to_string(),
        };
        write_frame(&mut pipe, &req)?;

        match read_frame(&mut pipe)? {
            Response::Values(values) => Ok(Some(values)),
            Response::Error(msg) if is_missing_key_error(&msg) => Ok(None),
            Response::Error(msg) => Err(format!("broker refused snapshot key read: {msg}")),
            other => Err(format!(
                "unexpected broker response to ReadSnapshotKey: {other:?}"
            )),
        }
    }
}

/// Returns true when the broker's `Response::Error` indicates the requested key did not exist in
/// the snapshot hive (as opposed to access denied, corrupt hive, or transport errors).
pub(crate) fn is_missing_key_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("win32 error 2")
        || lower.contains("win32 error 3")
        || lower.contains("os error 2")
        || lower.contains("os error 3")
}

/// Open a named pipe using `CLIENT_PIPE_ACCESS` (`0x0012019b`), matching the broker's DACL
/// without requesting `FILE_CREATE_PIPE_INSTANCE`.
pub(crate) fn open_client_pipe(pipe_name: &str) -> Result<File> {
    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16. On success, `CreateFileW` returns a uniquely owned
    // Win32 HANDLE which we immediately transfer to `std::fs::File::from_raw_handle`.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            CLIENT_PIPE_ACCESS,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| format!("connect broker pipe {pipe_name} failed: {e}"))?;

    // SAFETY: `handle` is a valid, uniquely owned Win32 file/pipe handle.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

fn write_frame(w: &mut impl Write, req: &Request) -> Result<()> {
    let payload =
        serde_json::to_vec(req).map_err(|e| format!("serialize broker request failed: {e}"))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "broker request exceeds u32 length".to_string())?;
    if len > MAX_MESSAGE_BYTES {
        return Err(format!(
            "broker request exceeds MAX_MESSAGE_BYTES ({len} > {MAX_MESSAGE_BYTES})"
        ));
    }
    w.write_all(&len.to_le_bytes())
        .map_err(|e| format!("write frame length failed: {e}"))?;
    w.write_all(&payload)
        .map_err(|e| format!("write frame payload failed: {e}"))?;
    w.flush().map_err(|e| format!("flush pipe failed: {e}"))?;
    Ok(())
}

fn read_frame(r: &mut impl Read) -> Result<Response> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)
        .map_err(|e| format!("read broker frame length failed: {e}"))?;
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_MESSAGE_BYTES {
        return Err(format!(
            "broker response exceeds MAX_MESSAGE_BYTES ({len} > {MAX_MESSAGE_BYTES})"
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)
        .map_err(|e| format!("read broker frame payload failed: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("decode broker response failed: {e}"))
}
