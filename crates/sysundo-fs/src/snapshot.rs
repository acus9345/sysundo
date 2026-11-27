//! Seam for reading file pre-images from Tier B VSS snapshots via the elevated broker.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use sysundo_core::protocol::{MAX_MESSAGE_BYTES, PIPE_NAME, Request, Response};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::Result;

/// Metadata returned by the broker for a file inside a VSS snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotFileMeta {
    pub size: u64,
    pub attributes: u32,
    pub created: i64,
    pub modified: i64,
}

/// Abstracts streaming a file out of a Tier B VSS snapshot (implemented by the broker client or
/// mocked in tests).
pub trait SnapshotReader: Send + Sync {
    /// Stream the file at `path` from `snapshot` into `out`, returning its metadata.
    /// Implementations must refuse files larger than `max_bytes`.
    fn read_snapshot_file(
        &self,
        snapshot: &str,
        path: &Path,
        max_bytes: u64,
        out: &mut dyn Write,
    ) -> Result<SnapshotFileMeta>;
}

/// Default reader for Tier A (no broker connected).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSnapshotReader;

impl SnapshotReader for NoSnapshotReader {
    fn read_snapshot_file(
        &self,
        _snapshot: &str,
        _path: &Path,
        _max_bytes: u64,
        _out: &mut dyn Write,
    ) -> Result<SnapshotFileMeta> {
        Err("broker unavailable: cannot read VSS snapshot pre-image".to_string())
    }
}

/// Direct named-pipe client speaking `sysundo_core::protocol::Request::ReadSnapshotFile` over
/// `\\.\pipe\sysundo-broker` (or a custom pipe name for testing).
#[derive(Clone, Debug)]
pub struct PipeSnapshotReader {
    pipe_name: String,
}

impl Default for PipeSnapshotReader {
    fn default() -> Self {
        Self::new(PIPE_NAME)
    }
}

impl PipeSnapshotReader {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }
}

impl SnapshotReader for PipeSnapshotReader {
    fn read_snapshot_file(
        &self,
        snapshot: &str,
        path: &Path,
        max_bytes: u64,
        out: &mut dyn Write,
    ) -> Result<SnapshotFileMeta> {
        if let Some(why) = sysundo_core::denylist::path_denied(path) {
            return Err(format!("denied: {why}"));
        }
        let cap = max_bytes.min(MAX_PRE_IMAGE_BYTES);
        let mut pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe_name)
            .map_err(|e| format!("connect broker pipe {} failed: {e}", self.pipe_name))?;

        let req = Request::ReadSnapshotFile {
            snapshot: snapshot.to_string(),
            path: path.to_path_buf(),
        };
        write_frame(&mut pipe, &req)?;

        let meta = match read_frame(&mut pipe)? {
            Response::FileMeta {
                size,
                attributes,
                created,
                modified,
            } => {
                if size > cap {
                    return Err(format!("over {} MB: snapshot file is {size} bytes", cap / (1024 * 1024)));
                }
                SnapshotFileMeta {
                    size,
                    attributes,
                    created,
                    modified,
                }
            }
            Response::Error(msg) => return Err(format!("broker refused snapshot read: {msg}")),
            other => {
                return Err(format!(
                    "unexpected broker response to ReadSnapshotFile: {other:?}"
                ));
            }
        };

        let mut written: u64 = 0;
        loop {
            match read_frame(&mut pipe)? {
                Response::Chunk { bytes, last } => {
                    written = written.saturating_add(bytes.len() as u64);
                    if written > cap {
                        return Err(format!(
                            "snapshot stream exceeded pre-image limit ({cap} bytes)"
                        ));
                    }
                    out.write_all(&bytes)
                        .map_err(|e| format!("write snapshot chunk failed: {e}"))?;
                    if last {
                        break;
                    }
                }
                Response::Error(msg) => {
                    return Err(format!("broker error while streaming snapshot: {msg}"));
                }
                other => {
                    return Err(format!("unexpected broker frame during stream: {other:?}"));
                }
            }
        }

        Ok(meta)
    }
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
