//! Client for the elevated broker named pipe (`\\.\pipe\sysundo-broker`).
//!
//! Uses the exact framing specified in `sysundo-core::protocol`:
//! `u32` little-endian byte length (<= `MAX_MESSAGE_BYTES` = 16 MiB) + UTF-8 JSON.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use sysundo_core::protocol::{MAX_MESSAGE_BYTES, PIPE_NAME, PROTOCOL_VERSION, Request, Response};

/// Abstract broker RPC seam so CLI/doctor/tests can run with or without a live broker service.
pub trait BrokerClient {
    fn request(&self, req: &Request) -> Result<Response, String>;

    fn hello(&self) -> Result<(u32, String), String> {
        match self.request(&Request::Hello {
            version: PROTOCOL_VERSION,
        })? {
            Response::Hello {
                version,
                broker_version,
            } => Ok((version, broker_version)),
            Response::Error(msg) => Err(msg),
            other => Err(format!("unexpected hello response: {other:?}")),
        }
    }

    fn is_reachable(&self) -> bool {
        self.hello().is_ok()
    }
}

/// Production Windows named-pipe client connecting to `\\.\pipe\sysundo-broker`.
#[derive(Debug, Clone)]
pub struct NamedPipeBrokerClient {
    pipe: String,
}

impl Default for NamedPipeBrokerClient {
    fn default() -> Self {
        Self {
            pipe: PIPE_NAME.to_string(),
        }
    }
}

impl BrokerClient for NamedPipeBrokerClient {
    fn request(&self, req: &Request) -> Result<Response, String> {
        let mut pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe)
            .map_err(|e| format!("broker pipe {} unreachable: {e}", self.pipe))?;

        write_frame(&mut pipe, req)?;
        pipe.flush()
            .map_err(|e| format!("failed to flush broker request: {e}"))?;
        read_frame(&mut pipe)
    }
}

/// Write one length-prefixed JSON frame (`u32 LE` length + UTF-8 JSON, capped at 16 MiB).
pub fn write_frame<W: Write, T: serde::Serialize>(writer: &mut W, msg: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("encode frame failed: {e}"))?;
    let len = u32::try_from(bytes.len()).map_err(|_| "frame exceeds u32 length".to_string())?;
    if len > MAX_MESSAGE_BYTES {
        return Err(format!(
            "frame size {len} exceeds MAX_MESSAGE_BYTES ({MAX_MESSAGE_BYTES})"
        ));
    }
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| format!("write frame length failed: {e}"))?;
    writer
        .write_all(&bytes)
        .map_err(|e| format!("write frame body failed: {e}"))?;
    Ok(())
}

/// Read one length-prefixed JSON frame (`u32 LE` length + UTF-8 JSON, capped at 16 MiB).
pub fn read_frame<R: Read, T: serde::de::DeserializeOwned>(reader: &mut R) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("read frame length failed: {e}"))?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(format!(
            "invalid frame length {len} (max {MAX_MESSAGE_BYTES})"
        ));
    }
    let mut buf = vec![0u8; len as usize];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("read frame body failed: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("decode frame failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_round_trip_matches_protocol() {
        let req = Request::Hello {
            version: PROTOCOL_VERSION,
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &req).unwrap();

        let len = u32::from_le_bytes(wire[0..4].try_into().unwrap());
        assert_eq!(len as usize, wire.len() - 4);

        let decoded: Request = read_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&(MAX_MESSAGE_BYTES + 1).to_le_bytes());
        let res: Result<Response, String> = read_frame(&mut Cursor::new(&wire));
        assert!(res.is_err());
    }
}
