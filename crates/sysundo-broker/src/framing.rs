//! Length-prefixed (`u32` LE) JSON framing per `sysundo_core::protocol`.
//!
//! Enforces `MAX_MESSAGE_BYTES` (16 MiB) BEFORE allocating so an untrusted peer cannot trigger OOM.
use serde::{de::DeserializeOwned, Serialize};
use std::fmt;
use std::io::{self, Read, Write};
use sysundo_core::protocol::MAX_MESSAGE_BYTES;

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    EmptyFrame,
    TooLarge { len: u32, max: u32 },
    Truncated { expected: usize, actual: usize },
    Json(serde_json::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "pipe I/O error: {e}"),
            FrameError::EmptyFrame => write!(f, "invalid empty frame (length 0)"),
            FrameError::TooLarge { len, max } => {
                write!(f, "frame length {len} exceeds maximum {max} bytes")
            }
            FrameError::Truncated { expected, actual } => {
                write!(f, "truncated frame: expected {expected} bytes, got {actual}")
            }
            FrameError::Json(e) => write!(f, "frame JSON error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e)
    }
}

impl From<serde_json::Error> for FrameError {
    fn from(e: serde_json::Error) -> Self {
        FrameError::Json(e)
    }
}

/// Serialize `msg` as a length-prefixed (`u32` LE) JSON frame and flush.
pub fn write_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), FrameError> {
    write_message_with_limit(writer, msg, MAX_MESSAGE_BYTES)
}

pub fn write_message_with_limit<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: u32,
) -> Result<(), FrameError> {
    let payload = serde_json::to_vec(msg)?;
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge {
        len: u32::MAX,
        max: max_bytes,
    })?;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > max_bytes {
        return Err(FrameError::TooLarge { len, max: max_bytes });
    }
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read one length-prefixed JSON frame.
///
/// Returns `Ok(None)` when the peer closes cleanly at a frame boundary (0 bytes read for header).
pub fn read_message<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, FrameError> {
    read_message_with_limit(reader, MAX_MESSAGE_BYTES)
}

pub fn read_message_with_limit<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: u32,
) -> Result<Option<T>, FrameError> {
    let mut header = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut header[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(FrameError::Truncated { expected: 4, actual: got });
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }

    let len = u32::from_le_bytes(header);
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len > max_bytes {
        return Err(FrameError::TooLarge { len, max: max_bytes });
    }

    let len_usize = len as usize;
    let mut buf = vec![0u8; len_usize];
    let mut read_so_far = 0usize;
    while read_so_far < len_usize {
        match reader.read(&mut buf[read_so_far..]) {
            Ok(0) => {
                return Err(FrameError::Truncated { expected: len_usize, actual: read_so_far });
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }

    let value = serde_json::from_slice(&buf)?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use sysundo_core::protocol::{Request, Response, PROTOCOL_VERSION};

    #[test]
    fn round_trips_multiple_protocol_frames() {
        let mut wire = Vec::new();
        let req1 = Request::Hello { version: PROTOCOL_VERSION };
        let req2 = Request::Status;
        write_message(&mut wire, &req1).unwrap();
        write_message(&mut wire, &req2).unwrap();

        let mut cur = Cursor::new(wire);
        assert_eq!(read_message::<_, Request>(&mut cur).unwrap(), Some(req1));
        assert_eq!(read_message::<_, Request>(&mut cur).unwrap(), Some(req2));
        assert_eq!(read_message::<_, Request>(&mut cur).unwrap(), None);
    }

    #[test]
    fn rejects_oversized_frame_before_allocating() {
        let huge = (MAX_MESSAGE_BYTES + 1).to_le_bytes();
        let mut cur = Cursor::new(huge.as_slice());
        let err = read_message::<_, Request>(&mut cur).unwrap_err();
        assert!(matches!(err, FrameError::TooLarge { len, max } if len == MAX_MESSAGE_BYTES + 1 && max == MAX_MESSAGE_BYTES));
    }

    #[test]
    fn rejects_zero_length_and_truncated_frames() {
        let zero = 0u32.to_le_bytes();
        let mut cur = Cursor::new(zero.as_slice());
        assert!(matches!(read_message::<_, Request>(&mut cur), Err(FrameError::EmptyFrame)));

        let mut trunc = Vec::new();
        trunc.extend_from_slice(&100u32.to_le_bytes());
        trunc.extend_from_slice(b"{\"Ok\":");
        let mut cur = Cursor::new(trunc);
        assert!(matches!(
            read_message::<_, Response>(&mut cur),
            Err(FrameError::Truncated { expected: 100, actual: 6 })
        ));
    }
}
