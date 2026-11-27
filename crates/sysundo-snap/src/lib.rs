//! S2. Broker side, runs elevated. VSS client-accessible snapshots (create/list/delete own, tagged),
//! USN journal marks and change reads on every fixed NTFS volume, snapshot file reads.
//! Implements `ChangeSource` for `Kind::Fs` (Tier B). See spec `docs/SPEC.md` §S2.
#![cfg(windows)]

pub mod snapshot_io;
pub mod source;
pub mod usn;
pub mod volumes;
pub mod vss;

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::GUID;

pub use snapshot_io::{SnapshotChunk, SnapshotFileMeta, SnapshotFileReader};
pub use source::{SnapChangeSource, VolumeUsnProvider, WinVolumeUsnProvider};
pub use usn::{
    CollapseOptions, FileId, PathResolver, UsnJournalInfo, UsnRecord, WinPathResolver,
    collapse_usn_records, mark_volume, parse_usn_buffer, probe_unprivileged_usn, query_usn_journal,
    read_usn_journal_raw,
};
pub use volumes::{
    VolumeInfo, enumerate_all_fixed_ntfs_volumes, enumerate_fixed_ntfs_volumes,
    map_path_to_snapshot, normalize_clean_path, volume_device_path,
};
pub use vss::{
    CreatedSnapshot, DEFAULT_REGISTRY_PATH, OwnedSnapshot, SnapshotManager, SnapshotRegistry,
    VssBackend, VssSnapshotInfo, WinVssBackend,
};

/// 100-nanosecond intervals between 1601-01-01 (Windows FILETIME epoch) and 1970-01-01 (Unix epoch).
pub const WINDOWS_EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;

/// Errors produced by VSS, USN, volume discovery, and snapshot I/O operations.
#[derive(Debug)]
pub enum SnapError {
    Io(std::io::Error),
    Win32 {
        op: &'static str,
        code: u32,
        message: String,
    },
    Hresult {
        op: &'static str,
        hr: i32,
        message: String,
    },
    JournalNotActive {
        volume: String,
    },
    JournalRecreated {
        volume: String,
        expected_id: u64,
        actual_id: u64,
    },
    JournalWrapped {
        volume: String,
        mark_usn: i64,
        first_usn: i64,
    },
    UsnParse(String),
    ForeignSnapshot(String),
    SnapshotNotFound(String),
    Denied {
        path: PathBuf,
        reason: &'static str,
    },
    TooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    InvalidPath(String),
    Other(String),
}

impl fmt::Display for SnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapError::Io(e) => write!(f, "I/O error: {e}"),
            SnapError::Win32 { op, code, message } => {
                write!(f, "{op} failed (Win32 error {code:#x}): {message}")
            }
            SnapError::Hresult { op, hr, message } => {
                write!(f, "{op} failed (HRESULT {:#010x}): {message}", *hr as u32)
            }
            SnapError::JournalNotActive { volume } => {
                write!(f, "USN journal is not active on volume {volume}")
            }
            SnapError::JournalRecreated {
                volume,
                expected_id,
                actual_id,
            } => write!(
                f,
                "USN journal on {volume} was recreated (expected id {expected_id:#x}, got {actual_id:#x}); checkpoint is unusable for filesystem changes on this volume"
            ),
            SnapError::JournalWrapped {
                volume,
                mark_usn,
                first_usn,
            } => write!(
                f,
                "USN journal on {volume} wrapped past checkpoint mark (mark={mark_usn}, oldest={first_usn}); checkpoint is unusable for filesystem changes on this volume"
            ),
            SnapError::UsnParse(msg) => write!(f, "malformed USN buffer: {msg}"),
            SnapError::ForeignSnapshot(id) => {
                write!(
                    f,
                    "refused to delete snapshot {id}: not owned by sysundo"
                )
            }
            SnapError::SnapshotNotFound(id) => write!(f, "snapshot {id} not found"),
            SnapError::Denied { path, reason } => {
                write!(f, "denied: {reason} ({})", path.display())
            }
            SnapError::TooLarge { path, size, limit } => write!(
                f,
                "snapshot file {} is {size} bytes, exceeding limit of {limit} bytes",
                path.display()
            ),
            SnapError::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            SnapError::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SnapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SnapError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SnapError {
    fn from(e: std::io::Error) -> Self {
        SnapError::Io(e)
    }
}

impl From<SnapError> for String {
    fn from(e: SnapError) -> Self {
        e.to_string()
    }
}

/// Convert a Windows FILETIME (signed 100-ns ticks since 1601-01-01) to Unix epoch milliseconds.
pub fn filetime_to_unix_ms(ft: i64) -> u128 {
    if ft <= WINDOWS_EPOCH_DIFF_100NS {
        0
    } else {
        ((ft - WINDOWS_EPOCH_DIFF_100NS) / 10_000) as u128
    }
}

/// Current wall-clock time as Unix epoch milliseconds.
pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Encode a Rust string as a null-terminated UTF-16 vector for Win32 wide APIs.
pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Format a Win32 GUID as a lowercase braced string `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
pub fn guid_to_string(g: &GUID) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

/// Parse a braced or unbraced GUID string (case-insensitive) into a Win32 `GUID`.
pub fn parse_guid(s: &str) -> Result<GUID, SnapError> {
    let trimmed = s.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(trimmed);
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return Err(SnapError::Other(format!("invalid GUID: {s}")));
    }
    let parse_err = |_| SnapError::Other(format!("invalid GUID hex: {s}"));
    let data1 = u32::from_str_radix(parts[0], 16).map_err(parse_err)?;
    let data2 = u16::from_str_radix(parts[1], 16).map_err(parse_err)?;
    let data3 = u16::from_str_radix(parts[2], 16).map_err(parse_err)?;
    let mut data4 = [0u8; 8];
    let tail = format!("{}{}", parts[3], parts[4]);
    for (i, slot) in data4.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).map_err(parse_err)?;
    }
    Ok(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

/// Normalize a GUID string into canonical lowercase braced form for comparisons.
pub(crate) fn normalize_guid_str(s: &str) -> String {
    parse_guid(s)
        .map(|g| guid_to_string(&g))
        .unwrap_or_else(|_| s.trim().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion_matches_unix_epoch_and_known_date() {
        assert_eq!(filetime_to_unix_ms(0), 0);
        assert_eq!(filetime_to_unix_ms(WINDOWS_EPOCH_DIFF_100NS), 0);
        // 2024-01-01T00:00:00Z = 1704067200 seconds = 1_704_067_200_000 ms
        let ft_2024 = WINDOWS_EPOCH_DIFF_100NS + 1_704_067_200i64 * 10_000_000;
        assert_eq!(filetime_to_unix_ms(ft_2024), 1_704_067_200_000);
    }

    #[test]
    fn guid_round_trip_braced_and_unbraced() {
        let g = parse_guid("B5946137-7B9F-4925-AF80-51ABD60B20D5").unwrap();
        assert_eq!(
            guid_to_string(&g),
            "{b5946137-7b9f-4925-af80-51abd60b20d5}"
        );
        let g2 = parse_guid("{b5946137-7b9f-4925-af80-51abd60b20d5}").unwrap();
        assert_eq!(g, g2);
        assert!(parse_guid("not-a-guid").is_err());
    }
}
