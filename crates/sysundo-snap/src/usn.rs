//! USN Change Journal querying, reading (V2/V3 records), FRN→path resolution, record collapse,
//! rename pairing, and pre-checkpoint drift detection.
use crate::volumes::volume_device_path;
use crate::{SnapError, filetime_to_unix_ms, to_wide_null};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use sysundo_core::{Attribution, Change, ChangeKind, Target, VolumeMark, denylist};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_HANDLE_EOF, ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED,
    ERROR_JOURNAL_NOT_ACTIVE, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ExtendedFileIdType, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_ID_128, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdType, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    OPEN_EXISTING, OpenFileById, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, FSCTL_READ_USN_JOURNAL,
    READ_USN_JOURNAL_DATA_V0, READ_USN_JOURNAL_DATA_V1, USN_JOURNAL_DATA_V0,
    USN_REASON_BASIC_INFO_CHANGE, USN_REASON_COMPRESSION_CHANGE, USN_REASON_DATA_EXTEND,
    USN_REASON_DATA_OVERWRITE, USN_REASON_DATA_TRUNCATION, USN_REASON_EA_CHANGE,
    USN_REASON_ENCRYPTION_CHANGE, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_HARD_LINK_CHANGE, USN_REASON_NAMED_DATA_EXTEND, USN_REASON_NAMED_DATA_OVERWRITE,
    USN_REASON_NAMED_DATA_TRUNCATION, USN_REASON_OBJECT_ID_CHANGE, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME, USN_REASON_REPARSE_POINT_CHANGE, USN_REASON_SECURITY_CHANGE,
    USN_REASON_STREAM_CHANGE,
};
use windows::core::PCWSTR;

/// Reason bits that represent an in-place modification of a file or directory's data or metadata.
pub const MODIFY_REASON_MASK: u32 = USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_NAMED_DATA_OVERWRITE
    | USN_REASON_NAMED_DATA_EXTEND
    | USN_REASON_NAMED_DATA_TRUNCATION
    | USN_REASON_BASIC_INFO_CHANGE
    | USN_REASON_SECURITY_CHANGE
    | USN_REASON_EA_CHANGE
    | USN_REASON_REPARSE_POINT_CHANGE
    | USN_REASON_COMPRESSION_CHANGE
    | USN_REASON_ENCRYPTION_CHANGE
    | USN_REASON_STREAM_CHANGE
    | USN_REASON_HARD_LINK_CHANGE
    | USN_REASON_OBJECT_ID_CHANGE;

/// Reason mask requested from `FSCTL_READ_USN_JOURNAL`.
pub const ALL_TRACKED_REASON_MASK: u32 = MODIFY_REASON_MASK
    | USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME;

/// Buffer size for `FSCTL_READ_USN_JOURNAL` calls (64 KiB).
const USN_READ_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum depth when walking parent FRNs in memory to guard against corrupted/cyclic graphs.
const MAX_PARENT_WALK_DEPTH: usize = 128;

/// An NTFS File Reference Number (64-bit for USN V2, 128-bit for USN V3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileId {
    V2(u64),
    V3(u128),
}

impl FileId {
    pub fn as_u128(self) -> u128 {
        match self {
            FileId::V2(v) => u128::from(v),
            FileId::V3(v) => v,
        }
    }

    fn to_descriptor(self) -> FILE_ID_DESCRIPTOR {
        match self {
            FileId::V2(v) => FILE_ID_DESCRIPTOR {
                dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
                Type: FileIdType,
                Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: v as i64 },
            },
            FileId::V3(v) => FILE_ID_DESCRIPTOR {
                dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
                Type: ExtendedFileIdType,
                Anonymous: FILE_ID_DESCRIPTOR_0 {
                    ExtendedFileId: FILE_ID_128 {
                        Identifier: v.to_le_bytes(),
                    },
                },
            },
        }
    }
}

/// Parsed fields from a `USN_RECORD_V2` or `USN_RECORD_V3` structure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnRecord {
    pub file_id: FileId,
    pub parent_file_id: FileId,
    pub usn: i64,
    pub timestamp_ms: u128,
    pub reason: u32,
    pub file_attributes: u32,
    pub file_name: String,
}

impl UsnRecord {
    pub fn is_dir(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    }
}

/// Snapshot of a volume's active USN journal state returned by `FSCTL_QUERY_USN_JOURNAL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnJournalInfo {
    pub volume: String,
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

impl UsnJournalInfo {
    pub fn to_mark(&self) -> VolumeMark {
        VolumeMark {
            volume: self.volume.clone(),
            journal_id: self.journal_id,
            next_usn: self.next_usn,
        }
    }
}

/// Options controlling how raw USN records are collapsed into `sysundo_core::Change` entries.
#[derive(Clone, Debug)]
pub struct CollapseOptions {
    /// USN mark recorded at checkpoint creation. Records with `usn < checkpoint_usn` (for example,
    /// records between an earlier reused VSS snapshot and the checkpoint) are NOT emitted as
    /// changes, but mark affected targets as `drift_before_checkpoint = true` if they also change
    /// at `usn >= checkpoint_usn`.
    pub checkpoint_usn: i64,
    /// Filter out paths matched by `sysundo_core::denylist::path_denied`.
    pub filter_denied: bool,
}

impl Default for CollapseOptions {
    fn default() -> Self {
        Self {
            checkpoint_usn: 0,
            filter_denied: true,
        }
    }
}

/// Resolves NTFS File Reference Numbers to paths on a volume.
pub trait PathResolver {
    fn resolve_file_id(&mut self, file_id: FileId) -> Option<PathBuf>;
    fn volume_root(&self) -> &Path;
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_volume(device_path: &str) -> Result<Self, SnapError> {
        let wide = to_wide_null(device_path);
        // SAFETY: `wide` is null-terminated; opening a volume handle for FSCTL / OpenFileById.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|e| SnapError::Win32 {
            op: "CreateFileW(volume)",
            code: e.code().0 as u32,
            message: format!("{device_path}: {}", e.message()),
        })?;
        Ok(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle is owned exclusively by this wrapper.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Live Windows FRN→path resolver backed by `OpenFileById` + `GetFinalPathNameByHandleW` on the
/// live volume, with an optional fallback handle on a VSS snapshot volume for deleted files.
pub struct WinPathResolver {
    live_volume: OwnedHandle,
    snapshot_volume: Option<(OwnedHandle, String)>,
    root: PathBuf,
    cache: HashMap<FileId, Option<PathBuf>>,
}

impl WinPathResolver {
    /// Open a resolver for `volume_guid` (e.g. `\\?\Volume{GUID}\`) mounted at `volume_root`
    /// (e.g. `C:\`). Optionally provide a VSS snapshot device (e.g.
    /// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3`) to resolve deleted files/directories.
    pub fn open(
        volume_guid: &str,
        volume_root: PathBuf,
        snapshot_device: Option<&str>,
    ) -> Result<Self, SnapError> {
        let live_volume = OwnedHandle::open_volume(&volume_device_path(volume_guid))?;
        let snapshot_volume = match snapshot_device {
            Some(dev) => {
                let dev_clean = dev.trim_end_matches('\\');
                OwnedHandle::open_volume(dev_clean)
                    .ok()
                    .map(|h| (h, dev_clean.to_string()))
            }
            None => None,
        };
        Ok(Self {
            live_volume,
            snapshot_volume,
            root: volume_root,
            cache: HashMap::new(),
        })
    }

    fn open_and_resolve(volume: HANDLE, file_id: FileId, prefer_nt: bool) -> Option<String> {
        let desc = file_id.to_descriptor();
        // SAFETY: `volume` is a valid volume handle and `desc` is properly initialized.
        let h = unsafe {
            OpenFileById(
                volume,
                &desc,
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        }
        .ok()?;
        let guard = OwnedHandle(h);
        if prefer_nt {
            // VSS shadow-copy volumes have no DOS drive letter, so `VOLUME_NAME_DOS` fails with
            // `ERROR_PATH_NOT_FOUND`; query `VOLUME_NAME_NT` first and fall back to DOS if needed.
            Self::query_final_path(guard.raw(), VOLUME_NAME_NT)
                .or_else(|| Self::query_final_path(guard.raw(), VOLUME_NAME_DOS))
        } else {
            Self::query_final_path(guard.raw(), VOLUME_NAME_DOS)
                .or_else(|| Self::query_final_path(guard.raw(), VOLUME_NAME_NT))
        }
    }

    fn query_final_path(handle: HANDLE, flags: GETFINALPATHNAMEBYHANDLE_FLAGS) -> Option<String> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `handle` is a valid handle and `buf` is writable.
            let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
            if len == 0 {
                return None;
            }
            if (len as usize) < buf.len() {
                return Some(String::from_utf16_lossy(&buf[..len as usize]));
            }
            buf.resize(len as usize + 1, 0);
        }
    }

    fn normalize_resolved_path(&self, raw: &str, snap_prefix: Option<&str>) -> Option<PathBuf> {
        if let Some(prefix) = snap_prefix {
            return remap_shadow_path(raw, prefix, &self.root);
        }
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        Some(PathBuf::from(stripped))
    }
}

/// Remap an NT or GLOBALROOT shadow-copy path (e.g.
/// `\Device\HarddiskVolumeShadowCopy3\Users\User\file.txt` returned by
/// `GetFinalPathNameByHandleW(..., VOLUME_NAME_NT)`) onto `volume_root` (e.g. `C:\`),
/// enforcing an exact path boundary after the shadow-copy device prefix.
pub(crate) fn remap_shadow_path(raw: &str, snap_prefix: &str, volume_root: &Path) -> Option<PathBuf> {
    let raw_norm = normalize_nt_prefix(raw);
    let snap_owned = normalize_nt_prefix(snap_prefix);
    let snap_norm = snap_owned.trim_end_matches('\\');
    if snap_norm.is_empty() {
        return None;
    }
    let raw_lower = raw_norm.to_ascii_lowercase();
    let snap_lower = snap_norm.to_ascii_lowercase();

    if raw_lower == snap_lower {
        return Some(volume_root.to_path_buf());
    }
    if raw_lower.starts_with(&snap_lower)
        && raw_norm.as_bytes().get(snap_norm.len()) == Some(&b'\\')
    {
        let rel = raw_norm[snap_norm.len()..].trim_start_matches('\\');
        return if rel.is_empty() {
            Some(volume_root.to_path_buf())
        } else {
            Some(volume_root.join(rel))
        };
    }
    None
}

fn normalize_nt_prefix(s: &str) -> String {
    let replaced = s.replace('/', "\\");
    let rest = replaced.strip_prefix(r"\\?\").unwrap_or(&replaced);
    let rest = if rest.len() >= 10 && rest[..10].eq_ignore_ascii_case("GLOBALROOT") {
        &rest[10..]
    } else {
        rest
    };
    rest.trim_start_matches('\\').to_string()
}

impl PathResolver for WinPathResolver {
    fn resolve_file_id(&mut self, file_id: FileId) -> Option<PathBuf> {
        if let Some(cached) = self.cache.get(&file_id) {
            return cached.clone();
        }
        let resolved = Self::open_and_resolve(self.live_volume.raw(), file_id, false)
            .and_then(|p| self.normalize_resolved_path(&p, None))
            .or_else(|| {
                self.snapshot_volume.as_ref().and_then(|(h, dev)| {
                    Self::open_and_resolve(h.raw(), file_id, true)
                        .and_then(|p| self.normalize_resolved_path(&p, Some(dev)))
                })
            });
        self.cache.insert(file_id, resolved.clone());
        resolved
    }

    fn volume_root(&self) -> &Path {
        &self.root
    }
}

/// Query the active USN journal metadata on `volume_guid` (`\\?\Volume{GUID}\`).
pub fn query_usn_journal(volume_guid: &str) -> Result<UsnJournalInfo, SnapError> {
    let handle = OwnedHandle::open_volume(&volume_device_path(volume_guid))?;
    query_usn_journal_handle(volume_guid, handle.raw())
}

fn query_usn_journal_handle(volume_guid: &str, handle: HANDLE) -> Result<UsnJournalInfo, SnapError> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut bytes_returned = 0u32;
    // SAFETY: `handle` is an open volume handle; `data` receives `USN_JOURNAL_DATA_V0`.
    let res = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut data as *mut USN_JOURNAL_DATA_V0 as *mut c_void),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut bytes_returned),
            None,
        )
    };
    if let Err(e) = res {
        let code = (e.code().0 as u32) & 0xFFFF;
        if code == ERROR_JOURNAL_NOT_ACTIVE.0 || code == ERROR_JOURNAL_DELETE_IN_PROGRESS.0 {
            return Err(SnapError::JournalNotActive {
                volume: volume_guid.to_string(),
            });
        }
        return Err(SnapError::Win32 {
            op: "FSCTL_QUERY_USN_JOURNAL",
            code: e.code().0 as u32,
            message: format!("{volume_guid}: {}", e.message()),
        });
    }
    Ok(UsnJournalInfo {
        volume: volume_guid.to_string(),
        journal_id: data.UsnJournalID,
        first_usn: data.FirstUsn,
        next_usn: data.NextUsn,
        lowest_valid_usn: data.LowestValidUsn,
        max_usn: data.MaxUsn,
        maximum_size: data.MaximumSize,
        allocation_delta: data.AllocationDelta,
    })
}

/// Capture the current `VolumeMark` (journal ID + next USN) for `volume_guid`.
pub fn mark_volume(volume_guid: &str) -> Result<VolumeMark, SnapError> {
    Ok(query_usn_journal(volume_guid)?.to_mark())
}

/// Read all USN records from `mark.next_usn` up to `end_usn` (or the current end of the journal).
///
/// Validates that the journal has neither been recreated nor wrapped past `mark.next_usn`.
pub fn read_usn_journal_raw(
    volume_guid: &str,
    mark: &VolumeMark,
    end_usn: Option<i64>,
) -> Result<Vec<UsnRecord>, SnapError> {
    let handle = OwnedHandle::open_volume(&volume_device_path(volume_guid))?;
    let info = query_usn_journal_handle(volume_guid, handle.raw())?;

    if info.journal_id != mark.journal_id {
        return Err(SnapError::JournalRecreated {
            volume: volume_guid.to_string(),
            expected_id: mark.journal_id,
            actual_id: info.journal_id,
        });
    }
    let min_valid = info.first_usn.max(info.lowest_valid_usn);
    if mark.next_usn < min_valid {
        return Err(SnapError::JournalWrapped {
            volume: volume_guid.to_string(),
            mark_usn: mark.next_usn,
            first_usn: min_valid,
        });
    }

    let stop_usn = end_usn.unwrap_or(info.next_usn);
    if mark.next_usn >= stop_usn {
        return Ok(Vec::new());
    }

    read_usn_loop(
        volume_guid,
        handle.raw(),
        FSCTL_READ_USN_JOURNAL,
        mark.journal_id,
        mark.next_usn,
        stop_usn,
    )
}

/// Optional Tier A probe using `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`. Works without elevation on
/// Windows 10/11 when the caller has read permission on the target volume/files.
pub fn probe_unprivileged_usn(
    volume_guid: &str,
    mark: &VolumeMark,
) -> Result<Vec<UsnRecord>, SnapError> {
    let handle = OwnedHandle::open_volume(&volume_device_path(volume_guid))?;
    let info = query_usn_journal_handle(volume_guid, handle.raw())?;
    if info.journal_id != mark.journal_id {
        return Err(SnapError::JournalRecreated {
            volume: volume_guid.to_string(),
            expected_id: mark.journal_id,
            actual_id: info.journal_id,
        });
    }
    read_usn_loop(
        volume_guid,
        handle.raw(),
        FSCTL_READ_UNPRIVILEGED_USN_JOURNAL,
        mark.journal_id,
        mark.next_usn,
        info.next_usn,
    )
}

fn read_usn_loop(
    volume_guid: &str,
    handle: HANDLE,
    ioctl: u32,
    journal_id: u64,
    start_usn: i64,
    stop_usn: i64,
) -> Result<Vec<UsnRecord>, SnapError> {
    let mut records = Vec::new();
    let mut cursor = start_usn;
    let mut buf = vec![0u8; USN_READ_BUFFER_BYTES];
    let mut use_v0_fallback = false;

    while cursor < stop_usn {
        let mut bytes_returned = 0u32;
        let res = if !use_v0_fallback {
            let req = READ_USN_JOURNAL_DATA_V1 {
                StartUsn: cursor,
                ReasonMask: ALL_TRACKED_REASON_MASK,
                ReturnOnlyOnClose: 0,
                Timeout: 0,
                BytesToWaitFor: 0,
                UsnJournalID: journal_id,
                MinMajorVersion: 2,
                MaxMajorVersion: 3,
            };
            // SAFETY: `handle` is valid; `req` and `buf` are valid buffers.
            unsafe {
                DeviceIoControl(
                    handle,
                    ioctl,
                    Some(&req as *const READ_USN_JOURNAL_DATA_V1 as *const c_void),
                    size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
                    Some(buf.as_mut_ptr() as *mut c_void),
                    buf.len() as u32,
                    Some(&mut bytes_returned),
                    None,
                )
            }
        } else {
            let req = READ_USN_JOURNAL_DATA_V0 {
                StartUsn: cursor,
                ReasonMask: ALL_TRACKED_REASON_MASK,
                ReturnOnlyOnClose: 0,
                Timeout: 0,
                BytesToWaitFor: 0,
                UsnJournalID: journal_id,
            };
            // SAFETY: `handle` is valid; `req` and `buf` are valid buffers.
            unsafe {
                DeviceIoControl(
                    handle,
                    ioctl,
                    Some(&req as *const READ_USN_JOURNAL_DATA_V0 as *const c_void),
                    size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    Some(buf.as_mut_ptr() as *mut c_void),
                    buf.len() as u32,
                    Some(&mut bytes_returned),
                    None,
                )
            }
        };

        if let Err(e) = res {
            let win32_code = (e.code().0 as u32) & 0xFFFF;
            if win32_code == ERROR_HANDLE_EOF.0 {
                break;
            }
            if win32_code == ERROR_JOURNAL_ENTRY_DELETED.0 {
                return Err(SnapError::JournalWrapped {
                    volume: volume_guid.to_string(),
                    mark_usn: cursor,
                    first_usn: stop_usn,
                });
            }
            if win32_code == ERROR_JOURNAL_NOT_ACTIVE.0
                || win32_code == ERROR_JOURNAL_DELETE_IN_PROGRESS.0
            {
                return Err(SnapError::JournalNotActive {
                    volume: volume_guid.to_string(),
                });
            }
            // Fall back to V0 request struct once if V1 is rejected with ERROR_INVALID_PARAMETER (87).
            if !use_v0_fallback && win32_code == 87 {
                use_v0_fallback = true;
                continue;
            }
            return Err(SnapError::Win32 {
                op: "FSCTL_READ_USN_JOURNAL",
                code: e.code().0 as u32,
                message: format!("{volume_guid}: {}", e.message()),
            });
        }

        let n = bytes_returned as usize;
        if n < 8 {
            break;
        }
        let (next_usn, batch) = parse_usn_buffer(&buf[..n])?;
        for rec in batch {
            if rec.usn < stop_usn {
                records.push(rec);
            }
        }
        if next_usn <= cursor || n == 8 {
            break;
        }
        cursor = next_usn;
    }

    Ok(records)
}

/// Parse a raw output buffer returned by `FSCTL_READ_USN_JOURNAL` (leading 8-byte `next_usn`
/// followed by zero or more `USN_RECORD_V2` / `USN_RECORD_V3` records).
///
/// Uses checked little-endian slice reads with full bounds validation so untrusted or truncated
/// buffers never cause UB or infinite loops.
pub fn parse_usn_buffer(buf: &[u8]) -> Result<(i64, Vec<UsnRecord>), SnapError> {
    if buf.len() < 8 {
        return Err(SnapError::UsnParse(format!(
            "buffer too short for leading next_usn: {} bytes",
            buf.len()
        )));
    }
    let next_usn = read_i64_le(buf, 0)?;
    let mut offset = 8usize;
    let mut records = Vec::new();

    while offset < buf.len() {
        let remaining = buf.len() - offset;
        if remaining < 8 {
            return Err(SnapError::UsnParse(format!(
                "truncated USN record header at offset {offset} ({remaining} bytes left)"
            )));
        }
        let record_len = read_u32_le(buf, offset)? as usize;
        let major = read_u16_le(buf, offset + 4)?;
        if record_len < 8 {
            return Err(SnapError::UsnParse(format!(
                "invalid RecordLength {record_len} at offset {offset}"
            )));
        }
        if record_len > remaining {
            return Err(SnapError::UsnParse(format!(
                "RecordLength {record_len} exceeds remaining buffer ({remaining} bytes) at offset {offset}"
            )));
        }

        let rec_slice = &buf[offset..offset + record_len];
        match major {
            2 => {
                records.push(parse_usn_v2(rec_slice, offset)?);
            }
            3 => {
                records.push(parse_usn_v3(rec_slice, offset)?);
            }
            4 => {
                // V4 carries range-tracking extents without a filename; skip cleanly.
            }
            _ => {
                // Unknown future record version; skip using validated RecordLength.
            }
        }
        offset += record_len;
    }

    Ok((next_usn, records))
}

fn parse_usn_v2(rec: &[u8], base_offset: usize) -> Result<UsnRecord, SnapError> {
    const MIN_V2_LEN: usize = 60;
    if rec.len() < MIN_V2_LEN {
        return Err(SnapError::UsnParse(format!(
            "USN_RECORD_V2 at offset {base_offset} too short ({} < {MIN_V2_LEN})",
            rec.len()
        )));
    }
    let file_id = FileId::V2(read_u64_le(rec, 8)?);
    let parent_file_id = FileId::V2(read_u64_le(rec, 16)?);
    let usn = read_i64_le(rec, 24)?;
    let timestamp_raw = read_i64_le(rec, 32)?;
    let reason = read_u32_le(rec, 40)?;
    let file_attributes = read_u32_le(rec, 52)?;
    let name_len = read_u16_le(rec, 56)? as usize;
    let name_off = read_u16_le(rec, 58)? as usize;
    let file_name = decode_usn_filename(rec, name_off, name_len, MIN_V2_LEN, base_offset)?;

    Ok(UsnRecord {
        file_id,
        parent_file_id,
        usn,
        timestamp_ms: filetime_to_unix_ms(timestamp_raw),
        reason,
        file_attributes,
        file_name,
    })
}

fn parse_usn_v3(rec: &[u8], base_offset: usize) -> Result<UsnRecord, SnapError> {
    const MIN_V3_LEN: usize = 76;
    if rec.len() < MIN_V3_LEN {
        return Err(SnapError::UsnParse(format!(
            "USN_RECORD_V3 at offset {base_offset} too short ({} < {MIN_V3_LEN})",
            rec.len()
        )));
    }
    let file_id = FileId::V3(read_u128_le(rec, 8)?);
    let parent_file_id = FileId::V3(read_u128_le(rec, 24)?);
    let usn = read_i64_le(rec, 40)?;
    let timestamp_raw = read_i64_le(rec, 48)?;
    let reason = read_u32_le(rec, 56)?;
    let file_attributes = read_u32_le(rec, 68)?;
    let name_len = read_u16_le(rec, 72)? as usize;
    let name_off = read_u16_le(rec, 74)? as usize;
    let file_name = decode_usn_filename(rec, name_off, name_len, MIN_V3_LEN, base_offset)?;

    Ok(UsnRecord {
        file_id,
        parent_file_id,
        usn,
        timestamp_ms: filetime_to_unix_ms(timestamp_raw),
        reason,
        file_attributes,
        file_name,
    })
}

fn decode_usn_filename(
    rec: &[u8],
    name_off: usize,
    name_len: usize,
    min_off: usize,
    base_offset: usize,
) -> Result<String, SnapError> {
    if name_off < min_off {
        return Err(SnapError::UsnParse(format!(
            "FileNameOffset {name_off} < {min_off} at offset {base_offset}"
        )));
    }
    if name_len % 2 != 0 {
        return Err(SnapError::UsnParse(format!(
            "odd FileNameLength {name_len} at offset {base_offset}"
        )));
    }
    let end = name_off.checked_add(name_len).ok_or_else(|| {
        SnapError::UsnParse(format!("FileNameOffset overflow at offset {base_offset}"))
    })?;
    if end > rec.len() {
        return Err(SnapError::UsnParse(format!(
            "filename slice {name_off}..{end} exceeds record length {} at offset {base_offset}",
            rec.len()
        )));
    }
    let u16s: Vec<u16> = rec[name_off..end]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&u16s))
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, SnapError> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or_else(|| SnapError::UsnParse(format!("unexpected EOF at {off}")))?
        .try_into()
        .unwrap();
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, SnapError> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or_else(|| SnapError::UsnParse(format!("unexpected EOF at {off}")))?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, SnapError> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| SnapError::UsnParse(format!("unexpected EOF at {off}")))?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(bytes))
}

fn read_i64_le(buf: &[u8], off: usize) -> Result<i64, SnapError> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or_else(|| SnapError::UsnParse(format!("unexpected EOF at {off}")))?
        .try_into()
        .unwrap();
    Ok(i64::from_le_bytes(bytes))
}

fn read_u128_le(buf: &[u8], off: usize) -> Result<u128, SnapError> {
    let bytes: [u8; 16] = buf
        .get(off..off + 16)
        .ok_or_else(|| SnapError::UsnParse(format!("unexpected EOF at {off}")))?
        .try_into()
        .unwrap();
    Ok(u128::from_le_bytes(bytes))
}

struct FrnState {
    is_dir: bool,
    created: bool,
    deleted: bool,
    modified: bool,
    first_old_path: Option<PathBuf>,
    last_new_path: Option<PathBuf>,
    first_known_path: Option<PathBuf>,
    last_known_path: Option<PathBuf>,
    first_ms: u128,
    last_ms: u128,
    drifted: bool,
}

impl FrnState {
    fn new(is_dir: bool, ts: u128, drifted: bool) -> Self {
        Self {
            is_dir,
            created: false,
            deleted: false,
            modified: false,
            first_old_path: None,
            last_new_path: None,
            first_known_path: None,
            last_known_path: None,
            first_ms: ts,
            last_ms: ts,
            drifted,
        }
    }
}

/// Collapse chronological USN records into at most one `Change` per target path, pairing renames,
/// dropping transient (created-then-deleted) files, coalescing atomic replacements (`Deleted` +
/// `Created` on the same path → `Modified`), and flagging `drift_before_checkpoint`.
pub fn collapse_usn_records(
    records: &[UsnRecord],
    resolver: &mut dyn PathResolver,
    options: &CollapseOptions,
) -> Vec<Change> {
    // 1. Sort a view by USN ascending so out-of-order inputs still collapse deterministically.
    let mut ordered: Vec<&UsnRecord> = records.iter().collect();
    ordered.sort_by_key(|r| r.usn);

    // 2. Build a lightweight directory lineage map from USN directory records so deleted files
    //    inside deleted directories can still reconstruct their full path.
    let mut dir_lineage: HashMap<FileId, (FileId, String)> = HashMap::new();
    for rec in &ordered {
        if rec.is_dir() && !rec.file_name.is_empty() {
            // Prefer the non-rename-old name if multiple records exist for the same dir.
            if (rec.reason & USN_REASON_RENAME_OLD_NAME) == 0
                || !dir_lineage.contains_key(&rec.file_id)
            {
                dir_lineage.insert(rec.file_id, (rec.parent_file_id, rec.file_name.clone()));
            }
        }
    }

    let mut dir_cache: HashMap<FileId, Option<PathBuf>> = HashMap::new();

    // 3. Separate pre-checkpoint drift records (usn < checkpoint_usn) from post-checkpoint records.
    let mut drifted_frns: HashSet<FileId> = HashSet::new();
    let mut drifted_paths: HashSet<String> = HashSet::new();
    let mut states: HashMap<FileId, FrnState> = HashMap::new();

    for rec in &ordered {
        let is_meaningful = (rec.reason & ALL_TRACKED_REASON_MASK) != 0;
        if !is_meaningful {
            continue;
        }

        let resolved_path = resolve_record_path(rec, resolver, &dir_lineage, &mut dir_cache);

        if rec.usn < options.checkpoint_usn {
            drifted_frns.insert(rec.file_id);
            if let Some(p) = &resolved_path {
                drifted_paths.insert(norm_path_key(p));
            }
            continue;
        }

        let drifted = drifted_frns.contains(&rec.file_id)
            || resolved_path
                .as_ref()
                .is_some_and(|p| drifted_paths.contains(&norm_path_key(p)));

        let entry = states
            .entry(rec.file_id)
            .or_insert_with(|| FrnState::new(rec.is_dir(), rec.timestamp_ms, drifted));
        if drifted {
            entry.drifted = true;
        }
        entry.first_ms = entry.first_ms.min(rec.timestamp_ms);
        entry.last_ms = entry.last_ms.max(rec.timestamp_ms);
        if rec.is_dir() {
            entry.is_dir = true;
        }

        if let Some(p) = &resolved_path {
            if entry.first_known_path.is_none() {
                entry.first_known_path = Some(p.clone());
            }
            entry.last_known_path = Some(p.clone());
        }

        if (rec.reason & USN_REASON_FILE_CREATE) != 0 {
            entry.created = true;
        }
        if (rec.reason & USN_REASON_FILE_DELETE) != 0 {
            entry.deleted = true;
        }
        if (rec.reason & MODIFY_REASON_MASK) != 0 {
            entry.modified = true;
        }
        if (rec.reason & USN_REASON_RENAME_OLD_NAME) != 0
            && entry.first_old_path.is_none()
            && let Some(p) = &resolved_path
        {
            entry.first_old_path = Some(p.clone());
        }
        if (rec.reason & USN_REASON_RENAME_NEW_NAME) != 0
            && let Some(p) = &resolved_path
        {
            entry.last_new_path = Some(p.clone());
        }
    }

    // 4. Collapse each FRN state into its net change and merge by target path.
    let mut by_target: HashMap<(bool, String), Change> = HashMap::new();

    for state in states.into_values() {
        let Some((path, kind)) = collapse_single_frn(&state) else {
            continue;
        };
        if options.filter_denied && denylist::path_denied(&path).is_some() {
            continue;
        }
        // Also check rename source against denylist when filtering.
        if options.filter_denied
            && let ChangeKind::Renamed { from } = &kind
            && denylist::path_denied(from).is_some()
        {
            continue;
        }

        let target = if state.is_dir {
            Target::Dir { path: path.clone() }
        } else {
            Target::File { path: path.clone() }
        };
        let key = (state.is_dir, norm_path_key(&path));
        let candidate = Change {
            target,
            kind,
            attribution: Attribution::Unattributed,
            first_ms: state.first_ms,
            last_ms: state.last_ms,
            drift_before_checkpoint: state.drifted,
        };

        match by_target.get_mut(&key) {
            None => {
                by_target.insert(key, candidate);
            }
            Some(existing) => {
                merge_same_target_change(existing, candidate);
            }
        }
    }

    let mut out: Vec<Change> = by_target.into_values().collect();
    out.sort_by(|a, b| a.target.cmp(&b.target));
    out
}

fn collapse_single_frn(state: &FrnState) -> Option<(PathBuf, ChangeKind)> {
    if state.created && state.deleted {
        // Transient file created and deleted after the checkpoint: zero net change.
        return None;
    }
    if state.created {
        let path = state
            .last_new_path
            .clone()
            .or_else(|| state.last_known_path.clone())?;
        return Some((path, ChangeKind::Created));
    }
    if state.deleted {
        let path = state
            .first_old_path
            .clone()
            .or_else(|| state.first_known_path.clone())
            .or_else(|| state.last_known_path.clone())?;
        return Some((path, ChangeKind::Deleted));
    }

    // Existing file neither created nor deleted.
    if let (Some(old_p), Some(new_p)) = (&state.first_old_path, &state.last_new_path) {
        if norm_path_key(old_p) != norm_path_key(new_p) {
            return Some((new_p.clone(), ChangeKind::Renamed { from: old_p.clone() }));
        }
        // Renamed away and back to the exact same path.
        if state.modified {
            return Some((new_p.clone(), ChangeKind::Modified));
        }
        return None;
    }

    if state.modified {
        let path = state
            .last_known_path
            .clone()
            .or_else(|| state.first_known_path.clone())?;
        return Some((path, ChangeKind::Modified));
    }

    None
}

fn merge_same_target_change(existing: &mut Change, incoming: Change) {
    existing.first_ms = existing.first_ms.min(incoming.first_ms);
    existing.last_ms = existing.last_ms.max(incoming.last_ms);
    existing.drift_before_checkpoint |= incoming.drift_before_checkpoint;

    let merged_kind = match (&existing.kind, &incoming.kind) {
        // Atomic save / replace: old FRN deleted at P, new FRN created (or created-tmp + renamed) at P.
        (ChangeKind::Deleted, ChangeKind::Created)
        | (ChangeKind::Created, ChangeKind::Deleted) => ChangeKind::Modified,
        // Existing modified plus another event on the same target keeps Modified.
        (ChangeKind::Modified, _) | (_, ChangeKind::Modified) => ChangeKind::Modified,
        // Deleted target overwritten by renaming another pre-existing file onto it.
        (ChangeKind::Deleted, ChangeKind::Renamed { from }) => {
            ChangeKind::Renamed { from: from.clone() }
        }
        (ChangeKind::Renamed { from }, ChangeKind::Deleted) => {
            ChangeKind::Renamed { from: from.clone() }
        }
        (_, other) => other.clone(),
    };
    existing.kind = merged_kind;
}

fn resolve_record_path(
    rec: &UsnRecord,
    resolver: &mut dyn PathResolver,
    dir_lineage: &HashMap<FileId, (FileId, String)>,
    dir_cache: &mut HashMap<FileId, Option<PathBuf>>,
) -> Option<PathBuf> {
    // Prefer parent-FRN + record filename first so RENAME_OLD_NAME, RENAME_NEW_NAME, and
    // FILE_DELETE reflect the exact name at the time of the USN record (not the current live name).
    if !rec.file_name.is_empty()
        && let Some(parent_path) =
            resolve_dir_path(rec.parent_file_id, resolver, dir_lineage, dir_cache, 0)
    {
        return Some(parent_path.join(&rec.file_name));
    }
    // Fallback for records whose parent cannot be resolved (only safe when not RENAME_OLD_NAME).
    if (rec.reason & USN_REASON_RENAME_OLD_NAME) == 0 {
        return resolver.resolve_file_id(rec.file_id);
    }
    None
}

fn resolve_dir_path(
    dir_id: FileId,
    resolver: &mut dyn PathResolver,
    dir_lineage: &HashMap<FileId, (FileId, String)>,
    dir_cache: &mut HashMap<FileId, Option<PathBuf>>,
    depth: usize,
) -> Option<PathBuf> {
    if depth >= MAX_PARENT_WALK_DEPTH {
        return None;
    }
    if let Some(cached) = dir_cache.get(&dir_id) {
        return cached.clone();
    }
    if let Some(live) = resolver.resolve_file_id(dir_id) {
        dir_cache.insert(dir_id, Some(live.clone()));
        return Some(live);
    }
    if let Some((parent_id, name)) = dir_lineage.get(&dir_id) {
        if *parent_id == dir_id {
            let root = resolver.volume_root().to_path_buf();
            dir_cache.insert(dir_id, Some(root.clone()));
            return Some(root);
        }
        if let Some(parent_path) =
            resolve_dir_path(*parent_id, resolver, dir_lineage, dir_cache, depth + 1)
        {
            let full = parent_path.join(name);
            dir_cache.insert(dir_id, Some(full.clone()));
            return Some(full);
        }
    }
    dir_cache.insert(dir_id, None);
    None
}

fn norm_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WINDOWS_EPOCH_DIFF_100NS;
    use windows::Win32::System::Ioctl::USN_REASON_CLOSE;

    /// Build a raw `USN_RECORD_V2` byte fixture (8-byte aligned, just like NTFS returns).
    fn encode_v2_record(
        file_id: u64,
        parent_id: u64,
        usn: i64,
        unix_ms: u64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_u16.len() * 2;
        let raw_len = 60 + name_bytes_len;
        let padded_len = (raw_len + 7) & !7;
        let mut out = vec![0u8; padded_len];
        let ft = WINDOWS_EPOCH_DIFF_100NS + (unix_ms as i64) * 10_000;

        out[0..4].copy_from_slice(&(padded_len as u32).to_le_bytes());
        out[4..6].copy_from_slice(&2u16.to_le_bytes()); // MajorVersion = 2
        out[6..8].copy_from_slice(&0u16.to_le_bytes()); // MinorVersion = 0
        out[8..16].copy_from_slice(&file_id.to_le_bytes());
        out[16..24].copy_from_slice(&parent_id.to_le_bytes());
        out[24..32].copy_from_slice(&usn.to_le_bytes());
        out[32..40].copy_from_slice(&ft.to_le_bytes());
        out[40..44].copy_from_slice(&reason.to_le_bytes());
        out[52..56].copy_from_slice(&attrs.to_le_bytes());
        out[56..58].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        out[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, ch) in name_u16.iter().enumerate() {
            out[60 + i * 2..60 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        out
    }

    /// Build a raw `USN_RECORD_V3` byte fixture (8-byte aligned).
    fn encode_v3_record(
        file_id: u128,
        parent_id: u128,
        usn: i64,
        unix_ms: u64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_u16.len() * 2;
        let raw_len = 76 + name_bytes_len;
        let padded_len = (raw_len + 7) & !7;
        let mut out = vec![0u8; padded_len];
        let ft = WINDOWS_EPOCH_DIFF_100NS + (unix_ms as i64) * 10_000;

        out[0..4].copy_from_slice(&(padded_len as u32).to_le_bytes());
        out[4..6].copy_from_slice(&3u16.to_le_bytes()); // MajorVersion = 3
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..24].copy_from_slice(&file_id.to_le_bytes());
        out[24..40].copy_from_slice(&parent_id.to_le_bytes());
        out[40..48].copy_from_slice(&usn.to_le_bytes());
        out[48..56].copy_from_slice(&ft.to_le_bytes());
        out[56..60].copy_from_slice(&reason.to_le_bytes());
        out[68..72].copy_from_slice(&attrs.to_le_bytes());
        out[72..74].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        out[74..76].copy_from_slice(&76u16.to_le_bytes());
        for (i, ch) in name_u16.iter().enumerate() {
            out[76 + i * 2..76 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        out
    }

    struct FakeResolver {
        root: PathBuf,
        map: HashMap<FileId, PathBuf>,
    }

    impl FakeResolver {
        fn new(root: &str) -> Self {
            Self {
                root: PathBuf::from(root),
                map: HashMap::new(),
            }
        }
        fn insert(&mut self, id: FileId, path: &str) {
            self.map.insert(id, PathBuf::from(path));
        }
    }

    impl PathResolver for FakeResolver {
        fn resolve_file_id(&mut self, file_id: FileId) -> Option<PathBuf> {
            self.map.get(&file_id).cloned()
        }
        fn volume_root(&self) -> &Path {
            &self.root
        }
    }

    #[test]
    fn parses_mixed_v2_and_v3_usn_byte_fixtures() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&9000i64.to_le_bytes()); // next_usn
        buf.extend_from_slice(&encode_v2_record(
            101,
            10,
            1000,
            1_700_000_000_000,
            USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
            0x20,
            "hello.txt",
        ));
        buf.extend_from_slice(&encode_v3_record(
            0x0001_0000_0000_0000_0000_0000_0000_0202,
            0x0001_0000_0000_0000_0000_0000_0000_0010,
            2000,
            1_700_000_001_500,
            USN_REASON_DATA_OVERWRITE,
            FILE_ATTRIBUTE_DIRECTORY.0,
            "文件夹",
        ));

        let (next_usn, recs) = parse_usn_buffer(&buf).unwrap();
        assert_eq!(next_usn, 9000);
        assert_eq!(recs.len(), 2);

        assert_eq!(recs[0].file_id, FileId::V2(101));
        assert_eq!(recs[0].parent_file_id, FileId::V2(10));
        assert_eq!(recs[0].usn, 1000);
        assert_eq!(recs[0].timestamp_ms, 1_700_000_000_000);
        assert_eq!(recs[0].file_name, "hello.txt");
        assert!(!recs[0].is_dir());

        assert_eq!(
            recs[1].file_id,
            FileId::V3(0x0001_0000_0000_0000_0000_0000_0000_0202)
        );
        assert_eq!(recs[1].file_name, "文件夹");
        assert!(recs[1].is_dir());
    }

    #[test]
    fn rejects_malformed_and_truncated_usn_buffers() {
        assert!(parse_usn_buffer(&[0u8; 4]).is_err());

        // Zero record length (would infinite-loop without validation).
        let mut zero_len = Vec::new();
        zero_len.extend_from_slice(&100i64.to_le_bytes());
        zero_len.extend_from_slice(&[0u8; 16]);
        assert!(parse_usn_buffer(&zero_len).is_err());

        // RecordLength larger than buffer.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&100i64.to_le_bytes());
        oversized.extend_from_slice(&512u32.to_le_bytes());
        oversized.extend_from_slice(&2u16.to_le_bytes());
        oversized.extend_from_slice(&0u16.to_le_bytes());
        assert!(parse_usn_buffer(&oversized).is_err());

        // Odd FileNameLength.
        let mut odd = Vec::new();
        odd.extend_from_slice(&100i64.to_le_bytes());
        let mut rec = encode_v2_record(1, 2, 10, 1000, USN_REASON_FILE_CREATE, 0, "ab");
        rec[56..58].copy_from_slice(&3u16.to_le_bytes());
        odd.extend_from_slice(&rec);
        assert!(parse_usn_buffer(&odd).is_err());
    }

    #[test]
    fn collapses_create_modify_delete_and_transient_files() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\work");

        let recs = vec![
            // File 100: created + extended + closed -> Created
            UsnRecord {
                file_id: FileId::V2(100),
                parent_file_id: FileId::V2(10),
                usn: 100,
                timestamp_ms: 1000,
                reason: USN_REASON_FILE_CREATE,
                file_attributes: 0x20,
                file_name: "new.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(100),
                parent_file_id: FileId::V2(10),
                usn: 110,
                timestamp_ms: 1200,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_CLOSE,
                file_attributes: 0x20,
                file_name: "new.txt".into(),
            },
            // File 101: transient (created then deleted) -> dropped!
            UsnRecord {
                file_id: FileId::V2(101),
                parent_file_id: FileId::V2(10),
                usn: 120,
                timestamp_ms: 1300,
                reason: USN_REASON_FILE_CREATE,
                file_attributes: 0x20,
                file_name: "temp.tmp".into(),
            },
            UsnRecord {
                file_id: FileId::V2(101),
                parent_file_id: FileId::V2(10),
                usn: 130,
                timestamp_ms: 1400,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                file_attributes: 0x20,
                file_name: "temp.tmp".into(),
            },
            // File 102: overwritten + truncated -> Modified
            UsnRecord {
                file_id: FileId::V2(102),
                parent_file_id: FileId::V2(10),
                usn: 140,
                timestamp_ms: 1500,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "edit.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(102),
                parent_file_id: FileId::V2(10),
                usn: 150,
                timestamp_ms: 1600,
                reason: USN_REASON_DATA_TRUNCATION | USN_REASON_CLOSE,
                file_attributes: 0x20,
                file_name: "edit.txt".into(),
            },
            // File 103: close-only record -> ignored
            UsnRecord {
                file_id: FileId::V2(103),
                parent_file_id: FileId::V2(10),
                usn: 160,
                timestamp_ms: 1700,
                reason: USN_REASON_CLOSE,
                file_attributes: 0x20,
                file_name: "untouched.txt".into(),
            },
        ];

        let changes = collapse_usn_records(&recs, &mut resolver, &CollapseOptions::default());
        assert_eq!(changes.len(), 2);

        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\work\edit.txt")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Modified);
        assert_eq!(changes[0].first_ms, 1500);
        assert_eq!(changes[0].last_ms, 1600);

        assert_eq!(
            changes[1].target,
            Target::File {
                path: PathBuf::from(r"C:\work\new.txt")
            }
        );
        assert_eq!(changes[1].kind, ChangeKind::Created);
        assert_eq!(changes[1].first_ms, 1000);
        assert_eq!(changes[1].last_ms, 1200);
    }

    #[test]
    fn pairs_chained_and_cross_dir_renames_and_rename_then_delete() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\dir1");
        resolver.insert(FileId::V2(20), r"C:\dir2");

        let recs = vec![
            // File 200: C:\dir1\a.txt -> C:\dir1\b.txt -> C:\dir2\c.txt
            UsnRecord {
                file_id: FileId::V2(200),
                parent_file_id: FileId::V2(10),
                usn: 200,
                timestamp_ms: 2000,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "a.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(200),
                parent_file_id: FileId::V2(10),
                usn: 201,
                timestamp_ms: 2000,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "b.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(200),
                parent_file_id: FileId::V2(10),
                usn: 202,
                timestamp_ms: 2100,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "b.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(200),
                parent_file_id: FileId::V2(20),
                usn: 203,
                timestamp_ms: 2100,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "c.txt".into(),
            },
            // File 201: renamed C:\dir1\old.txt -> C:\dir2\moved.txt then deleted -> Deleted(C:\dir1\old.txt)
            UsnRecord {
                file_id: FileId::V2(201),
                parent_file_id: FileId::V2(10),
                usn: 210,
                timestamp_ms: 2200,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "old.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(201),
                parent_file_id: FileId::V2(20),
                usn: 211,
                timestamp_ms: 2200,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "moved.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(201),
                parent_file_id: FileId::V2(20),
                usn: 212,
                timestamp_ms: 2300,
                reason: USN_REASON_FILE_DELETE,
                file_attributes: 0x20,
                file_name: "moved.txt".into(),
            },
            // File 202: renamed away and back with no data change -> dropped!
            UsnRecord {
                file_id: FileId::V2(202),
                parent_file_id: FileId::V2(10),
                usn: 220,
                timestamp_ms: 2400,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "same.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(202),
                parent_file_id: FileId::V2(10),
                usn: 221,
                timestamp_ms: 2400,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "other.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(202),
                parent_file_id: FileId::V2(10),
                usn: 222,
                timestamp_ms: 2450,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "other.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(202),
                parent_file_id: FileId::V2(10),
                usn: 223,
                timestamp_ms: 2450,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "same.txt".into(),
            },
        ];

        let changes = collapse_usn_records(&recs, &mut resolver, &CollapseOptions::default());
        assert_eq!(changes.len(), 2);

        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\dir1\old.txt")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Deleted);

        assert_eq!(
            changes[1].target,
            Target::File {
                path: PathBuf::from(r"C:\dir2\c.txt")
            }
        );
        assert_eq!(
            changes[1].kind,
            ChangeKind::Renamed {
                from: PathBuf::from(r"C:\dir1\a.txt")
            }
        );
    }

    #[test]
    fn collapses_create_then_rename_to_created_at_final_path() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\work");

        let recs = vec![
            UsnRecord {
                file_id: FileId::V2(250),
                parent_file_id: FileId::V2(10),
                usn: 250,
                timestamp_ms: 2500,
                reason: USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                file_attributes: 0x20,
                file_name: "draft.tmp".into(),
            },
            UsnRecord {
                file_id: FileId::V2(250),
                parent_file_id: FileId::V2(10),
                usn: 251,
                timestamp_ms: 2510,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "draft.tmp".into(),
            },
            UsnRecord {
                file_id: FileId::V2(250),
                parent_file_id: FileId::V2(10),
                usn: 252,
                timestamp_ms: 2510,
                reason: USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE,
                file_attributes: 0x20,
                file_name: "final.txt".into(),
            },
        ];

        let changes = collapse_usn_records(&recs, &mut resolver, &CollapseOptions::default());
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\work\final.txt")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Created);
    }

    #[test]
    fn coalesces_atomic_save_replace_into_single_modified_change() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\project");

        // Atomic write pattern: create doc.tmp (FRN 301), delete doc.txt (FRN 300), rename doc.tmp -> doc.txt.
        let recs = vec![
            UsnRecord {
                file_id: FileId::V2(301),
                parent_file_id: FileId::V2(10),
                usn: 300,
                timestamp_ms: 3000,
                reason: USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                file_attributes: 0x20,
                file_name: "doc.tmp".into(),
            },
            UsnRecord {
                file_id: FileId::V2(300),
                parent_file_id: FileId::V2(10),
                usn: 301,
                timestamp_ms: 3005,
                reason: USN_REASON_FILE_DELETE,
                file_attributes: 0x20,
                file_name: "doc.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(301),
                parent_file_id: FileId::V2(10),
                usn: 302,
                timestamp_ms: 3010,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "doc.tmp".into(),
            },
            UsnRecord {
                file_id: FileId::V2(301),
                parent_file_id: FileId::V2(10),
                usn: 303,
                timestamp_ms: 3010,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                file_name: "doc.txt".into(),
            },
        ];

        let changes = collapse_usn_records(&recs, &mut resolver, &CollapseOptions::default());
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\project\doc.txt")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Modified);
    }

    #[test]
    fn resolves_deleted_file_inside_deleted_directory_and_filters_denylist() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\Users\User\Docs");
        resolver.insert(FileId::V2(99), r"C:\Users\User\Tools\sing-box");

        let recs = vec![
            // Subdir 50 (no longer resolvable live!) was under 10 and deleted along with child 51.
            UsnRecord {
                file_id: FileId::V2(50),
                parent_file_id: FileId::V2(10),
                usn: 400,
                timestamp_ms: 4000,
                reason: USN_REASON_FILE_DELETE,
                file_attributes: FILE_ATTRIBUTE_DIRECTORY.0,
                file_name: "old_folder".into(),
            },
            UsnRecord {
                file_id: FileId::V2(51),
                parent_file_id: FileId::V2(50),
                usn: 401,
                timestamp_ms: 4001,
                reason: USN_REASON_FILE_DELETE,
                file_attributes: 0x20,
                file_name: "secret.md".into(),
            },
            // ADR-006 sing-box path must be filtered out!
            UsnRecord {
                file_id: FileId::V2(52),
                parent_file_id: FileId::V2(99),
                usn: 402,
                timestamp_ms: 4002,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "config.json".into(),
            },
        ];

        let changes = collapse_usn_records(&recs, &mut resolver, &CollapseOptions::default());
        assert_eq!(changes.len(), 2);
        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\Users\User\Docs\old_folder\secret.md")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Deleted);
        assert_eq!(
            changes[1].target,
            Target::Dir {
                path: PathBuf::from(r"C:\Users\User\Docs\old_folder")
            }
        );
        assert_eq!(changes[1].kind, ChangeKind::Deleted);
    }

    #[test]
    fn marks_drift_before_checkpoint_without_emitting_pre_checkpoint_only_changes() {
        let mut resolver = FakeResolver::new(r"C:\");
        resolver.insert(FileId::V2(10), r"C:\work");

        let recs = vec![
            // Changed ONLY before checkpoint (usn 50 < 100) -> must NOT be emitted.
            UsnRecord {
                file_id: FileId::V2(500),
                parent_file_id: FileId::V2(10),
                usn: 50,
                timestamp_ms: 500,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "pre_only.txt".into(),
            },
            // Changed before AND after checkpoint -> emitted with drift_before_checkpoint = true.
            UsnRecord {
                file_id: FileId::V2(501),
                parent_file_id: FileId::V2(10),
                usn: 60,
                timestamp_ms: 600,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "drifted.txt".into(),
            },
            UsnRecord {
                file_id: FileId::V2(501),
                parent_file_id: FileId::V2(10),
                usn: 120,
                timestamp_ms: 1200,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "drifted.txt".into(),
            },
            // Changed ONLY after checkpoint -> emitted with drift_before_checkpoint = false.
            UsnRecord {
                file_id: FileId::V2(502),
                parent_file_id: FileId::V2(10),
                usn: 130,
                timestamp_ms: 1300,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "clean.txt".into(),
            },
        ];

        let opts = CollapseOptions {
            checkpoint_usn: 100,
            filter_denied: true,
        };
        let changes = collapse_usn_records(&recs, &mut resolver, &opts);
        assert_eq!(changes.len(), 2);

        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\work\clean.txt")
            }
        );
        assert!(!changes[0].drift_before_checkpoint);

        assert_eq!(
            changes[1].target,
            Target::File {
                path: PathBuf::from(r"C:\work\drifted.txt")
            }
        );
        assert!(changes[1].drift_before_checkpoint);
    }

    #[test]
    fn remaps_shadow_copy_nt_and_globalroot_paths_with_boundary_checks() {
        let root = Path::new(r"C:\");
        let snap = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1";

        // VOLUME_NAME_NT returns `\Device\HarddiskVolumeShadowCopy1\...`
        assert_eq!(
            remap_shadow_path(
                r"\Device\HarddiskVolumeShadowCopy1\Users\User\deleted.txt",
                snap,
                root,
            ),
            Some(PathBuf::from(r"C:\Users\User\deleted.txt"))
        );

        // GLOBALROOT-prefixed path also remaps cleanly
        assert_eq!(
            remap_shadow_path(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\User\deleted.txt",
                snap,
                root,
            ),
            Some(PathBuf::from(r"C:\Users\User\deleted.txt"))
        );

        // Shadow copy root maps to volume root
        assert_eq!(
            remap_shadow_path(r"\Device\HarddiskVolumeShadowCopy1", snap, root),
            Some(PathBuf::from(r"C:\"))
        );

        // Prefix collision (ShadowCopy1 vs ShadowCopy10) must NOT match
        assert_eq!(
            remap_shadow_path(
                r"\Device\HarddiskVolumeShadowCopy10\Users\User\other.txt",
                snap,
                root,
            ),
            None
        );

        // Unrelated volume must NOT match
        assert_eq!(
            remap_shadow_path(r"\Device\HarddiskVolume3\Windows\win.ini", snap, root),
            None
        );
    }

    /// Elevated integration test: marks C:'s USN journal, creates/modifies/renames a temp file,
    /// and verifies `read_usn_journal_raw` + `WinPathResolver` + `collapse_usn_records`.
    #[test]
    #[ignore = "requires elevation to open fixed volume USN journal"]
    fn live_usn_journal_mark_and_read_round_trip() {
        let vols = crate::volumes::enumerate_fixed_ntfs_volumes().unwrap();
        let c_vol = vols
            .iter()
            .find(|v| {
                v.mount_points
                    .iter()
                    .any(|m| m.to_string_lossy().eq_ignore_ascii_case(r"C:\"))
            })
            .expect("expected mounted C: NTFS volume");

        let mark = mark_volume(&c_vol.volume_guid).unwrap();

        let mut p1 = std::env::temp_dir();
        p1.push(format!(
            "sysundo-usn-live-{}-{}.txt",
            std::process::id(),
            crate::now_unix_ms()
        ));
        std::fs::write(&p1, b"hello usn").unwrap();

        let recs = read_usn_journal_raw(&c_vol.volume_guid, &mark, None).unwrap();
        let mut resolver =
            WinPathResolver::open(&c_vol.volume_guid, c_vol.preferred_root(), None).unwrap();
        let changes = collapse_usn_records(
            &recs,
            &mut resolver,
            &CollapseOptions {
                checkpoint_usn: mark.next_usn,
                filter_denied: true,
            },
        );
        let found = changes.iter().any(|c| match &c.target {
            Target::File { path } => norm_path_key(path) == norm_path_key(&p1),
            _ => false,
        });
        let _ = std::fs::remove_file(&p1);
        assert!(found, "expected temp file {} in USN changes", p1.display());
    }
}
