//! Streaming reader for files inside VSS snapshots, returning metadata and `CHUNK_BYTES`-sized
//! chunks ready for the broker named-pipe protocol (`Response::FileMeta` + `Response::Chunk`).
use crate::volumes::{VolumeInfo, canonical_volume_key, map_path_to_snapshot, normalize_clean_path};
use crate::{SnapError, to_wide_null};
use std::fs::File;
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use sysundo_core::protocol::{CHUNK_BYTES, Response};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::{SnapshotRef, denylist};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, GetFinalPathNameByHandleW, OPEN_EXISTING,
    VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows::core::PCWSTR;

/// File metadata matching `sysundo_core::protocol::Response::FileMeta`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotFileMeta {
    pub size: u64,
    pub attributes: u32,
    /// Creation time as Windows FILETIME (100-ns ticks since 1601-01-01).
    pub created: i64,
    /// Last-write time as Windows FILETIME (100-ns ticks since 1601-01-01).
    pub modified: i64,
}

impl SnapshotFileMeta {
    pub fn into_response(self) -> Response {
        Response::FileMeta {
            size: self.size,
            attributes: self.attributes,
            created: self.created,
            modified: self.modified,
        }
    }
}

/// One streamed chunk of snapshot file bytes matching `sysundo_core::protocol::Response::Chunk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotChunk {
    pub bytes: Vec<u8>,
    pub last: bool,
}

impl SnapshotChunk {
    pub fn into_response(self) -> Response {
        Response::Chunk {
            bytes: self.bytes,
            last: self.last,
        }
    }
}

/// Streams a regular file from a VSS snapshot in fixed-size chunks (`CHUNK_BYTES` by default).
pub struct SnapshotFileReader {
    file: File,
    meta: SnapshotFileMeta,
    remaining: u64,
    chunk_size: usize,
    done: bool,
}

impl SnapshotFileReader {
    /// Open a user file inside `snapshot`, enforcing:
    /// 1. Built-in `sysundo_core::denylist::path_denied` (ADR-006 / OS safety) on the normalized path.
    /// 2. Path traversal / ADS / wrong-volume rejection via `map_path_to_snapshot`.
    /// 3. Non-reparse opening (`FILE_FLAG_OPEN_REPARSE_POINT`), rejecting reparse points and
    ///    directories.
    /// 4. Post-open final-path containment inside `snapshot.device` (`VOLUME_NAME_NT`) and a
    ///    second `denylist::path_denied` check on the resolved volume path (blocking ancestor
    ///    junctions and 8.3 short names).
    /// 5. Optional maximum file size (`Some(MAX_PRE_IMAGE_BYTES)` by default).
    ///
    /// Pass `backup_semantics = true` only when the broker has already verified the caller's read
    /// permission via `AccessCheck` and the shadow device requires backup semantics.
    pub fn open_user_file(
        snapshot: &SnapshotRef,
        original_path: &Path,
        volumes: &[VolumeInfo],
        max_bytes: Option<u64>,
        backup_semantics: bool,
    ) -> Result<Self, SnapError> {
        let clean = normalize_clean_path(original_path)?;
        if let Some(reason) = denylist::path_denied(&clean) {
            return Err(SnapError::Denied {
                path: clean,
                reason,
            });
        }
        let snap_path = map_path_to_snapshot(&clean, snapshot, volumes)?;

        let snap_vol_key = canonical_volume_key(&snapshot.volume);
        let volume_root = volumes
            .iter()
            .find(|v| canonical_volume_key(&v.volume_guid) == snap_vol_key)
            .map(VolumeInfo::preferred_root)
            .ok_or_else(|| {
                SnapError::InvalidPath(format!(
                    "snapshot volume {} not found among known volumes",
                    snapshot.volume
                ))
            })?;

        Self::open_internal(
            &snap_path,
            max_bytes,
            backup_semantics,
            Some((&snapshot.device, &volume_root)),
        )
    }

    /// Open a user file inside `snapshot` with the default `MAX_PRE_IMAGE_BYTES` (50 MiB) cap.
    pub fn open_user_file_default(
        snapshot: &SnapshotRef,
        original_path: &Path,
        volumes: &[VolumeInfo],
        backup_semantics: bool,
    ) -> Result<Self, SnapError> {
        Self::open_user_file(
            snapshot,
            original_path,
            volumes,
            Some(MAX_PRE_IMAGE_BYTES),
            backup_semantics,
        )
    }

    /// Open an already-resolved path (e.g. a snapshot hive path after broker policy/AccessCheck,
    /// or a local file in tests) for metadata + chunked streaming. Always opens with
    /// `FILE_FLAG_OPEN_REPARSE_POINT` and rejects reparse points and directories.
    pub fn open_path_unchecked(
        path: &Path,
        max_bytes: Option<u64>,
        backup_semantics: bool,
    ) -> Result<Self, SnapError> {
        Self::open_internal(path, max_bytes, backup_semantics, None)
    }

    /// Open a path with `FILE_FLAG_OPEN_REPARSE_POINT`, rejecting reparse points and directories,
    /// and verify that the opened handle's final path stays strictly contained inside
    /// `expected_root` (supporting both VSS shadow-copy device prefixes and regular directory roots).
    pub fn open_contained_path(
        path: &Path,
        expected_root: &str,
        volume_root_for_denylist: Option<&Path>,
        max_bytes: Option<u64>,
        backup_semantics: bool,
    ) -> Result<Self, SnapError> {
        let reader = Self::open_internal(path, max_bytes, backup_semantics, None)?;
        let handle = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&reader.file));
        let final_path = query_final_path_for_containment(handle, expected_root)?;
        let rel = verify_final_path_contained(&final_path, expected_root)?;
        if let Some(vol_root) = volume_root_for_denylist {
            let reconstructed = vol_root.join(&rel);
            if let Some(reason) = denylist::path_denied(&reconstructed) {
                return Err(SnapError::Denied {
                    path: reconstructed,
                    reason,
                });
            }
        }
        Ok(reader)
    }

    fn open_internal(
        path: &Path,
        max_bytes: Option<u64>,
        backup_semantics: bool,
        shadow_containment: Option<(&str, &Path)>,
    ) -> Result<Self, SnapError> {
        let wide = to_wide_null(&path.to_string_lossy());
        let mut flags = FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT;
        if backup_semantics {
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        }
        // SAFETY: `wide` is null-terminated; opening a read-only handle without following reparse points.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|e| SnapError::Win32 {
            op: "CreateFileW(snapshot_file)",
            code: e.code().0 as u32,
            message: format!("{}: {}", path.display(), e.message()),
        })?;

        // SAFETY: `handle` is an owned, valid Win32 file handle from `CreateFileW`.
        let file = unsafe { File::from_raw_handle(handle.0) };

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is still alive inside `file` and `info` is valid output memory.
        unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(|e| SnapError::Win32 {
            op: "GetFileInformationByHandle",
            code: e.code().0 as u32,
            message: format!("{}: {}", path.display(), e.message()),
        })?;

        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(SnapError::InvalidPath(format!(
                "refusing reparse point / symlink: {}",
                path.display()
            )));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(SnapError::InvalidPath(format!(
                "cannot stream directory as file: {}",
                path.display()
            )));
        }

        if let Some((snapshot_device, volume_root)) = shadow_containment {
            let final_path = query_final_path_for_containment(handle, snapshot_device)?;
            let rel = verify_final_path_contained(&final_path, snapshot_device)?;
            let reconstructed = volume_root.join(&rel);
            if let Some(reason) = denylist::path_denied(&reconstructed) {
                return Err(SnapError::Denied {
                    path: reconstructed,
                    reason,
                });
            }
        }

        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if let Some(limit) = max_bytes
            && size > limit
        {
            return Err(SnapError::TooLarge {
                path: path.to_path_buf(),
                size,
                limit,
            });
        }

        let created = ((u64::from(info.ftCreationTime.dwHighDateTime) << 32)
            | u64::from(info.ftCreationTime.dwLowDateTime)) as i64;
        let modified = ((u64::from(info.ftLastWriteTime.dwHighDateTime) << 32)
            | u64::from(info.ftLastWriteTime.dwLowDateTime)) as i64;

        let meta = SnapshotFileMeta {
            size,
            attributes: info.dwFileAttributes,
            created,
            modified,
        };

        Ok(Self {
            file,
            meta,
            remaining: size,
            chunk_size: CHUNK_BYTES,
            done: false,
        })
    }

    /// Override the chunk size (clamped to `1..=CHUNK_BYTES`). Primarily useful for tests.
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.clamp(1, CHUNK_BYTES);
        self
    }

    pub fn meta(&self) -> SnapshotFileMeta {
        self.meta
    }

    /// Read the next chunk. Emits at least one chunk (with `last: true`) even for 0-byte files,
    /// then returns `Ok(None)`.
    pub fn next_chunk(&mut self) -> Result<Option<SnapshotChunk>, SnapError> {
        if self.done {
            return Ok(None);
        }
        if self.meta.size == 0 {
            self.done = true;
            return Ok(Some(SnapshotChunk {
                bytes: Vec::new(),
                last: true,
            }));
        }

        let want = (self.remaining.min(self.chunk_size as u64)) as usize;
        let mut buf = vec![0u8; want];
        let mut filled = 0usize;
        while filled < want {
            match self.file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(SnapError::Io(e)),
            }
        }
        buf.truncate(filled);
        self.remaining = self.remaining.saturating_sub(filled as u64);

        let is_last = self.remaining == 0 || filled == 0;
        if is_last {
            self.done = true;
        }
        Ok(Some(SnapshotChunk {
            bytes: buf,
            last: is_last,
        }))
    }
}

impl Iterator for SnapshotFileReader {
    type Item = Result<SnapshotChunk, SnapError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_chunk() {
            Ok(Some(chunk)) => Some(Ok(chunk)),
            Ok(None) => None,
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

fn is_nt_or_shadow_prefix(root: &str) -> bool {
    let lower = root.replace('/', "\\").to_ascii_lowercase();
    lower.starts_with(r"\\?\globalroot\") || lower.starts_with(r"\device\")
}

fn query_final_path_for_containment(handle: HANDLE, expected_root: &str) -> Result<String, SnapError> {
    let flags = if is_nt_or_shadow_prefix(expected_root) {
        VOLUME_NAME_NT
    } else {
        VOLUME_NAME_DOS
    };
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is an open file handle and `buf` is writable.
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
        if len == 0 {
            let err = std::io::Error::last_os_error();
            return Err(SnapError::Win32 {
                op: "GetFinalPathNameByHandleW",
                code: err.raw_os_error().unwrap_or(0) as u32,
                message: err.to_string(),
            });
        }
        if (len as usize) < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..len as usize]));
        }
        buf.resize(len as usize + 1, 0);
    }
}

/// Normalize a Win32/NT path prefix for containment comparisons: strips `\\?\`, `GLOBALROOT`, and
/// leading/trailing backslashes while converting `/` to `\`.
fn canonical_containment_path(s: &str) -> String {
    let replaced = s.replace('/', "\\");
    let rest = replaced.strip_prefix(r"\\?\").unwrap_or(&replaced);
    let rest = if rest.len() >= 10 && rest[..10].eq_ignore_ascii_case("GLOBALROOT") {
        &rest[10..]
    } else {
        rest
    };
    rest.trim_matches('\\').to_string()
}

/// Verify that `final_path` (from `GetFinalPathNameByHandleW`) lies strictly inside
/// `expected_root` (enforcing a `\` component boundary) and return the relative path within
/// `expected_root`.
pub(crate) fn verify_final_path_contained(
    final_path: &str,
    expected_root: &str,
) -> Result<PathBuf, SnapError> {
    let final_norm = canonical_containment_path(final_path);
    let root_norm = canonical_containment_path(expected_root);
    if root_norm.is_empty() {
        return Err(SnapError::InvalidPath("empty containment root".into()));
    }
    let final_lower = final_norm.to_ascii_lowercase();
    let root_lower = root_norm.to_ascii_lowercase();

    if final_lower.starts_with(&root_lower)
        && final_norm.as_bytes().get(root_norm.len()) == Some(&b'\\')
    {
        let rel = final_norm[root_norm.len() + 1..].trim_start_matches('\\');
        if rel.is_empty() {
            return Err(SnapError::InvalidPath(format!(
                "resolved path {final_path} points to root itself"
            )));
        }
        return Ok(PathBuf::from(rel));
    }
    Err(SnapError::InvalidPath(format!(
        "resolved path {final_path} escapes containment root {expected_root}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    fn temp_file(tag: &str, data: &[u8]) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sysundo-snap-io-{}-{}-{}.bin",
            tag,
            std::process::id(),
            crate::now_unix_ms()
        ));
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn streams_empty_and_multi_chunk_files_with_exact_metadata() {
        // 0-byte file -> exactly one empty chunk with last = true
        let empty_path = temp_file("empty", &[]);
        let reader = SnapshotFileReader::open_path_unchecked(&empty_path, Some(1024), false)
            .unwrap()
            .with_chunk_size(4);
        assert_eq!(reader.meta().size, 0);
        let chunks: Vec<SnapshotChunk> = reader.collect::<Result<_, _>>().unwrap();
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].bytes.is_empty());
        assert!(chunks[0].last);
        let _ = std::fs::remove_file(&empty_path);

        // Exact multiple of chunk_size (8 bytes, chunk 4 -> 2 chunks, second has last = true)
        let exact_path = temp_file("exact", b"abcdefgh");
        let reader = SnapshotFileReader::open_path_unchecked(&exact_path, Some(1024), false)
            .unwrap()
            .with_chunk_size(4);
        assert_eq!(reader.meta().size, 8);
        assert!(reader.meta().created > 0);
        assert!(reader.meta().modified > 0);
        let chunks: Vec<SnapshotChunk> = reader.collect::<Result<_, _>>().unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].bytes, b"abcd");
        assert!(!chunks[0].last);
        assert_eq!(chunks[1].bytes, b"efgh");
        assert!(chunks[1].last);
        let _ = std::fs::remove_file(&exact_path);

        // Non-multiple (10 bytes, chunk 4 -> 3 chunks)
        let odd_path = temp_file("odd", b"0123456789");
        let reader = SnapshotFileReader::open_path_unchecked(&odd_path, Some(1024), false)
            .unwrap()
            .with_chunk_size(4);
        let chunks: Vec<SnapshotChunk> = reader.collect::<Result<_, _>>().unwrap();
        assert_eq!(chunks.len(), 3);
        let reassembled: Vec<u8> = chunks.iter().flat_map(|c| c.bytes.clone()).collect();
        assert_eq!(reassembled, b"0123456789");
        assert!(!chunks[0].last);
        assert!(!chunks[1].last);
        assert!(chunks[2].last);
        let _ = std::fs::remove_file(&odd_path);
    }

    #[test]
    fn enforces_max_bytes_and_denylist_guard() {
        let big_path = temp_file("big", &[42u8; 32]);
        let err = SnapshotFileReader::open_path_unchecked(&big_path, Some(16), false)
            .err()
            .unwrap();
        assert!(matches!(err, SnapError::TooLarge { size: 32, limit: 16, .. }));
        let _ = std::fs::remove_file(&big_path);

        let vols = vec![VolumeInfo {
            volume_guid: r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".into(),
            mount_points: vec![PathBuf::from(r"C:\")],
            filesystem: "NTFS".into(),
            is_fixed: true,
        }];
        let snap = SnapshotRef {
            id: "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}".into(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1".into(),
            volume: vols[0].volume_guid.clone(),
            created_ms: 1,
        };

        // ADR-006 sing-box file must be refused before any filesystem access.
        let denied = SnapshotFileReader::open_user_file_default(
            &snap,
            Path::new(r"C:\Users\User\Tools\sing-box\config.json"),
            &vols,
            false,
        )
        .err()
        .unwrap();
        assert!(matches!(denied, SnapError::Denied { reason, .. } if reason.starts_with("ADR-006")));

        // SAM hive must also be refused via user file reader.
        let sam = SnapshotFileReader::open_user_file_default(
            &snap,
            Path::new(r"C:\Windows\System32\config\SAM"),
            &vols,
            false,
        )
        .err()
        .unwrap();
        assert!(matches!(sam, SnapError::Denied { .. }));

        // Path normalization bypass attempts against ADR-006 must be rejected!
        for bypass in [
            r"C:\Users\User\Tools\.\sing-box\config.json",
            r"C:\Users\User\Tools\\sing-box\config.json",
            r"C:\Users\User\Tools\other\..\sing-box\config.json",
        ] {
            assert!(
                SnapshotFileReader::open_user_file_default(&snap, Path::new(bypass), &vols, false)
                    .is_err(),
                "expected refusal for {bypass}"
            );
        }
    }

    #[test]
    fn verifies_shadow_copy_nt_containment_and_prefix_boundaries() {
        let shadow = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7";
        let rel = verify_final_path_contained(
            r"\Device\HarddiskVolumeShadowCopy7\Users\User\notes.md",
            shadow,
        )
        .unwrap();
        assert_eq!(rel, PathBuf::from(r"Users\User\notes.md"));

        // Different shadow copy sharing numeric prefix (7 vs 70) must be rejected.
        assert!(
            verify_final_path_contained(
                r"\Device\HarddiskVolumeShadowCopy70\Users\User\notes.md",
                shadow,
            )
            .is_err()
        );

        // Escape to live volume (e.g. via directory junction inside snapshot) must be rejected.
        assert!(
            verify_final_path_contained(
                r"\Device\HarddiskVolume3\Windows\System32\config\SAM",
                shadow,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_directories_and_ancestor_junction_escapes() {
        let base = std::env::temp_dir().join(format!(
            "sysundo-snap-contain-{}-{}",
            std::process::id(),
            crate::now_unix_ms()
        ));
        let inside = base.join("inside");
        let outside = base.join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let ok_file = inside.join("ok.txt");
        std::fs::write(&ok_file, b"ok").unwrap();
        let outside_file = outside.join("secret.txt");
        std::fs::write(&outside_file, b"secret").unwrap();

        // Opening a directory must fail even with backup_semantics = true.
        assert!(SnapshotFileReader::open_path_unchecked(&inside, Some(1024), true).is_err());

        // Real file inside root succeeds with containment check.
        let inside_str = inside.to_string_lossy().to_string();
        let reader = SnapshotFileReader::open_contained_path(
            &ok_file,
            &inside_str,
            None,
            Some(1024),
            false,
        )
        .unwrap();
        assert_eq!(reader.meta().size, 2);
        drop(reader);

        // Create a real NTFS directory junction `inside\escape -> outside` (works unelevated).
        let junction = inside.join("escape");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        // Opening the junction itself must be rejected as a reparse point.
        assert!(SnapshotFileReader::open_path_unchecked(&junction, Some(1024), true).is_err());

        // Opening a file THROUGH the junction escapes `inside` and must be rejected!
        let escaped_file = junction.join("secret.txt");
        let err = SnapshotFileReader::open_contained_path(
            &escaped_file,
            &inside_str,
            None,
            Some(1024),
            false,
        )
        .err()
        .unwrap();
        assert!(matches!(err, SnapError::InvalidPath(_)));

        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&base);
    }
}
