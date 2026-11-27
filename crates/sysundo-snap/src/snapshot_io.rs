//! Streaming reader for files inside VSS snapshots, returning metadata and `CHUNK_BYTES`-sized
//! chunks ready for the broker named-pipe protocol (`Response::FileMeta` + `Response::Chunk`).
use crate::volumes::{VolumeInfo, map_path_to_snapshot, normalize_clean_path};
use crate::{SnapError, to_wide_null};
use std::fs::File;
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use sysundo_core::protocol::{CHUNK_BYTES, Response};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::{SnapshotRef, denylist};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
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
    /// 1. Built-in `sysundo_core::denylist::path_denied` (ADR-006 / OS safety).
    /// 2. Path traversal / ADS / wrong-volume rejection via `map_path_to_snapshot`.
    /// 3. Optional maximum file size (`Some(MAX_PRE_IMAGE_BYTES)` by default).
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
        Self::open_path_unchecked(&snap_path, max_bytes, backup_semantics)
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
    /// or a local file in tests) for metadata + chunked streaming.
    pub fn open_path_unchecked(
        path: &Path,
        max_bytes: Option<u64>,
        backup_semantics: bool,
    ) -> Result<Self, SnapError> {
        let wide = to_wide_null(&path.to_string_lossy());
        let mut flags = FILE_FLAG_SEQUENTIAL_SCAN;
        if backup_semantics {
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        }
        // SAFETY: `wide` is null-terminated; opening a read-only file handle.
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

        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(SnapError::InvalidPath(format!(
                "cannot stream directory as file: {}",
                path.display()
            )));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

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
}
