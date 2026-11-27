//! Fixed NTFS volume discovery and path mapping between live volumes and VSS shadow copies.
use crate::{SnapError, to_wide_null};
use std::path::{Component, Path, PathBuf};
use sysundo_core::SnapshotRef;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW, GetVolumeInformationW,
    GetVolumePathNamesForVolumeNameW,
};
use windows::core::PCWSTR;

/// Win32 `DRIVE_FIXED` constant (3).
const DRIVE_FIXED: u32 = 3;

/// Metadata for a mounted Windows volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Canonical volume GUID path with trailing backslash: `\\?\Volume{GUID}\`.
    pub volume_guid: String,
    /// Mount points for this volume (e.g. `C:\`, `D:\`, or mounted directory paths).
    pub mount_points: Vec<PathBuf>,
    /// Filesystem name (e.g. `"NTFS"`).
    pub filesystem: String,
    /// Whether `GetDriveTypeW` reports `DRIVE_FIXED`.
    pub is_fixed: bool,
}

impl VolumeInfo {
    /// Preferred root path for displaying/resolving paths on this volume (first drive mount point,
    /// falling back to the volume GUID path).
    pub fn preferred_root(&self) -> PathBuf {
        self.mount_points
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from(&self.volume_guid))
    }
}

struct FindVolumeGuard(HANDLE);

impl Drop for FindVolumeGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle came from FindFirstVolumeW and is owned exclusively by this guard.
            let _ = unsafe { FindVolumeClose(self.0) };
        }
    }
}

/// Strip the trailing backslash from `\\?\Volume{GUID}\` to form the device path passed to
/// `CreateFileW` when opening a volume handle.
pub fn volume_device_path(volume_guid: &str) -> String {
    volume_guid.trim_end_matches('\\').to_string()
}

/// Normalize a volume GUID string to canonical `\\?\Volume{...}\` lowercase form for comparisons.
pub(crate) fn canonical_volume_key(volume: &str) -> String {
    let trimmed = volume.replace('/', "\\");
    let trimmed = trimmed.trim_end_matches('\\');
    format!("{}\\", trimmed.to_ascii_lowercase())
}

/// Enumerate all mounted fixed NTFS volumes on this machine.
pub fn enumerate_fixed_ntfs_volumes() -> Result<Vec<VolumeInfo>, SnapError> {
    enumerate_all_fixed_ntfs_volumes(false)
}

/// Enumerate fixed NTFS volumes; when `include_unmounted` is `false`, hidden partitions without
/// mount points (such as WinRE recovery partitions) are skipped.
pub fn enumerate_all_fixed_ntfs_volumes(include_unmounted: bool) -> Result<Vec<VolumeInfo>, SnapError> {
    let mut buf = vec![0u16; 512];
    // SAFETY: FindFirstVolumeW writes a null-terminated wide string into `buf`.
    let handle = unsafe { FindFirstVolumeW(&mut buf) }.map_err(|e| SnapError::Win32 {
        op: "FindFirstVolumeW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    let _guard = FindVolumeGuard(handle);

    let mut volumes = Vec::new();
    loop {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let volume_guid = String::from_utf16_lossy(&buf[..len]);

        if let Some(info) = inspect_volume(&volume_guid)
            && info.is_fixed
            && info.filesystem.eq_ignore_ascii_case("NTFS")
            && (include_unmounted || !info.mount_points.is_empty())
        {
            volumes.push(info);
        }

        buf.fill(0);
        // SAFETY: `handle` is valid and `buf` is writable.
        match unsafe { FindNextVolumeW(handle, &mut buf) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
            Err(e) => {
                return Err(SnapError::Win32 {
                    op: "FindNextVolumeW",
                    code: e.code().0 as u32,
                    message: e.message(),
                });
            }
        }
    }

    volumes.sort_by_key(|a| a.preferred_root());
    Ok(volumes)
}

fn inspect_volume(volume_guid: &str) -> Option<VolumeInfo> {
    let wide = to_wide_null(volume_guid);
    // SAFETY: `wide` is null-terminated UTF-16.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
    let is_fixed = drive_type == DRIVE_FIXED;

    let mut fs_buf = vec![0u16; 64];
    // SAFETY: `wide` is null-terminated; `fs_buf` is a writable output buffer.
    let fs_ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_buf),
        )
    }
    .is_ok();
    if !fs_ok {
        return None;
    }
    let fs_len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let filesystem = String::from_utf16_lossy(&fs_buf[..fs_len]);

    let mount_points = query_mount_points(&wide);
    Some(VolumeInfo {
        volume_guid: volume_guid.to_string(),
        mount_points,
        filesystem,
        is_fixed,
    })
}

fn query_mount_points(wide_vol: &[u16]) -> Vec<PathBuf> {
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        let mut returned = 0u32;
        // SAFETY: `wide_vol` is null-terminated; `buf` and `returned` are valid outputs.
        match unsafe {
            GetVolumePathNamesForVolumeNameW(
                PCWSTR(wide_vol.as_ptr()),
                Some(&mut buf),
                &mut returned,
            )
        } {
            Ok(()) => {
                let mut mounts = Vec::new();
                let mut start = 0usize;
                while start < buf.len() && buf[start] != 0 {
                    let end = buf[start..]
                        .iter()
                        .position(|&c| c == 0)
                        .map(|i| start + i)
                        .unwrap_or(buf.len());
                    mounts.push(PathBuf::from(String::from_utf16_lossy(&buf[start..end])));
                    start = end + 1;
                }
                return mounts;
            }
            Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() && (returned as usize) > cap => {
                cap = returned as usize;
            }
            Err(_) => return Vec::new(),
        }
    }
}

/// Validate and normalize a local Windows path into canonical `X:\a\b\c` form.
///
/// Rejects empty paths, relative paths, UNC/device paths, `.` and `..` segments, empty segments
/// (double backslashes), and alternate data streams (`:` outside the `X:` drive prefix).
/// Calling this before `denylist::path_denied` prevents `.` or `\\` normalization bypasses.
pub fn normalize_clean_path(original: &Path) -> Result<PathBuf, SnapError> {
    let raw = original.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);

    if stripped.is_empty() {
        return Err(SnapError::InvalidPath("empty path".into()));
    }
    if stripped.starts_with(r"\\") {
        return Err(SnapError::InvalidPath(format!(
            "UNC or device path not supported: {raw}"
        )));
    }

    let bytes = stripped.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(SnapError::InvalidPath(format!(
            "path must start with a drive letter: {raw}"
        )));
    }
    if bytes.len() > 2 && bytes[2] != b'\\' {
        return Err(SnapError::InvalidPath(format!(
            "drive-relative paths are not supported: {raw}"
        )));
    }

    let after_drive = &stripped[2..];
    if after_drive.contains(':') {
        return Err(SnapError::InvalidPath(format!(
            "alternate data streams are not supported in v0.1: {raw}"
        )));
    }

    let parsed = Path::new(stripped);
    for comp in parsed.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(SnapError::InvalidPath(format!(
                "unnormalized path component ('.' or '..') is forbidden: {raw}"
            )));
        }
    }

    let rest = after_drive.strip_prefix('\\').unwrap_or("");
    if rest.contains(r"\\") {
        return Err(SnapError::InvalidPath(format!(
            "empty path segment ('\\\\') is forbidden: {raw}"
        )));
    }
    let rest_trimmed = rest.trim_end_matches('\\');
    for seg in rest_trimmed.split('\\') {
        if seg == "." || seg == ".." {
            return Err(SnapError::InvalidPath(format!(
                "unnormalized path component ('.' or '..') is forbidden: {raw}"
            )));
        }
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    if rest_trimmed.is_empty() {
        Ok(PathBuf::from(format!(r"{drive}:\")))
    } else {
        Ok(PathBuf::from(format!(r"{drive}:\{rest_trimmed}")))
    }
}

/// Map a live filesystem path (e.g. `C:\Users\User\notes.md`) to the corresponding path inside a
/// VSS snapshot device (e.g. `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Users\User\notes.md`).
///
/// Rejects relative paths, UNC paths, `.`/`..` components, empty segments, alternate data streams
/// (`:` outside the drive prefix), and paths belonging to a different volume than `snapshot.volume`.
pub fn map_path_to_snapshot(
    original: &Path,
    snapshot: &SnapshotRef,
    volumes: &[VolumeInfo],
) -> Result<PathBuf, SnapError> {
    let clean = normalize_clean_path(original)?;
    let stripped = clean.to_string_lossy();

    let snap_vol_key = canonical_volume_key(&snapshot.volume);
    let vol = volumes
        .iter()
        .find(|v| canonical_volume_key(&v.volume_guid) == snap_vol_key)
        .ok_or_else(|| {
            SnapError::InvalidPath(format!(
                "snapshot volume {} not found among known volumes",
                snapshot.volume
            ))
        })?;

    let stripped_lower = stripped.to_ascii_lowercase();

    // Find the longest matching mount point for this volume (respecting path boundaries).
    let mut best_rel: Option<&str> = None;
    let mut best_mount_len = 0usize;
    for mp in &vol.mount_points {
        let mp_str = mp.to_string_lossy().replace('/', "\\");
        let mp_no_slash = mp_str.trim_end_matches('\\');
        let mp_lower = mp_no_slash.to_ascii_lowercase();
        if mp_lower.is_empty() {
            continue;
        }
        if stripped_lower == mp_lower || stripped_lower == format!(r"{mp_lower}\") {
            if mp_lower.len() > best_mount_len {
                best_mount_len = mp_lower.len();
                best_rel = Some("");
            }
        } else if stripped_lower.starts_with(&mp_lower)
            && stripped.as_bytes().get(mp_no_slash.len()) == Some(&b'\\')
            && mp_lower.len() > best_mount_len
        {
            best_mount_len = mp_lower.len();
            best_rel = Some(stripped[mp_no_slash.len()..].trim_start_matches('\\'));
        }
    }

    let rel = best_rel.ok_or_else(|| {
        SnapError::InvalidPath(format!(
            "path {} does not reside on snapshot volume {}",
            original.display(),
            snapshot.volume
        ))
    })?;

    let device = snapshot.device.trim_end_matches('\\');
    if device.is_empty() {
        return Err(SnapError::InvalidPath("empty snapshot device path".into()));
    }
    if rel.is_empty() {
        Ok(PathBuf::from(format!(r"{device}\")))
    } else {
        Ok(PathBuf::from(format!(r"{device}\{rel}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_volumes() -> Vec<VolumeInfo> {
        vec![
            VolumeInfo {
                volume_guid: r"\\?\Volume{11111111-1111-1111-1111-111111111111}\".into(),
                mount_points: vec![PathBuf::from(r"C:\")],
                filesystem: "NTFS".into(),
                is_fixed: true,
            },
            VolumeInfo {
                volume_guid: r"\\?\Volume{22222222-2222-2222-2222-222222222222}\".into(),
                mount_points: vec![PathBuf::from(r"D:\"), PathBuf::from(r"C:\mnt\data\")],
                filesystem: "NTFS".into(),
                is_fixed: true,
            },
        ]
    }

    fn sample_snapshot(vol: &str) -> SnapshotRef {
        SnapshotRef {
            id: "{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}".into(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7".into(),
            volume: vol.into(),
            created_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn maps_normal_and_extended_drive_paths() {
        let vols = sample_volumes();
        let snap = sample_snapshot(r"\\?\Volume{11111111-1111-1111-1111-111111111111}\");

        let mapped =
            map_path_to_snapshot(Path::new(r"C:\Users\User\notes.md"), &snap, &vols).unwrap();
        assert_eq!(
            mapped,
            PathBuf::from(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Users\User\notes.md"
            )
        );

        let mapped_ext = map_path_to_snapshot(
            Path::new(r"\\?\c:/Users/User/notes.md"),
            &snap,
            &vols,
        )
        .unwrap();
        assert_eq!(mapped_ext, mapped);
    }

    #[test]
    fn maps_directory_mount_point_and_rejects_wrong_volume() {
        let vols = sample_volumes();
        let snap_d = sample_snapshot(r"\\?\Volume{22222222-2222-2222-2222-222222222222}\");

        let mapped =
            map_path_to_snapshot(Path::new(r"C:\mnt\data\sub\file.bin"), &snap_d, &vols).unwrap();
        assert_eq!(
            mapped,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\sub\file.bin")
        );

        // C:\mnt\data2 is NOT under C:\mnt\data
        assert!(
            map_path_to_snapshot(Path::new(r"C:\mnt\data2\file.bin"), &snap_d, &vols).is_err()
        );
    }

    #[test]
    fn rejects_traversal_curdir_empty_segments_unc_and_ads_paths() {
        let vols = sample_volumes();
        let snap = sample_snapshot(r"\\?\Volume{11111111-1111-1111-1111-111111111111}\");

        assert!(map_path_to_snapshot(Path::new(r"C:\Users\..\Windows\win.ini"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"C:\Users\.\a.txt"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"C:\Users\\a.txt"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"C:relative.txt"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"\\server\share\a.txt"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"C:\Users\a.txt:stream"), &snap, &vols).is_err());
        assert!(map_path_to_snapshot(Path::new(r"relative\a.txt"), &snap, &vols).is_err());
    }

    #[test]
    fn enumerates_local_fixed_ntfs_volumes_read_only() {
        let vols = enumerate_fixed_ntfs_volumes().unwrap();
        assert!(!vols.is_empty(), "expected at least one fixed NTFS volume on Windows");
        assert!(vols.iter().all(|v| v.is_fixed && v.filesystem.eq_ignore_ascii_case("NTFS")));
        assert!(vols.iter().all(|v| v.volume_guid.starts_with(r"\\?\Volume{")));
    }

    #[test]
    fn volume_device_path_strips_trailing_backslash() {
        assert_eq!(
            volume_device_path(r"\\?\Volume{11111111-1111-1111-1111-111111111111}\"),
            r"\\?\Volume{11111111-1111-1111-1111-111111111111}"
        );
    }
}
