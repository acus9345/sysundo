//! Win32 filesystem primitives: file metadata/IDs, atomic temp+replace, attributes & timestamps,
//! Restart Manager open-file detection, and Recycle Bin deletion via `IFileOperation`.

use std::ffi::{OsStr, c_void};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use sysundo_core::traits::Result;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, FILETIME, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FileIdInfo,
    GetFileAttributesW, GetFileInformationByHandle, GetFileInformationByHandleEx,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    OPEN_EXISTING, REPLACEFILE_IGNORE_ACL_ERRORS, REPLACEFILE_IGNORE_MERGE_ERRORS, ReplaceFileW,
    SetFileAttributesW, SetFileTime,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::Win32::UI::Shell::{
    FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FOFX_RECYCLEONDELETE,
    FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
};
use windows::core::{PCWSTR, PWSTR};

/// User-restorable file attributes bitmask. System-managed attributes (directory, compressed,
/// encrypted, reparse point, sparse) are excluded when restoring attributes.
const RESTORABLE_ATTR_MASK: u32 = FILE_ATTRIBUTE_READONLY.0
    | FILE_ATTRIBUTE_HIDDEN.0
    | FILE_ATTRIBUTE_SYSTEM.0
    | FILE_ATTRIBUTE_ARCHIVE.0
    | FILE_ATTRIBUTE_TEMPORARY.0
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0
    | FILE_ATTRIBUTE_NORMAL.0;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Metadata read directly from the Windows file handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinFileMeta {
    pub size: u64,
    pub created: i64,
    pub modified: i64,
    pub attributes: u32,
    pub file_id: u128,
    pub is_dir: bool,
    pub is_reparse_point: bool,
}

/// Process holding an open handle to a file, reported by Windows Restart Manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldingProcess {
    pub pid: u32,
    pub app_name: String,
    pub service_short_name: Option<String>,
}

impl HoldingProcess {
    pub fn display(&self) -> String {
        if self.pid == 0 {
            self.app_name.clone()
        } else {
            format!("{} (PID {})", self.app_name, self.pid)
        }
    }
}

/// RAII wrapper for a Win32 `HANDLE`.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Handle was returned by a successful Win32 open call and is uniquely owned.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// RAII wrapper for a Restart Manager session.
struct RmSession(u32);

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: Session handle was created by `RmStartSession`.
        let _ = unsafe { RmEndSession(self.0) };
    }
}

/// RAII guard that removes a staging temp file if replacement fails.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn filetime_to_i64(ft: FILETIME) -> i64 {
    (((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)) as i64
}

pub fn i64_to_filetime(ticks: i64) -> FILETIME {
    let raw = ticks as u64;
    FILETIME {
        dwLowDateTime: raw as u32,
        dwHighDateTime: (raw >> 32) as u32,
    }
}

/// Convert Windows FILETIME (100ns ticks since 1601-01-01) to Unix epoch milliseconds.
pub fn filetime_to_unix_ms(ticks: i64) -> u128 {
    // Seconds between 1601-01-01 and 1970-01-01 = 11_644_473_600.
    const EPOCH_DIFF_100NS: u128 = 116_444_736_000_000_000;
    let t = (ticks as u64) as u128;
    t.saturating_sub(EPOCH_DIFF_100NS) / 10_000
}

pub fn now_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Normalize a Windows path for case-insensitive comparison.
pub fn normalize_path_key(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_lowercase()
}

/// Strip `\\?\` prefix for Win32 Shell APIs (which reject extended-length prefixes on normal paths).
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Make `path` absolute syntactically without resolving symlinks or junctions.
pub fn absolute_no_follow(path: &Path) -> PathBuf {
    std::path::absolute(path)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(path))
}

/// Inspect every existing component along `path` (from drive/UNC root down to `path` itself)
/// using `FILE_FLAG_OPEN_REPARSE_POINT`, returning the first reparse point (symlink/junction)
/// encountered if any. Never follows symlinks.
pub fn has_reparse_point_in_chain(path: &Path) -> Result<Option<PathBuf>> {
    let abs = absolute_no_follow(path);
    let mut cur = PathBuf::new();

    for comp in abs.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match query_file_meta(&cur) {
                    Ok(Some(meta)) if meta.is_reparse_point => return Ok(Some(cur)),
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    Ok(None)
}

/// Query file or directory metadata (size, timestamps, attributes, NTFS file ID) without
/// following symlinks or junctions (`FILE_FLAG_OPEN_REPARSE_POINT`).
/// Returns `Ok(None)` if the path does not exist.
pub fn query_file_meta(path: &Path) -> Result<Option<WinFileMeta>> {
    let wide = to_wide(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated UTF-16. `CreateFileW` with access=0 reads metadata without
    // requiring read/write content permissions, without blocking other openers, and without
    // following symlinks/junctions (`FILE_FLAG_OPEN_REPARSE_POINT`).
    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };

    let handle = match handle_res {
        Ok(h) => OwnedHandle(h),
        Err(e) => {
            let code = (e.code().0 as u32) & 0xFFFF;
            if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
                return Ok(None);
            }
            return Err(format!("open metadata failed for {}: {e}", path.display()));
        }
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle.0` is a valid file/directory handle and `info` is properly aligned/sized.
    unsafe { GetFileInformationByHandle(handle.0, &mut info) }
        .map_err(|e| format!("GetFileInformationByHandle failed for {}: {e}", path.display()))?;

    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    let created = filetime_to_i64(info.ftCreationTime);
    let modified = filetime_to_i64(info.ftLastWriteTime);
    let attributes = info.dwFileAttributes;
    let is_dir = (attributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    let is_reparse_point = (attributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;

    // Prefer 128-bit NTFS FileIdInfo, falling back to 64-bit FileIndex from BY_HANDLE_FILE_INFORMATION.
    let mut id_info = FILE_ID_INFO::default();
    // SAFETY: `handle.0` is valid and `id_info` matches `FileIdInfo`.
    let file_id = if unsafe {
        GetFileInformationByHandleEx(
            handle.0,
            FileIdInfo,
            (&mut id_info as *mut FILE_ID_INFO).cast::<c_void>(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    }
    .is_ok()
    {
        u128::from_le_bytes(id_info.FileId.Identifier)
    } else {
        (((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64)) as u128
    };

    Ok(Some(WinFileMeta {
        size,
        created,
        modified,
        attributes,
        file_id,
        is_dir,
        is_reparse_point,
    }))
}

/// Apply creation/modification timestamps and user-restorable attributes to an existing path.
/// Refuses reparse points and never follows symlinks (`FILE_FLAG_OPEN_REPARSE_POINT`).
pub fn apply_file_times_and_attrs(
    path: &Path,
    created: Option<i64>,
    modified: Option<i64>,
    attributes: Option<u32>,
) -> Result<()> {
    let wide = to_wide(path.as_os_str());

    // SAFETY: `wide` is NUL-terminated UTF-16. `GetFileAttributesW` inspects the reparse point
    // itself without following symlinks.
    let current_attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if current_attrs != INVALID_FILE_ATTRIBUTES
        && (current_attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
    {
        return Err(format!(
            "refusing to modify attributes/times on reparse point {}",
            path.display()
        ));
    }

    // Temporarily clear READONLY so we can set timestamps if needed.
    let was_readonly =
        current_attrs != INVALID_FILE_ATTRIBUTES && (current_attrs & FILE_ATTRIBUTE_READONLY.0) != 0;
    if was_readonly {
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let _ = unsafe {
            SetFileAttributesW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(current_attrs & !FILE_ATTRIBUTE_READONLY.0),
            )
        };
    }

    if created.is_some() || modified.is_some() {
        let time_res: Result<()> = (|| {
            // SAFETY: `wide` is NUL-terminated UTF-16. `FILE_FLAG_OPEN_REPARSE_POINT` prevents
            // following a symlink swapped in after the attribute check.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    FILE_WRITE_ATTRIBUTES.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            }
            .map_err(|e| format!("open for SetFileTime failed for {}: {e}", path.display()))?;
            let owned = OwnedHandle(handle);

            let c_ft = created.map(i64_to_filetime);
            let m_ft = modified.map(i64_to_filetime);
            // SAFETY: `owned.0` is valid and pointers (when Some) point to valid stack FILETIME values.
            unsafe {
                SetFileTime(
                    owned.0,
                    c_ft.as_ref().map(|ft| ft as *const FILETIME),
                    None,
                    m_ft.as_ref().map(|ft| ft as *const FILETIME),
                )
            }
            .map_err(|e| format!("SetFileTime failed for {}: {e}", path.display()))
        })();

        if let Err(err) = time_res {
            if was_readonly {
                // SAFETY: `wide` is NUL-terminated UTF-16; restore READONLY on failure.
                let _ = unsafe {
                    SetFileAttributesW(
                        PCWSTR(wide.as_ptr()),
                        FILE_FLAGS_AND_ATTRIBUTES(current_attrs),
                    )
                };
            }
            return Err(err);
        }
    }

    if let Some(raw_attrs) = attributes {
        let masked = raw_attrs & RESTORABLE_ATTR_MASK;
        let final_attrs = if masked == 0 {
            FILE_ATTRIBUTE_NORMAL.0
        } else {
            masked
        };
        // SAFETY: `wide` is NUL-terminated UTF-16.
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(final_attrs)) }
            .map_err(|e| format!("SetFileAttributesW failed for {}: {e}", path.display()))?;
    } else if was_readonly {
        // Restore previous READONLY bit if caller did not specify replacement attributes.
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let _ = unsafe {
            SetFileAttributesW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(current_attrs),
            )
        };
    }

    Ok(())
}

/// Stage content into a unique temp file in `dest.parent()`, flush, atomically replace/move into
/// `dest`, and apply timestamps & attributes. Preserves existing ACLs when replacing an existing
/// file via `ReplaceFileW`. Refuses reparse points along the path chain and directories at `dest`.
pub fn atomic_write_file<F>(
    dest: &Path,
    write_content: F,
    created: Option<i64>,
    modified: Option<i64>,
    attributes: Option<u32>,
) -> Result<()>
where
    F: FnOnce(&mut File) -> Result<()>,
{
    if let Some(rp) = has_reparse_point_in_chain(dest)? {
        return Err(format!(
            "refusing to follow reparse point / symlink at {}",
            rp.display()
        ));
    }

    let dest_wide = to_wide(dest.as_os_str());
    // SAFETY: `dest_wide` is NUL-terminated UTF-16.
    let pre_attrs = unsafe { GetFileAttributesW(PCWSTR(dest_wide.as_ptr())) };
    if pre_attrs != INVALID_FILE_ATTRIBUTES {
        if (pre_attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(format!(
                "refusing to overwrite reparse point / symlink {}",
                dest.display()
            ));
        }
        if (pre_attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(format!(
                "refusing to overwrite directory {} with file",
                dest.display()
            ));
        }
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("create parent dir {} failed: {e}", parent.display()))?;

    // Re-check ancestor chain after `create_dir_all` in case a race introduced a junction.
    if let Some(rp) = has_reparse_point_in_chain(dest)? {
        return Err(format!(
            "refusing to follow reparse point / symlink at {}",
            rp.display()
        ));
    }

    // Create a unique temporary file in the same directory so ReplaceFileW / MoveFileExW stays on
    // the same volume and is atomic.
    let (mut tmp_file, tmp_path) = create_unique_temp_file(parent)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    write_content(&mut tmp_file)?;
    tmp_file
        .flush()
        .map_err(|e| format!("flush temp file failed: {e}"))?;
    tmp_file
        .sync_all()
        .map_err(|e| format!("sync temp file failed: {e}"))?;
    drop(tmp_file);

    // Re-inspect destination immediately before replacement.
    let tmp_wide = to_wide(tmp_path.as_os_str());
    // SAFETY: `dest_wide` is NUL-terminated UTF-16.
    let dest_attrs = unsafe { GetFileAttributesW(PCWSTR(dest_wide.as_ptr())) };
    let dest_exists = dest_attrs != INVALID_FILE_ATTRIBUTES;
    if dest_exists {
        if (dest_attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(format!(
                "refusing to overwrite reparse point / symlink {}",
                dest.display()
            ));
        }
        if (dest_attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(format!(
                "refusing to overwrite directory {} with file",
                dest.display()
            ));
        }
    }

    let cleared_readonly = dest_exists && (dest_attrs & FILE_ATTRIBUTE_READONLY.0) != 0;
    if cleared_readonly {
        // SAFETY: `dest_wide` is NUL-terminated UTF-16.
        let _ = unsafe {
            SetFileAttributesW(
                PCWSTR(dest_wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(dest_attrs & !FILE_ATTRIBUTE_READONLY.0),
            )
        };
    }

    let replace_res: Result<()> = if dest_exists {
        // SAFETY: Both wide strings are NUL-terminated UTF-16.
        let res = unsafe {
            ReplaceFileW(
                PCWSTR(dest_wide.as_ptr()),
                PCWSTR(tmp_wide.as_ptr()),
                None,
                REPLACEFILE_IGNORE_MERGE_ERRORS | REPLACEFILE_IGNORE_ACL_ERRORS,
                None,
                None,
            )
        };
        if res.is_ok() {
            Ok(())
        } else {
            // Fallback to MoveFileExW when ReplaceFileW cannot handle the target (e.g. certain FS quirks).
            // SAFETY: Both wide strings are NUL-terminated UTF-16.
            unsafe {
                MoveFileExW(
                    PCWSTR(tmp_wide.as_ptr()),
                    PCWSTR(dest_wide.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            }
            .map_err(|e| format!("replace/move into {} failed: {e}", dest.display()))
        }
    } else {
        // SAFETY: Both wide strings are NUL-terminated UTF-16.
        unsafe {
            MoveFileExW(
                PCWSTR(tmp_wide.as_ptr()),
                PCWSTR(dest_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|e| format!("move into {} failed: {e}", dest.display()))
    };

    if let Err(err) = replace_res {
        if cleared_readonly {
            // Restore original READONLY attribute if replacement failed.
            // SAFETY: `dest_wide` is NUL-terminated UTF-16.
            let _ = unsafe {
                SetFileAttributesW(
                    PCWSTR(dest_wide.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(dest_attrs),
                )
            };
        }
        return Err(err);
    }

    guard.disarm();

    // Never leak the staging temp file's `FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY`
    // when restoring without explicit attributes (e.g. deleted files, redo blobs, or fallback move).
    let effective_attrs = match attributes {
        Some(a) => Some(a),
        None if dest_exists => {
            let prev = (dest_attrs & RESTORABLE_ATTR_MASK) & !FILE_ATTRIBUTE_TEMPORARY.0;
            Some(if prev == 0 {
                FILE_ATTRIBUTE_NORMAL.0
            } else {
                prev
            })
        }
        None => Some(FILE_ATTRIBUTE_NORMAL.0),
    };

    apply_file_times_and_attrs(dest, created, modified, effective_attrs)?;
    Ok(())
}

fn create_unique_temp_file(dir: &Path) -> Result<(File, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".sysundo-tmp-{pid}-{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .attributes(FILE_ATTRIBUTE_TEMPORARY.0 | FILE_ATTRIBUTE_HIDDEN.0)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create staging temp file in {} failed: {e}",
                    dir.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted unique temp file names in {}",
        dir.display()
    ))
}

/// Detect processes holding an open handle to `path` using Windows Restart Manager (`RmGetList`).
/// Never follows symlinks/junctions and never terminates or signals any process.
pub fn find_holding_processes(path: &Path) -> Result<Vec<HoldingProcess>> {
    if has_reparse_point_in_chain(path)?.is_some() {
        return Ok(Vec::new());
    }
    let meta = query_file_meta(path)?;
    if meta.is_none_or(|m| m.is_dir || m.is_reparse_point) {
        // Restart Manager only inspects regular files, not directories or reparse points.
        return Ok(Vec::new());
    }

    let abs_path = absolute_no_follow(path);
    let wide_path = to_wide(abs_path.as_os_str());

    let mut session_handle: u32 = 0;
    let mut session_key = vec![0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    // SAFETY: `session_handle` and `session_key` are valid writable buffers of required size.
    let start_err = unsafe {
        RmStartSession(
            &mut session_handle,
            Some(0),
            PWSTR(session_key.as_mut_ptr()),
        )
    };
    if start_err != ERROR_SUCCESS {
        return Err(format!("RmStartSession failed with error {}", start_err.0));
    }
    let _session = RmSession(session_handle);

    let files = [PCWSTR(wide_path.as_ptr())];
    // SAFETY: `session_handle` is active and `files` contains a valid NUL-terminated UTF-16 path.
    let reg_err = unsafe { RmRegisterResources(session_handle, Some(&files), None, None) };
    if reg_err != ERROR_SUCCESS {
        return Err(format!(
            "RmRegisterResources failed with error {}",
            reg_err.0
        ));
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    // First query to discover buffer size.
    // SAFETY: Valid session handle and output pointers.
    let first = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            None,
            &mut reboot_reasons,
        )
    };

    let mut procs = Vec::new();
    if first == ERROR_MORE_DATA && needed > 0 {
        let mut completed = false;
        // Retry in a bounded loop in case more handles open between calls.
        for _ in 0..4 {
            let mut buf = vec![RM_PROCESS_INFO::default(); needed as usize];
            count = needed;
            // SAFETY: `buf` has capacity `count`.
            let err = unsafe {
                RmGetList(
                    session_handle,
                    &mut needed,
                    &mut count,
                    Some(buf.as_mut_ptr()),
                    &mut reboot_reasons,
                )
            };
            if err == ERROR_MORE_DATA {
                continue;
            }
            if err != ERROR_SUCCESS {
                return Err(format!("RmGetList failed with error {}", err.0));
            }
            for info in &buf[..count as usize] {
                let app_name = utf16_buf_to_string(&info.strAppName);
                let svc = utf16_buf_to_string(&info.strServiceShortName);
                procs.push(HoldingProcess {
                    pid: info.Process.dwProcessId,
                    app_name: if app_name.is_empty() {
                        format!("PID {}", info.Process.dwProcessId)
                    } else {
                        app_name
                    },
                    service_short_name: if svc.is_empty() { None } else { Some(svc) },
                });
            }
            completed = true;
            break;
        }
        if !completed {
            procs.push(HoldingProcess {
                pid: 0,
                app_name: "unknown process (Restart Manager list kept growing)".to_string(),
                service_short_name: None,
            });
        }
    } else if first != ERROR_SUCCESS && first != ERROR_ACCESS_DENIED {
        return Err(format!("RmGetList failed with error {}", first.0));
    }

    // Secondary probe: if Restart Manager returned nothing, verify we aren't blocked by an
    // exclusive lock from a process RM couldn't inspect (e.g. elevated/system handle).
    if procs.is_empty() && is_sharing_violation(&wide_path) {
        procs.push(HoldingProcess {
            pid: 0,
            app_name: "unknown process (sharing violation)".to_string(),
            service_short_name: None,
        });
    }

    Ok(procs)
}

fn is_sharing_violation(wide_path: &[u16]) -> bool {
    // SAFETY: `wide_path` is NUL-terminated UTF-16. `FILE_FLAG_OPEN_REPARSE_POINT` prevents
    // following symlinks; handle is closed immediately on success.
    let res = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            GENERIC_WRITE.0 | DELETE.0,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    match res {
        Ok(h) => {
            let _ = OwnedHandle(h);
            false
        }
        Err(e) => {
            let code = (e.code().0 as u32) & 0xFFFF;
            code == ERROR_SHARING_VIOLATION.0 || code == ERROR_LOCK_VIOLATION.0
        }
    }
}

fn utf16_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

/// Format a list of holding processes for user-facing refusal messages.
pub fn format_holding_processes(procs: &[HoldingProcess]) -> String {
    procs
        .iter()
        .map(HoldingProcess::display)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Send a file or directory to the Windows Recycle Bin using `IFileOperation` with
/// `FOFX_RECYCLEONDELETE`. Never follows symlinks/junctions and never permanently deletes on failure.
pub fn recycle_path(path: &Path) -> Result<()> {
    if let Some(rp) = has_reparse_point_in_chain(path)? {
        return Err(format!(
            "refusing to recycle reparse point / symlink at {}",
            rp.display()
        ));
    }
    let Some(meta) = query_file_meta(path)? else {
        return Ok(());
    };
    if meta.is_reparse_point {
        return Err(format!(
            "refusing to recycle reparse point / symlink {}",
            path.display()
        ));
    }

    let shell_path = absolute_no_follow(path);

    // Try on the current thread first; if COM is already initialized in MTA mode on this thread,
    // run `IFileOperation` on a dedicated STA thread (required by Shell COM objects).
    match recycle_on_current_thread(&shell_path) {
        Ok(()) => Ok(()),
        Err(RecycleErr::WrongApartment) => {
            let owned = shell_path.clone();
            std::thread::spawn(move || recycle_on_current_thread(&owned))
                .join()
                .map_err(|_| "recycle STA worker thread panicked".to_string())?
                .map_err(|e| e.into_message())
        }
        Err(e) => Err(e.into_message()),
    }
}

enum RecycleErr {
    WrongApartment,
    Other(String),
}

impl RecycleErr {
    fn into_message(self) -> String {
        match self {
            Self::WrongApartment => "COM apartment mismatch".to_string(),
            Self::Other(s) => s,
        }
    }
}

fn recycle_on_current_thread(path: &Path) -> std::result::Result<(), RecycleErr> {
    // SAFETY: Standard COM initialization for this thread; balanced by `CoUninitialize` on S_OK/S_FALSE.
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let need_uninit = if hr == S_OK || hr == S_FALSE {
        true
    } else if hr == RPC_E_CHANGED_MODE {
        return Err(RecycleErr::WrongApartment);
    } else {
        return Err(RecycleErr::Other(format!(
            "CoInitializeEx failed: 0x{:08x}",
            hr.0 as u32
        )));
    };

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Matches successful `CoInitializeEx` on the same thread.
                unsafe { CoUninitialize() };
            }
        }
    }
    let _com = ComGuard(need_uninit);

    let wide = to_wide(path.as_os_str());

    // SAFETY: COM is initialized in STA mode on this thread.
    let op: IFileOperation = unsafe { CoCreateInstance(&FileOperation, None, CLSCTX_ALL) }
        .map_err(|e| RecycleErr::Other(format!("CoCreateInstance(IFileOperation) failed: {e}")))?;

    let flags = FOF_ALLOWUNDO
        | FOFX_RECYCLEONDELETE
        | FOF_SILENT
        | FOF_NOCONFIRMATION
        | FOF_NOERRORUI;
    // SAFETY: `op` is a valid COM interface pointer.
    unsafe { op.SetOperationFlags(flags) }
        .map_err(|e| RecycleErr::Other(format!("IFileOperation::SetOperationFlags failed: {e}")))?;

    // SAFETY: `wide` is a valid NUL-terminated UTF-16 absolute path.
    let item: IShellItem = unsafe { SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None) }
        .map_err(|e| {
            RecycleErr::Other(format!(
                "SHCreateItemFromParsingName({}) failed: {e}",
                path.display()
            ))
        })?;

    // SAFETY: `op` and `item` are valid COM interface pointers.
    unsafe { op.DeleteItem(&item, None) }
        .map_err(|e| RecycleErr::Other(format!("IFileOperation::DeleteItem failed: {e}")))?;

    // SAFETY: `op` is valid.
    unsafe { op.PerformOperations() }
        .map_err(|e| RecycleErr::Other(format!("IFileOperation::PerformOperations failed: {e}")))?;

    // SAFETY: `op` is valid.
    let aborted = unsafe { op.GetAnyOperationsAborted() }
        .map_err(|e| RecycleErr::Other(format!("GetAnyOperationsAborted failed: {e}")))?;
    if aborted.as_bool() {
        return Err(RecycleErr::Other(format!(
            "recycle operation was aborted for {}",
            path.display()
        )));
    }

    if query_file_meta(path).ok().flatten().is_some() {
        return Err(RecycleErr::Other(format!(
            "file still exists after recycle attempt: {}",
            path.display()
        )));
    }

    Ok(())
}
