//! Snapshot registry hive reader (`ReadSnapshotKey`).
//!
//! Copies the hive file (plus `.LOG`/`.LOG1`/`.LOG2` if present, for dirty
//! `VSS_CTX_CLIENT_ACCESSIBLE` hives) from a VSS snapshot using non-reparse containment-verified
//! opens into `C:\ProgramData\sysundo\hives\` (admin-only ACL), loads it cleanly:
//! 1. Attempts isolated process-private `RegLoadAppKeyW(..., REG_PROCESS_APPKEY, 0)` first.
//! 2. On `ERROR_BADDB` (`1009`) — which Windows returns for dirty standard hives (`NTUSER.DAT`,
//!    `UsrClass.dat`, `SOFTWARE`) from `VSS_CTX_CLIENT_ACCESSIBLE` (`NO_WRITERS`) snapshots
//!    because app hives skip `.LOG1`/`.LOG2` recovery — enables `SeBackupPrivilege` +
//!    `SeRestorePrivilege` and mounts the staged copy via `RegLoadKeyW` under a unique temporary
//!    `HKLM\sysundo_snap_<pid>_<seq>` subkey so the Windows Configuration Manager replays
//!    `.LOG1`/`.LOG2` natively, guarded by a strict RAII `RegUnLoadKeyW` unmount guard that runs
//!    only after every child `HKEY` handle is closed.
//!
//! Security invariants preserved on BOTH paths:
//! - Non-reparse containment-verified hive+log copy into admin-only `C:\ProgramData\sysundo\hives\`
//! - Component-by-component `RegOpenKeyExW(..., REG_OPTION_OPEN_LINK)` rejecting `REG_LINK` symlinks
//! - `RegGetKeySecurity` + `AccessCheck(KEY_READ)` against the caller's impersonation token
//! - Guaranteed handle close -> hive unload -> deletion of staged copy + GUID-suffixed CLFS sidecars
//! - Startup orphan cleanup (`cleanup_orphaned_hive_mounts` + `cleanup_stale_staged_hives`)
use sysundo_core::model::RegData;

pub const DEFAULT_HIVE_STAGING_DIR: &str = r"C:\ProgramData\sysundo\hives";

/// Prefix for temporary `HKLM` mount points created when replaying dirty VSS snapshot hives.
pub const MOUNT_KEY_PREFIX: &str = "sysundo_snap_";

/// Win32 registry value type constants.
pub const REG_SZ_TYPE: u32 = 1;
pub const REG_EXPAND_SZ_TYPE: u32 = 2;
pub const REG_BINARY_TYPE: u32 = 3;
pub const REG_DWORD_TYPE: u32 = 4;
pub const REG_LINK_TYPE: u32 = 6;
pub const REG_MULTI_SZ_TYPE: u32 = 7;
pub const REG_QWORD_TYPE: u32 = 11;

/// Win32 `ERROR_BADDB` (`1009`): returned by `RegLoadAppKeyW` when a dirty standard hive needs
/// `.LOG1`/`.LOG2` transaction log replay.
pub const WIN32_ERROR_BADDB: u32 = 1009;

/// Return true iff `status` from `RegLoadAppKeyW` indicates a dirty standard hive that should be
/// retried via `RegLoadKeyW` (which replays `.LOG1`/`.LOG2` natively).
pub fn should_fallback_to_reg_load_key(status: u32) -> bool {
    status == WIN32_ERROR_BADDB
}

/// Return true iff `name` is strictly a broker temporary mount subkey (`sysundo_snap_<digits>_<digits>`).
///
/// Strict matching ensures startup orphan cleanup never touches any unrelated `HKLM` subkey.
pub fn is_sysundo_mount_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(MOUNT_KEY_PREFIX) else {
        return false;
    };
    let mut parts = rest.split('_');
    let (Some(pid_part), Some(seq_part), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !pid_part.is_empty()
        && pid_part.bytes().all(|b| b.is_ascii_digit())
        && !seq_part.is_empty()
        && seq_part.bytes().all(|b| b.is_ascii_digit())
}

/// Decode raw Win32 registry value bytes into [`RegData`].
pub fn decode_reg_value(reg_type: u32, raw: &[u8]) -> RegData {
    match reg_type {
        REG_SZ_TYPE => RegData::Sz(decode_utf16le_z(raw)),
        REG_EXPAND_SZ_TYPE => RegData::ExpandSz(decode_utf16le_z(raw)),
        REG_MULTI_SZ_TYPE => RegData::MultiSz(decode_multi_sz(raw)),
        REG_DWORD_TYPE if raw.len() == 4 => {
            RegData::Dword(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        }
        REG_QWORD_TYPE if raw.len() == 8 => RegData::Qword(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ])),
        REG_BINARY_TYPE => RegData::Binary(raw.to_vec()),
        other => RegData::Other { kind: other, bytes: raw.to_vec() },
    }
}

fn bytes_to_u16_vec(raw: &[u8]) -> Vec<u16> {
    raw.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fn decode_utf16le_z(raw: &[u8]) -> String {
    let mut units = bytes_to_u16_vec(raw);
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn decode_multi_sz(raw: &[u8]) -> Vec<String> {
    let units = bytes_to_u16_vec(raw);
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let end = units[start..]
            .iter()
            .position(|&c| c == 0)
            .map(|i| start + i)
            .unwrap_or(units.len());
        if end == start {
            // Double NUL terminates REG_MULTI_SZ.
            break;
        }
        out.push(String::from_utf16_lossy(&units[start..end]));
        start = end + 1;
    }
    out
}

#[cfg(windows)]
pub(crate) use win::*;
#[cfg(windows)]
pub use win::{cleanup_orphaned_hive_mounts, cleanup_stale_staged_hives};

#[cfg(windows)]
mod win {
    use super::{
        decode_reg_value, is_sysundo_mount_key, should_fallback_to_reg_load_key, MOUNT_KEY_PREFIX,
        REG_LINK_TYPE,
    };
    use crate::security::{
        build_admin_only_dir_sddl, create_secure_dir, normalize_reg_key_strict,
        open_snapshot_hive_file_safe, verify_reg_key_read_access, OwnedHandle,
        SecurityDescriptorGuard,
    };
    use std::fs;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sysundo_core::model::RegData;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS,
        ERROR_NOT_ALL_ASSIGNED, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FALSE, HANDLE,
        INVALID_HANDLE_VALUE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_WRITE, READ_CONTROL,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegLoadAppKeyW, RegLoadKeyW, RegOpenKeyExW,
        RegQueryInfoKeyW, RegQueryValueExW, RegUnLoadKeyW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_ENUMERATE_SUB_KEYS, KEY_READ, REG_OPTION_OPEN_LINK, REG_PROCESS_APPKEY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    static STAGING_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct OwnedHkey(HKEY);

    impl OwnedHkey {
        fn raw(&self) -> HKEY {
            self.0
        }
    }

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned valid registry key handle.
                unsafe { RegCloseKey(self.0) };
            }
        }
    }

    /// RAII guard for a hive temporarily mounted at `HKEY_LOCAL_MACHINE\<mount_name>` via
    /// `RegLoadKeyW`. Calls `RegUnLoadKeyW` on explicit [`Self::unload`] or on drop.
    ///
    /// **Drop order invariant:** EVERY `OwnedHkey` opened under this mount MUST be dropped before
    /// this guard runs `RegUnLoadKeyW`, and this guard MUST drop before `StagingFileGuard` deletes
    /// the staged hive file.
    struct MountedHiveGuard {
        mount_name_w: Vec<u16>,
        active: bool,
    }

    impl MountedHiveGuard {
        fn mount(mount_name: &str, staged_path_w: &[u16]) -> Result<Self, String> {
            enable_hive_privileges()?;
            let mount_name_w: Vec<u16> =
                mount_name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: Both pointers are NUL-terminated UTF-16 strings; `SeBackupPrivilege` and
            // `SeRestorePrivilege` were enabled above.
            let status = unsafe {
                RegLoadKeyW(HKEY_LOCAL_MACHINE, mount_name_w.as_ptr(), staged_path_w.as_ptr())
            };
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "RegLoadKeyW(HKLM\\{mount_name}) failed with Win32 error {status}"
                ));
            }
            Ok(Self { mount_name_w, active: true })
        }

        fn mount_name_ptr(&self) -> *const u16 {
            self.mount_name_w.as_ptr()
        }

        fn unload(mut self) -> Result<(), String> {
            if !self.active {
                return Ok(());
            }
            self.active = false;
            let status = unload_mount_key_with_retry(&self.mount_name_w);
            if status != ERROR_SUCCESS {
                return Err(format!("RegUnLoadKeyW failed with Win32 error {status}"));
            }
            Ok(())
        }
    }

    impl Drop for MountedHiveGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                let _ = unload_mount_key_with_retry(&self.mount_name_w);
            }
        }
    }

    /// Retry `RegUnLoadKeyW` (10 × 50 ms on `ERROR_ACCESS_DENIED`) so a transient AV/indexer
    /// handle on `HKLM\sysundo_snap_*` does not fail an otherwise-successful read or leave an
    /// orphaned hive mounted.
    fn unload_mount_key_with_retry(mount_name_w: &[u16]) -> u32 {
        let mut status = ERROR_SUCCESS;
        for attempt in 0..10u32 {
            // SAFETY: `mount_name_w` is NUL-terminated and all broker child handles are closed.
            status = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, mount_name_w.as_ptr()) };
            if status == ERROR_SUCCESS {
                return ERROR_SUCCESS;
            }
            if status != ERROR_ACCESS_DENIED || attempt == 9 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        status
    }

    pub(crate) struct StagingFileGuard {
        staging_dir: PathBuf,
        prefix: String,
    }

    impl StagingFileGuard {
        pub(crate) fn new(staged_path: &Path) -> Self {
            let staging_dir = staged_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
            let prefix = staged_path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            Self { staging_dir, prefix }
        }
    }

    impl Drop for StagingFileGuard {
        fn drop(&mut self) {
            if self.prefix.is_empty() {
                return;
            }
            // Delete the staged hive AND all sidecar files sharing its filename prefix, including
            // `.LOG`, `.LOG1`, `.LOG2`, and Windows GUID-suffixed CLFS logs such as
            // `hive-1-2.dat{<guid>}.TM.blf` and `hive-1-2.dat{<guid>}.TMContainer*.regtrans-ms`.
            if let Ok(entries) = fs::read_dir(&self.staging_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    if name == self.prefix || name.starts_with(&self.prefix) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }

    /// Enable `SeBackupPrivilege` and `SeRestorePrivilege` on the current process token (required
    /// by Windows for `RegLoadKeyW` and `RegUnLoadKeyW`).
    pub(crate) fn enable_hive_privileges() -> Result<(), String> {
        let mut token_raw: HANDLE = null_mut();
        // SAFETY: Current process pseudo-handle is always valid.
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token_raw,
            )
        };
        if ok == 0 {
            return Err(format!(
                "OpenProcessToken(TOKEN_ADJUST_PRIVILEGES) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let token = OwnedHandle::new(token_raw)?;
        enable_single_privilege(token.raw(), "SeBackupPrivilege")?;
        enable_single_privilege(token.raw(), "SeRestorePrivilege")?;
        Ok(())
    }

    fn enable_single_privilege(token: HANDLE, name: &str) -> Result<(), String> {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: `name_w` is NUL-terminated.
        if unsafe { LookupPrivilegeValueW(null(), name_w.as_ptr(), &mut luid) } == 0 {
            return Err(format!(
                "LookupPrivilegeValueW({name}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        // SAFETY: `token` has `TOKEN_ADJUST_PRIVILEGES` and `tp` is initialized with 1 privilege.
        let ok = unsafe {
            AdjustTokenPrivileges(token, FALSE, &tp, 0, null_mut(), null_mut())
        };
        // CRITICAL: `AdjustTokenPrivileges` returns non-zero even when `ERROR_NOT_ALL_ASSIGNED`.
        let last_err = unsafe { GetLastError() };
        if ok == 0 || last_err == ERROR_NOT_ALL_ASSIGNED || last_err != ERROR_SUCCESS {
            return Err(format!(
                "AdjustTokenPrivileges({name}) failed (Win32 error {last_err})"
            ));
        }
        Ok(())
    }

    /// Unload any orphaned `HKLM\sysundo_snap_*` mount keys left behind by a previous crash or
    /// abrupt power loss. Called once during broker service startup.
    pub fn cleanup_orphaned_hive_mounts() -> usize {
        let empty_w: [u16; 1] = [0];
        let mut hklm_raw: HKEY = null_mut();
        // SAFETY: Opening HKLM root read-only for subkey enumeration.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                empty_w.as_ptr(),
                0,
                KEY_ENUMERATE_SUB_KEYS,
                &mut hklm_raw,
            )
        };
        if status != ERROR_SUCCESS || hklm_raw.is_null() {
            return 0;
        }
        let hklm = OwnedHkey(hklm_raw);

        let mut orphaned = Vec::new();
        let mut name_buf = vec![0u16; 256];
        let mut idx: u32 = 0;
        loop {
            let mut len = name_buf.len() as u32;
            // SAFETY: `hklm` is open for `KEY_ENUMERATE_SUB_KEYS`; `name_buf` holds `len` u16s.
            let st = unsafe {
                RegEnumKeyExW(
                    hklm.raw(),
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if st == ERROR_NO_MORE_ITEMS {
                break;
            }
            if st != ERROR_SUCCESS {
                break;
            }
            let name = String::from_utf16_lossy(&name_buf[..len as usize]);
            if is_sysundo_mount_key(&name) {
                orphaned.push(name);
            }
            idx = idx.saturating_add(1);
        }
        drop(hklm);

        if orphaned.is_empty() {
            return 0;
        }
        if enable_hive_privileges().is_err() {
            return 0;
        }

        let mut unloaded = 0usize;
        for name in orphaned {
            let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let st = unload_mount_key_with_retry(&name_w);
            if st == ERROR_SUCCESS {
                unloaded += 1;
            }
        }
        unloaded
    }

    /// Delete any leftover `hive-*.dat*` staged files in `staging_dir` from a previous crashed run.
    pub fn cleanup_stale_staged_hives(staging_dir: &Path) -> usize {
        let Ok(entries) = fs::read_dir(staging_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("hive-")
                && name.contains(".dat")
                && fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
        removed
    }

    /// Copy `snapshot_hive_path` (plus `.LOG`/`.LOG1`/`.LOG2` if present) into `staging_dir` using
    /// non-reparse containment-verified opens, load it (via `RegLoadAppKeyW`, falling back to
    /// `RegLoadKeyW` on `ERROR_BADDB` so dirty VSS hives replay `.LOG1`/`.LOG2` natively), walk
    /// `subkey` with `REG_OPTION_OPEN_LINK` rejecting any `REG_LINK` symlink, verify `client_token`
    /// has `KEY_READ` via `AccessCheck`, enumerate its values, unload the hive, and clean up all
    /// staged files and CLFS sidecars.
    pub fn read_snapshot_hive_key(
        snapshot_device: &str,
        snapshot_hive_path: &Path,
        subkey: &str,
        client_token: HANDLE,
        staging_dir: &Path,
        restrict_staging_acl: bool,
    ) -> Result<Vec<(String, RegData)>, String> {
        if subkey.contains('\0') {
            return Err("invalid registry subkey: contains NUL byte".to_string());
        }
        create_secure_dir(staging_dir, restrict_staging_acl)?;

        let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let staged_path = staging_dir.join(format!("hive-{}-{seq}.dat", std::process::id()));
        // Declare `_file_guard` FIRST so Rust drops all `OwnedHkey`s and `MountedHiveGuard`
        // (unloading the hive completely) BEFORE deleting the staged hive and its CLFS sidecars.
        let _file_guard = StagingFileGuard::new(&staged_path);

        copy_snapshot_file_to_new_restricted(
            snapshot_device,
            snapshot_hive_path,
            &staged_path,
            restrict_staging_acl,
        )?;

        // Best-effort copy of `.LOG` / `.LOG1` / `.LOG2` alongside dirty `VSS_CTX_CLIENT_ACCESSIBLE`
        // (`NO_WRITERS`) hives so `RegLoadKeyW` can replay pending hive transaction logs natively.
        for suffix in [".LOG", ".LOG1", ".LOG2"] {
            let mut src_log = snapshot_hive_path.as_os_str().to_os_string();
            src_log.push(suffix);
            let src_log_path = PathBuf::from(src_log);
            let mut dst_log = staged_path.as_os_str().to_os_string();
            dst_log.push(suffix);
            let dst_log_path = PathBuf::from(dst_log);
            let _ = copy_snapshot_file_to_new_restricted(
                snapshot_device,
                &src_log_path,
                &dst_log_path,
                restrict_staging_acl,
            );
        }

        let staged_w: Vec<u16> =
            staged_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let clean_subkey = normalize_reg_key_strict(subkey);

        // Attempt 1: Process-private `RegLoadAppKeyW` (works directly on clean hives).
        let mut root_raw: HKEY = null_mut();
        // SAFETY: `staged_w` is NUL-terminated; `REG_PROCESS_APPKEY` isolates the hive to this
        // process so it never enters the global registry namespace.
        let app_status = unsafe {
            RegLoadAppKeyW(
                staged_w.as_ptr(),
                &mut root_raw,
                KEY_READ | READ_CONTROL,
                REG_PROCESS_APPKEY,
                0,
            )
        };
        if app_status == ERROR_SUCCESS && !root_raw.is_null() {
            let root_key = OwnedHkey(root_raw);
            return read_key_from_loaded_root(root_key.raw(), &clean_subkey, client_token);
        }

        if !should_fallback_to_reg_load_key(app_status) {
            return Err(format!("RegLoadAppKeyW failed with Win32 error {app_status}"));
        }

        // Attempt 2: Dirty VSS hive (`ERROR_BADDB` = 1009). Mount temporarily via `RegLoadKeyW`
        // under `HKLM\sysundo_snap_<pid>_<seq>` so Windows Configuration Manager replays
        // `.LOG1`/`.LOG2` natively, then unload strictly after all child handles are closed.
        let mount_name = format!("{MOUNT_KEY_PREFIX}{}_{seq}", std::process::id());
        let mount_guard = MountedHiveGuard::mount(&mount_name, &staged_w)?;

        let result = {
            let mut mounted_root: HKEY = null_mut();
            // SAFETY: `mount_guard` holds the mounted subkey under `HKEY_LOCAL_MACHINE`.
            let open_st = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    mount_guard.mount_name_ptr(),
                    REG_OPTION_OPEN_LINK,
                    KEY_READ | READ_CONTROL,
                    &mut mounted_root,
                )
            };
            if open_st != ERROR_SUCCESS || mounted_root.is_null() {
                Err(format!(
                    "RegOpenKeyExW(HKLM\\{mount_name}) failed with Win32 error {open_st}"
                ))
            } else {
                let root_key = OwnedHkey(mounted_root);
                read_key_from_loaded_root(root_key.raw(), &clean_subkey, client_token)
            }
            // `root_key` (and any opened subkey) are closed right here before `unload()`.
        };

        let unload_res = mount_guard.unload();
        match (result, unload_res) {
            (Ok(vals), Ok(())) => Ok(vals),
            (Err(read_err), _) => Err(read_err),
            (Ok(_), Err(unload_err)) => Err(unload_err),
        }
    }

    fn read_key_from_loaded_root(
        root_key: HKEY,
        clean_subkey: &str,
        client_token: HANDLE,
    ) -> Result<Vec<(String, RegData)>, String> {
        let opened_subkey = open_subkey_no_links(root_key, clean_subkey)?;
        let target_hkey = opened_subkey.as_ref().map_or(root_key, |k| k.raw());

        let allowed = verify_reg_key_read_access(target_hkey, client_token)?;
        if !allowed {
            return Err(format!("access denied: caller cannot read registry key {clean_subkey}"));
        }

        enumerate_hkey_values(target_hkey)
    }

    /// Walk `clean_subkey` one segment at a time using `REG_OPTION_OPEN_LINK` and reject any key
    /// containing a `SymbolicLinkValue` of type `REG_LINK` so a crafted symlink inside a snapshot
    /// hive can never escape into the live registry (`HKLM\SYSTEM`, `Defender`, etc.).
    fn open_subkey_no_links(root: HKEY, clean_subkey: &str) -> Result<Option<OwnedHkey>, String> {
        reject_if_reg_link(root, "<root>")?;
        if clean_subkey.is_empty() {
            return Ok(None);
        }
        let mut current: Option<OwnedHkey> = None;
        for segment in clean_subkey.split('\\') {
            if segment.is_empty() {
                continue;
            }
            let parent = current.as_ref().map_or(root, |k| k.raw());
            let seg_w: Vec<u16> = segment.encode_utf16().chain(std::iter::once(0)).collect();
            let mut next_raw: HKEY = null_mut();
            // SAFETY: `parent` is a valid open `HKEY` and `seg_w` is NUL-terminated.
            let status = unsafe {
                RegOpenKeyExW(
                    parent,
                    seg_w.as_ptr(),
                    REG_OPTION_OPEN_LINK,
                    KEY_READ | READ_CONTROL,
                    &mut next_raw,
                )
            };
            if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
                return Err(format!(
                    "registry key not found in snapshot: {clean_subkey} (Win32 error {status})"
                ));
            }
            if status != ERROR_SUCCESS || next_raw.is_null() {
                return Err(format!(
                    "RegOpenKeyExW({clean_subkey}) failed with Win32 error {status}"
                ));
            }
            let next = OwnedHkey(next_raw);
            reject_if_reg_link(next.raw(), clean_subkey)?;
            current = Some(next);
        }
        Ok(current)
    }

    fn reject_if_reg_link(hkey: HKEY, key_label: &str) -> Result<(), String> {
        let name_w: Vec<u16> =
            "SymbolicLinkValue".encode_utf16().chain(std::iter::once(0)).collect();
        let mut val_type: u32 = 0;
        let mut data_len: u32 = 0;
        // SAFETY: Querying value type only with null data buffer.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null(),
                &mut val_type,
                null_mut(),
                &mut data_len,
            )
        };
        if status == ERROR_SUCCESS && val_type == REG_LINK_TYPE {
            return Err(format!(
                "refused: registry key {key_label} traverses a REG_LINK symlink"
            ));
        }
        Ok(())
    }

    /// Copy `src` (opened with `FILE_FLAG_OPEN_REPARSE_POINT` + containment check inside
    /// `snapshot_device`) into a brand-new (`CREATE_NEW`) file at `dst`, applying a
    /// SYSTEM+Admins-only DACL when `restrict_acl` is true.
    fn copy_snapshot_file_to_new_restricted(
        snapshot_device: &str,
        src: &Path,
        dst: &Path,
        restrict_acl: bool,
    ) -> Result<(), String> {
        let mut reader = open_snapshot_hive_file_safe(snapshot_device, src)?;

        let sd = if restrict_acl {
            Some(SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl())?)
        } else {
            None
        };
        let sa = sd.as_ref().map(|g| g.security_attributes());
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

        // SAFETY: `dst_w` is NUL-terminated; `sa` points to live `sd` if present.
        let handle = unsafe {
            CreateFileW(
                dst_w.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                sa.as_ref().map_or(null(), |s| s as *const _),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "create staged hive {}: {}",
                dst.display(),
                io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        let raw = owned.raw();
        std::mem::forget(owned);
        // SAFETY: `raw` is an exclusively owned valid Win32 file handle.
        let mut writer = unsafe { fs::File::from_raw_handle(raw) };
        io::copy(&mut reader, &mut writer).map_err(|e| {
            let _ = fs::remove_file(dst);
            format!("copy snapshot hive {} -> {}: {e}", src.display(), dst.display())
        })?;
        Ok(())
    }

    /// Enumerate all values under an open `HKEY` into `Vec<(String, RegData)>`.
    pub fn enumerate_hkey_values(hkey: HKEY) -> Result<Vec<(String, RegData)>, String> {
        let mut value_count: u32 = 0;
        let mut max_name_chars: u32 = 0;
        let mut max_data_bytes: u32 = 0;
        // SAFETY: `hkey` is open for `KEY_READ`.
        let status = unsafe {
            RegQueryInfoKeyW(
                hkey,
                null_mut(),
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut value_count,
                &mut max_name_chars,
                &mut max_data_bytes,
                null_mut(),
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegQueryInfoKeyW failed with Win32 error {status}"));
        }

        let mut name_buf = vec![0u16; (max_name_chars as usize).saturating_add(2)];
        let mut data_buf = vec![0u8; (max_data_bytes as usize).max(16)];
        let mut results = Vec::with_capacity(value_count as usize);

        for idx in 0..value_count {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut reg_type: u32 = 0;
            // SAFETY: Buffers are sized from `RegQueryInfoKeyW`.
            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    &mut reg_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                return Err(format!("RegEnumValueW({idx}) failed with Win32 error {status}"));
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let data = decode_reg_value(reg_type, &data_buf[..data_len as usize]);
            results.push((name, data));
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn decodes_all_registry_value_types() {
        assert_eq!(decode_reg_value(REG_SZ_TYPE, &utf16le("hello")), RegData::Sz("hello".into()));
        assert_eq!(
            decode_reg_value(REG_EXPAND_SZ_TYPE, &utf16le("%PATH%")),
            RegData::ExpandSz("%PATH%".into())
        );

        let mut multi = Vec::new();
        for s in ["one", "two"] {
            for u in s.encode_utf16() {
                multi.extend_from_slice(&u.to_le_bytes());
            }
            multi.extend_from_slice(&0u16.to_le_bytes());
        }
        multi.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            decode_reg_value(REG_MULTI_SZ_TYPE, &multi),
            RegData::MultiSz(vec!["one".into(), "two".into()])
        );

        assert_eq!(decode_reg_value(REG_DWORD_TYPE, &42u32.to_le_bytes()), RegData::Dword(42));
        assert_eq!(
            decode_reg_value(REG_QWORD_TYPE, &0x0102_0304_0506_0708u64.to_le_bytes()),
            RegData::Qword(0x0102_0304_0506_0708)
        );
        assert_eq!(decode_reg_value(REG_BINARY_TYPE, &[1, 2, 3]), RegData::Binary(vec![1, 2, 3]));
        assert_eq!(
            decode_reg_value(99, &[0xAA]),
            RegData::Other { kind: 99, bytes: vec![0xAA] }
        );
    }

    #[test]
    fn mount_key_predicate_and_fallback_trigger_are_strict() {
        assert!(is_sysundo_mount_key("sysundo_snap_1234_1"));
        assert!(is_sysundo_mount_key("SYSUNDO_SNAP_42_999"));
        assert!(!is_sysundo_mount_key("SYSTEM"));
        assert!(!is_sysundo_mount_key("SOFTWARE"));
        assert!(!is_sysundo_mount_key("sysundo_snap_"));
        assert!(!is_sysundo_mount_key("sysundo_snap_1234"));
        assert!(!is_sysundo_mount_key("sysundo_snap_1234_1_extra"));
        assert!(!is_sysundo_mount_key("sysundo_snap_abc_1"));
        assert!(!is_sysundo_mount_key(r"sysundo_snap_1234_1\sub"));

        assert!(should_fallback_to_reg_load_key(WIN32_ERROR_BADDB));
        assert!(!should_fallback_to_reg_load_key(0));
        assert!(!should_fallback_to_reg_load_key(5)); // ERROR_ACCESS_DENIED
        assert!(!should_fallback_to_reg_load_key(2)); // ERROR_FILE_NOT_FOUND
    }

    #[cfg(windows)]
    #[test]
    fn staging_guard_and_startup_cleanup_remove_clfs_sidecars_only() {
        let dir = std::env::temp_dir().join(format!(
            "sysundo-hive-guard-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let staged = dir.join("hive-123-1.dat");
        let log1 = dir.join("hive-123-1.dat.LOG1");
        let blf = dir.join("hive-123-1.dat{11111111-2222-3333-4444-555555555555}.TM.blf");
        let regtrans = dir.join(
            "hive-123-1.dat{11111111-2222-3333-4444-555555555555}.TMContainer00000000000000000001.regtrans-ms",
        );
        let orphan = dir.join("hive-999-9.dat");
        let orphan_log = dir.join("hive-999-9.dat.LOG2");
        let keep = dir.join("keep.txt");

        for p in [&staged, &log1, &blf, &regtrans, &orphan, &orphan_log, &keep] {
            std::fs::write(p, b"x").unwrap();
        }
        {
            let _guard = StagingFileGuard::new(&staged);
        }

        assert!(!staged.exists());
        assert!(!log1.exists());
        assert!(!blf.exists());
        assert!(!regtrans.exists());
        assert!(orphan.exists(), "unrelated staged hive must not be deleted by single guard");

        // Startup stale hive sweep removes leftover `hive-*.dat*` but preserves `keep.txt`.
        let removed = cleanup_stale_staged_hives(&dir);
        assert_eq!(removed, 2);
        assert!(!orphan.exists());
        assert!(!orphan_log.exists());
        assert!(keep.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn privilege_helper_reports_clean_error_when_unelevated_and_succeeds_when_elevated() {
        let res = enable_hive_privileges();
        if crate::security::is_elevated().unwrap_or(false) {
            assert!(res.is_ok(), "elevated process should enable backup/restore privileges: {res:?}");
        } else {
            assert!(
                res.is_err(),
                "unelevated process should fail enabling SeBackupPrivilege/SeRestorePrivilege"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn enumerates_live_hkcu_key_read_only() {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        };
        let sub: Vec<u16> = "Environment".encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = null_mut();
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            let vals = enumerate_hkey_values(hkey).unwrap();
            unsafe { RegCloseKey(hkey) };
            let _ = vals.len();
        }
    }
}
