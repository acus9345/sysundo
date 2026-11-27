//! Snapshot registry hive reader (`ReadSnapshotKey`).
//!
//! Copies the hive file from a VSS snapshot into `C:\ProgramData\sysundo\hives\` (admin-only ACL),
//! loads it in isolation with `RegLoadAppKeyW`, enforces `AccessCheck(KEY_READ)` against the
//! caller's token, enumerates all values into `Vec<(String, RegData)>`, unloads the app hive by
//! closing its handles, and deletes the temporary copy.
use sysundo_core::model::RegData;

pub const DEFAULT_HIVE_STAGING_DIR: &str = r"C:\ProgramData\sysundo\hives";

/// Win32 registry value type constants.
pub const REG_SZ_TYPE: u32 = 1;
pub const REG_EXPAND_SZ_TYPE: u32 = 2;
pub const REG_BINARY_TYPE: u32 = 3;
pub const REG_DWORD_TYPE: u32 = 4;
pub const REG_MULTI_SZ_TYPE: u32 = 7;
pub const REG_QWORD_TYPE: u32 = 11;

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
        let end = units[start..].iter().position(|&c| c == 0).map(|i| start + i).unwrap_or(units.len());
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
mod win {
    use super::decode_reg_value;
    use crate::security::{create_secure_dir, verify_reg_key_read_access};
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sysundo_core::model::RegData;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegLoadAppKeyW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY,
        KEY_READ, REG_PROCESS_APPKEY,
    };
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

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

    struct StagingFileGuard {
        path: PathBuf,
    }

    impl Drop for StagingFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
            // Windows may create hive transaction logs next to the loaded app hive; clean them up.
            for suffix in [".LOG", ".LOG1", ".LOG2", ".blf", ".regtrans-ms"] {
                let mut sidecar = self.path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let _ = fs::remove_file(PathBuf::from(sidecar));
            }
        }
    }

    /// Copy `snapshot_hive_path` into `staging_dir`, load it via `RegLoadAppKeyW`, verify that
    /// `client_token` has `KEY_READ` on `subkey` via `AccessCheck`, enumerate its values, unload
    /// the hive, and delete the staged copy.
    pub fn read_snapshot_hive_key(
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
        copy_to_new_restricted_file(snapshot_hive_path, &staged_path, restrict_staging_acl)?;
        // `_file_guard` is declared BEFORE the `OwnedHkey`s so Rust drops the keys (unloading
        // the app hive) BEFORE deleting the staged hive file.
        let _file_guard = StagingFileGuard { path: staged_path.clone() };

        let staged_w: Vec<u16> =
            staged_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut root_raw: HKEY = null_mut();
        // SAFETY: `staged_w` is NUL-terminated; `REG_PROCESS_APPKEY` isolates the hive to this
        // process so it never enters the global registry namespace.
        let status = unsafe {
            RegLoadAppKeyW(
                staged_w.as_ptr(),
                &mut root_raw,
                KEY_READ | READ_CONTROL,
                REG_PROCESS_APPKEY,
                0,
            )
        };
        if status != ERROR_SUCCESS || root_raw.is_null() {
            return Err(format!("RegLoadAppKeyW failed with Win32 error {status}"));
        }
        let root_key = OwnedHkey(root_raw);

        let clean_subkey = subkey.replace('/', "\\");
        let clean_subkey = clean_subkey.trim_matches('\\');
        let opened_subkey;
        let target_hkey = if clean_subkey.is_empty() {
            root_key.raw()
        } else {
            let sub_w: Vec<u16> =
                clean_subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sub_raw: HKEY = null_mut();
            // SAFETY: `root_key` is valid and `sub_w` is NUL-terminated.
            let status = unsafe {
                RegOpenKeyExW(root_key.raw(), sub_w.as_ptr(), 0, KEY_READ | READ_CONTROL, &mut sub_raw)
            };
            if status != ERROR_SUCCESS || sub_raw.is_null() {
                return Err(format!(
                    "RegOpenKeyExW({clean_subkey}) failed with Win32 error {status}"
                ));
            }
            opened_subkey = OwnedHkey(sub_raw);
            opened_subkey.raw()
        };

        let allowed = verify_reg_key_read_access(target_hkey, client_token)?;
        if !allowed {
            return Err(format!("access denied: caller cannot read registry key {clean_subkey}"));
        }

        enumerate_hkey_values(target_hkey)
    }

    /// Copy `src` into a brand-new (`CREATE_NEW`) file at `dst`, applying a SYSTEM+Admins-only
    /// DACL when `restrict_acl` is true so pre-existing files or symlinks cannot be hijacked.
    fn copy_to_new_restricted_file(
        src: &Path,
        dst: &Path,
        restrict_acl: bool,
    ) -> Result<(), String> {
        use crate::security::{build_admin_only_dir_sddl, OwnedHandle, SecurityDescriptorGuard};
        use std::io;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_GENERIC_WRITE,
        };

        let mut reader = fs::File::open(src)
            .map_err(|e| format!("open snapshot hive {}: {e}", src.display()))?;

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
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            let vals = enumerate_hkey_values(hkey).unwrap();
            unsafe { RegCloseKey(hkey) };
            // Just verify enumeration succeeded cleanly without error.
            let _ = vals.len();
        }
    }
}
