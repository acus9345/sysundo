//! Win32 Registry API wrappers, `RegData` encoding/decoding for all value types, and elevation
//! detection.

use std::collections::BTreeMap;
use std::ffi::c_void;
use sysundo_core::model::{Hive, RegData};
use sysundo_core::traits::Result;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_OPEN_CREATE_OPTIONS,
    REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

/// RAII wrapper for a Win32 `HKEY`.
struct OwnedHKey(HKEY);

impl Drop for OwnedHKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW` / `RegCreateKeyExW` and uniquely owned.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

/// RAII wrapper for a Win32 `HANDLE`.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `OpenProcessToken` and uniquely owned.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

pub fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Normalize a registry subkey path: use `\` separators, strip leading/trailing `\`.
pub fn normalize_key_path(key: &str) -> String {
    key.replace('/', "\\").trim_matches('\\').to_string()
}

/// Case-insensitive canonical key identifier for maps and comparisons.
pub fn key_lookup_id(key: &str) -> String {
    normalize_key_path(key).to_lowercase()
}

/// Map `sysundo_core::model::Hive` + relative `key` to Win32 root `HKEY` and full subkey path.
pub fn resolve_hive_key(hive: Hive, key: &str) -> (HKEY, String) {
    let clean = normalize_key_path(key);
    match hive {
        Hive::Hkcu => (HKEY_CURRENT_USER, clean),
        Hive::HkcuClasses => {
            if clean.is_empty() {
                (HKEY_CURRENT_USER, "Software\\Classes".to_string())
            } else {
                (HKEY_CURRENT_USER, format!("Software\\Classes\\{clean}"))
            }
        }
        Hive::HklmSoftware => {
            if clean.is_empty() {
                (HKEY_LOCAL_MACHINE, "SOFTWARE".to_string())
            } else {
                (HKEY_LOCAL_MACHINE, format!("SOFTWARE\\{clean}"))
            }
        }
    }
}

/// Check whether the current process token is elevated (Administrator).
pub fn is_process_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is a valid out pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened.is_err() {
        return false;
    }
    let owned = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len: u32 = 0;
    // SAFETY: `owned.0` is valid, `elevation` matches `TokenElevation` size.
    let ok = unsafe {
        GetTokenInformation(
            owned.0,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// Decode raw Windows registry value bytes and type into `RegData`.
pub fn decode_reg_data(kind: u32, bytes: &[u8]) -> RegData {
    match REG_VALUE_TYPE(kind) {
        REG_SZ => RegData::Sz(decode_utf16_sz(bytes)),
        REG_EXPAND_SZ => RegData::ExpandSz(decode_utf16_sz(bytes)),
        REG_MULTI_SZ => RegData::MultiSz(decode_utf16_multi_sz(bytes)),
        REG_DWORD if bytes.len() == 4 => {
            RegData::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        REG_QWORD if bytes.len() == 8 => RegData::Qword(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        REG_BINARY => RegData::Binary(bytes.to_vec()),
        _ => RegData::Other {
            kind,
            bytes: bytes.to_vec(),
        },
    }
}

/// Encode `RegData` into Windows `REG_VALUE_TYPE` and raw byte buffer.
pub fn encode_reg_data(data: &RegData) -> (REG_VALUE_TYPE, Vec<u8>) {
    match data {
        RegData::Sz(s) => (REG_SZ, encode_utf16_sz(s)),
        RegData::ExpandSz(s) => (REG_EXPAND_SZ, encode_utf16_sz(s)),
        RegData::MultiSz(list) => (REG_MULTI_SZ, encode_utf16_multi_sz(list)),
        RegData::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
        RegData::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
        RegData::Binary(b) => (REG_BINARY, b.clone()),
        RegData::Other { kind, bytes } => (REG_VALUE_TYPE(*kind), bytes.clone()),
    }
}

fn bytes_to_u16_le(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fn decode_utf16_sz(bytes: &[u8]) -> String {
    let mut units = bytes_to_u16_le(bytes);
    if units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

fn encode_utf16_sz(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16().chain(std::iter::once(0u16)) {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn decode_utf16_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units = bytes_to_u16_le(bytes);
    // Trim trailing NUL terminators (REG_MULTI_SZ ends with \0\0).
    let mut end = units.len();
    while end > 0 && units[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Vec::new();
    }
    units[..end]
        .split(|&u| u == 0)
        .map(String::from_utf16_lossy)
        .collect()
}

fn encode_utf16_multi_sz(list: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    if list.is_empty() {
        units.push(0);
    } else {
        for item in list {
            units.extend(item.encode_utf16());
            units.push(0);
        }
        units.push(0);
    }
    let mut out = Vec::with_capacity(units.len() * 2);
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Open an existing registry key for read-only access. Returns `Ok(None)` if not found or access
/// denied during enumeration (`allow_access_denied`).
fn open_key_read(
    hive: Hive,
    key: &str,
    allow_access_denied: bool,
) -> Result<Option<OwnedHKey>> {
    let (root, subkey) = resolve_hive_key(hive, key);
    let wide = to_wide_str(&subkey);
    let mut handle = HKEY::default();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is a valid out pointer.
    let err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(wide.as_ptr()),
            Some(0),
            KEY_READ,
            &mut handle,
        )
    };
    if err == ERROR_SUCCESS {
        Ok(Some(OwnedHKey(handle)))
    } else if err == ERROR_FILE_NOT_FOUND || (allow_access_denied && err == ERROR_ACCESS_DENIED) {
        Ok(None)
    } else {
        Err(format!(
            "RegOpenKeyExW({hive:?}\\{subkey}) failed with error {}",
            err.0
        ))
    }
}

/// Values and immediate subkey names read from a single registry key.
pub type KeyContents = (BTreeMap<String, RegData>, Vec<String>);

/// Check whether a registry key currently exists.
pub fn key_exists(hive: Hive, key: &str) -> Result<bool> {
    Ok(open_key_read(hive, key, false)?.is_some())
}

/// Read all values and immediate subkey names of `(hive, key)`.
/// Returns `Ok(None)` if the key does not exist (or if `allow_access_denied` and access is denied).
pub fn read_key_contents(
    hive: Hive,
    key: &str,
    allow_access_denied: bool,
) -> Result<Option<KeyContents>> {
    let Some(hkey) = open_key_read(hive, key, allow_access_denied)? else {
        return Ok(None);
    };

    let mut subkey_count: u32 = 0;
    let mut max_subkey_len: u32 = 0;
    let mut value_count: u32 = 0;
    let mut max_value_name_len: u32 = 0;
    let mut max_value_data_len: u32 = 0;

    // SAFETY: `hkey.0` is an open registry key handle.
    let info_err = unsafe {
        RegQueryInfoKeyW(
            hkey.0,
            None,
            None,
            None,
            Some(&mut subkey_count),
            Some(&mut max_subkey_len),
            None,
            Some(&mut value_count),
            Some(&mut max_value_name_len),
            Some(&mut max_value_data_len),
            None,
            None,
        )
    };
    if info_err != ERROR_SUCCESS {
        if allow_access_denied
            && (info_err == ERROR_ACCESS_DENIED || info_err == ERROR_KEY_DELETED)
        {
            return Ok(None);
        }
        return Err(format!(
            "RegQueryInfoKeyW({hive:?}\\{key}) failed with error {}",
            info_err.0
        ));
    }

    // Enumerate subkeys.
    let mut subkeys = Vec::with_capacity(subkey_count as usize);
    let mut name_buf = vec![0u16; (max_subkey_len as usize).saturating_add(16)];
    let mut idx: u32 = 0;
    loop {
        let mut len = name_buf.len() as u32;
        // SAFETY: `hkey.0` is open and `name_buf` has capacity `len`.
        let err = unsafe {
            RegEnumKeyExW(
                hkey.0,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if allow_access_denied && err == ERROR_KEY_DELETED {
            return Ok(None);
        }
        if err == ERROR_MORE_DATA {
            name_buf.resize(name_buf.len().saturating_mul(2).max(256), 0);
            continue;
        }
        if err != ERROR_SUCCESS {
            return Err(format!(
                "RegEnumKeyExW({hive:?}\\{key}, {idx}) failed with error {}",
                err.0
            ));
        }
        subkeys.push(String::from_utf16_lossy(&name_buf[..len as usize]));
        idx += 1;
    }

    // Enumerate values.
    let mut values = BTreeMap::new();
    let mut val_name_buf = vec![0u16; (max_value_name_len as usize).saturating_add(16)];
    let mut val_data_buf = vec![0u8; (max_value_data_len as usize).saturating_add(64)];
    let mut vidx: u32 = 0;
    loop {
        let mut nlen = val_name_buf.len() as u32;
        let mut dlen = val_data_buf.len() as u32;
        let mut kind: u32 = 0;
        // SAFETY: `hkey.0` is open and both buffers have stated capacities.
        let err = unsafe {
            RegEnumValueW(
                hkey.0,
                vidx,
                Some(PWSTR(val_name_buf.as_mut_ptr())),
                &mut nlen,
                None,
                Some(&mut kind),
                Some(val_data_buf.as_mut_ptr()),
                Some(&mut dlen),
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if allow_access_denied && err == ERROR_KEY_DELETED {
            return Ok(None);
        }
        if err == ERROR_MORE_DATA {
            if (dlen as usize) > val_data_buf.len() {
                val_data_buf.resize(dlen as usize + 64, 0);
            } else {
                val_name_buf.resize(val_name_buf.len().saturating_mul(2).max(256), 0);
            }
            continue;
        }
        if err != ERROR_SUCCESS {
            return Err(format!(
                "RegEnumValueW({hive:?}\\{key}, {vidx}) failed with error {}",
                err.0
            ));
        }
        let val_name = String::from_utf16_lossy(&val_name_buf[..nlen as usize]);
        let reg_data = decode_reg_data(kind, &val_data_buf[..dlen as usize]);
        values.insert(val_name, reg_data);
        vidx += 1;
    }

    Ok(Some((values, subkeys)))
}

/// Read a single registry value. Returns `Ok(None)` if the key or value does not exist.
pub fn read_single_value(hive: Hive, key: &str, name: &str) -> Result<Option<RegData>> {
    let Some(hkey) = open_key_read(hive, key, false)? else {
        return Ok(None);
    };
    let wide_name = to_wide_str(name);
    let mut kind = REG_VALUE_TYPE(0);
    let mut data_len: u32 = 0;

    // Query required byte length first.
    // SAFETY: `hkey.0` is open and `wide_name` is NUL-terminated UTF-16.
    let err = unsafe {
        RegQueryValueExW(
            hkey.0,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut data_len),
        )
    };
    if err == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if err != ERROR_SUCCESS && err != ERROR_MORE_DATA {
        return Err(format!(
            "RegQueryValueExW({hive:?}\\{key}\\{name}) failed with error {}",
            err.0
        ));
    }

    let mut buf = vec![0u8; data_len as usize];
    for _ in 0..4 {
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has capacity `len`.
        let err = unsafe {
            RegQueryValueExW(
                hkey.0,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut kind),
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr())
                },
                Some(&mut len),
            )
        };
        if err == ERROR_MORE_DATA {
            buf.resize(len as usize, 0);
            continue;
        }
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if err != ERROR_SUCCESS {
            return Err(format!(
                "RegQueryValueExW({hive:?}\\{key}\\{name}) read failed with error {}",
                err.0
            ));
        }
        buf.truncate(len as usize);
        return Ok(Some(decode_reg_data(kind.0, &buf)));
    }

    Err(format!(
        "RegQueryValueExW({hive:?}\\{key}\\{name}) kept resizing"
    ))
}

/// Create `(hive, key)` if missing and write `(name, data)`.
pub fn write_single_value(hive: Hive, key: &str, name: &str, data: &RegData) -> Result<()> {
    let (root, subkey) = resolve_hive_key(hive, key);
    let wide_subkey = to_wide_str(&subkey);
    let mut handle = HKEY::default();
    // SAFETY: `wide_subkey` is NUL-terminated UTF-16 and `handle` is a valid out pointer.
    let err = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(wide_subkey.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPEN_CREATE_OPTIONS(REG_OPTION_NON_VOLATILE.0),
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            None,
            &mut handle,
            None,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "RegCreateKeyExW({hive:?}\\{subkey}) failed with error {}",
            err.0
        ));
    }
    let owned = OwnedHKey(handle);

    let wide_name = to_wide_str(name);
    let (kind, bytes) = encode_reg_data(data);
    // SAFETY: `owned.0` is open with `KEY_SET_VALUE`, `wide_name` is NUL-terminated UTF-16.
    let set_err = unsafe { RegSetValueExW(owned.0, PCWSTR(wide_name.as_ptr()), Some(0), kind, Some(&bytes)) };
    if set_err != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW({hive:?}\\{subkey}\\{name}) failed with error {}",
            set_err.0
        ));
    }
    Ok(())
}

/// Ensure `(hive, key)` exists (even without values).
pub fn create_key(hive: Hive, key: &str) -> Result<()> {
    let (root, subkey) = resolve_hive_key(hive, key);
    let wide_subkey = to_wide_str(&subkey);
    let mut handle = HKEY::default();
    // SAFETY: `wide_subkey` is NUL-terminated UTF-16.
    let err = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(wide_subkey.as_ptr()),
            Some(0),
            PCWSTR::null(),
            REG_OPEN_CREATE_OPTIONS(REG_OPTION_NON_VOLATILE.0),
            KEY_WRITE,
            None,
            &mut handle,
            None,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "RegCreateKeyExW({hive:?}\\{subkey}) failed with error {}",
            err.0
        ));
    }
    let _ = OwnedHKey(handle);
    Ok(())
}

/// Delete a single value from `(hive, key)`. Returns `Ok(false)` if the key or value was already
/// absent.
pub fn delete_single_value(hive: Hive, key: &str, name: &str) -> Result<bool> {
    let (root, subkey) = resolve_hive_key(hive, key);
    let wide_subkey = to_wide_str(&subkey);
    let mut handle = HKEY::default();
    // SAFETY: `wide_subkey` is NUL-terminated UTF-16.
    let err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(wide_subkey.as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut handle,
        )
    };
    if err == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if err != ERROR_SUCCESS {
        return Err(format!(
            "RegOpenKeyExW({hive:?}\\{subkey}) for delete failed with error {}",
            err.0
        ));
    }
    let owned = OwnedHKey(handle);

    let wide_name = to_wide_str(name);
    // SAFETY: `owned.0` is open with `KEY_SET_VALUE` and `wide_name` is NUL-terminated UTF-16.
    let del_err = unsafe { RegDeleteValueW(owned.0, PCWSTR(wide_name.as_ptr())) };
    if del_err == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if del_err != ERROR_SUCCESS {
        return Err(format!(
            "RegDeleteValueW({hive:?}\\{subkey}\\{name}) failed with error {}",
            del_err.0
        ));
    }
    Ok(true)
}

/// Recursively delete `(hive, key)` and all its subkeys/values using `RegDeleteTreeW`.
/// Refuses to delete a hive root (`key` empty). Returns `Ok(false)` if already absent.
pub fn delete_key_tree(hive: Hive, key: &str) -> Result<bool> {
    let clean = normalize_key_path(key);
    if clean.is_empty() {
        return Err(format!("refusing to delete hive root {hive:?}"));
    }
    let (root, subkey) = resolve_hive_key(hive, &clean);
    let wide_subkey = to_wide_str(&subkey);

    // SAFETY: `subkey` is non-empty and NUL-terminated UTF-16. `RegDeleteTreeW` removes the named
    // subkey and all of its descendants.
    let err = unsafe { RegDeleteTreeW(root, PCWSTR(wide_subkey.as_ptr())) };
    if err == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if err != ERROR_SUCCESS {
        return Err(format!(
            "RegDeleteTreeW({hive:?}\\{subkey}) failed with error {}",
            err.0
        ));
    }
    Ok(true)
}

/// Helper to check whether a key has any subkeys or values (used in test cleanup).
pub fn is_key_empty(hive: Hive, key: &str) -> Result<bool> {
    let Some(hkey) = open_key_read(hive, key, false)? else {
        return Ok(true);
    };
    let mut subkeys: u32 = 0;
    let mut values: u32 = 0;
    // SAFETY: `hkey.0` is open with `KEY_READ` (includes `KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS`).
    let err = unsafe {
        RegQueryInfoKeyW(
            hkey.0,
            None,
            None,
            None,
            Some(&mut subkeys),
            None,
            None,
            Some(&mut values),
            None,
            None,
            None,
            None,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "RegQueryInfoKeyW({hive:?}\\{key}) failed with error {}",
            err.0
        ));
    }
    Ok(subkeys == 0 && values == 0)
}
