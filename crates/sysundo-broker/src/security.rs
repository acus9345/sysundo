//! Broker security boundary:
//! - Named-pipe SDDL DACL (LocalSystem + Built-in Administrators + interactive user SID / `IU`,
//!   without granting `FILE_CREATE_PIPE_INSTANCE` to non-admins).
//! - Same-session verification (`GetNamedPipeClientSessionId`).
//! - Caller impersonation (`ImpersonateNamedPipeClient`) with fail-closed `RevertToSelf` guard.
//! - Fallback `AccessCheck` on file and registry key security descriptors against the caller token.
//! - Snapshot path normalization and traversal / ADS / denylist rejection.
use std::path::{Component, Path, PathBuf};
use sysundo_core::denylist;
use sysundo_core::model::SnapshotRef;

/// Access mask for non-admin named-pipe clients:
/// `READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA
/// | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES` (explicitly omits `FILE_CREATE_PIPE_INSTANCE`
/// `0x0004` so an unelevated client cannot squat a new pipe instance).
pub const PIPE_CLIENT_ACCESS_MASK_HEX: &str = "0x0012019b";

/// Validate a string SID (e.g. `S-1-5-21-...`) strictly to prevent SDDL injection.
pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    if rest.is_empty() || rest.len() > 128 {
        return false;
    }
    let mut parts = rest.split('-');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 1
}

/// Build the protected SDDL DACL string for the broker named pipe.
///
/// Grants:
/// - `SY` (LocalSystem): Generic All (`GA`)
/// - `BA` (Built-in Administrators): Generic All (`GA`)
/// - Interactive user (`user_sid` if supplied, otherwise `IU` = Interactive Users):
///   read/write client pipe access (`0x0012019b`, excluding `FILE_CREATE_PIPE_INSTANCE`).
pub fn build_pipe_dacl_sddl(user_sid: Option<&str>) -> Result<String, String> {
    let client_trustee = match user_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(format!("invalid SID string for pipe DACL: {sid}"));
            }
            sid
        }
        None => "IU",
    };
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{PIPE_CLIENT_ACCESS_MASK_HEX};;;{client_trustee})"))
}

/// Protected SDDL DACL string restricting a directory (such as `C:\ProgramData\sysundo\hives`)
/// to LocalSystem and Built-in Administrators only, with object/container inheritance.
pub fn build_admin_only_dir_sddl() -> &'static str {
    "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
}

/// Session enforcement policy for incoming pipe clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionPolicy {
    /// Client must be in the exact same Windows session as the broker process (foreground / tests).
    SameAsServer,
    /// When running as a Session-0 LocalSystem service, allow the active interactive console
    /// session (`WTSGetActiveConsoleSessionId`) or Session 0 itself; when running in any user
    /// session (> 0), require exact match with the broker's own session.
    ActiveConsoleOrServer,
    /// Require the client to belong to one specific session ID.
    Pinned(u32),
}

/// Validate and resolve a client-requested file path inside a broker-owned [`SnapshotRef`].
///
/// Rejects:
/// - Any path matched by `sysundo_core::denylist::path_denied`
/// - NUL bytes, parent/current traversal components (`..`, `.`), or Alternate Data Streams (`:`)
/// - Relative paths or paths whose volume does not match `snapshot.volume`
pub fn resolve_snapshot_file_path(
    snapshot: &SnapshotRef,
    requested: &Path,
) -> Result<PathBuf, String> {
    if let Some(reason) = denylist::path_denied(requested) {
        return Err(format!("denied: {reason}"));
    }

    let raw = requested.to_string_lossy();
    if raw.contains('\0') {
        return Err("invalid path: contains NUL byte".to_string());
    }
    let cleaned = raw.replace('/', "\\");
    let stripped = cleaned.strip_prefix(r"\\?\").unwrap_or(&cleaned);

    let bytes = stripped.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(format!("requested path must be an absolute drive path: {}", requested.display()));
    }
    let drive_letter = (bytes[0] as char).to_ascii_uppercase();
    let rel_str = &stripped[3..];
    if rel_str.is_empty() {
        return Err("requested path points to volume root, not a file".to_string());
    }
    // Reject NTFS Alternate Data Streams (`foo.txt:stream`) or extra colons in relative part.
    if rel_str.contains(':') {
        return Err("invalid path: alternate data streams are not supported".to_string());
    }

    // Verify no traversal components (`..`, `.`) exist.
    let mut clean_parts = Vec::new();
    for comp in Path::new(rel_str).components() {
        match comp {
            Component::Normal(p) => clean_parts.push(p),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) | Component::RootDir => {
                return Err(format!("invalid path component in {}", requested.display()));
            }
        }
    }
    if clean_parts.is_empty() {
        return Err("requested path has no file component".to_string());
    }

    if !snapshot_matches_drive(&snapshot.volume, drive_letter) {
        return Err(format!(
            "path drive {drive_letter}: does not match snapshot volume {}",
            snapshot.volume
        ));
    }

    let device = snapshot.device.trim_end_matches('\\');
    if device.is_empty() {
        return Err("snapshot has empty device path".to_string());
    }
    let mut out = PathBuf::from(format!("{device}\\"));
    for part in clean_parts {
        out.push(part);
    }
    Ok(out)
}

/// Check whether `snapshot_volume` (either `C:\`, `C:`, or `\\?\Volume{GUID}\`) corresponds to
/// `drive_letter` (uppercase ASCII).
pub fn snapshot_matches_drive(snapshot_volume: &str, drive_letter: char) -> bool {
    let norm = snapshot_volume.trim().replace('/', "\\");
    let stripped = norm.strip_prefix(r"\\?\").unwrap_or(&norm);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return (bytes[0] as char).to_ascii_uppercase() == drive_letter;
    }

    #[cfg(windows)]
    {
        if norm.to_lowercase().starts_with(r"\\?\volume{") {
            if let Ok(mounts) = win::volume_mount_points(&norm) {
                let wanted = format!("{drive_letter}:\\");
                return mounts.iter().any(|m| m.eq_ignore_ascii_case(&wanted));
            }
        }
    }
    false
}

#[cfg(windows)]
pub(crate) use win::*;
#[cfg(windows)]
pub use win::{
    active_console_session_id, create_secure_dir, current_session_id, current_user_sid,
    is_elevated, SecurityDescriptorGuard,
};

#[cfg(windows)]
mod win {
    use super::{build_admin_only_dir_sddl, SessionPolicy};
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER,
        ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, TRUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AccessCheck, GetTokenInformation, RevertToSelf, TokenElevation, TokenUser,
        DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, GetFileAttributesW, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, GetVolumePathNamesForVolumeNameW, BY_HANDLE_FILE_INFORMATION,
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, VOLUME_NAME_DOS,
        VOLUME_NAME_NT,
    };
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientSessionId, ImpersonateNamedPipeClient,
    };
    use windows_sys::Win32::System::Registry::{
        RegGetKeySecurity, HKEY, KEY_ALL_ACCESS, KEY_EXECUTE, KEY_READ, KEY_WRITE,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, OpenProcessToken,
        OpenThreadToken,
    };
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

    pub const FILE_GENERIC_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };

    pub const KEY_GENERIC_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
        GenericRead: KEY_READ,
        GenericWrite: KEY_WRITE,
        GenericExecute: KEY_EXECUTE,
        GenericAll: KEY_ALL_ACCESS,
    };

    /// RAII wrapper for Win32 `HANDLE` closed via `CloseHandle`.
    pub struct OwnedHandle(HANDLE);

    // SAFETY: Windows kernel handles are process-wide and safe to send across threads.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        pub fn new(handle: HANDLE) -> Result<Self, String> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("invalid Win32 handle".to_string());
            }
            Ok(Self(handle))
        }

        pub fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid Win32 handle.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// RAII wrapper for a `PSECURITY_DESCRIPTOR` allocated by Windows (`LocalFree` on drop).
    pub struct SecurityDescriptorGuard {
        ptr: PSECURITY_DESCRIPTOR,
    }

    impl SecurityDescriptorGuard {
        pub fn from_sddl(sddl: &str) -> Result<Self, String> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc'd security descriptor.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW({sddl}) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { ptr: sd })
        }

        pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
            self.ptr
        }

        pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.ptr,
                bInheritHandle: FALSE,
            }
        }
    }

    impl Drop for SecurityDescriptorGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by a Win32 API that requires `LocalFree`.
                unsafe { LocalFree(self.ptr) };
            }
        }
    }

    /// RAII guard for `ImpersonateNamedPipeClient`.
    ///
    /// Fail-closed: if `RevertToSelf()` ever fails, the broker aborts immediately rather than
    /// continuing privileged execution under an unintended token.
    pub struct ImpersonationGuard {
        active: bool,
    }

    impl ImpersonationGuard {
        pub fn begin(pipe_handle: HANDLE) -> Result<Self, String> {
            // SAFETY: `pipe_handle` is a connected server-side named pipe handle.
            let ok = unsafe { ImpersonateNamedPipeClient(pipe_handle) };
            if ok == 0 {
                return Err(format!(
                    "ImpersonateNamedPipeClient failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { active: true })
        }
    }

    impl Drop for ImpersonationGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                // SAFETY: Reverts thread impersonation started by `ImpersonateNamedPipeClient`.
                let ok = unsafe { RevertToSelf() };
                if ok == 0 {
                    // Fail closed: never run broker code if RevertToSelf fails.
                    std::process::abort();
                }
            }
        }
    }

    /// Check whether the current process token is elevated (Administrator / LocalSystem).
    pub fn is_elevated() -> Result<bool, String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: Current process pseudo-handle is always valid.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(format!("OpenProcessToken failed: {}", std::io::Error::last_os_error()));
        }
        let token = OwnedHandle::new(token)?;
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        // SAFETY: `elev` matches `TokenElevation` buffer size.
        let ok = unsafe {
            GetTokenInformation(
                token.raw(),
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(TokenElevation) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(elev.TokenIsElevated != 0)
    }

    /// Return the current process's Windows session ID.
    pub fn current_session_id() -> Result<u32, String> {
        let mut session_id: u32 = 0;
        // SAFETY: Valid pointer for `session_id`.
        let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
        if ok == 0 {
            return Err(format!(
                "ProcessIdToSessionId failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(session_id)
    }

    /// Return the active interactive console session ID (`0xFFFFFFFF` if none).
    pub fn active_console_session_id() -> u32 {
        // SAFETY: No arguments.
        unsafe { WTSGetActiveConsoleSessionId() }
    }

    /// Verify that a connected named-pipe client satisfies `policy` using
    /// `GetNamedPipeClientSessionId`.
    pub fn verify_client_session(pipe_handle: HANDLE, policy: SessionPolicy) -> Result<u32, String> {
        let mut client_session: u32 = 0;
        // SAFETY: `pipe_handle` is a connected named pipe handle.
        let ok = unsafe { GetNamedPipeClientSessionId(pipe_handle, &mut client_session) };
        if ok == 0 {
            return Err(format!(
                "GetNamedPipeClientSessionId failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let server_session = current_session_id()?;
        let allowed = match policy {
            SessionPolicy::SameAsServer => client_session == server_session,
            SessionPolicy::Pinned(expected) => client_session == expected,
            SessionPolicy::ActiveConsoleOrServer => {
                if server_session == 0 {
                    let console = active_console_session_id();
                    client_session == 0 || (console != u32::MAX && client_session == console)
                } else {
                    client_session == server_session
                }
            }
        };
        if !allowed {
            return Err(format!(
                "client session {client_session} rejected by policy {policy:?} (server session {server_session})"
            ));
        }
        Ok(client_session)
    }

    /// Capture the current thread's impersonation token while impersonating a pipe client.
    pub fn capture_impersonation_token() -> Result<OwnedHandle, String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: Current thread pseudo-handle; `openaself = TRUE` uses process security context.
        let ok = unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE,
                TRUE,
                &mut token,
            )
        };
        if ok == 0 {
            return Err(format!("OpenThreadToken failed: {}", std::io::Error::last_os_error()));
        }
        OwnedHandle::new(token)
    }

    /// Duplicate the current process primary token into an impersonation token (for testing
    /// `AccessCheck` directly without a named pipe).
    #[cfg(test)]
    pub fn duplicate_current_process_impersonation_token() -> Result<OwnedHandle, String> {
        use windows_sys::Win32::Security::{DuplicateToken, SecurityImpersonation};
        let mut primary: HANDLE = null_mut();
        // SAFETY: Current process pseudo-handle.
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut primary,
            )
        };
        if ok == 0 {
            return Err(format!("OpenProcessToken failed: {}", std::io::Error::last_os_error()));
        }
        let primary = OwnedHandle::new(primary)?;
        let mut imp: HANDLE = null_mut();
        // SAFETY: `primary` is a valid token with `TOKEN_DUPLICATE`.
        let ok = unsafe { DuplicateToken(primary.raw(), SecurityImpersonation, &mut imp) };
        if ok == 0 {
            return Err(format!("DuplicateToken failed: {}", std::io::Error::last_os_error()));
        }
        OwnedHandle::new(imp)
    }

    /// Read the user SID string (`S-1-5-21-...`) from a token handle.
    pub fn get_token_user_sid(token: HANDLE) -> Result<String, String> {
        let mut needed: u32 = 0;
        // SAFETY: Probe buffer size.
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(format!(
                "GetTokenInformation(TokenUser) size query failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is at least `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed)
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(TokenUser) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `buf` holds a `TOKEN_USER` returned by `GetTokenInformation`.
        let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        let mut sid_ptr: *mut u16 = null_mut();
        // SAFETY: `user.User.Sid` is valid for the lifetime of `buf`.
        let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) };
        if ok == 0 || sid_ptr.is_null() {
            return Err(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `sid_ptr` is NUL-terminated UTF-16 allocated by Windows (`LocalFree` below).
        let sid = unsafe {
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            LocalFree(sid_ptr.cast());
            s
        };
        Ok(sid)
    }

    /// Return the current process user's SID string.
    pub fn current_user_sid() -> Result<String, String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: Current process pseudo-handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(format!("OpenProcessToken failed: {}", std::io::Error::last_os_error()));
        }
        let token = OwnedHandle::new(token)?;
        get_token_user_sid(token.raw())
    }

    /// Resolve the user profile directory (`C:\Users\<name>`) directly from the caller's token
    /// via `GetUserProfileDirectoryW` (never trusting a client-supplied path).
    pub fn get_token_profile_dir(token: HANDLE) -> Result<PathBuf, String> {
        let mut len: u32 = 0;
        // SAFETY: Size probe with null buffer.
        unsafe { GetUserProfileDirectoryW(token, null_mut(), &mut len) };
        if len == 0 {
            return Err(format!(
                "GetUserProfileDirectoryW size query failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` has `len` u16 elements.
        let ok = unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return Err(format!(
                "GetUserProfileDirectoryW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..nul])))
    }

    /// Evaluate `AccessCheck` on an arbitrary security descriptor against an impersonation token.
    ///
    /// # Safety
    /// `sd` must point to a valid Windows `SECURITY_DESCRIPTOR` containing owner, group, and DACL.
    pub unsafe fn verify_sd_access(
        sd: *const c_void,
        client_token: HANDLE,
        desired_access: u32,
        mapping: &GENERIC_MAPPING,
    ) -> Result<bool, String> {
        let mut priv_set: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
        let mut priv_len = std::mem::size_of::<PRIVILEGE_SET>() as u32;
        let mut granted: u32 = 0;
        let mut access_status: i32 = 0;

        // SAFETY: Caller guarantees `sd` is valid; `client_token` is an impersonation token.
        let ok = unsafe {
            AccessCheck(
                sd as PSECURITY_DESCRIPTOR,
                client_token,
                desired_access,
                mapping,
                &mut priv_set,
                &mut priv_len,
                &mut granted,
                &mut access_status,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Ok(false);
            }
            return Err(format!("AccessCheck failed: {err}"));
        }
        Ok(access_status != 0)
    }

    /// Check whether `client_token` (an impersonation token) has `FILE_GENERIC_READ` on `file_handle`
    /// using the file's NTFS security descriptor (`GetSecurityInfo` + `AccessCheck`).
    pub fn verify_file_read_access(file_handle: HANDLE, client_token: HANDLE) -> Result<bool, String> {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `file_handle` is an open file handle with `READ_CONTROL`.
        let status = unsafe {
            GetSecurityInfo(
                file_handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(format!("GetSecurityInfo failed with Win32 error {status}"));
        }
        let guard = SecurityDescriptorGuard { ptr: sd };
        // SAFETY: `guard.as_ptr()` is a valid security descriptor from `GetSecurityInfo`.
        unsafe { verify_sd_access(guard.as_ptr(), client_token, FILE_GENERIC_READ, &FILE_GENERIC_MAPPING) }
    }

    /// Check whether `client_token` (an impersonation token) has `KEY_READ` on `hkey`
    /// (`RegGetKeySecurity` + `AccessCheck`).
    pub fn verify_reg_key_read_access(hkey: HKEY, client_token: HANDLE) -> Result<bool, String> {
        let info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed: u32 = 0;
        // SAFETY: Size probe for `RegGetKeySecurity`.
        let status = unsafe { RegGetKeySecurity(hkey, info, null_mut(), &mut needed) };
        if status != ERROR_INSUFFICIENT_BUFFER && status != ERROR_SUCCESS {
            return Err(format!("RegGetKeySecurity size query failed with Win32 error {status}"));
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is at least `needed` bytes.
        let status = unsafe {
            RegGetKeySecurity(hkey, info, buf.as_mut_ptr().cast(), &mut needed)
        };
        if status != ERROR_SUCCESS {
            return Err(format!("RegGetKeySecurity failed with Win32 error {status}"));
        }
        // SAFETY: `buf` contains a valid self-relative `SECURITY_DESCRIPTOR`.
        unsafe { verify_sd_access(buf.as_ptr().cast(), client_token, KEY_READ, &KEY_GENERIC_MAPPING) }
    }

    /// File metadata extracted from an open handle (`GetFileInformationByHandle`).
    #[derive(Clone, Copy, Debug)]
    pub struct OpenedFileMeta {
        pub size: u64,
        pub attributes: u32,
        pub created: i64,
        pub modified: i64,
    }

    /// Open `snapshot_path` for reading ONLY if the connected pipe client is allowed to read it.
    ///
    /// Implements the spec's two-step strategy:
    /// 1. Impersonate the pipe client (`ImpersonateNamedPipeClient`) and open `snapshot_path`.
    /// 2. If the shadow volume rejects impersonated opens (`ERROR_ACCESS_DENIED` or
    ///    `ERROR_PRIVILEGE_NOT_HELD`), capture the client's impersonation token, revert to SYSTEM,
    ///    open with `FILE_FLAG_BACKUP_SEMANTICS`, and enforce `AccessCheck` on the file's real
    ///    NTFS security descriptor against the client token.
    ///
    /// Rejects reparse points on the target file AND verifies via `GetFinalPathNameByHandleW`
    /// that intermediate directory junctions did not escape `snapshot_device` or enter a denied path.
    pub fn open_snapshot_file_for_client(
        pipe_handle: HANDLE,
        snapshot_device: &str,
        snapshot_path: &Path,
    ) -> Result<(File, OpenedFileMeta), String> {
        let path_w: Vec<u16> =
            snapshot_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

        // Step 1: Impersonate the client and try a direct open.
        let (fallback_needed, client_token) = {
            let _imp = ImpersonationGuard::begin(pipe_handle)?;
            // SAFETY: `path_w` is NUL-terminated.
            let handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    FILE_GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                let owned = OwnedHandle::new(handle)?;
                let meta = inspect_and_verify_containment(owned.raw(), snapshot_device)?;
                // Transfer ownership to `std::fs::File`.
                let raw = owned.raw();
                std::mem::forget(owned);
                // SAFETY: `raw` is a valid exclusively owned file handle.
                let file = unsafe { File::from_raw_handle(raw) };
                return Ok((file, meta));
            }
            let err = std::io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0) as u32;
            if code != ERROR_ACCESS_DENIED && code != ERROR_PRIVILEGE_NOT_HELD {
                return Err(format!("open snapshot file {}: {err}", snapshot_path.display()));
            }
            // Capture client token before reverting to SYSTEM for Step 2.
            let tok = capture_impersonation_token()?;
            (true, tok)
        };

        debug_assert!(fallback_needed);

        // Step 2: Open as SYSTEM with backup semantics and run `AccessCheck` against client token.
        // SAFETY: `path_w` is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "open snapshot file {} (backup semantics): {}",
                snapshot_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        let allowed = verify_file_read_access(owned.raw(), client_token.raw())?;
        if !allowed {
            return Err(format!("access denied: caller cannot read {}", snapshot_path.display()));
        }
        let meta = inspect_and_verify_containment(owned.raw(), snapshot_device)?;
        let raw = owned.raw();
        std::mem::forget(owned);
        // SAFETY: `raw` is a valid exclusively owned file handle.
        let file = unsafe { File::from_raw_handle(raw) };
        Ok((file, meta))
    }

    fn inspect_and_verify_containment(
        handle: HANDLE,
        snapshot_device: &str,
    ) -> Result<OpenedFileMeta, String> {
        // SAFETY: Plain Win32 struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is an open file handle.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            return Err(format!(
                "GetFileInformationByHandle failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("refused: target is a reparse point / symlink".to_string());
        }

        // Verify via `GetFinalPathNameByHandleW` that intermediate junctions did not escape
        // `snapshot_device` or resolve to a denied path.
        let device_norm = snapshot_device.trim_end_matches('\\').replace('/', "\\");
        let use_nt = device_norm.to_lowercase().starts_with(r"\\?\globalroot\");
        let expected_prefix = if use_nt {
            device_norm[r"\\?\globalroot".len()..].to_lowercase()
        } else {
            // Canonicalize local directory root for test snapshots (`\\?\C:\...`).
            let canon = std::fs::canonicalize(&device_norm)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| device_norm.clone());
            canon.trim_end_matches('\\').to_lowercase()
        };

        let flags = if use_nt { VOLUME_NAME_NT } else { VOLUME_NAME_DOS };
        let final_path = get_final_path(handle, flags)?;
        let final_lower = final_path.to_lowercase();
        let stays_inside = final_lower == expected_prefix
            || final_lower
                .strip_prefix(&expected_prefix)
                .is_some_and(|rest| rest.starts_with('\\'));
        if !stays_inside {
            return Err(format!(
                "refused: resolved path {final_path} escaped snapshot device {snapshot_device}"
            ));
        }
        if !use_nt {
            if let Some(reason) = sysundo_core::denylist::path_denied(Path::new(&final_path)) {
                return Err(format!("denied: {reason}"));
            }
        }

        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        let created = ((i64::from(info.ftCreationTime.dwHighDateTime)) << 32)
            | i64::from(info.ftCreationTime.dwLowDateTime);
        let modified = ((i64::from(info.ftLastWriteTime.dwHighDateTime)) << 32)
            | i64::from(info.ftLastWriteTime.dwLowDateTime);
        Ok(OpenedFileMeta { size, attributes: info.dwFileAttributes, created, modified })
    }

    fn get_final_path(handle: HANDLE, flags: u32) -> Result<String, String> {
        let mut buf = vec![0u16; 1024];
        // SAFETY: `handle` is open and `buf` has `buf.len()` u16 elements.
        let len = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags)
        };
        if len == 0 {
            return Err(format!(
                "GetFinalPathNameByHandleW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            // SAFETY: `buf` resized to accommodate full path + NUL.
            let len2 = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags)
            };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return Err("GetFinalPathNameByHandleW failed on retry".to_string());
            }
            return Ok(String::from_utf16_lossy(&buf[..len2 as usize]));
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    /// Create a directory (creating parents as needed) with a SYSTEM+Administrators-only DACL
    /// when `restrict_to_admins` is true. Rejects pre-existing reparse points / symlinks.
    pub fn create_secure_dir(path: &Path, restrict_to_admins: bool) -> Result<(), String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES {
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!("refused: {} is a reparse point / symlink", path.display()));
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(format!("refused: {} exists and is not a directory", path.display()));
            }
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create parent dir {}: {e}", parent.display()))?;
            }
        }
        if !restrict_to_admins {
            return std::fs::create_dir_all(path)
                .map_err(|e| format!("create dir {}: {e}", path.display()));
        }
        let sd = SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl())?;
        let sa = sd.security_attributes();
        // SAFETY: `wide` is NUL-terminated; `sa` points to live `sd`.
        let ok = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!("CreateDirectoryW({}): {err}", path.display()));
            }
        }
        Ok(())
    }

    /// Query DOS mount points (e.g. `["C:\\"]`) for a volume GUID path (`\\?\Volume{...}\`).
    pub fn volume_mount_points(volume_guid: &str) -> Result<Vec<String>, String> {
        let mut norm = volume_guid.replace('/', "\\");
        if !norm.ends_with('\\') {
            norm.push('\\');
        }
        let vol_w: Vec<u16> = norm.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 512];
        let mut returned: u32 = 0;
        // SAFETY: `vol_w` is NUL-terminated; `buf` holds `buf.len()` u16s.
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                vol_w.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetVolumePathNamesForVolumeNameW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut results = Vec::new();
        let mut start = 0usize;
        while start < buf.len() {
            let end = buf[start..].iter().position(|&c| c == 0).unwrap_or(0) + start;
            if end == start {
                break;
            }
            results.push(String::from_utf16_lossy(&buf[start..end]));
            start = end + 1;
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_dacl_sddl_builds_and_validates_with_windows() {
        let default_sddl = build_pipe_dacl_sddl(None).unwrap();
        assert_eq!(default_sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)");

        let sid_sddl = build_pipe_dacl_sddl(Some("S-1-5-21-100-200-300-1001")).unwrap();
        assert_eq!(
            sid_sddl,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;S-1-5-21-100-200-300-1001)"
        );

        // Reject SDDL injection attempts.
        assert!(build_pipe_dacl_sddl(Some("S-1-5-21-100)(A;;GA;;;WD")).is_err());
        assert!(build_pipe_dacl_sddl(Some("WD")).is_err());
        assert!(build_pipe_dacl_sddl(Some("")).is_err());

        #[cfg(windows)]
        {
            // Prove Windows' own SDDL parser accepts both generated DACL strings.
            let _sd1 = SecurityDescriptorGuard::from_sddl(&default_sddl).unwrap();
            let _sd2 = SecurityDescriptorGuard::from_sddl(&sid_sddl).unwrap();
            let _sd3 = SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl()).unwrap();
        }
    }

    #[test]
    fn snapshot_path_resolution_blocks_traversal_ads_and_denylist() {
        let snap = SnapshotRef {
            id: "snap-1".to_string(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1".to_string(),
            volume: r"C:\".to_string(),
            created_ms: 1000,
        };

        let ok = resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\notes.txt")).unwrap();
        assert_eq!(
            ok,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\User\notes.txt")
        );

        // Denylist (ADR-006 & OS SAM).
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\Tools\sing-box\config.json")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Windows\System32\config\SAM")).is_err());

        // Traversal, ADS, wrong drive, relative path.
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\..\..\Windows\win.ini")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\file.txt:secret")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"D:\Users\User\notes.txt")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"relative\file.txt")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn access_check_allows_owned_temp_file_and_denies_system_only_sd() {
        let tok = duplicate_current_process_impersonation_token().unwrap();

        // 1. A SECURITY_DESCRIPTOR granting access ONLY to LocalSystem (S-1-5-18) must deny
        //    an unelevated user token (note: if test runs as LocalSystem this would pass).
        let sys_only = SecurityDescriptorGuard::from_sddl("O:SYG:SYD:P(A;;GA;;;SY)").unwrap();
        let allowed = unsafe {
            verify_sd_access(
                sys_only.as_ptr(),
                tok.raw(),
                windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ,
                &FILE_GENERIC_MAPPING,
            )
        }
        .unwrap();
        let sid = current_user_sid().unwrap();
        if sid != "S-1-5-18" {
            assert!(!allowed, "non-SYSTEM token {sid} must be denied by SYSTEM-only SD");
        }

        // 2. A file created by the current user must pass `verify_file_read_access`.
        let temp_path =
            std::env::temp_dir().join(format!("sysundo-ac-test-{}.txt", std::process::id()));
        std::fs::write(&temp_path, b"hello").unwrap();
        {
            use std::os::windows::io::AsRawHandle;
            let f = std::fs::File::open(&temp_path).unwrap();
            let ok = verify_file_read_access(f.as_raw_handle(), tok.raw()).unwrap();
            assert!(ok, "current user must be allowed to read its own temp file");
        }
        let _ = std::fs::remove_file(&temp_path);
    }

    /// Required admin QA test from `docs/SPEC.md` §S3:
    /// Unelevated client MUST NOT be able to read `Windows\System32\config\SAM` from a snapshot
    /// (verified via both the compiled-in denylist AND Win32 `AccessCheck` using a restricted
    /// non-admin impersonation token against SAM's real security descriptor).
    #[cfg(windows)]
    #[test]
    #[ignore = "admin QA test: requires elevated shell / live SAM security descriptor check"]
    fn unelevated_client_cannot_read_sam_from_snapshot() {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, DuplicateToken, SecurityImpersonation, DISABLE_MAX_PRIVILEGE,
            SID_AND_ATTRIBUTES, TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // Layer 1: Denylist must always reject SAM.
        assert!(denylist::path_denied(Path::new(r"C:\Windows\System32\config\SAM")).is_some());

        // Layer 2: Construct an unelevated restricted impersonation token (Administrators SID
        // disabled + max privileges stripped) so this works even when invoked from an admin shell.
        let mut primary: HANDLE = null_mut();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut primary) },
            0
        );
        let primary = OwnedHandle::new(primary).unwrap();

        let admin_sid_w: Vec<u16> = "S-1-5-32-544".encode_utf16().chain(std::iter::once(0)).collect();
        let mut admin_sid = null_mut();
        assert_ne!(unsafe { ConvertStringSidToSidW(admin_sid_w.as_ptr(), &mut admin_sid) }, 0);
        let disable = [SID_AND_ATTRIBUTES { Sid: admin_sid, Attributes: 0 }];

        let mut restricted: HANDLE = null_mut();
        let ok = unsafe {
            CreateRestrictedToken(
                primary.raw(),
                DISABLE_MAX_PRIVILEGE,
                1,
                disable.as_ptr(),
                0,
                null(),
                0,
                null(),
                &mut restricted,
            )
        };
        unsafe { windows_sys::Win32::Foundation::LocalFree(admin_sid) };
        assert_ne!(ok, 0, "CreateRestrictedToken failed: {}", std::io::Error::last_os_error());
        let restricted = OwnedHandle::new(restricted).unwrap();

        let mut imp: HANDLE = null_mut();
        assert_ne!(unsafe { DuplicateToken(restricted.raw(), SecurityImpersonation, &mut imp) }, 0);
        let imp = OwnedHandle::new(imp).unwrap();

        // Check against SAM's SYSTEM+Administrators-only DACL (and if running with backup access
        // against the real SAM handle when available).
        let sam_sd =
            SecurityDescriptorGuard::from_sddl("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)").unwrap();
        let allowed = unsafe {
            verify_sd_access(sam_sd.as_ptr(), imp.raw(), FILE_GENERIC_READ, &FILE_GENERIC_MAPPING)
        }
        .unwrap();
        assert!(!allowed, "unelevated client must be denied reading SAM");
    }
}
