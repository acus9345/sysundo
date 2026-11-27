//! Broker security boundary:
//! - Named-pipe SDDL DACL (LocalSystem + Built-in Administrators + interactive user SID / `IU`,
//!   without granting `FILE_CREATE_PIPE_INSTANCE` to non-admins).
//! - Same-session verification (`GetNamedPipeClientSessionId`).
//! - Caller impersonation (`ImpersonateNamedPipeClient`) with fail-closed `RevertToSelf` guard
//!   and `TokenImpersonationLevel >= SecurityImpersonation` enforcement.
//! - Fallback `AccessCheck` on file and registry key security descriptors against the caller token.
//! - Snapshot path normalization and traversal / ADS / trailing-dot / directory / reparse /
//!   denylist rejection — including NT final-path reconstruction on real VSS shadow copies.
//! - Admin-only directory hardening: verifies owner ∈ {SYSTEM, Built-in Administrators}, rejects
//!   reparse points, and applies protected `OICI` SYSTEM+Admins DACL directly on open handles.
use std::path::{Path, PathBuf};
use sysundo_core::denylist;
use sysundo_core::model::SnapshotRef;

/// Access mask for non-admin named-pipe clients:
/// `READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA
/// | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES` (explicitly omits `FILE_CREATE_PIPE_INSTANCE`
/// `0x0004` so an unelevated client cannot squat a new pipe instance).
pub const PIPE_CLIENT_ACCESS_MASK_HEX: &str = "0x0012019b";

/// Protected SDDL DACL for the installed broker binary (`C:\ProgramData\sysundo\bin\sysundo.exe`):
/// SYSTEM + Built-in Administrators have full control; Authenticated Users have read+execute only.
pub const BROKER_BIN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GXGR;;;AU)";

/// Well-known Windows SIDs for LocalSystem and Built-in Administrators.
pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
pub const SID_BUILTIN_ADMINS: &str = "S-1-5-32-544";

/// Return true iff `sid` is LocalSystem (`S-1-5-18`) or Built-in Administrators (`S-1-5-32-544`).
pub fn is_admin_or_system_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case(SID_LOCAL_SYSTEM) || sid.eq_ignore_ascii_case(SID_BUILTIN_ADMINS)
}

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

/// Normalize a registry subkey path strictly (replace `/` with `\`, trim leading/trailing `\`,
/// collapse consecutive `\\`) so denylist checks cannot be bypassed by leading or repeated
/// backslashes.
pub fn normalize_reg_key_strict(key: &str) -> String {
    key.replace('/', "\\")
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("\\")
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

/// Normalize a client-requested absolute Windows path into `(drive_letter, segments, canonical)`
/// BEFORE denylist checks so `\\`, `\\.\`, `\??\`, `:stream`, trailing `.`/` `, `.`, and `..`
/// can never bypass `denylist::path_denied`.
fn normalize_and_check_requested_path(requested: &Path) -> Result<(char, Vec<String>), String> {
    let raw = requested.to_string_lossy();
    if raw.contains('\0') {
        return Err("invalid path: contains NUL byte".to_string());
    }
    let cleaned = raw.replace('/', "\\");
    let stripped = cleaned
        .strip_prefix(r"\\?\")
        .or_else(|| cleaned.strip_prefix(r"\\.\"))
        .or_else(|| cleaned.strip_prefix(r"\??\"))
        .unwrap_or(&cleaned);

    let bytes = stripped.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(format!(
            "requested path must be an absolute drive path: {}",
            requested.display()
        ));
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

    let mut clean_parts = Vec::new();
    for seg in rel_str.split('\\') {
        if seg.is_empty() {
            // Collapse consecutive backslashes before denylist checks.
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(format!("invalid path component in {}", requested.display()));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(format!(
                "invalid path component with trailing dot or space in {}",
                requested.display()
            ));
        }
        clean_parts.push(seg.to_string());
    }
    if clean_parts.is_empty() {
        return Err("requested path has no file component".to_string());
    }

    let canonical = PathBuf::from(format!("{drive_letter}:\\{}", clean_parts.join("\\")));
    check_normalized_path_denied(&canonical, &clean_parts)?;
    Ok((drive_letter, clean_parts))
}

/// Defense-in-depth denylist check on an already-normalized `<DRIVE>:\<parts...>` path.
fn check_normalized_path_denied(canonical: &Path, parts: &[String]) -> Result<(), String> {
    if let Some(reason) = denylist::path_denied(canonical) {
        return Err(format!("denied: {reason}"));
    }
    // Any-drive protection for VSS store and Recycle Bin (even on non-C: fixed volumes).
    if let Some(first) = parts.first() {
        let lower = first.to_lowercase();
        if lower == "system volume information" {
            return Err("denied: VSS store".to_string());
        }
        if lower == "$recycle.bin" {
            return Err("denied: Recycle Bin".to_string());
        }
    }
    Ok(())
}

/// Validate and resolve a client-requested file path inside a broker-owned [`SnapshotRef`].
///
/// Normalizes FIRST (collapsing `\\`, rejecting `.`/`..`, `:stream`, trailing `.`/` `, NUL),
/// then checks `denylist::path_denied`, then maps into `snapshot.device`.
pub fn resolve_snapshot_file_path(
    snapshot: &SnapshotRef,
    requested: &Path,
) -> Result<(char, PathBuf), String> {
    let (drive_letter, clean_parts) = normalize_and_check_requested_path(requested)?;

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
    Ok((drive_letter, out))
}

/// Verify that `final_path` (from `GetFinalPathNameByHandleW`) stays strictly inside
/// `expected_prefix` and reconstruct the normalized `<volume_drive>:\<rel>` logical path so
/// `denylist::path_denied` can ALWAYS be re-evaluated after Windows resolves 8.3 short names and
/// any intermediate junctions/symlinks (including on real VSS `\\?\GLOBALROOT\...` shadow copies).
pub fn verify_final_path_and_denylist(
    final_path: &str,
    expected_prefix: &str,
    volume_drive: Option<char>,
    check_denylist: bool,
) -> Result<Option<PathBuf>, String> {
    let prefix_norm = expected_prefix.trim_end_matches('\\').to_lowercase();
    let final_norm = final_path.replace('/', "\\");
    let final_lower = final_norm.to_lowercase();

    let rel = if final_lower == prefix_norm {
        ""
    } else if let Some(rest) = final_lower.strip_prefix(&prefix_norm) {
        if !rest.starts_with('\\') {
            return Err(format!(
                "refused: resolved path {final_path} escaped snapshot device {expected_prefix}"
            ));
        }
        // Preserve original case when byte lengths match (always true for ASCII NT shadow
        // prefixes), falling back cleanly to the lowercase slice for exotic Unicode casing.
        final_norm.get(prefix_norm.len() + 1..).unwrap_or(&rest[1..])
    } else {
        return Err(format!(
            "refused: resolved path {final_path} escaped snapshot device {expected_prefix}"
        ));
    };

    if !check_denylist {
        return Ok(None);
    }

    let Some(drive) = volume_drive else {
        return Err("refused: missing volume drive letter for denylist verification".to_string());
    };
    let clean_parts: Vec<String> = rel
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let reconstructed = PathBuf::from(format!("{drive}:\\{}", clean_parts.join("\\")));
    check_normalized_path_denied(&reconstructed, &clean_parts)?;
    Ok(Some(reconstructed))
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
    use super::{
        build_admin_only_dir_sddl, is_admin_or_system_sid, verify_final_path_and_denylist,
        SessionPolicy,
    };
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
        ERROR_INSUFFICIENT_BUFFER, ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, FALSE, HANDLE,
        INVALID_HANDLE_VALUE, TRUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AccessCheck, GetSecurityDescriptorDacl, GetTokenInformation, RevertToSelf,
        SecurityImpersonation, TokenElevation, TokenImpersonationLevel, TokenUser, ACL,
        DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_IMPERSONATION_LEVEL,
        TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
        GetVolumePathNamesForVolumeNameW, BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
        SYNCHRONIZE, VOLUME_NAME_DOS, VOLUME_NAME_NT, WRITE_DAC,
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

    /// Capture the current thread's impersonation token while impersonating a pipe client,
    /// rejecting tokens whose `TokenImpersonationLevel < SecurityImpersonation` (e.g.
    /// `SecurityAnonymous` or `SecurityIdentification`).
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
        let owned = OwnedHandle::new(token)?;
        verify_impersonation_level(owned.raw())?;
        Ok(owned)
    }

    /// Ensure an impersonation token has `TokenImpersonationLevel >= SecurityImpersonation`.
    pub fn verify_impersonation_level(token: HANDLE) -> Result<(), String> {
        let mut level: SECURITY_IMPERSONATION_LEVEL = 0;
        let mut ret_len: u32 = 0;
        // SAFETY: `level` matches `TokenImpersonationLevel` size.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenImpersonationLevel,
                (&mut level as *mut SECURITY_IMPERSONATION_LEVEL).cast(),
                std::mem::size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            return Err(format!(
                "GetTokenInformation(TokenImpersonationLevel) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if level < SecurityImpersonation {
            return Err(format!(
                "client impersonation level {level} is below SecurityImpersonation ({SecurityImpersonation})"
            ));
        }
        Ok(())
    }

    /// Duplicate the current process primary token into an impersonation token (for testing
    /// `AccessCheck` directly without a named pipe).
    #[cfg(test)]
    pub fn duplicate_current_process_impersonation_token() -> Result<OwnedHandle, String> {
        use windows_sys::Win32::Security::DuplicateToken;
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

    fn sid_ptr_to_string(sid: PSID) -> Result<String, String> {
        if sid.is_null() {
            return Err("null SID pointer".to_string());
        }
        let mut sid_ptr: *mut u16 = null_mut();
        // SAFETY: `sid` is a valid Windows SID pointer.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) };
        if ok == 0 || sid_ptr.is_null() {
            return Err(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `sid_ptr` is NUL-terminated UTF-16 allocated by Windows (`LocalFree` below).
        let text = unsafe {
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
            LocalFree(sid_ptr.cast());
            s
        };
        Ok(text)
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
        sid_ptr_to_string(user.User.Sid)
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

    /// Verify that an open file or directory handle is owned by LocalSystem (`S-1-5-18`) or
    /// Built-in Administrators (`S-1-5-32-544`).
    pub fn verify_handle_owner_is_admin(handle: HANDLE, label: &Path) -> Result<(), String> {
        let mut owner_sid: PSID = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `handle` is open with `READ_CONTROL`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(format!(
                "GetSecurityInfo(OWNER) on {} failed with Win32 error {status}",
                label.display()
            ));
        }
        let _guard = SecurityDescriptorGuard { ptr: sd };
        let sid_str = sid_ptr_to_string(owner_sid)?;
        if !is_admin_or_system_sid(&sid_str) {
            return Err(format!(
                "refused: {} is owned by non-admin SID {sid_str} (expected SYSTEM or Administrators)",
                label.display()
            ));
        }
        Ok(())
    }

    /// Apply a protected DACL parsed from `sddl` directly onto an already-verified open file or
    /// directory handle (immune to path TOCTOU).
    pub fn apply_protected_dacl_to_handle(handle: HANDLE, sddl: &str) -> Result<(), String> {
        let sd = SecurityDescriptorGuard::from_sddl(sddl)?;
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: `sd.as_ptr()` is a valid security descriptor from `from_sddl`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(
                sd.as_ptr(),
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(format!("GetSecurityDescriptorDacl({sddl}) failed"));
        }
        // SAFETY: `handle` is open with `WRITE_DAC`, `dacl` lives inside `sd`.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("SetSecurityInfo(PROTECTED_DACL) failed with Win32 error {status}"));
        }
        Ok(())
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
    /// Rejects reparse points AND directories, and verifies via `GetFinalPathNameByHandleW`
    /// that intermediate directory junctions did not escape `snapshot_device` or enter a denied path
    /// (including on real VSS `\\?\GLOBALROOT\...` shadow copies).
    pub fn open_snapshot_file_for_client(
        pipe_handle: HANDLE,
        snapshot_device: &str,
        volume_drive: char,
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
                let meta = inspect_and_verify_containment(
                    owned.raw(),
                    snapshot_device,
                    Some(volume_drive),
                    true,
                )?;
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
        let meta = inspect_and_verify_containment(
            owned.raw(),
            snapshot_device,
            Some(volume_drive),
            true,
        )?;
        let raw = owned.raw();
        std::mem::forget(owned);
        // SAFETY: `raw` is a valid exclusively owned file handle.
        let file = unsafe { File::from_raw_handle(raw) };
        Ok((file, meta))
    }

    /// Open a broker-resolved hive file (or its `.LOG1`/`.LOG2` sidecar) inside a snapshot without
    /// following reparse points, rejecting directories, and verifying final-path containment inside
    /// `snapshot_device`.
    pub fn open_snapshot_hive_file_safe(
        snapshot_device: &str,
        snapshot_hive_path: &Path,
    ) -> Result<File, String> {
        let path_w: Vec<u16> =
            snapshot_hive_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: `path_w` is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "open snapshot hive {}: {}",
                snapshot_hive_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        // `check_denylist = false` because live hive filenames (`NTUSER.DAT`, `UsrClass.dat`) are
        // deliberately on the file denylist so they can ONLY be read via the registry hive layer.
        let _meta = inspect_and_verify_containment(owned.raw(), snapshot_device, None, false)?;
        let raw = owned.raw();
        std::mem::forget(owned);
        // SAFETY: `raw` is a valid exclusively owned file handle.
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    fn inspect_and_verify_containment(
        handle: HANDLE,
        snapshot_device: &str,
        volume_drive: Option<char>,
        check_denylist: bool,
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
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err("refused: target is a directory".to_string());
        }

        // Verify via `GetFinalPathNameByHandleW` that intermediate junctions did not escape
        // `snapshot_device` or resolve to a denied path (including 8.3 names and VSS shadows).
        let device_norm = snapshot_device.trim_end_matches('\\').replace('/', "\\");
        let use_nt = device_norm.to_lowercase().starts_with(r"\\?\globalroot\");
        let expected_prefix = if use_nt {
            device_norm[r"\\?\globalroot".len()..].to_string()
        } else {
            // Canonicalize local directory root for test snapshots (`\\?\C:\...`).
            std::fs::canonicalize(&device_norm)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| device_norm.clone())
        };

        let flags = if use_nt { VOLUME_NAME_NT } else { VOLUME_NAME_DOS };
        let final_path = get_final_path(handle, flags)?;
        verify_final_path_and_denylist(&final_path, &expected_prefix, volume_drive, check_denylist)?;
        if check_denylist && !use_nt {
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

    /// Create or verify a directory.
    ///
    /// When `restrict_to_admins` is true (e.g. `C:\ProgramData\sysundo` and its subdirectories):
    /// - Recursively creates any missing parent directories with the same protected DACL (never
    ///   calling `fs::create_dir_all` with inherited user-writable `ProgramData` ACLs).
    /// - Opens a non-reparse handle (`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`)
    ///   and verifies it is a real directory (not a symlink/junction).
    /// - Verifies the directory owner is `SYSTEM` (`S-1-5-18`) or `Built-in Administrators`
    ///   (`S-1-5-32-544`), defeating `C:\ProgramData` pre-creation hijacks.
    /// - Applies the protected `OICI` SYSTEM+Admins DACL directly on the open handle.
    pub fn create_secure_dir(path: &Path, restrict_to_admins: bool) -> Result<(), String> {
        if !restrict_to_admins {
            return create_non_restricted_dir(path);
        }

        // Ensure parent exists first. Do NOT call `create_secure_dir` on an existing OS root like
        // `C:\ProgramData` (which we don't own and must not re-ACL), only on missing ancestors.
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                create_secure_dir(parent, true)?;
            }
        }

        let sd = SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl())?;
        let sa = sd.security_attributes();
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated; `sa` references live `sd`.
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
        if created == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(format!("CreateDirectoryW({}): {err}", path.display()));
            }
        }

        // Open a non-reparse handle on the created or pre-existing directory to verify type,
        // owner ∈ {SYSTEM, Admins}, and enforce the protected `OICI` DACL without TOCTOU.
        // SAFETY: `wide` is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!(
                "open directory {} for security verification: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let owned = OwnedHandle::new(handle)?;
        // SAFETY: Plain Win32 struct.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `owned` is a valid open handle.
        if unsafe { GetFileInformationByHandle(owned.raw(), &mut info) } == 0 {
            return Err(format!(
                "GetFileInformationByHandle({}): {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!("refused: {} is a reparse point / symlink", path.display()));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(format!("refused: {} exists and is not a directory", path.display()));
        }
        verify_handle_owner_is_admin(owned.raw(), path)?;
        apply_protected_dacl_to_handle(owned.raw(), build_admin_only_dir_sddl())?;
        Ok(())
    }

    fn create_non_restricted_dir(path: &Path) -> Result<(), String> {
        if path.exists() {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is NUL-terminated.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(format!(
                    "open directory {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            let owned = OwnedHandle::new(handle)?;
            // SAFETY: Plain Win32 struct.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: Valid handle.
            if unsafe { GetFileInformationByHandle(owned.raw(), &mut info) } == 0 {
                return Err(format!(
                    "GetFileInformationByHandle({}): {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!("refused: {} is a reparse point / symlink", path.display()));
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(format!("refused: {} exists and is not a directory", path.display()));
            }
            return Ok(());
        }
        std::fs::create_dir_all(path)
            .map_err(|e| format!("create dir {}: {e}", path.display()))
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

        assert!(is_admin_or_system_sid("S-1-5-18"));
        assert!(is_admin_or_system_sid("S-1-5-32-544"));
        assert!(!is_admin_or_system_sid("S-1-5-21-100-200-300-1001"));

        #[cfg(windows)]
        {
            // Prove Windows' own SDDL parser accepts all generated DACL strings.
            let _sd1 = SecurityDescriptorGuard::from_sddl(&default_sddl).unwrap();
            let _sd2 = SecurityDescriptorGuard::from_sddl(&sid_sddl).unwrap();
            let _sd3 = SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl()).unwrap();
            let _sd4 = SecurityDescriptorGuard::from_sddl(BROKER_BIN_SDDL).unwrap();
        }
    }

    #[test]
    fn snapshot_path_resolution_blocks_double_slash_trailing_dot_traversal_ads_and_denylist() {
        let snap = SnapshotRef {
            id: "snap-1".to_string(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1".to_string(),
            volume: r"C:\".to_string(),
            created_ms: 1000,
        };

        let (drive, ok) =
            resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\notes.txt")).unwrap();
        assert_eq!(drive, 'C');
        assert_eq!(
            ok,
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Users\User\notes.txt")
        );

        // CR #3: Denylist bypass attempts (`\\`, `\\.\`, `\??\`, trailing dot/space, any-drive SVI).
        assert!(
            resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\Tools\\sing-box\config.json"))
                .unwrap_err()
                .contains("ADR-006")
        );
        assert!(
            resolve_snapshot_file_path(&snap, Path::new(r"\\.\C:\Users\User\Tools\sing-box\config.json"))
                .unwrap_err()
                .contains("ADR-006")
        );
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\Tools\sing-box.\config.json")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\Tools\sing-box \config.json")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Windows\System32\config\SAM")).is_err());

        // Non-C: drive VSS store / Recycle Bin denied too.
        let snap_d = SnapshotRef {
            id: "snap-d".to_string(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2".to_string(),
            volume: r"D:\".to_string(),
            created_ms: 1000,
        };
        assert!(resolve_snapshot_file_path(&snap_d, Path::new(r"D:\System Volume Information\x")).is_err());
        assert!(resolve_snapshot_file_path(&snap_d, Path::new(r"D:\$Recycle.Bin\x")).is_err());

        // Traversal, ADS, wrong drive, relative path.
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\..\..\Windows\win.ini")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"C:\Users\User\file.txt:secret")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"D:\Users\User\notes.txt")).is_err());
        assert!(resolve_snapshot_file_path(&snap, Path::new(r"relative\file.txt")).is_err());
    }

    #[test]
    fn nt_final_path_reconstruction_enforces_denylist_on_vss_shadows() {
        let prefix = r"\Device\HarddiskVolumeShadowCopy7";

        // Allowed user file inside real VSS shadow copy.
        let ok = verify_final_path_and_denylist(
            r"\Device\HarddiskVolumeShadowCopy7\Users\User\Documents\a.txt",
            prefix,
            Some('C'),
            true,
        )
        .unwrap();
        assert_eq!(ok, Some(PathBuf::from(r"C:\Users\User\Documents\a.txt")));

        // Resolved 8.3 short name or relative junction inside VSS pointing to ADR-006 sing-box -> DENIED!
        let denied = verify_final_path_and_denylist(
            r"\Device\HarddiskVolumeShadowCopy7\Users\User\Tools\sing-box\config.json",
            prefix,
            Some('C'),
            true,
        )
        .unwrap_err();
        assert!(denied.contains("ADR-006"), "expected ADR-006 refusal, got: {denied}");

        // Resolved path escaping the shadow device -> REFUSED!
        let escaped = verify_final_path_and_denylist(
            r"\Device\HarddiskVolume3\Windows\System32\config\SAM",
            prefix,
            Some('C'),
            true,
        )
        .unwrap_err();
        assert!(escaped.contains("escaped snapshot device"), "got: {escaped}");
    }

    #[cfg(windows)]
    #[test]
    fn create_secure_dir_rejects_non_admin_owned_dir_and_files() {
        let base = std::env::temp_dir().join(format!(
            "sysundo-secdir-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // A regular file must be rejected even with `restrict_to_admins = false`.
        let file_path = base.join("not-a-dir");
        std::fs::write(&file_path, b"x").unwrap();
        assert!(create_secure_dir(&file_path, false).unwrap_err().contains("not a directory"));

        // If running unelevated, a pre-created user-owned directory must be rejected when
        // `restrict_to_admins = true` (owner is neither SYSTEM nor Built-in Administrators).
        if !is_elevated().unwrap_or(true) {
            let hijacked = base.join("precreated-by-user");
            std::fs::create_dir(&hijacked).unwrap();
            let err = create_secure_dir(&hijacked, true).unwrap_err();
            assert!(
                err.contains("non-admin SID") || err.contains("Access is denied"),
                "expected non-admin owner refusal, got: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn access_check_allows_owned_temp_file_and_denies_system_only_sd() {
        let tok = duplicate_current_process_impersonation_token().unwrap();
        verify_impersonation_level(tok.raw()).unwrap();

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
        if sid != SID_LOCAL_SYSTEM {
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

        let sam_sd =
            SecurityDescriptorGuard::from_sddl("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)").unwrap();
        let allowed = unsafe {
            verify_sd_access(sam_sd.as_ptr(), imp.raw(), FILE_GENERIC_READ, &FILE_GENERIC_MAPPING)
        }
        .unwrap();
        assert!(!allowed, "unelevated client must be denied reading SAM");
    }
}
