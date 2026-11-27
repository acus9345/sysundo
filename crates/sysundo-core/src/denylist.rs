//! Built-in exclusions. Compiled in; config can add entries but never remove these.
//! Anything matched here is neither captured nor restored, and shows as `Class::None("denied: ...")`.
//!
//! - ADR-006: never touch the sing-box proxy setup.
//! - ADR-002: Windows TCP stays on CUBIC; network stack settings are never restored.
//! - Boot/OS safety: SYSTEM hive, SAM, SECURITY, BCD, Windows directory, page/hibernation files.
use crate::model::Hive;
use std::path::Path;

/// Path prefixes (case-insensitive, `\` separators, no trailing `\`).
const DENIED_PREFIXES: &[(&str, &str)] = &[
    (r"c:\users\user\tools\sing-box", "ADR-006 sing-box"),
    (r"c:\users\user\tools\singbox-watch", "ADR-006 singbox-watch"),
    (r"c:\windows\system32\tasks\sing-box-tun", "ADR-006 scheduled task"),
    (r"c:\windows\system32\tasks\singbox-apps-keepalive", "ADR-006 scheduled task"),
    (r"c:\windows", "OS files"),
    (r"c:\system volume information", "VSS store"),
    (r"c:\$recycle.bin", "Recycle Bin"),
    (r"c:\program files\windowsapps", "Store app packages"),
    (r"c:\programdata\microsoft\windows defender", "Defender"),
];

/// File names denied anywhere.
const DENIED_NAMES: &[(&str, &str)] = &[
    ("sing-box.exe", "ADR-006 sing-box"),
    ("singbox-watch.exe", "ADR-006 singbox-watch"),
    ("proxy-tray.exe", "ADR-006 proxy-tray"),
    ("pagefile.sys", "OS files"),
    ("hiberfil.sys", "OS files"),
    ("swapfile.sys", "OS files"),
    ("ntuser.dat", "live hive: restored through the registry layer"),
    ("ntuser.dat.log1", "live hive"),
    ("ntuser.dat.log2", "live hive"),
    ("usrclass.dat", "live hive: restored through the registry layer"),
    ("usrclass.dat.log1", "live hive"),
    ("usrclass.dat.log2", "live hive"),
];

/// Path components denied anywhere (whole directory skipped, across every drive).
const DENIED_COMPONENTS: &[(&str, &str)] = &[
    (".git", "git internals: use git to undo commits"),
    (".sysundo", "sysundo store"),
    ("system volume information", "VSS store"),
    ("$recycle.bin", "Recycle Bin"),
];

/// Registry key prefixes under HKLM\SOFTWARE (case-insensitive).
const DENIED_HKLM_SOFTWARE: &[(&str, &str)] = &[
    (r"microsoft\windows nt\currentversion\schedule\taskcache\tree\sing-box-tun", "ADR-006 scheduled task"),
    (r"microsoft\windows nt\currentversion\schedule\taskcache\tree\singbox-apps-keepalive", "ADR-006 scheduled task"),
    (r"microsoft\windows nt\currentversion\schedule\taskcache", "scheduled tasks"),
    (r"microsoft\windows defender", "Defender"),
    (r"policies", "policies"),
    (r"microsoft\windows\currentversion\policies", "policies"),
];

/// Registry key prefixes under HKCU (case-insensitive).
const DENIED_HKCU: &[(&str, &str)] = &[
    (r"software\microsoft\windows\currentversion\internet settings", "ADR-006 proxy settings"),
    (r"software\sing-box", "ADR-006 sing-box"),
    (r"software\singbox-watch", "ADR-006 singbox-watch"),
];

/// Process images sysundo never closes, even with `--close-new`.
pub const DENIED_PROCESSES: &[&str] = &[
    "sing-box.exe",
    "singbox-watch.exe",
    "proxy-tray.exe",
    "multica.exe",
    "deskcrew.exe",
];

/// Normalize a Windows registry key path for case-insensitive matching: converts `/` to `\`,
/// trims leading/trailing `\`, collapses repeated `\\`, and lowercases.
pub fn normalize_reg_key(key: &str) -> String {
    key.replace('/', "\\")
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join("\\")
}

/// Normalize a Windows filesystem path thoroughly for denylist checks:
/// - converts `/` to `\` and lowercases
/// - strips device/verbatim prefixes (`\\?\`, `\\.\`, `\??\`) while preserving UNC semantics
/// - collapses repeated `\\` and trims leading/trailing `\`
/// - resolves `.` and `..` without popping past drive roots
/// - strips NTFS alternate data streams (`:stream`) and Windows trailing dots/spaces per segment
pub fn normalize_path(path: &Path) -> String {
    normalize_path_str(&path.to_string_lossy())
}

fn normalize_path_str(raw: &str) -> String {
    let replaced = raw.replace('/', "\\").to_lowercase();
    let mut s = replaced.as_str();
    let mut is_unc = false;

    loop {
        if let Some(rest) = s.strip_prefix(r"\\?\unc\") {
            is_unc = true;
            s = rest;
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix(r"\\.\") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix(r"\??\") {
            s = rest;
        } else {
            break;
        }
    }
    if !is_unc && s.starts_with(r"\\") {
        is_unc = true;
    }

    let mut stack: Vec<String> = Vec::new();
    let mut root_len: usize = 0;

    for (idx, raw_seg) in s.split('\\').filter(|seg| !seg.is_empty()).enumerate() {
        // Drive letter at the first non-UNC segment (e.g. `c:` or `c::stream`).
        if !is_unc && idx == 0 && is_drive_segment(raw_seg) {
            stack.push(raw_seg[..2].to_string());
            root_len = 1;
            continue;
        }

        // Strip NTFS alternate data stream suffix (`file.exe:$DATA`, `dir:$INDEX_ALLOCATION`).
        let no_stream = raw_seg.split(':').next().unwrap_or("");
        let trimmed_spaces = no_stream.trim_end_matches(' ');
        if trimmed_spaces == "." {
            continue;
        }
        if trimmed_spaces == ".." {
            if stack.len() > root_len {
                stack.pop();
            }
            continue;
        }

        // Windows strips trailing dots and spaces from path components.
        let clean = no_stream.trim_end_matches(['.', ' ']);
        if clean.is_empty() || clean == "." {
            continue;
        }
        if clean == ".." {
            if stack.len() > root_len {
                stack.pop();
            }
            continue;
        }

        stack.push(clean.to_string());
        if is_unc && stack.len() <= 2 {
            // Preserve `\\server\share` as root so `..` cannot pop server/share.
            root_len = stack.len();
        }
    }

    if is_unc {
        format!(r"\\{}", stack.join("\\"))
    } else {
        stack.join("\\")
    }
}

fn is_drive_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('\\'))
}

/// Why `path` must never be captured or restored, if it must not.
pub fn path_denied(path: &Path) -> Option<&'static str> {
    let text = normalize_path(path);
    if text.is_empty() {
        return None;
    }
    // Most specific first: the ADR-006 entries sit before the broad c:\windows entry.
    if let Some((_, why)) = DENIED_PREFIXES.iter().find(|(p, _)| under(&text, p)) {
        return Some(why);
    }
    let name = text.rsplit('\\').next().unwrap_or("");
    if let Some((_, why)) = DENIED_NAMES.iter().find(|(n, _)| *n == name) {
        return Some(why);
    }
    text.split('\\')
        .find_map(|part| DENIED_COMPONENTS.iter().find(|(c, _)| *c == part).map(|(_, why)| *why))
}

/// Why a registry key must never be captured or restored, if it must not.
pub fn reg_denied(hive: Hive, key: &str) -> Option<&'static str> {
    let key = normalize_reg_key(key);
    if key.is_empty() {
        return None;
    }
    let list = denied_reg_list(hive);
    list.iter().find(|(p, _)| under(&key, p)).map(|(_, why)| *why)
}

/// Returns `Some(why)` when deleting `key`'s subtree under `hive` would delete (or hit) a
/// compiled-in denied registry key (e.g., deleting `HKCU\Software\Microsoft\Windows\CurrentVersion`
/// would delete ADR-006 `Internet Settings`).
pub fn reg_has_denied_descendant(hive: Hive, key: &str) -> Option<&'static str> {
    let key = normalize_reg_key(key);
    let list = denied_reg_list(hive);
    list.iter()
        .find(|(p, _)| key.is_empty() || under(p, &key))
        .map(|(_, why)| *why)
}

fn denied_reg_list(hive: Hive) -> &'static [(&'static str, &'static str)] {
    match hive {
        Hive::HklmSoftware => DENIED_HKLM_SOFTWARE,
        Hive::Hkcu => DENIED_HKCU,
        Hive::HkcuClasses => &[],
    }
}

pub fn process_denied(image: &str) -> bool {
    let text = normalize_path_str(image);
    let name = text.rsplit('\\').next().unwrap_or("");
    DENIED_PROCESSES.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sing_box_paths_are_denied_with_adr_006() {
        for p in [
            r"C:\Users\User\Tools\sing-box",
            r"C:\Users\User\Tools\sing-box\config.json",
            r"c:/users/user/tools/singbox-watch/x.toml",
            r"\\?\C:\Users\User\Tools\sing-box\sing-box.exe",
            r"C:\Windows\System32\Tasks\sing-box-tun",
            r"D:\elsewhere\proxy-tray.exe",
        ] {
            assert!(path_denied(Path::new(p)).is_some_and(|w| w.starts_with("ADR-006")), "{p}");
        }
    }

    #[test]
    fn path_normalization_blocks_traversal_prefixes_streams_and_trailing_dots_spaces() {
        for p in [
            r"C:\Users\User\Tools\\sing-box\config.json",
            r"C:\Users\User\Tools\foo\..\sing-box\.\config.json",
            r"\\.\C:\Users\User\Tools\sing-box\config.json",
            r"\??\C:\Users\User\Tools\sing-box\config.json",
            r"C:\Users\User\Tools\sing-box\sing-box.exe:$DATA",
            r"C:\Users\User\Tools\sing-box . \config.json",
            r"D:\elsewhere\proxy-tray.exe.:$DATA",
            r"D:\elsewhere\proxy-tray.exe . ",
            r"C:\repo\.git:$INDEX_ALLOCATION\HEAD",
            r"C:\repo\.git \HEAD",
            r"\\.\C:\Windows\System32\config\SAM",
            r"D:\System Volume Information\tracking.log",
            r"E:\$Recycle.Bin\S-1-5-21\file.txt",
        ] {
            assert!(path_denied(Path::new(p)).is_some(), "expected denied: {p}");
        }
    }

    #[test]
    fn prefix_match_needs_a_separator() {
        assert_eq!(path_denied(Path::new(r"C:\Users\User\Tools\sing-box-notes\a.txt")), None);
        assert_eq!(path_denied(Path::new(r"C:\Windowsish\a.txt")), None);
    }

    #[test]
    fn ordinary_user_files_are_allowed() {
        assert_eq!(path_denied(Path::new(r"C:\Users\User\Documents\notes.md")), None);
        assert_eq!(path_denied(Path::new(r"C:\Users\User\github repo\sysundo\Cargo.toml")), None);
    }

    #[test]
    fn os_hives_and_git_internals_are_denied() {
        assert!(path_denied(Path::new(r"C:\Windows\System32\config\SAM")).is_some());
        assert!(path_denied(Path::new(r"C:\Users\User\NTUSER.DAT")).is_some());
        assert!(path_denied(Path::new(r"C:\repo\.git\objects\ab\cd")).is_some());
    }

    #[test]
    fn registry_denylist_normalizes_leading_slashes_and_double_backslashes() {
        assert!(reg_denied(
            Hive::HklmSoftware,
            r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\sing-box-tun"
        )
        .is_some_and(|w| w.starts_with("ADR-006")));
        assert!(reg_denied(
            Hive::HklmSoftware,
            r"\Microsoft\\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\sing-box-tun\"
        )
        .is_some_and(|w| w.starts_with("ADR-006")));
        assert!(reg_denied(
            Hive::Hkcu,
            r"\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        )
        .is_some_and(|w| w.starts_with("ADR-006")));
        assert!(reg_denied(
            Hive::Hkcu,
            r"\\Software\\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer"
        )
        .is_some());
        assert_eq!(reg_denied(Hive::Hkcu, r"\Software\Microsoft\Notepad"), None);
    }

    #[test]
    fn reg_has_denied_descendant_detects_ancestors_without_false_positives() {
        assert!(reg_has_denied_descendant(
            Hive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion"
        )
        .is_some_and(|w| w.starts_with("ADR-006")));
        assert!(reg_has_denied_descendant(Hive::Hkcu, r"\Software\").is_some());
        assert!(reg_has_denied_descendant(Hive::Hkcu, "").is_some());
        assert!(reg_has_denied_descendant(
            Hive::HklmSoftware,
            r"Microsoft\Windows NT\CurrentVersion\Schedule"
        )
        .is_some());
        assert_eq!(reg_has_denied_descendant(Hive::Hkcu, r"Software\MyApp"), None);
        assert_eq!(
            reg_has_denied_descendant(Hive::Hkcu, r"Software\sing-box-notes"),
            None
        );
        assert_eq!(reg_has_denied_descendant(Hive::HkcuClasses, r"Software"), None);
    }

    #[test]
    fn protected_processes() {
        assert!(process_denied(r"C:\Users\User\Tools\sing-box\sing-box.exe"));
        assert!(process_denied(r"C:\Users\User\Tools\sing-box\proxy-tray.exe:$DATA"));
        assert!(process_denied("PROXY-TRAY.EXE "));
        assert!(!process_denied("notepad.exe"));
    }
}
