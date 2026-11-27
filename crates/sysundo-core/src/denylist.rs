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

/// Path components denied anywhere (whole directory skipped).
const DENIED_COMPONENTS: &[(&str, &str)] = &[
    (".git", "git internals: use git to undo commits"),
    (".sysundo", "sysundo store"),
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
pub const DENIED_PROCESSES: &[&str] = &["sing-box.exe", "singbox-watch.exe", "proxy-tray.exe", "multica.exe", "deskcrew.exe"];

fn norm(text: &str) -> String {
    text.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('\\'))
}

/// Why `path` must never be captured or restored, if it must not.
pub fn path_denied(path: &Path) -> Option<&'static str> {
    let text = norm(&path.to_string_lossy());
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    // Most specific first: the ADR-006 entries sit before the broad c:\windows entry.
    if let Some((_, why)) = DENIED_PREFIXES.iter().find(|(p, _)| under(text, p)) {
        return Some(why);
    }
    let mut parts = text.split('\\');
    let name = text.rsplit('\\').next().unwrap_or("");
    if let Some((_, why)) = DENIED_NAMES.iter().find(|(n, _)| *n == name) {
        return Some(why);
    }
    parts.find_map(|part| DENIED_COMPONENTS.iter().find(|(c, _)| *c == part).map(|(_, why)| *why))
}

/// Why a registry key must never be captured or restored, if it must not.
pub fn reg_denied(hive: Hive, key: &str) -> Option<&'static str> {
    let key = norm(key);
    let list = match hive {
        Hive::HklmSoftware => DENIED_HKLM_SOFTWARE,
        Hive::Hkcu => DENIED_HKCU,
        Hive::HkcuClasses => &[],
    };
    list.iter().find(|(p, _)| under(&key, p)).map(|(_, why)| *why)
}

pub fn process_denied(image: &str) -> bool {
    let name = norm(image);
    let name = name.rsplit('\\').next().unwrap_or("");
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
    fn registry_denylist() {
        assert!(reg_denied(Hive::HklmSoftware, r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\sing-box-tun").is_some_and(|w| w.starts_with("ADR-006")));
        assert!(reg_denied(Hive::Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer").is_some());
        assert_eq!(reg_denied(Hive::Hkcu, r"Software\Microsoft\Notepad"), None);
    }

    #[test]
    fn protected_processes() {
        assert!(process_denied(r"C:\Users\User\Tools\sing-box\sing-box.exe"));
        assert!(process_denied("PROXY-TRAY.EXE"));
        assert!(!process_denied("notepad.exe"));
    }
}
