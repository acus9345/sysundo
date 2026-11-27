//! Path normalization for NT device paths and NT registry paths emitted by ETW.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use sysundo_core::model::Hive;

/// Maps NT device prefixes (e.g. `\device\harddiskvolume3`) to DOS drive roots (`C:`),
/// and tracks fixed NTFS drive letters so events on non-watched volumes can be dropped early.
#[derive(Clone, Debug, Default)]
pub struct VolumeMap {
    /// Lowercase NT device prefix (no trailing `\`) -> uppercase drive prefix (`C:`).
    nt_to_dos: HashMap<String, String>,
    /// Lowercase fixed drive prefixes (`c:`, `d:`).
    fixed_drives: HashSet<String>,
}

impl VolumeMap {
    /// Build a `VolumeMap` from explicit `(nt_device, dos_drive)` pairs (useful for tests).
    pub fn from_pairs<I, S1, S2>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (S1, S2)>,
        S1: AsRef<str>,
        S2: AsRef<str>,
    {
        let mut nt_to_dos = HashMap::new();
        let mut fixed_drives = HashSet::new();
        for (nt, dos) in pairs {
            let nt_norm = nt.as_ref().trim_end_matches('\\').to_lowercase();
            let dos_norm = dos.as_ref().trim_end_matches('\\').to_uppercase();
            fixed_drives.insert(dos_norm.to_lowercase());
            nt_to_dos.insert(nt_norm, dos_norm);
        }
        Self { nt_to_dos, fixed_drives }
    }

    /// Query the live Windows system for logical drive mappings and fixed drives.
    #[cfg(windows)]
    pub fn from_system() -> Self {
        use windows_sys::Win32::Storage::FileSystem::{
            GetDriveTypeW, GetLogicalDrives, QueryDosDeviceW,
        };
        const DRIVE_FIXED: u32 = 3;

        let mut nt_to_dos = HashMap::new();
        let mut fixed_drives = HashSet::new();

        // SAFETY: Win32 call with no pointer arguments.
        let mask = unsafe { GetLogicalDrives() };
        let mut target_buf = vec![0u16; 1024];

        for bit in 0..26u32 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let root_wide: [u16; 4] = [letter as u16, b':' as u16, b'\\' as u16, 0];
            // SAFETY: `root_wide` is NUL-terminated.
            let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };

            let dev_wide: [u16; 3] = [letter as u16, b':' as u16, 0];
            // SAFETY: `dev_wide` is NUL-terminated and `target_buf` has `target_buf.len()` u16s.
            let len = unsafe {
                QueryDosDeviceW(dev_wide.as_ptr(), target_buf.as_mut_ptr(), target_buf.len() as u32)
            };
            if len > 0 {
                let slice = &target_buf[..(len as usize).min(target_buf.len())];
                let first_nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let nt_path = String::from_utf16_lossy(&slice[..first_nul]);
                let nt_norm = nt_path.trim_end_matches('\\').to_lowercase();
                let dos = format!("{letter}:");
                if drive_type == DRIVE_FIXED {
                    fixed_drives.insert(dos.to_lowercase());
                }
                nt_to_dos.insert(nt_norm, dos);
            }
        }

        Self { nt_to_dos, fixed_drives }
    }

    #[cfg(not(windows))]
    pub fn from_system() -> Self {
        Self::default()
    }

    pub fn fixed_drives(&self) -> &HashSet<String> {
        &self.fixed_drives
    }

    /// Translate an NT path (`\Device\HarddiskVolume3\foo\bar.txt` or `\??\C:\foo`) to a DOS path.
    pub fn translate_nt_path(&self, raw: &str) -> Option<PathBuf> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let cleaned = trimmed.replace('/', "\\");
        if let Some(rest) = cleaned.strip_prefix(r"\??\").or_else(|| cleaned.strip_prefix(r"\\?\"))
        {
            return Some(PathBuf::from(rest.trim_end_matches('\\')));
        }
        // Already a DOS drive path like `C:\...`
        let bytes = cleaned.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(PathBuf::from(cleaned.trim_end_matches('\\')));
        }

        let lower = cleaned.to_lowercase();
        for (nt_prefix, dos) in &self.nt_to_dos {
            if lower == *nt_prefix {
                return Some(PathBuf::from(format!("{dos}\\")));
            }
            if lower.starts_with(nt_prefix)
                && cleaned.as_bytes().get(nt_prefix.len()) == Some(&b'\\')
            {
                let rest = &cleaned[nt_prefix.len()..];
                return Some(PathBuf::from(format!("{dos}{rest}").trim_end_matches('\\')));
            }
        }
        None
    }
}

/// Canonical lookup key for file paths: lowercase, `\` separators, no `\\?\` prefix or trailing `\`.
pub fn normalize_file_key(path: &Path) -> String {
    let s = path.to_string_lossy().replace('/', "\\");
    let s = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"\??\")).unwrap_or(&s);
    s.trim_end_matches('\\').to_lowercase()
}

/// Extract the lowercase drive prefix (`"c:"`) from a DOS path, if present.
pub fn drive_prefix_lower(path: &Path) -> Option<String> {
    let key = normalize_file_key(path);
    let bytes = key.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(key[..2].to_string())
    } else {
        None
    }
}

/// Result of parsing an NT registry path emitted by `Microsoft-Windows-Kernel-Registry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRegPath {
    pub hive: Hive,
    /// Relative subkey path under the hive root (without leading/trailing `\`).
    pub key: String,
    /// For `Hkcu` and `HkcuClasses`, the uppercase user SID (`S-1-5-21-...`).
    pub user_sid: Option<String>,
}

/// Parse an NT kernel registry path into a tracked `Hive`, subkey, and optional user SID.
///
/// Returns `None` for hives sysundo never tracks or restores (e.g. `HKLM\SYSTEM`, `SAM`,
/// `SECURITY`, `HARDWARE`, `.DEFAULT`, and service accounts).
pub fn parse_nt_registry_path(raw: &str) -> Option<ParsedRegPath> {
    let norm = raw.trim().replace('/', "\\");
    let trimmed = norm.trim_end_matches('\\');
    let lower = trimmed.to_lowercase();

    // \REGISTRY\MACHINE\SOFTWARE[\...]
    const HKLM_SW: &str = r"\registry\machine\software";
    if lower == HKLM_SW {
        return Some(ParsedRegPath { hive: Hive::HklmSoftware, key: String::new(), user_sid: None });
    }
    if lower.starts_with(HKLM_SW) && trimmed.as_bytes().get(HKLM_SW.len()) == Some(&b'\\') {
        let subkey = &trimmed[HKLM_SW.len() + 1..];
        return Some(ParsedRegPath {
            hive: Hive::HklmSoftware,
            key: subkey.to_string(),
            user_sid: None,
        });
    }

    // \REGISTRY\USER\<SID>[_Classes][\...]
    const REG_USER: &str = r"\registry\user\";
    if !lower.starts_with(REG_USER) {
        return None;
    }
    let after_user = &trimmed[REG_USER.len()..];
    let (sid_part, subkey) = match after_user.find('\\') {
        Some(idx) => (&after_user[..idx], &after_user[idx + 1..]),
        None => (after_user, ""),
    };
    let sid_upper = sid_part.to_uppercase();
    // Ignore `.DEFAULT` and well-known system service hives (S-1-5-18/19/20).
    if !sid_upper.starts_with("S-1-")
        || matches!(sid_upper.as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
    {
        return None;
    }
    if let Some(base_sid) = sid_upper.strip_suffix("_CLASSES") {
        if matches!(base_sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
            return None;
        }
        return Some(ParsedRegPath {
            hive: Hive::HkcuClasses,
            key: subkey.to_string(),
            user_sid: Some(base_sid.to_string()),
        });
    }
    Some(ParsedRegPath {
        hive: Hive::Hkcu,
        key: subkey.to_string(),
        user_sid: Some(sid_upper),
    })
}

/// Normalize a registry subkey for lookup/deduplication.
pub fn normalize_reg_key(key: &str) -> String {
    key.replace('/', "\\").trim_matches('\\').to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_map_translates_nt_paths() {
        let map = VolumeMap::from_pairs([
            (r"\Device\HarddiskVolume3", "C:"),
            (r"\Device\HarddiskVolume4", "D:"),
        ]);
        assert_eq!(
            map.translate_nt_path(r"\Device\HarddiskVolume3\Users\User\notes.txt"),
            Some(PathBuf::from(r"C:\Users\User\notes.txt"))
        );
        assert_eq!(
            map.translate_nt_path(r"\device\harddiskvolume4\work\a.rs"),
            Some(PathBuf::from(r"D:\work\a.rs"))
        );
        assert_eq!(
            map.translate_nt_path(r"\??\C:\Temp\file.bin"),
            Some(PathBuf::from(r"C:\Temp\file.bin"))
        );
        assert_eq!(map.translate_nt_path(r"\Device\HarddiskVolume99\x.txt"), None);
    }

    #[test]
    fn nt_registry_paths_parse_and_filter_system_hives() {
        assert_eq!(
            parse_nt_registry_path(r"\REGISTRY\MACHINE\SOFTWARE\Vendor\App"),
            Some(ParsedRegPath {
                hive: Hive::HklmSoftware,
                key: r"Vendor\App".to_string(),
                user_sid: None,
            })
        );
        assert_eq!(
            parse_nt_registry_path(r"\REGISTRY\USER\S-1-5-21-123-456-789-1001\Software\Foo"),
            Some(ParsedRegPath {
                hive: Hive::Hkcu,
                key: r"Software\Foo".to_string(),
                user_sid: Some("S-1-5-21-123-456-789-1001".to_string()),
            })
        );
        assert_eq!(
            parse_nt_registry_path(
                r"\REGISTRY\USER\s-1-5-21-123-456-789-1001_Classes\CLSID\{1234}"
            ),
            Some(ParsedRegPath {
                hive: Hive::HkcuClasses,
                key: r"CLSID\{1234}".to_string(),
                user_sid: Some("S-1-5-21-123-456-789-1001".to_string()),
            })
        );
        // SYSTEM / SAM / SECURITY / .DEFAULT / LocalSystem must never be tracked.
        assert_eq!(parse_nt_registry_path(r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services"), None);
        assert_eq!(parse_nt_registry_path(r"\REGISTRY\MACHINE\SAM\SAM"), None);
        assert_eq!(parse_nt_registry_path(r"\REGISTRY\MACHINE\SECURITY\Policy"), None);
        assert_eq!(parse_nt_registry_path(r"\REGISTRY\USER\.DEFAULT\Software\Test"), None);
        assert_eq!(parse_nt_registry_path(r"\REGISTRY\USER\S-1-5-18\Software\Test"), None);
    }
}
