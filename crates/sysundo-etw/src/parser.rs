//! Bounds-checked binary payload parsers for Windows kernel ETW providers:
//! - `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`)
//! - `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`)
//! - `Microsoft-Windows-Kernel-Registry` (`{70EB4F03-C1DE-4F73-A051-33D13D5413BD}`)
use crate::events::EtwEvent;
use crate::normalize::{parse_nt_registry_path, VolumeMap};
use std::collections::HashMap;
use std::path::PathBuf;

/// Maximum cached `FileObject -> PathBuf` mappings to keep ETW state strictly bounded.
const MAX_FILE_OBJECTS: usize = 200_000;
/// Maximum cached `KeyObject -> NT key path` mappings.
const MAX_KEY_OBJECTS: usize = 100_000;

/// Windows FILETIME epoch offset (1601-01-01 to 1970-01-01) in 100-ns ticks.
const FILETIME_UNIX_EPOCH_TICKS: u128 = 116_444_736_000_000_000;

/// Convert a Windows `FILETIME` (100-ns intervals since 1601) to Unix epoch milliseconds.
pub fn filetime_to_unix_ms(filetime: i64) -> u128 {
    if filetime <= 0 {
        return 0;
    }
    (filetime as u128).saturating_sub(FILETIME_UNIX_EPOCH_TICKS) / 10_000
}

/// Identifies which of the three subscribed kernel providers produced an ETW record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelProvider {
    Process,
    File,
    Registry,
}

/// Stateful ETW payload decoder maintaining bounded `FileObject` and `KeyObject` name caches.
pub struct EtwDecoder {
    volumes: VolumeMap,
    file_objects: HashMap<u64, PathBuf>,
    key_objects: HashMap<u64, String>,
}

impl EtwDecoder {
    pub fn new(volumes: VolumeMap) -> Self {
        Self { volumes, file_objects: HashMap::new(), key_objects: HashMap::new() }
    }

    pub fn volume_map(&self) -> &VolumeMap {
        &self.volumes
    }

    /// Decode one raw ETW event payload into zero or one [`EtwEvent`].
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        &mut self,
        provider: KernelProvider,
        event_id: u16,
        version: u8,
        header_pid: u32,
        timestamp_ms: u128,
        ptr_size: usize,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        match provider {
            KernelProvider::Process => {
                self.decode_process(event_id, version, header_pid, timestamp_ms, payload)
            }
            KernelProvider::File => {
                self.decode_file(event_id, header_pid, timestamp_ms, ptr_size, payload)
            }
            KernelProvider::Registry => {
                self.decode_registry(event_id, header_pid, timestamp_ms, ptr_size, payload)
            }
        }
    }

    fn decode_process(
        &mut self,
        event_id: u16,
        version: u8,
        header_pid: u32,
        timestamp_ms: u128,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        let mut cur = Cursor::new(payload);
        match event_id {
            // Event 1: ProcessStart
            1 => {
                let pid = cur.read_u32()?;
                let _create_time = cur.read_u64()?;
                let parent_pid = cur.read_u32()?;
                let _session_id = cur.read_u32()?;
                if version >= 2 {
                    let _flags = cur.read_u32()?;
                }
                if version >= 3 {
                    // UserSID (variable length Windows SID) precedes ImageName on v3+.
                    let _ = cur.skip_sid();
                }
                let image = cur
                    .read_utf16_nul()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("pid:{pid}"));
                Some(EtwEvent::ProcessStart { pid, parent_pid, image, timestamp_ms })
            }
            // Event 2: ProcessStop
            2 => {
                let pid = cur.read_u32().unwrap_or(header_pid);
                Some(EtwEvent::ProcessStop { pid, timestamp_ms })
            }
            _ => None,
        }
    }

    fn decode_file(
        &mut self,
        event_id: u16,
        header_pid: u32,
        timestamp_ms: u128,
        ptr_size: usize,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        let mut cur = Cursor::new(payload);
        match event_id {
            // 10 = NameCreate, 32 = NameRundown
            10 | 32 => {
                let file_key = cur.read_ptr(ptr_size)?;
                let raw_name = cur.read_utf16_nul()?;
                if let Some(path) = self.volumes.translate_nt_path(&raw_name) {
                    self.insert_file_object(file_key, path);
                }
                None
            }
            // 11 = NameDelete
            11 => {
                let file_key = cur.read_ptr(ptr_size)?;
                self.file_objects.remove(&file_key);
                None
            }
            // 12 = Create, 30 = CreateNewFile
            12 | 30 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let file_object = cur.read_ptr(ptr_size)?;
                let _thread_id = cur.read_u32()?;
                let _create_options = cur.read_u32()?;
                let _create_attributes = cur.read_u32()?;
                let _share_access = cur.read_u32()?;
                let raw_name = cur.read_utf16_nul()?;
                let path = self.volumes.translate_nt_path(&raw_name)?;
                self.insert_file_object(file_object, path.clone());
                if event_id == 30 {
                    Some(EtwEvent::FileWrite { pid: header_pid, path, timestamp_ms })
                } else {
                    None
                }
            }
            // 14 = Close
            14 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let file_object = cur.read_ptr(ptr_size)?;
                self.file_objects.remove(&file_object);
                None
            }
            // 16 = Write
            16 => {
                let _offset = cur.read_u64()?;
                let _irp = cur.read_ptr(ptr_size)?;
                let file_object = cur.read_ptr(ptr_size)?;
                let file_key = cur.read_ptr(ptr_size).unwrap_or(0);
                let path = self
                    .file_objects
                    .get(&file_object)
                    .or_else(|| self.file_objects.get(&file_key))?
                    .clone();
                Some(EtwEvent::FileWrite { pid: header_pid, path, timestamp_ms })
            }
            // 26 = DeletePath
            26 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let _thread_id = cur.read_u32()?;
                let file_object = cur.read_ptr(ptr_size)?;
                let file_key = cur.read_ptr(ptr_size)?;
                let _extra = cur.read_ptr(ptr_size)?;
                let _info_class = cur.read_u32()?;
                let path = cur
                    .read_utf16_nul()
                    .and_then(|raw| self.volumes.translate_nt_path(&raw))
                    .or_else(|| self.file_objects.get(&file_object).cloned())
                    .or_else(|| self.file_objects.get(&file_key).cloned())?;
                Some(EtwEvent::FileDelete { pid: header_pid, path, timestamp_ms })
            }
            // 27 = RenamePath, 28 = SetLinkPath
            27 | 28 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let _thread_id = cur.read_u32()?;
                let file_object = cur.read_ptr(ptr_size)?;
                let file_key = cur.read_ptr(ptr_size)?;
                let _extra = cur.read_ptr(ptr_size)?;
                let _info_class = cur.read_u32()?;
                let new_raw = cur.read_utf16_nul()?;
                let to = self.volumes.translate_nt_path(&new_raw)?;
                let from = self
                    .file_objects
                    .get(&file_object)
                    .or_else(|| self.file_objects.get(&file_key))
                    .cloned()
                    .unwrap_or_else(|| to.clone());
                self.insert_file_object(file_object, to.clone());
                Some(EtwEvent::FileRename { pid: header_pid, from, to, timestamp_ms })
            }
            _ => None,
        }
    }

    fn decode_registry(
        &mut self,
        event_id: u16,
        header_pid: u32,
        timestamp_ms: u128,
        ptr_size: usize,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        let mut cur = Cursor::new(payload);
        match event_id {
            // 1 = CreateKey, 2 = OpenKey
            1 | 2 => {
                let base_object = cur.read_ptr(ptr_size)?;
                let key_object = cur.read_ptr(ptr_size)?;
                let status = cur.read_u32()?;
                let disposition = cur.read_u32()?;
                let base_name = cur.read_utf16_nul().unwrap_or_default();
                let relative_name = cur.read_utf16_nul().unwrap_or_default();
                if status != 0 {
                    return None;
                }
                let full = self.resolve_reg_path(base_object, &base_name, &relative_name);
                if key_object != 0 && !full.is_empty() {
                    self.insert_key_object(key_object, full.clone());
                }
                // REG_CREATED_NEW_KEY == 1
                if event_id == 1 && disposition == 1 {
                    let parsed = parse_nt_registry_path(&full)?;
                    return Some(EtwEvent::RegKeyCreate {
                        pid: header_pid,
                        hive: parsed.hive,
                        key: parsed.key,
                        user_sid: parsed.user_sid,
                        timestamp_ms,
                    });
                }
                None
            }
            // 3 = DeleteKey
            3 => {
                let key_object = cur.read_ptr(ptr_size)?;
                let status = cur.read_u32()?;
                if status != 0 {
                    return None;
                }
                let full = self.key_objects.get(&key_object)?.clone();
                let parsed = parse_nt_registry_path(&full)?;
                Some(EtwEvent::RegKeyDelete {
                    pid: header_pid,
                    hive: parsed.hive,
                    key: parsed.key,
                    user_sid: parsed.user_sid,
                    timestamp_ms,
                })
            }
            // 5 = SetValueKey
            5 => {
                let key_object = cur.read_ptr(ptr_size)?;
                let status = cur.read_u32()?;
                let _val_type = cur.read_u32()?;
                let _data_size = cur.read_u32()?;
                let key_name = cur.read_utf16_nul().unwrap_or_default();
                let value_name = cur.read_utf16_nul().unwrap_or_default();
                if status != 0 {
                    return None;
                }
                let full = self.resolve_key_object(key_object, &key_name)?;
                let parsed = parse_nt_registry_path(&full)?;
                Some(EtwEvent::RegValueSet {
                    pid: header_pid,
                    hive: parsed.hive,
                    key: parsed.key,
                    value_name,
                    user_sid: parsed.user_sid,
                    timestamp_ms,
                })
            }
            // 6 = DeleteValueKey
            6 => {
                let key_object = cur.read_ptr(ptr_size)?;
                let status = cur.read_u32()?;
                let key_name = cur.read_utf16_nul().unwrap_or_default();
                let value_name = cur.read_utf16_nul().unwrap_or_default();
                if status != 0 {
                    return None;
                }
                let full = self.resolve_key_object(key_object, &key_name)?;
                let parsed = parse_nt_registry_path(&full)?;
                Some(EtwEvent::RegValueDelete {
                    pid: header_pid,
                    hive: parsed.hive,
                    key: parsed.key,
                    value_name,
                    user_sid: parsed.user_sid,
                    timestamp_ms,
                })
            }
            // 12 = CloseKey
            12 => {
                let key_object = cur.read_ptr(ptr_size)?;
                self.key_objects.remove(&key_object);
                None
            }
            _ => None,
        }
    }

    fn insert_file_object(&mut self, key: u64, path: PathBuf) {
        if key == 0 {
            return;
        }
        if self.file_objects.len() >= MAX_FILE_OBJECTS && !self.file_objects.contains_key(&key) {
            // Simple bounded clear to avoid unbounded growth under extreme churn.
            self.file_objects.clear();
        }
        self.file_objects.insert(key, path);
    }

    fn insert_key_object(&mut self, key: u64, path: String) {
        if key == 0 {
            return;
        }
        if self.key_objects.len() >= MAX_KEY_OBJECTS && !self.key_objects.contains_key(&key) {
            self.key_objects.clear();
        }
        self.key_objects.insert(key, path);
    }

    fn resolve_reg_path(&self, base_object: u64, base_name: &str, relative_name: &str) -> String {
        if relative_name.starts_with('\\') {
            return relative_name.to_string();
        }
        let base = if !base_name.is_empty() {
            base_name.to_string()
        } else if base_object != 0 {
            self.key_objects.get(&base_object).cloned().unwrap_or_default()
        } else {
            String::new()
        };
        match (base.is_empty(), relative_name.is_empty()) {
            (true, _) => relative_name.to_string(),
            (false, true) => base,
            (false, false) => format!("{}\\{}", base.trim_end_matches('\\'), relative_name),
        }
    }

    fn resolve_key_object(&self, key_object: u64, key_name: &str) -> Option<String> {
        if key_name.starts_with('\\') {
            return Some(key_name.to_string());
        }
        if let Some(cached) = self.key_objects.get(&key_object) {
            return Some(cached.clone());
        }
        if !key_name.is_empty() {
            return Some(key_name.to_string());
        }
        None
    }
}

/// Bounds-checked binary cursor for ETW `UserData` buffers.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_ptr(&mut self, ptr_size: usize) -> Option<u64> {
        match ptr_size {
            8 => self.read_u64(),
            4 => self.read_u32().map(u64::from),
            _ => None,
        }
    }

    /// Skip a Windows binary `SID` structure (`Revision: u8, SubAuthorityCount: u8,
    /// IdentifierAuthority: [u8; 6], SubAuthority: [u32; SubAuthorityCount]`).
    fn skip_sid(&mut self) -> Option<()> {
        let header = self.take(8)?;
        let sub_count = header[1] as usize;
        let sub_bytes = sub_count.checked_mul(4)?;
        self.take(sub_bytes)?;
        Some(())
    }

    fn read_utf16_nul(&mut self) -> Option<String> {
        let mut units = Vec::new();
        while self.pos + 2 <= self.bytes.len() {
            let lo = self.bytes[self.pos];
            let hi = self.bytes[self.pos + 1];
            self.pos += 2;
            let code = u16::from_le_bytes([lo, hi]);
            if code == 0 {
                return Some(String::from_utf16_lossy(&units));
            }
            units.push(code);
        }
        if units.is_empty() {
            None
        } else {
            Some(String::from_utf16_lossy(&units))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysundo_core::model::Hive;

    fn push_utf16z(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn decodes_process_start_v3_with_sid() {
        let mut dec = EtwDecoder::new(VolumeMap::default());
        let mut payload = Vec::new();
        payload.extend_from_slice(&1234u32.to_le_bytes()); // ProcessID
        payload.extend_from_slice(&0u64.to_le_bytes()); // CreateTime
        payload.extend_from_slice(&900u32.to_le_bytes()); // ParentProcessID
        payload.extend_from_slice(&1u32.to_le_bytes()); // SessionID
        payload.extend_from_slice(&0u32.to_le_bytes()); // Flags (v2+)
        // Minimal SID: revision=1, sub_auth_count=1, authority=[0;6], sub_auth=18
        payload.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5]);
        payload.extend_from_slice(&18u32.to_le_bytes());
        push_utf16z(&mut payload, r"\Device\HarddiskVolume3\Tools\claude.exe");

        let ev = dec
            .decode(KernelProvider::Process, 1, 3, 900, 555, 8, &payload)
            .expect("decoded");
        assert_eq!(
            ev,
            EtwEvent::ProcessStart {
                pid: 1234,
                parent_pid: 900,
                image: r"\Device\HarddiskVolume3\Tools\claude.exe".to_string(),
                timestamp_ms: 555,
            }
        );
    }

    #[test]
    fn decodes_file_create_then_write_via_file_object_cache() {
        let volumes = VolumeMap::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let mut dec = EtwDecoder::new(volumes);

        // Event 12 (Create): caches FileObject 0xCAFE -> C:\work\file.txt
        let mut create = Vec::new();
        create.extend_from_slice(&0x1000u64.to_le_bytes()); // Irp
        create.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        create.extend_from_slice(&7u32.to_le_bytes()); // ThreadId
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateOptions
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateAttributes
        create.extend_from_slice(&0u32.to_le_bytes()); // ShareAccess
        push_utf16z(&mut create, r"\Device\HarddiskVolume3\work\file.txt");
        assert!(dec.decode(KernelProvider::File, 12, 0, 42, 100, 8, &create).is_none());

        // Event 16 (Write): resolves FileObject 0xCAFE -> FileWrite
        let mut write = Vec::new();
        write.extend_from_slice(&0u64.to_le_bytes()); // ByteOffset
        write.extend_from_slice(&0x1001u64.to_le_bytes()); // Irp
        write.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        write.extend_from_slice(&0u64.to_le_bytes()); // FileKey
        let ev = dec
            .decode(KernelProvider::File, 16, 0, 42, 105, 8, &write)
            .expect("write decoded");
        assert_eq!(
            ev,
            EtwEvent::FileWrite {
                pid: 42,
                path: PathBuf::from(r"C:\work\file.txt"),
                timestamp_ms: 105,
            }
        );
    }

    #[test]
    fn decodes_registry_open_and_set_value() {
        let mut dec = EtwDecoder::new(VolumeMap::default());

        // Event 2 (OpenKey): caches KeyObject 0xBEEF
        let mut open = Vec::new();
        open.extend_from_slice(&0u64.to_le_bytes()); // BaseObject
        open.extend_from_slice(&0xBEEFu64.to_le_bytes()); // KeyObject
        open.extend_from_slice(&0u32.to_le_bytes()); // Status = STATUS_SUCCESS
        open.extend_from_slice(&2u32.to_le_bytes()); // Disposition = OPENED_EXISTING
        push_utf16z(&mut open, r"\REGISTRY\USER\S-1-5-21-100-1001\Software");
        push_utf16z(&mut open, "DemoApp");
        assert!(dec.decode(KernelProvider::Registry, 2, 0, 77, 200, 8, &open).is_none());

        // Event 5 (SetValueKey): resolves 0xBEEF -> RegValueSet
        let mut setv = Vec::new();
        setv.extend_from_slice(&0xBEEFu64.to_le_bytes()); // KeyObject
        setv.extend_from_slice(&0u32.to_le_bytes()); // Status
        setv.extend_from_slice(&1u32.to_le_bytes()); // Type = REG_SZ
        setv.extend_from_slice(&10u32.to_le_bytes()); // DataSize
        push_utf16z(&mut setv, ""); // KeyName empty -> uses cached KeyObject
        push_utf16z(&mut setv, "Color");
        let ev = dec
            .decode(KernelProvider::Registry, 5, 0, 77, 210, 8, &setv)
            .expect("set value decoded");
        assert_eq!(
            ev,
            EtwEvent::RegValueSet {
                pid: 77,
                hive: Hive::Hkcu,
                key: r"Software\DemoApp".to_string(),
                value_name: "Color".to_string(),
                user_sid: Some("S-1-5-21-100-1001".to_string()),
                timestamp_ms: 210,
            }
        );
    }

    #[test]
    fn filetime_conversion_matches_unix_epoch() {
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
        assert_eq!(filetime_to_unix_ms(116_444_736_010_000_000), 1_000);
        assert_eq!(filetime_to_unix_ms(0), 0);
    }
}
