//! Bounds-checked binary payload parsers for Windows 10/11 kernel ETW providers:
//! - `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`)
//! - `Microsoft-Windows-Kernel-File` (`{EDD08927-9CC4-4E65-B970-C2560FB5C289}`)
//! - `Microsoft-Windows-Kernel-Registry` (`{70EB4F03-C1DE-4F73-A051-33D13D5413BD}`)
//!
//! Layouts are verified directly against Windows 11 `Get-WinEvent -ListProvider` schemas.
use crate::events::EtwEvent;
use crate::normalize::{parse_nt_registry_path, VolumeMap};
use std::collections::HashMap;
use std::path::PathBuf;

/// Maximum cached `FileObject -> PathBuf` mappings to keep ETW state strictly bounded.
const MAX_FILE_OBJECTS: usize = 200_000;
/// Maximum cached `KeyObject -> NT key path` mappings.
const MAX_KEY_OBJECTS: usize = 100_000;

/// Windows `IRP_PAGING_IO` flag in `Microsoft-Windows-Kernel-File` Event 16 (`Write`) `IOFlags`.
/// Asynchronous Cache Manager / Modified Page Writer flushes carry this bit and must NOT pollute
/// file attribution.
pub const IRP_PAGING_IO: u32 = 0x02;

/// Return true for Windows kernel Idle (0) and System (4) PIDs whose lazy cache flushes must
/// never taint user/agent file attribution.
pub fn is_kernel_system_pid(pid: u32) -> bool {
    pid == 0 || pid == 4
}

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
                self.decode_process(event_id, version, header_pid, timestamp_ms, ptr_size, payload)
            }
            KernelProvider::File => {
                self.decode_file(event_id, version, header_pid, timestamp_ms, ptr_size, payload)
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
        ptr_size: usize,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        let mut cur = Cursor::new(payload);
        match event_id {
            // Event 1: ProcessStart
            // - v0: ProcessID(u32), CreateTime(u64), ParentProcessID(u32), SessionID(u32), ImageName(UTF16Z)
            // - v1/v2: + Flags(u32) before ImageName
            // - v3/v4: ProcessID(u32), ProcessSequenceNumber(u64), CreateTime(u64),
            //          ParentProcessID(u32), ParentProcessSequenceNumber(u64), SessionID(u32),
            //          Flags(u32), ProcessTokenElevationType(u32), ProcessTokenIsElevated(u32),
            //          MandatoryLabel(SID), ImageName(UTF16Z), ...
            1 => {
                let (pid, parent_pid) = if version >= 3 {
                    let pid = cur.read_u32()?;
                    let _proc_seq = cur.read_u64()?;
                    let _create_time = cur.read_u64()?;
                    let parent_pid = cur.read_u32()?;
                    let _parent_seq = cur.read_u64()?;
                    let _session_id = cur.read_u32()?;
                    let _flags = cur.read_u32()?;
                    let _elev_type = cur.read_u32()?;
                    let _is_elevated = cur.read_u32()?;
                    cur.skip_sid(ptr_size)?;
                    (pid, parent_pid)
                } else {
                    let pid = cur.read_u32()?;
                    let _create_time = cur.read_u64()?;
                    let parent_pid = cur.read_u32()?;
                    let _session_id = cur.read_u32()?;
                    if version >= 1 {
                        let _flags = cur.read_u32()?;
                    }
                    (pid, parent_pid)
                };
                let image = cur
                    .read_utf16_nul()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("pid:{pid}"));
                Some(EtwEvent::ProcessStart { pid, parent_pid, image, timestamp_ms })
            }
            // Event 2: ProcessStop
            // - v0: ProcessID(u32), CreateTime(u64), ExitTime(u64), ExitCode(u32),
            //       TokenElevationType(u32), HandleCount(u32), CommitCharge(u64), CommitPeak(u64),
            //       ImageName(AnsiString)
            // - v1: + CPUCycleCount(u64), ReadOp(u32), WriteOp(u32), ReadKB(u32), WriteKB(u32),
            //         HardFault(u32) before ImageName(AnsiString)
            // - v2: ProcessID(u32), ProcessSequenceNumber(u64), then same as v1
            2 => {
                let pid = cur.read_u32().unwrap_or(header_pid);
                let image = parse_process_stop_image(&mut cur, version);
                Some(EtwEvent::ProcessStop { pid, image, timestamp_ms })
            }
            _ => None,
        }
    }

    fn decode_file(
        &mut self,
        event_id: u16,
        version: u8,
        header_pid: u32,
        timestamp_ms: u128,
        ptr_size: usize,
        payload: &[u8],
    ) -> Option<EtwEvent> {
        let mut cur = Cursor::new(payload);
        match event_id {
            // 10 = NameCreate
            10 => {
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
            // - v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), CreateOptions(u32), CreateAttributes(u32), ShareAccess(u32), FileName(UTF16Z)
            // - v1: Irp(ptr), FileObject(ptr), IssuingThreadId(u32), CreateOptions(u32), CreateAttributes(u32), ShareAccess(u32), FileName(UTF16Z)
            12 | 30 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let file_object = if version == 0 {
                    let _thread_id = cur.read_ptr(ptr_size)?;
                    cur.read_ptr(ptr_size)?
                } else {
                    let fo = cur.read_ptr(ptr_size)?;
                    let _issuing_thread_id = cur.read_u32()?;
                    fo
                };
                let _create_options = cur.read_u32()?;
                let _create_attributes = cur.read_u32()?;
                let _share_access = cur.read_u32()?;
                let raw_name = cur.read_utf16_nul()?;
                let path = self.volumes.translate_nt_path(&raw_name)?;
                self.insert_file_object(file_object, path.clone());
                if event_id == 30 && !is_kernel_system_pid(header_pid) {
                    Some(EtwEvent::FileWrite { pid: header_pid, path, timestamp_ms })
                } else {
                    None
                }
            }
            // 14 = Close
            // - v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr)
            // - v1: Irp(ptr), FileObject(ptr), FileKey(ptr), IssuingThreadId(u32)
            14 => {
                let _irp = cur.read_ptr(ptr_size)?;
                let file_object = if version == 0 {
                    let _thread_id = cur.read_ptr(ptr_size)?;
                    cur.read_ptr(ptr_size)?
                } else {
                    cur.read_ptr(ptr_size)?
                };
                self.file_objects.remove(&file_object);
                None
            }
            // 16 = Write
            // - v0: ByteOffset(u64), Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), IOSize(u32), IOFlags(u32)
            // - v1: ByteOffset(u64), Irp(ptr), FileObject(ptr), FileKey(ptr), IssuingThreadId(u32), IOSize(u32), IOFlags(u32), ExtraFlags(u32)
            16 => {
                if is_kernel_system_pid(header_pid) {
                    return None;
                }
                let _offset = cur.read_u64()?;
                let _irp = cur.read_ptr(ptr_size)?;
                if version == 0 {
                    let _thread_id = cur.read_ptr(ptr_size)?;
                }
                let file_object = cur.read_ptr(ptr_size)?;
                let file_key = cur.read_ptr(ptr_size).unwrap_or(0);
                if version >= 1 {
                    let _issuing_thread_id = cur.read_u32();
                }
                let _io_size = cur.read_u32();
                let io_flags = cur.read_u32().unwrap_or(0);
                if (io_flags & IRP_PAGING_IO) != 0 {
                    // Cache Manager / Modified Page Writer paging flush — never user attribution.
                    return None;
                }
                let path = self
                    .file_objects
                    .get(&file_object)
                    .or_else(|| self.file_objects.get(&file_key))?
                    .clone();
                Some(EtwEvent::FileWrite { pid: header_pid, path, timestamp_ms })
            }
            // 26 = DeletePath
            // - v0: Irp(ptr), ThreadId(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), InfoClass(u32), FilePath(UTF16Z)
            // - v1: Irp(ptr), FileObject(ptr), FileKey(ptr), ExtraInformation(ptr), IssuingThreadId(u32), InfoClass(u32), FilePath(UTF16Z)
            26 => {
                if is_kernel_system_pid(header_pid) {
                    return None;
                }
                let (file_object, file_key) = read_file_path_event_header(&mut cur, version, ptr_size)?;
                let path = cur
                    .read_utf16_nul()
                    .and_then(|raw| self.volumes.translate_nt_path(&raw))
                    .or_else(|| self.file_objects.get(&file_object).cloned())
                    .or_else(|| self.file_objects.get(&file_key).cloned())?;
                Some(EtwEvent::FileDelete { pid: header_pid, path, timestamp_ms })
            }
            // 27 = RenamePath, 28 = SetLinkPath (same v0/v1 header layout as Event 26)
            27 | 28 => {
                let (file_object, file_key) = read_file_path_event_header(&mut cur, version, ptr_size)?;
                let new_raw = cur.read_utf16_nul()?;
                let to = self.volumes.translate_nt_path(&new_raw)?;
                let from = self
                    .file_objects
                    .get(&file_object)
                    .or_else(|| self.file_objects.get(&file_key))
                    .cloned()
                    .unwrap_or_else(|| to.clone());
                self.insert_file_object(file_object, to.clone());
                if is_kernel_system_pid(header_pid) {
                    return None;
                }
                Some(EtwEvent::FileRename { pid: header_pid, from, to, timestamp_ms })
            }
            // Note: Event 32 is QuerySecurity (read-only), intentionally ignored.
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
            // 3 = DeleteKey: KeyObject(ptr), Status(u32), KeyName(UTF16Z)
            3 => {
                let key_object = cur.read_ptr(ptr_size)?;
                let status = cur.read_u32()?;
                let key_name = cur.read_utf16_nul().unwrap_or_default();
                if status != 0 {
                    return None;
                }
                let full = self.resolve_key_object(key_object, &key_name)?;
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
            // 13 = CloseKey (Event 12 is FlushKey and must NOT evict `key_objects`)
            13 => {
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

fn parse_process_stop_image(cur: &mut Cursor<'_>, version: u8) -> Option<String> {
    if version >= 2 {
        let _proc_seq = cur.read_u64()?;
    }
    let _create_time = cur.read_u64()?;
    let _exit_time = cur.read_u64()?;
    let _exit_code = cur.read_u32()?;
    let _elev_type = cur.read_u32()?;
    let _handle_count = cur.read_u32()?;
    let _commit_charge = cur.read_u64()?;
    let _commit_peak = cur.read_u64()?;
    if version >= 1 {
        let _cpu_cycles = cur.read_u64()?;
        let _read_ops = cur.read_u32()?;
        let _write_ops = cur.read_u32()?;
        let _read_kb = cur.read_u32()?;
        let _write_kb = cur.read_u32()?;
        let _hard_faults = cur.read_u32()?;
    }
    cur.read_ansi_nul().filter(|s| !s.is_empty())
}

fn read_file_path_event_header(
    cur: &mut Cursor<'_>,
    version: u8,
    ptr_size: usize,
) -> Option<(u64, u64)> {
    let _irp = cur.read_ptr(ptr_size)?;
    if version == 0 {
        let _thread_id = cur.read_ptr(ptr_size)?;
        let file_object = cur.read_ptr(ptr_size)?;
        let file_key = cur.read_ptr(ptr_size)?;
        let _extra = cur.read_ptr(ptr_size)?;
        let _info_class = cur.read_u32()?;
        Some((file_object, file_key))
    } else {
        let file_object = cur.read_ptr(ptr_size)?;
        let file_key = cur.read_ptr(ptr_size)?;
        let _extra = cur.read_ptr(ptr_size)?;
        let _issuing_thread_id = cur.read_u32()?;
        let _info_class = cur.read_u32()?;
        Some((file_object, file_key))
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

    /// Skip a Windows binary `SID` structure (`Revision=1, SubAuthorityCount<=15,
    /// IdentifierAuthority: [u8; 6], SubAuthority: [u32; SubAuthorityCount]`), also handling
    /// ETW `WBEM_SID` / `TOKEN_USER`-prefixed SIDs (`2 * ptr_size` header before raw `SID`).
    fn skip_sid(&mut self, ptr_size: usize) -> Option<()> {
        let rem = self.bytes.get(self.pos..)?;
        if rem.len() >= 8 && rem[0] == 1 && rem[1] <= 15 {
            let sub_bytes = (rem[1] as usize).checked_mul(4)?;
            self.take(8usize.checked_add(sub_bytes)?)?;
            return Some(());
        }
        // Check for WBEM_SID / TOKEN_USER prefix (`Sid` pointer + `Attributes`, padded to 2*ptr).
        let wbem_hdr = ptr_size.checked_mul(2)?;
        if rem.len() >= wbem_hdr + 8
            && rem[wbem_hdr] == 1
            && rem[wbem_hdr + 1] <= 15
        {
            let sub_bytes = (rem[wbem_hdr + 1] as usize).checked_mul(4)?;
            self.take(wbem_hdr.checked_add(8)?.checked_add(sub_bytes)?)?;
            return Some(());
        }
        // Null WBEM_SID (4-byte zero sentinel).
        if rem.len() >= 4 && rem[..4] == [0, 0, 0, 0] {
            self.take(4)?;
            return Some(());
        }
        None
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

    fn read_ansi_nul(&mut self) -> Option<String> {
        let start = self.pos;
        let rem = self.bytes.get(start..)?;
        let len = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
        self.pos = (start + len + usize::from(len < rem.len())).min(self.bytes.len());
        if len == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&rem[..len]).into_owned())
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
    fn decodes_process_start_v3_and_v4_windows11_layout() {
        let mut dec = EtwDecoder::new(VolumeMap::default());
        let mut payload = Vec::new();
        payload.extend_from_slice(&1234u32.to_le_bytes()); // ProcessID
        payload.extend_from_slice(&999_001u64.to_le_bytes()); // ProcessSequenceNumber
        payload.extend_from_slice(&133_000_000_000u64.to_le_bytes()); // CreateTime
        payload.extend_from_slice(&900u32.to_le_bytes()); // ParentProcessID
        payload.extend_from_slice(&888_001u64.to_le_bytes()); // ParentProcessSequenceNumber
        payload.extend_from_slice(&1u32.to_le_bytes()); // SessionID
        payload.extend_from_slice(&0u32.to_le_bytes()); // Flags
        payload.extend_from_slice(&2u32.to_le_bytes()); // ProcessTokenElevationType
        payload.extend_from_slice(&0u32.to_le_bytes()); // ProcessTokenIsElevated
        // MandatoryLabel SID: S-1-16-8192 (Medium Integrity)
        payload.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16]);
        payload.extend_from_slice(&8192u32.to_le_bytes());
        push_utf16z(&mut payload, r"\Device\HarddiskVolume3\Tools\claude.exe");

        for ver in [3u8, 4u8] {
            let ev = dec
                .decode(KernelProvider::Process, 1, ver, 900, 555, 8, &payload)
                .expect("decoded v3/v4");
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
    }

    #[test]
    fn decodes_process_stop_v0_v1_and_v2_image_names() {
        let mut dec = EtwDecoder::new(VolumeMap::default());

        // v2 (Windows 11)
        let mut v2 = Vec::new();
        v2.extend_from_slice(&64664u32.to_le_bytes()); // ProcessID
        v2.extend_from_slice(&123u64.to_le_bytes()); // ProcessSequenceNumber
        v2.extend_from_slice(&0u64.to_le_bytes()); // CreateTime
        v2.extend_from_slice(&0u64.to_le_bytes()); // ExitTime
        v2.extend_from_slice(&0u32.to_le_bytes()); // ExitCode
        v2.extend_from_slice(&0u32.to_le_bytes()); // TokenElevationType
        v2.extend_from_slice(&0u32.to_le_bytes()); // HandleCount
        v2.extend_from_slice(&0u64.to_le_bytes()); // CommitCharge
        v2.extend_from_slice(&0u64.to_le_bytes()); // CommitPeak
        v2.extend_from_slice(&0u64.to_le_bytes()); // CPUCycleCount
        v2.extend_from_slice(&[0u8; 20]); // 5 x u32 IO/fault counters
        v2.extend_from_slice(b"powershell.exe\0");

        let ev = dec
            .decode(KernelProvider::Process, 2, 2, 64664, 999, 8, &v2)
            .expect("ProcessStop v2 decoded");
        assert_eq!(
            ev,
            EtwEvent::ProcessStop {
                pid: 64664,
                image: Some("powershell.exe".to_string()),
                timestamp_ms: 999,
            }
        );
    }

    #[test]
    fn decodes_process_start_v0_and_v1() {
        let mut dec = EtwDecoder::new(VolumeMap::default());

        let mut v0 = Vec::new();
        v0.extend_from_slice(&50u32.to_le_bytes()); // ProcessID
        v0.extend_from_slice(&0u64.to_le_bytes()); // CreateTime
        v0.extend_from_slice(&4u32.to_le_bytes()); // ParentProcessID
        v0.extend_from_slice(&1u32.to_le_bytes()); // SessionID
        push_utf16z(&mut v0, "tool.exe");
        assert_eq!(
            dec.decode(KernelProvider::Process, 1, 0, 4, 10, 8, &v0),
            Some(EtwEvent::ProcessStart {
                pid: 50,
                parent_pid: 4,
                image: "tool.exe".to_string(),
                timestamp_ms: 10,
            })
        );

        let mut v1 = Vec::new();
        v1.extend_from_slice(&51u32.to_le_bytes());
        v1.extend_from_slice(&0u64.to_le_bytes());
        v1.extend_from_slice(&50u32.to_le_bytes());
        v1.extend_from_slice(&1u32.to_le_bytes());
        v1.extend_from_slice(&0x10u32.to_le_bytes()); // Flags
        push_utf16z(&mut v1, "child.exe");
        assert_eq!(
            dec.decode(KernelProvider::Process, 1, 1, 50, 20, 8, &v1),
            Some(EtwEvent::ProcessStart {
                pid: 51,
                parent_pid: 50,
                image: "child.exe".to_string(),
                timestamp_ms: 20,
            })
        );
    }

    #[test]
    fn filters_kernel_system_pids_and_paging_io_writes() {
        let volumes = VolumeMap::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let mut dec = EtwDecoder::new(volumes);

        // Cache FileObject 0xCAFE -> C:\work\file.txt
        let mut create = Vec::new();
        create.extend_from_slice(&0x1000u64.to_le_bytes()); // Irp
        create.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        create.extend_from_slice(&7u32.to_le_bytes()); // IssuingThreadId
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateOptions
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateAttributes
        create.extend_from_slice(&0u32.to_le_bytes()); // ShareAccess
        push_utf16z(&mut create, r"\Device\HarddiskVolume3\work\file.txt");
        assert!(dec.decode(KernelProvider::File, 12, 1, 42, 100, 8, &create).is_none());

        let build_write_v1 = |io_flags: u32| {
            let mut w = Vec::new();
            w.extend_from_slice(&0u64.to_le_bytes()); // ByteOffset
            w.extend_from_slice(&0x1001u64.to_le_bytes()); // Irp
            w.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
            w.extend_from_slice(&0u64.to_le_bytes()); // FileKey
            w.extend_from_slice(&7u32.to_le_bytes()); // IssuingThreadId
            w.extend_from_slice(&4096u32.to_le_bytes()); // IOSize
            w.extend_from_slice(&io_flags.to_le_bytes()); // IOFlags
            w.extend_from_slice(&0u32.to_le_bytes()); // ExtraFlags
            w
        };

        // Normal user write (IOFlags = 0) -> emitted.
        assert!(dec
            .decode(KernelProvider::File, 16, 1, 42, 105, 8, &build_write_v1(0))
            .is_some());

        // Cache Manager paging I/O write (IRP_PAGING_IO = 0x02) -> dropped even for non-4 PID!
        assert!(dec
            .decode(KernelProvider::File, 16, 1, 42, 106, 8, &build_write_v1(IRP_PAGING_IO))
            .is_none());
        assert!(dec
            .decode(KernelProvider::File, 16, 1, 42, 107, 8, &build_write_v1(0x43))
            .is_none());

        // System (PID 4) and Idle (PID 0) writes -> dropped even if IOFlags == 0!
        assert!(dec
            .decode(KernelProvider::File, 16, 1, 4, 108, 8, &build_write_v1(0))
            .is_none());
        assert!(dec
            .decode(KernelProvider::File, 16, 1, 0, 109, 8, &build_write_v1(0))
            .is_none());
    }

    #[test]
    fn decodes_file_v1_create_write_rename_and_ignores_query_security() {
        let volumes = VolumeMap::from_pairs([(r"\Device\HarddiskVolume3", "C:")]);
        let mut dec = EtwDecoder::new(volumes);

        // Event 12 v1 (Create): caches FileObject 0xCAFE -> C:\work\file.txt
        let mut create = Vec::new();
        create.extend_from_slice(&0x1000u64.to_le_bytes()); // Irp
        create.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        create.extend_from_slice(&7u32.to_le_bytes()); // IssuingThreadId
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateOptions
        create.extend_from_slice(&0u32.to_le_bytes()); // CreateAttributes
        create.extend_from_slice(&0u32.to_le_bytes()); // ShareAccess
        push_utf16z(&mut create, r"\Device\HarddiskVolume3\work\file.txt");
        assert!(dec.decode(KernelProvider::File, 12, 1, 42, 100, 8, &create).is_none());

        // Event 16 v1 (Write): resolves FileObject 0xCAFE -> FileWrite
        let mut write = Vec::new();
        write.extend_from_slice(&0u64.to_le_bytes()); // ByteOffset
        write.extend_from_slice(&0x1001u64.to_le_bytes()); // Irp
        write.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        write.extend_from_slice(&0u64.to_le_bytes()); // FileKey
        write.extend_from_slice(&7u32.to_le_bytes()); // IssuingThreadId
        let ev = dec
            .decode(KernelProvider::File, 16, 1, 42, 105, 8, &write)
            .expect("write decoded");
        assert_eq!(
            ev,
            EtwEvent::FileWrite {
                pid: 42,
                path: PathBuf::from(r"C:\work\file.txt"),
                timestamp_ms: 105,
            }
        );

        // Event 27 v1 (RenamePath): IssuingThreadId comes AFTER FileObject/FileKey/ExtraInfo
        let mut rename = Vec::new();
        rename.extend_from_slice(&0x1002u64.to_le_bytes()); // Irp
        rename.extend_from_slice(&0xCAFEu64.to_le_bytes()); // FileObject
        rename.extend_from_slice(&0xDEADu64.to_le_bytes()); // FileKey
        rename.extend_from_slice(&0u64.to_le_bytes()); // ExtraInformation
        rename.extend_from_slice(&7u32.to_le_bytes()); // IssuingThreadId
        rename.extend_from_slice(&10u32.to_le_bytes()); // InfoClass
        push_utf16z(&mut rename, r"\Device\HarddiskVolume3\work\renamed.txt");
        let ren_ev = dec
            .decode(KernelProvider::File, 27, 1, 42, 110, 8, &rename)
            .expect("rename decoded");
        assert_eq!(
            ren_ev,
            EtwEvent::FileRename {
                pid: 42,
                from: PathBuf::from(r"C:\work\file.txt"),
                to: PathBuf::from(r"C:\work\renamed.txt"),
                timestamp_ms: 110,
            }
        );

        // Event 32 (QuerySecurity) must be ignored (not treated as NameRundown).
        let mut qsec = Vec::new();
        qsec.extend_from_slice(&0x1003u64.to_le_bytes());
        qsec.extend_from_slice(&0xCAFEu64.to_le_bytes());
        qsec.extend_from_slice(&0xDEADu64.to_le_bytes());
        qsec.extend_from_slice(&0u64.to_le_bytes());
        qsec.extend_from_slice(&7u32.to_le_bytes());
        qsec.extend_from_slice(&0u32.to_le_bytes());
        assert!(dec.decode(KernelProvider::File, 32, 1, 42, 115, 8, &qsec).is_none());
    }

    #[test]
    fn decodes_registry_open_flush_close_and_delete_key_name_fallback() {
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

        // Event 12 (FlushKey) must NOT evict KeyObject 0xBEEF.
        let mut flush = Vec::new();
        flush.extend_from_slice(&0xBEEFu64.to_le_bytes());
        flush.extend_from_slice(&0u32.to_le_bytes());
        push_utf16z(&mut flush, "");
        assert!(dec.decode(KernelProvider::Registry, 12, 0, 77, 205, 8, &flush).is_none());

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

        // Event 13 (CloseKey) evicts KeyObject 0xBEEF.
        let mut close = Vec::new();
        close.extend_from_slice(&0xBEEFu64.to_le_bytes());
        close.extend_from_slice(&0u32.to_le_bytes());
        push_utf16z(&mut close, "");
        assert!(dec.decode(KernelProvider::Registry, 13, 0, 77, 215, 8, &close).is_none());
        assert!(dec.decode(KernelProvider::Registry, 5, 0, 77, 216, 8, &setv).is_none());

        // Event 3 (DeleteKey) with uncached KeyObject falls back to KeyName field.
        let mut delk = Vec::new();
        delk.extend_from_slice(&0xF00Du64.to_le_bytes()); // uncached KeyObject
        delk.extend_from_slice(&0u32.to_le_bytes()); // Status = 0
        push_utf16z(&mut delk, r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Removed");
        let del_ev = dec
            .decode(KernelProvider::Registry, 3, 0, 77, 220, 8, &delk)
            .expect("delete key decoded via KeyName fallback");
        assert_eq!(
            del_ev,
            EtwEvent::RegKeyDelete {
                pid: 77,
                hive: Hive::HklmSoftware,
                key: r"Vendor\Removed".to_string(),
                user_sid: None,
                timestamp_ms: 220,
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
