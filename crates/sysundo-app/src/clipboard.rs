//! Clipboard capture and restore (text, unicode, HTML, PNG, DIB formats ≤ 50 MB).
//!
//! Privacy & safety:
//! - Clipboard contents are stored in a compact binary framing (`SYSCB1\0\0`) inside the
//!   content-addressed blob store and NEVER logged or printed in plans.
//! - Payloads whose raw or encoded size exceeds `retention::MAX_PRE_IMAGE_BYTES` (50 MB) are not
//!   stored and degrade cleanly to `oversized: true` (`Class::None("over 50 MB")`).
//! - Opening the clipboard retries briefly when another app holds it open.

use crate::{load_app_state, now_ms, save_app_state};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use sysundo_core::model::{
    Attribution, BlobHash, Change, ChangeKind, Checkpoint, Class, Fingerprint, Kind, PlanStep,
    PreImage, RestoreAction, StepOutcome, StepReport, Target,
};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

const CLIPBOARD_OPEN_RETRIES: usize = 5;
const CLIPBOARD_RETRY_MS: u64 = 25;

/// Binary blob header magic (`SYSCB1\0\0`).
const BINARY_MAGIC: &[u8; 8] = b"SYSCB1\0\0";

/// Logical clipboard format supported by sysundo v0.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ClipboardFormat {
    Text,
    UnicodeText,
    Html,
    Png,
    Dib,
    DibV5,
}

impl ClipboardFormat {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Text => "CF_TEXT",
            Self::UnicodeText => "CF_UNICODETEXT",
            Self::Html => "HTML Format",
            Self::Png => "PNG",
            Self::Dib => "CF_DIB",
            Self::DibV5 => "CF_DIBV5",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Text => 1,
            Self::UnicodeText => 2,
            Self::Html => 3,
            Self::Png => 4,
            Self::Dib => 5,
            Self::DibV5 => 6,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Text),
            2 => Some(Self::UnicodeText),
            3 => Some(Self::Html),
            4 => Some(Self::Png),
            5 => Some(Self::Dib),
            6 => Some(Self::DibV5),
            _ => None,
        }
    }
}

/// Raw bytes for one clipboard format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardEntry {
    pub format: ClipboardFormat,
    pub bytes: Vec<u8>,
}

/// Complete captured clipboard payload (stored in `Store` as a compact binary blob).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPayload {
    pub entries: Vec<ClipboardEntry>,
}

impl ClipboardPayload {
    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.bytes.len() as u64).sum()
    }

    /// Exact encoded size in bytes for `encode_binary`.
    pub fn encoded_len(&self) -> u64 {
        // 8-byte magic + 4-byte entry count + 5 bytes (1-byte tag + 4-byte len) per entry.
        let mut total: u64 = 12;
        for entry in &self.entries {
            total = total
                .saturating_add(5)
                .saturating_add(entry.bytes.len() as u64);
        }
        total
    }

    /// Encode into compact binary framing:
    /// `[magic: 8B][count: u32 LE]([tag: u8][len: u32 LE][bytes: len])*`.
    /// Returns `Err` if the encoded size exceeds `max_bytes` or any count/length overflows `u32`.
    pub fn encode_binary(&self, max_bytes: u64) -> Result<Vec<u8>> {
        let needed = self.encoded_len();
        if needed > max_bytes {
            return Err(format!(
                "encoded clipboard payload ({needed} bytes) exceeds limit ({max_bytes} bytes)"
            ));
        }
        let count = u32::try_from(self.entries.len())
            .map_err(|_| "clipboard entry count overflows u32".to_string())?;
        let mut buf = Vec::with_capacity(needed as usize);
        buf.extend_from_slice(BINARY_MAGIC);
        buf.extend_from_slice(&count.to_le_bytes());
        for entry in &self.entries {
            let len = u32::try_from(entry.bytes.len())
                .map_err(|_| "clipboard entry length overflows u32".to_string())?;
            buf.push(entry.format.tag());
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&entry.bytes);
        }
        Ok(buf)
    }

    /// Decode compact binary framing written by `encode_binary`.
    pub fn decode_binary(raw: &[u8]) -> Result<Self> {
        if (raw.len() as u64) > MAX_PRE_IMAGE_BYTES {
            return Err("clipboard blob exceeds MAX_PRE_IMAGE_BYTES".into());
        }
        if raw.len() < 12 || &raw[..8] != BINARY_MAGIC {
            return Err("invalid clipboard blob magic".into());
        }
        let count = u32::from_le_bytes(raw[8..12].try_into().expect("4 bytes")) as usize;
        // Sanity check: each entry takes at least 5 bytes.
        if count > (raw.len() - 12) / 5 {
            return Err("corrupt clipboard blob entry count".into());
        }
        let mut offset = 12usize;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            if offset + 5 > raw.len() {
                return Err("truncated clipboard blob entry header".into());
            }
            let format = ClipboardFormat::from_tag(raw[offset])
                .ok_or_else(|| format!("unknown clipboard format tag {}", raw[offset]))?;
            let len =
                u32::from_le_bytes(raw[offset + 1..offset + 5].try_into().expect("4 bytes"))
                    as usize;
            offset += 5;
            if len > raw.len().saturating_sub(offset) {
                return Err("truncated clipboard blob entry payload".into());
            }
            entries.push(ClipboardEntry {
                format,
                bytes: raw[offset..offset + len].to_vec(),
            });
            offset += len;
        }
        if offset != raw.len() {
            return Err("trailing bytes in clipboard blob".into());
        }
        Ok(Self { entries })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        if self.entries.is_empty() {
            return Fingerprint::Absent;
        }
        let mut hasher = Sha256::new();
        for entry in &self.entries {
            hasher.update(entry.format.label().as_bytes());
            hasher.update(b":");
            hasher.update((entry.bytes.len() as u64).to_le_bytes());
            hasher.update(&entry.bytes);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Fingerprint::Value(hex)
    }
}

/// Lightweight metadata stored in `AppStateSnapshot` (contains NO clipboard contents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardMeta {
    pub blob: Option<BlobHash>,
    pub fingerprint: Fingerprint,
    pub total_bytes: u64,
    pub oversized: bool,
    pub formats: Vec<String>,
}

/// Result of reading the system clipboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardRead {
    Ok(ClipboardPayload),
    Oversized { total_bytes: u64, formats: Vec<String> },
}

/// Abstract backend for reading/writing the clipboard (keeps unit tests off the user's clipboard).
pub trait ClipboardBackend {
    fn read(&self) -> Result<ClipboardRead>;
    fn write(&self, payload: &ClipboardPayload) -> Result<()>;
}

/// Production Win32 clipboard backend.
#[derive(Default, Debug, Clone, Copy)]
pub struct Win32ClipboardBackend;

impl Win32ClipboardBackend {
    fn open_with_retry() -> std::result::Result<(), String> {
        use windows_sys::Win32::System::DataExchange::OpenClipboard;
        for attempt in 0..CLIPBOARD_OPEN_RETRIES {
            // SAFETY: passing null HWND associates the open clipboard with the current task.
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return Ok(());
            }
            if attempt + 1 < CLIPBOARD_OPEN_RETRIES {
                thread::sleep(Duration::from_millis(CLIPBOARD_RETRY_MS));
            }
        }
        Err("clipboard busy: could not open after retries".into())
    }

    fn format_id(fmt: &ClipboardFormat) -> Option<u32> {
        use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
        const CF_TEXT: u32 = 1;
        const CF_DIB: u32 = 8;
        const CF_UNICODETEXT: u32 = 13;
        const CF_DIBV5: u32 = 17;

        match fmt {
            ClipboardFormat::Text => Some(CF_TEXT),
            ClipboardFormat::UnicodeText => Some(CF_UNICODETEXT),
            ClipboardFormat::Dib => Some(CF_DIB),
            ClipboardFormat::DibV5 => Some(CF_DIBV5),
            ClipboardFormat::Html => {
                let wide: Vec<u16> = "HTML Format\0".encode_utf16().collect();
                // SAFETY: `wide` is null-terminated UTF-16.
                let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
                (id != 0).then_some(id)
            }
            ClipboardFormat::Png => {
                let wide: Vec<u16> = "PNG\0".encode_utf16().collect();
                // SAFETY: `wide` is null-terminated UTF-16.
                let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
                (id != 0).then_some(id)
            }
        }
    }
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::DataExchange::CloseClipboard;
        // SAFETY: only constructed after `OpenClipboard` succeeded.
        unsafe {
            CloseClipboard();
        }
    }
}

impl ClipboardBackend for Win32ClipboardBackend {
    fn read(&self) -> Result<ClipboardRead> {
        use windows_sys::Win32::System::DataExchange::{GetClipboardData, IsClipboardFormatAvailable};
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

        Self::open_with_retry()?;
        let _guard = ClipboardGuard;

        let all_formats = [
            ClipboardFormat::UnicodeText,
            ClipboardFormat::Text,
            ClipboardFormat::Html,
            ClipboardFormat::Png,
            ClipboardFormat::DibV5,
            ClipboardFormat::Dib,
        ];

        let mut entries = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut format_names = Vec::new();
        let mut oversized = false;

        for fmt in all_formats {
            let Some(fid) = Self::format_id(&fmt) else {
                continue;
            };
            // SAFETY: clipboard is currently open and held by `_guard`.
            unsafe {
                if IsClipboardFormatAvailable(fid) == 0 {
                    continue;
                }
                let handle = GetClipboardData(fid);
                if handle.is_null() {
                    continue;
                }
                let size = GlobalSize(handle);
                if size == 0 {
                    continue;
                }
                format_names.push(fmt.label().to_string());
                total_bytes = total_bytes.saturating_add(size as u64);
                if total_bytes > MAX_PRE_IMAGE_BYTES {
                    oversized = true;
                    continue;
                }
                if !oversized {
                    let ptr = GlobalLock(handle);
                    if !ptr.is_null() {
                        let slice = std::slice::from_raw_parts(ptr.cast::<u8>(), size);
                        entries.push(ClipboardEntry {
                            format: fmt,
                            bytes: slice.to_vec(),
                        });
                        GlobalUnlock(handle);
                    }
                }
            }
        }

        if oversized {
            Ok(ClipboardRead::Oversized {
                total_bytes,
                formats: format_names,
            })
        } else {
            Ok(ClipboardRead::Ok(ClipboardPayload { entries }))
        }
    }

    fn write(&self, payload: &ClipboardPayload) -> Result<()> {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{EmptyClipboard, SetClipboardData};
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };

        Self::open_with_retry()?;
        let _guard = ClipboardGuard;

        // SAFETY: clipboard is open and owned by `_guard`.
        unsafe {
            if EmptyClipboard() == 0 {
                return Err("EmptyClipboard failed".into());
            }
            for entry in &payload.entries {
                let Some(fid) = Self::format_id(&entry.format) else {
                    continue;
                };
                if entry.bytes.is_empty() {
                    continue;
                }
                let hmem = GlobalAlloc(GMEM_MOVEABLE, entry.bytes.len());
                if hmem.is_null() {
                    return Err("GlobalAlloc failed while restoring clipboard".into());
                }
                let dst = GlobalLock(hmem);
                if dst.is_null() {
                    GlobalFree(hmem);
                    return Err("GlobalLock failed while restoring clipboard".into());
                }
                std::ptr::copy_nonoverlapping(
                    entry.bytes.as_ptr(),
                    dst.cast::<u8>(),
                    entry.bytes.len(),
                );
                GlobalUnlock(hmem);

                if SetClipboardData(fid, hmem).is_null() {
                    // Ownership did not transfer on failure; free our allocation.
                    GlobalFree(hmem);
                    return Err(format!(
                        "SetClipboardData failed for {}",
                        entry.format.label()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// `ChangeSource` + `Restorer` for `Kind::Clipboard`.
pub struct ClipboardLayer {
    store: Arc<dyn Store>,
    backend: Box<dyn ClipboardBackend>,
    max_blob_bytes: u64,
}

impl ClipboardLayer {
    pub fn new(store: Arc<dyn Store>) -> Self {
        Self::with_backend(store, Box::new(Win32ClipboardBackend))
    }

    pub fn with_backend(store: Arc<dyn Store>, backend: Box<dyn ClipboardBackend>) -> Self {
        Self {
            store,
            backend,
            max_blob_bytes: MAX_PRE_IMAGE_BYTES,
        }
    }

    /// Lower the per-blob byte limit (clamped to `MAX_PRE_IMAGE_BYTES`).
    pub fn with_max_blob_bytes(mut self, limit: u64) -> Self {
        self.max_blob_bytes = limit.min(MAX_PRE_IMAGE_BYTES);
        self
    }

    fn current_fingerprint(&self) -> Result<Fingerprint> {
        match self.backend.read()? {
            ClipboardRead::Ok(payload) => Ok(payload.fingerprint()),
            ClipboardRead::Oversized { total_bytes, .. } => {
                Ok(Fingerprint::Value(format!("oversized:{total_bytes}")))
            }
        }
    }
}

impl ChangeSource for ClipboardLayer {
    fn kind(&self) -> Kind {
        Kind::Clipboard
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        let mut state = load_app_state(self.store.as_ref(), checkpoint)?;
        let meta = match self.backend.read()? {
            ClipboardRead::Oversized {
                total_bytes,
                formats,
            } => ClipboardMeta {
                blob: None,
                fingerprint: Fingerprint::Value(format!("oversized:{total_bytes}")),
                total_bytes,
                oversized: true,
                formats,
            },
            ClipboardRead::Ok(payload) => {
                let total_bytes = payload.total_bytes();
                let fingerprint = payload.fingerprint();
                let formats: Vec<String> = payload
                    .entries
                    .iter()
                    .map(|e| e.format.label().to_string())
                    .collect();

                // Check encoded binary blob size against limit BEFORE writing to store; degrade
                // cleanly to `oversized: true` if framing pushes a boundary payload over the cap.
                if payload.encoded_len() > self.max_blob_bytes {
                    ClipboardMeta {
                        blob: None,
                        fingerprint,
                        total_bytes,
                        oversized: true,
                        formats,
                    }
                } else {
                    let bytes = payload.encode_binary(self.max_blob_bytes)?;
                    let blob = self.store.put(&bytes)?;
                    ClipboardMeta {
                        blob: Some(blob),
                        fingerprint,
                        total_bytes,
                        oversized: false,
                        formats,
                    }
                }
            }
        };
        state.clipboard = Some(meta);
        save_app_state(self.store.as_ref(), checkpoint, &state)?;
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let state = load_app_state(self.store.as_ref(), checkpoint)?;
        let Some(saved) = state.clipboard else {
            return Ok(Vec::new());
        };
        let now_fp = self.current_fingerprint()?;
        if now_fp != saved.fingerprint {
            let ts = now_ms();
            Ok(vec![Change {
                target: Target::Clipboard,
                kind: ChangeKind::StateChanged,
                attribution: Attribution::Unattributed,
                first_ms: ts,
                last_ms: ts,
                drift_before_checkpoint: false,
            }])
        } else {
            Ok(Vec::new())
        }
    }
}

impl Restorer for ClipboardLayer {
    fn kind(&self) -> Kind {
        Kind::Clipboard
    }

    fn plan_step(&self, checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
        if change.target != Target::Clipboard {
            return Err("ClipboardLayer received non-clipboard target".into());
        }
        let state = load_app_state(self.store.as_ref(), checkpoint)?;
        let now = self.fingerprint(&Target::Clipboard)?;

        match state.clipboard {
            Some(meta) if meta.oversized => Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None("over 50 MB".into()),
                now,
                blocked: Some("over 50 MB".into()),
            }),
            Some(ClipboardMeta {
                blob: Some(hash), ..
            }) => Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::SetClipboard { from: hash },
                class: Class::BestEffort,
                now,
                blocked: None,
            }),
            _ => Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None("no clipboard capture in checkpoint".into()),
                now,
                blocked: Some("no clipboard capture in checkpoint".into()),
            }),
        }
    }

    fn fingerprint(&self, target: &Target) -> Result<Fingerprint> {
        if *target != Target::Clipboard {
            return Ok(Fingerprint::Unknown);
        }
        self.current_fingerprint()
    }

    fn apply(&self, step: &PlanStep) -> StepReport {
        if step.change.target != Target::Clipboard {
            return StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Failed("non-clipboard target".into()),
                redo: None,
            };
        }

        let RestoreAction::SetClipboard { from } = &step.action else {
            return StepReport {
                target: Target::Clipboard,
                outcome: StepOutcome::Refused("unsupported action for clipboard".into()),
                redo: None,
            };
        };

        let raw = match self.store.get(from) {
            Ok(bytes) => bytes,
            Err(e) => {
                return StepReport {
                    target: Target::Clipboard,
                    outcome: StepOutcome::Failed(format!("missing clipboard blob: {e}")),
                    redo: None,
                };
            }
        };
        let payload = match ClipboardPayload::decode_binary(&raw) {
            Ok(p) => p,
            Err(e) => {
                return StepReport {
                    target: Target::Clipboard,
                    outcome: StepOutcome::Failed(format!("corrupt clipboard blob: {e}")),
                    redo: None,
                };
            }
        };

        // Save current clipboard for redo before replacing (compact binary, within cap).
        let redo = match self.backend.read() {
            Ok(ClipboardRead::Ok(current)) => current
                .encode_binary(self.max_blob_bytes)
                .ok()
                .and_then(|b| self.store.put(&b).ok())
                .map(PreImage::Blob),
            _ => None,
        };

        match self.backend.write(&payload) {
            Ok(()) => StepReport {
                target: Target::Clipboard,
                outcome: StepOutcome::Done,
                redo,
            },
            Err(reason) => StepReport {
                target: Target::Clipboard,
                outcome: StepOutcome::Refused(reason),
                redo: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use sysundo_core::model::{Plan, Tier};

    struct MemStore {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        max_bytes: u64,
    }
    impl MemStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                blobs: Mutex::new(HashMap::new()),
                max_bytes: MAX_PRE_IMAGE_BYTES,
            })
        }
        fn with_limit(max_bytes: u64) -> Arc<Self> {
            Arc::new(Self {
                blobs: Mutex::new(HashMap::new()),
                max_bytes,
            })
        }
    }
    impl Store for MemStore {
        fn put(&self, bytes: &[u8]) -> Result<String> {
            if (bytes.len() as u64) > self.max_bytes {
                return Err("blob exceeds store limit".into());
            }
            let mut blobs = self.blobs.lock().unwrap();
            let id = format!("cb-{}", blobs.len());
            blobs.insert(id.clone(), bytes.to_vec());
            Ok(id)
        }
        fn put_file(&self, _path: &Path) -> Result<String> {
            unimplemented!()
        }
        fn get(&self, hash: &str) -> Result<Vec<u8>> {
            self.blobs
                .lock()
                .unwrap()
                .get(hash)
                .cloned()
                .ok_or_else(|| format!("missing {hash}"))
        }
        fn save_checkpoint(&self, _cp: &Checkpoint) -> Result<()> {
            Ok(())
        }
        fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
            Ok(vec![])
        }
        fn save_plan(&self, _plan: &Plan) -> Result<()> {
            Ok(())
        }
        fn load_plan(&self, _id: &str) -> Result<Plan> {
            Err("none".into())
        }
        fn record(&self, _plan: &Plan, _reports: &[StepReport]) -> Result<()> {
            Ok(())
        }
        fn gc(&self) -> Result<u64> {
            Ok(0)
        }
    }

    struct MockClipboard {
        state: Arc<Mutex<ClipboardRead>>,
    }

    impl ClipboardBackend for MockClipboard {
        fn read(&self) -> Result<ClipboardRead> {
            Ok(self.state.lock().unwrap().clone())
        }
        fn write(&self, payload: &ClipboardPayload) -> Result<()> {
            *self.state.lock().unwrap() = ClipboardRead::Ok(payload.clone());
            Ok(())
        }
    }

    fn text_payload(s: &str) -> ClipboardPayload {
        ClipboardPayload {
            entries: vec![ClipboardEntry {
                format: ClipboardFormat::Text,
                bytes: s.as_bytes().to_vec(),
            }],
        }
    }

    fn blank_cp() -> Checkpoint {
        Checkpoint {
            id: "cp-1".into(),
            name: None,
            at_ms: 100,
            tier: Tier::A,
            actors: vec![],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        }
    }

    #[test]
    fn binary_framing_round_trip_and_compactness() {
        let png_bytes: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        let payload = ClipboardPayload {
            entries: vec![
                ClipboardEntry {
                    format: ClipboardFormat::Text,
                    bytes: b"hello\0".to_vec(),
                },
                ClipboardEntry {
                    format: ClipboardFormat::UnicodeText,
                    bytes: vec![0x41, 0x00, 0x00, 0x00],
                },
                ClipboardEntry {
                    format: ClipboardFormat::Html,
                    bytes: b"<b>hi</b>".to_vec(),
                },
                ClipboardEntry {
                    format: ClipboardFormat::Png,
                    bytes: png_bytes,
                },
                ClipboardEntry {
                    format: ClipboardFormat::Dib,
                    bytes: vec![1, 2, 3, 4],
                },
                ClipboardEntry {
                    format: ClipboardFormat::DibV5,
                    bytes: vec![5, 6, 7, 8],
                },
            ],
        };

        let encoded = payload.encode_binary(MAX_PRE_IMAGE_BYTES).unwrap();
        // Framing overhead is strictly 12 + 5 * 6 = 42 bytes (no 3-4x JSON Vec<u8> bloat!).
        assert_eq!(encoded.len() as u64, payload.total_bytes() + 42);
        let decoded = ClipboardPayload::decode_binary(&encoded).unwrap();
        assert_eq!(decoded, payload);

        // Corrupt / truncated / trailing data rejected.
        assert!(ClipboardPayload::decode_binary(b"badmagic0000").is_err());
        assert!(ClipboardPayload::decode_binary(&encoded[..encoded.len() - 1]).is_err());
        let mut with_trailing = encoded.clone();
        with_trailing.push(0);
        assert!(ClipboardPayload::decode_binary(&with_trailing).is_err());
    }

    #[test]
    fn clipboard_round_trip_and_redo() {
        let store = MemStore::new();
        let state = Arc::new(Mutex::new(ClipboardRead::Ok(text_payload("original"))));
        let layer = ClipboardLayer::with_backend(
            store,
            Box::new(MockClipboard {
                state: state.clone(),
            }),
        );

        let mut cp = blank_cp();
        layer.capture(&mut cp).unwrap();
        assert!(layer.changes(&cp).unwrap().is_empty());

        *state.lock().unwrap() = ClipboardRead::Ok(text_payload("agent replaced"));
        let changes = layer.changes(&cp).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].target, Target::Clipboard);

        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.class, Class::BestEffort);
        let report = layer.apply(&step);
        assert_eq!(report.outcome, StepOutcome::Done);
        assert!(report.redo.is_some());
        assert_eq!(
            *state.lock().unwrap(),
            ClipboardRead::Ok(text_payload("original"))
        );
    }

    #[test]
    fn oversized_clipboard_is_classed_none() {
        let store = MemStore::new();
        let state = Arc::new(Mutex::new(ClipboardRead::Oversized {
            total_bytes: MAX_PRE_IMAGE_BYTES + 1,
            formats: vec!["PNG".into()],
        }));
        let layer = ClipboardLayer::with_backend(
            store,
            Box::new(MockClipboard {
                state: state.clone(),
            }),
        );

        let mut cp = blank_cp();
        layer.capture(&mut cp).unwrap();
        *state.lock().unwrap() = ClipboardRead::Ok(text_payload("small now"));

        let changes = layer.changes(&cp).unwrap();
        assert_eq!(changes.len(), 1);
        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.class, Class::None("over 50 MB".into()));
        assert_eq!(step.action, RestoreAction::Skip);
    }

    #[test]
    fn encoded_size_over_limit_degrades_cleanly_to_oversized() {
        // Raw payload is 100 bytes, limit is 108 bytes -> encoded length is 117 bytes > 108.
        let store = MemStore::with_limit(512);
        let state = Arc::new(Mutex::new(ClipboardRead::Ok(ClipboardPayload {
            entries: vec![ClipboardEntry {
                format: ClipboardFormat::Png,
                bytes: vec![0xAB; 100],
            }],
        })));
        let layer = ClipboardLayer::with_backend(
            store.clone(),
            Box::new(MockClipboard {
                state: state.clone(),
            }),
        )
        .with_max_blob_bytes(108);

        let mut cp = blank_cp();
        // Capture succeeds (does NOT error) and records `oversized: true` with `blob: None`.
        layer.capture(&mut cp).unwrap();
        let app_state = load_app_state(store.as_ref(), &cp).unwrap();
        let meta = app_state.clipboard.unwrap();
        assert!(meta.oversized);
        assert!(meta.blob.is_none());

        *state.lock().unwrap() = ClipboardRead::Ok(text_payload("small"));
        let changes = layer.changes(&cp).unwrap();
        assert_eq!(changes.len(), 1);
        let step = layer.plan_step(&cp, &changes[0]).unwrap();
        assert_eq!(step.class, Class::None("over 50 MB".into()));
        assert_eq!(step.action, RestoreAction::Skip);
    }
}
