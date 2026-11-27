//! Standalone filesystem `Store` implementation for S5 until S1's `sysundo-core` store merges.
//!
//! MERGE SEAM (S1): Replace with `sysundo_core::store::FsStore` in `wiring.rs` when S1 lands.
//! Follows the exact on-disk layout in `docs/SPEC.md`:
//! - `blobs/<sha256>`
//! - `checkpoints/<id>.json`
//! - `plans/<id>.json`
//! - `journal/journal-<pid>.jsonl`

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use sysundo_core::model::{BlobHash, Checkpoint, Id, Plan, StepReport};
use sysundo_core::retention::{MAX_AGE_DAYS, MAX_PRE_IMAGE_BYTES, MAX_STORE_BYTES};
use sysundo_core::traits::{Result, Store};

static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generate a sortable ID (`<millis>-<pid>-<counter>`).
pub fn next_id() -> Id {
    let ms = now_ms();
    let pid = std::process::id();
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{ms:016}-{pid}-{seq:04}")
}

pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Journal record written when a plan is applied (used by `history` and `redo`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub at_ms: u128,
    pub plan_id: Id,
    pub checkpoint_id: Id,
    pub reports: Vec<StepReport>,
}

/// Filesystem-backed content-addressed store under `%USERPROFILE%\.sysundo` (or `--store`).
#[derive(Clone, Debug)]
pub struct LocalFsStore {
    root: PathBuf,
}

impl LocalFsStore {
    pub fn open(root: PathBuf) -> Result<Self> {
        for sub in ["blobs", "checkpoints", "plans", "journal"] {
            fs::create_dir_all(root.join(sub))
                .map_err(|e| format!("failed to initialize store dir {sub}: {e}"))?;
        }
        Ok(Self { root })
    }

    /// Read all journal records across `journal/*.jsonl`, sorted oldest to newest.
    pub fn journal_records(&self) -> Result<Vec<JournalRecord>> {
        let dir = self.root.join("journal");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut records = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(rec) = serde_json::from_str::<JournalRecord>(line) {
                    records.push(rec);
                }
            }
        }
        records.sort_by_key(|r| r.at_ms);
        Ok(records)
    }

    /// Compute total bytes used across the store directory.
    pub fn total_size_bytes(&self) -> u64 {
        dir_size_bytes(&self.root)
    }

    fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
        let tmp_name = format!(
            ".{}.tmp-{}-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file"),
            std::process::id(),
            ID_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = fs::File::create(&tmp_path)
                .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
            f.write_all(bytes)
                .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;
            f.sync_all()
                .map_err(|e| format!("failed to sync temp file {}: {e}", tmp_path.display()))?;
        }
        if let Err(err) = replace_file_atomic(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    fn validate_id(id: &str) -> Result<()> {
        if id.is_empty()
            || id.contains('/')
            || id.contains('\\')
            || id.contains("..")
            || id.contains('\0')
        {
            return Err(format!("invalid store identifier: {id:?}"));
        }
        Ok(())
    }

    fn sha256_hex(bytes: &[u8]) -> BlobHash {
        let digest = Sha256::digest(bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }
}

impl Store for LocalFsStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobHash> {
        if (bytes.len() as u64) > MAX_PRE_IMAGE_BYTES {
            return Err(format!(
                "blob size {} exceeds MAX_PRE_IMAGE_BYTES ({MAX_PRE_IMAGE_BYTES})",
                bytes.len()
            ));
        }
        let hash = Self::sha256_hex(bytes);
        let path = self.root.join("blobs").join(&hash);
        if !path.exists() {
            Self::write_atomic(&path, bytes)?;
        }
        Ok(hash)
    }

    fn put_file(&self, path: &Path) -> Result<BlobHash> {
        let meta = fs::metadata(path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.len() > MAX_PRE_IMAGE_BYTES {
            return Err(format!(
                "file {} ({} bytes) exceeds MAX_PRE_IMAGE_BYTES ({MAX_PRE_IMAGE_BYTES})",
                path.display(),
                meta.len()
            ));
        }
        let bytes = fs::read(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        self.put(&bytes)
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        Self::validate_id(hash)?;
        let path = self.root.join("blobs").join(hash);
        fs::read(&path).map_err(|e| format!("missing blob {hash}: {e}"))
    }

    fn save_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
        Self::validate_id(&checkpoint.id)?;
        let path = self
            .root
            .join("checkpoints")
            .join(format!("{}.json", checkpoint.id));
        let bytes = serde_json::to_vec_pretty(checkpoint)
            .map_err(|e| format!("serialize checkpoint failed: {e}"))?;
        Self::write_atomic(&path, &bytes)
    }

    fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
        let dir = self.root.join("checkpoints");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                if let Ok(cp) = serde_json::from_slice::<Checkpoint>(&bytes) {
                    out.push(cp);
                }
            }
        }
        out.sort_by(|a, b| a.at_ms.cmp(&b.at_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    fn save_plan(&self, plan: &Plan) -> Result<()> {
        Self::validate_id(&plan.id)?;
        let path = self.root.join("plans").join(format!("{}.json", plan.id));
        let bytes = serde_json::to_vec_pretty(plan)
            .map_err(|e| format!("serialize plan failed: {e}"))?;
        Self::write_atomic(&path, &bytes)
    }

    fn load_plan(&self, id: &str) -> Result<Plan> {
        Self::validate_id(id)?;
        let path = self.root.join("plans").join(format!("{id}.json"));
        let bytes = fs::read(&path).map_err(|e| format!("plan {id} not found: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("corrupt plan {id}: {e}"))
    }

    fn record(&self, plan: &Plan, reports: &[StepReport]) -> Result<()> {
        let rec = JournalRecord {
            at_ms: now_ms(),
            plan_id: plan.id.clone(),
            checkpoint_id: plan.checkpoint.clone(),
            reports: reports.to_vec(),
        };
        let line = serde_json::to_string(&rec)
            .map_err(|e| format!("serialize journal record failed: {e}"))?;
        let journal_path = self
            .root
            .join("journal")
            .join(format!("journal-{}.jsonl", std::process::id()));
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&journal_path)
            .map_err(|e| format!("failed to open journal: {e}"))?;
        writeln!(file, "{line}").map_err(|e| format!("failed to append journal: {e}"))?;
        file.sync_data()
            .map_err(|e| format!("failed to sync journal: {e}"))?;
        Ok(())
    }

    fn gc(&self) -> Result<u64> {
        let cutoff_ms = now_ms().saturating_sub(u128::from(MAX_AGE_DAYS) * 86_400 * 1_000);
        let mut freed: u64 = 0;

        // 1. Remove expired checkpoints.
        let mut kept_blobs = HashSet::new();
        for cp in self.checkpoints()? {
            if cp.at_ms < cutoff_ms {
                let path = self
                    .root
                    .join("checkpoints")
                    .join(format!("{}.json", cp.id));
                if let Ok(meta) = fs::metadata(&path) {
                    if fs::remove_file(&path).is_ok() {
                        freed = freed.saturating_add(meta.len());
                    }
                }
            } else {
                for (_, h) in &cp.manifests {
                    kept_blobs.insert(h.clone());
                }
                if let Some(h) = &cp.registry {
                    kept_blobs.insert(h.clone());
                }
                if let Some(h) = &cp.app_state {
                    kept_blobs.insert(h.clone());
                }
            }
        }

        // 2. Remove expired plans.
        if let Ok(entries) = fs::read_dir(self.root.join("plans")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(bytes) = fs::read(&path) {
                    if let Ok(plan) = serde_json::from_slice::<Plan>(&bytes) {
                        if plan.created_ms < cutoff_ms {
                            let len = bytes.len() as u64;
                            if fs::remove_file(&path).is_ok() {
                                freed = freed.saturating_add(len);
                            }
                        }
                    }
                }
            }
        }

        // 3. Remove unreferenced blobs if store exceeds cap or blobs are unreferenced and old.
        let total = self.total_size_bytes();
        if total > MAX_STORE_BYTES {
            if let Ok(entries) = fs::read_dir(self.root.join("blobs")) {
                let mut candidates: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    if kept_blobs.contains(name) {
                        continue;
                    }
                    if let Ok(meta) = entry.metadata() {
                        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                        candidates.push((path, meta.len(), mtime));
                    }
                }
                candidates.sort_by_key(|(_, _, t)| *t);
                let mut current = total;
                for (path, len, _) in candidates {
                    if current <= MAX_STORE_BYTES {
                        break;
                    }
                    if fs::remove_file(&path).is_ok() {
                        current = current.saturating_sub(len);
                        freed = freed.saturating_add(len);
                    }
                }
            }
        }

        Ok(freed)
    }
}

/// Atomically move `src` over `dst` on Windows without deleting `dst` first.
pub(crate) fn replace_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();

    // SAFETY: both pointers are null-terminated UTF-16 paths valid for the call duration.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(format!(
            "failed to atomically replace {}: {}",
            dst.display(),
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum: u64 = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                sum = sum.saturating_add(dir_size_bytes(&path));
            } else {
                sum = sum.saturating_add(meta.len());
            }
        }
    }
    sum
}
