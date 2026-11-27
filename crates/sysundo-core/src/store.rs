//! On-disk content-addressed store, append-only journal, checkpoints, plans and retention GC.
//!
//! Layout under the store root (default `%USERPROFILE%\.sysundo`):
//! - `blobs/<sha256>`        — content-addressed blobs (≤ 50 MB each)
//! - `checkpoints/<id>.json` — checkpoint metadata
//! - `plans/<id>.json`       — previewed undo/redo plans (no raw file contents)
//! - `journal/<writer>.jsonl`— append-only per-writer journal (no raw file contents)
//! - `.lock`                 — cross-process lock (shared for writes, exclusive for GC)
use crate::ids::{Clock, SystemClock, is_valid_hash, is_valid_id};
use crate::model::*;
use crate::retention;
use crate::traits::{Result, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

const MS_PER_DAY: u128 = 86_400_000;
const STREAM_BUF_SIZE: usize = 64 * 1024;
const MAX_INDEX_JSON_DEPTH: usize = 32;

/// Default grace window for background startup GC: unreferenced blobs younger than this are
/// preserved so concurrent in-flight checkpoints/applies cannot have their newly written blobs
/// swept before `save_checkpoint` / `record` runs. Explicit `Store::gc()` uses 0 ms grace.
pub const DEFAULT_GC_GRACE_MS: u128 = 10 * 60 * 1000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Retention limits enforced by `FsStore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionLimits {
    pub max_age_days: u64,
    pub max_store_bytes: u64,
    pub max_pre_image_bytes: u64,
    pub max_own_snapshots: usize,
}

impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            max_age_days: retention::MAX_AGE_DAYS,
            max_store_bytes: retention::MAX_STORE_BYTES,
            max_pre_image_bytes: retention::MAX_PRE_IMAGE_BYTES,
            max_own_snapshots: retention::MAX_OWN_SNAPSHOTS,
        }
    }
}

impl RetentionLimits {
    /// Build limits from user config values, clamping so config can only lower defaults and never
    /// raise the per-pre-image cap above `MAX_PRE_IMAGE_BYTES`.
    pub fn clamped(
        max_age_days: u64,
        max_store_bytes: u64,
        max_pre_image_bytes: u64,
        max_own_snapshots: usize,
    ) -> Self {
        Self {
            max_age_days: max_age_days.min(retention::MAX_AGE_DAYS),
            max_store_bytes: max_store_bytes.min(retention::MAX_STORE_BYTES),
            max_pre_image_bytes: max_pre_image_bytes.min(retention::MAX_PRE_IMAGE_BYTES),
            max_own_snapshots: max_own_snapshots.min(retention::MAX_OWN_SNAPSHOTS),
        }
    }
}

/// One append-only line in `journal/*.jsonl`. Never stores raw file contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalEntry {
    Checkpoint {
        id: Id,
        name: Option<String>,
        at_ms: u128,
        tier: Tier,
        actors: Vec<String>,
    },
    Apply {
        at_ms: u128,
        plan_id: Id,
        checkpoint_id: Id,
        reports: Vec<StepReport>,
    },
}

impl JournalEntry {
    pub fn at_ms(&self) -> u128 {
        match self {
            JournalEntry::Checkpoint { at_ms, .. } | JournalEntry::Apply { at_ms, .. } => *at_ms,
        }
    }

    fn referenced_blobs(&self, out: &mut HashSet<String>) {
        if let JournalEntry::Apply { reports, .. } = self {
            for r in reports {
                if let Some(PreImage::Blob(hash) | PreImage::RegBlob(hash)) = &r.redo {
                    out.insert(hash.clone());
                }
            }
        }
    }
}

/// RAII handle holding a shared or exclusive file lock on the store's `.lock` file.
pub struct StoreLock {
    file: File,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

#[cfg(windows)]
fn lock_file_windows(file: &File, exclusive: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LockFileEx};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let flags = if exclusive { LOCKFILE_EXCLUSIVE_LOCK } else { 0 };
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is a valid open handle for the duration of this synchronous call and
    // `overlapped` is zero-initialized (offset 0, no event handle).
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            flags,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn unlock_file(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is a valid open handle and `overlapped` is zero-initialized at offset 0.
    let ok = unsafe {
        UnlockFileEx(
            file.as_raw_handle(),
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn lock_file_windows(_file: &File, _exclusive: bool) -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn unlock_file(_file: &File) -> std::io::Result<()> {
    Ok(())
}

fn lock_shared_file(file: &File) -> std::io::Result<()> {
    lock_file_windows(file, false)
}

fn lock_exclusive_file(file: &File) -> std::io::Result<()> {
    lock_file_windows(file, true)
}

/// Filesystem-backed `Store` implementation.
pub struct FsStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
    limits: RetentionLimits,
    writer_id: String,
}

impl std::fmt::Debug for FsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsStore")
            .field("root", &self.root)
            .field("limits", &self.limits)
            .field("writer_id", &self.writer_id)
            .finish()
    }
}

impl FsStore {
    /// Open or initialize the store at `root` using `SystemClock` and default retention limits.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with(root, Arc::new(SystemClock), RetentionLimits::default())
    }

    /// Open or initialize the store with an explicit clock and retention limits (ideal for tests).
    pub fn open_with(
        root: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        limits: RetentionLimits,
    ) -> Result<Self> {
        let root = root.into();
        for sub in ["blobs", "checkpoints", "plans", "journal"] {
            fs::create_dir_all(root.join(sub))
                .map_err(|e| format!("create store subdir {sub}: {e}"))?;
        }
        Ok(Self {
            root,
            clock,
            limits,
            writer_id: format!("pid-{}", std::process::id()),
        })
    }

    /// Override the per-writer journal filename stem (validated as an ID).
    pub fn with_writer_id(mut self, writer_id: impl Into<String>) -> Result<Self> {
        let writer_id = writer_id.into();
        if !is_valid_id(&writer_id) {
            return Err(format!("invalid writer id: {writer_id:?}"));
        }
        self.writer_id = writer_id;
        Ok(self)
    }

    /// Default store location (`%USERPROFILE%\.sysundo`).
    pub fn default_root() -> Result<PathBuf> {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .ok_or_else(|| "cannot determine user profile directory".to_string())?;
        Ok(PathBuf::from(home).join(".sysundo"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn limits(&self) -> RetentionLimits {
        self.limits
    }

    fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    fn checkpoints_dir(&self) -> PathBuf {
        self.root.join("checkpoints")
    }

    fn plans_dir(&self) -> PathBuf {
        self.root.join("plans")
    }

    fn journal_dir(&self) -> PathBuf {
        self.root.join("journal")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(".lock")
    }

    fn open_lock_file(&self) -> Result<File> {
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())
            .map_err(|e| format!("open store lock: {e}"))
    }

    /// Acquire a shared lock on the store (allows concurrent writers, blocks `gc`).
    pub fn lock_shared(&self) -> Result<StoreLock> {
        let file = self.open_lock_file()?;
        lock_shared_file(&file)
            .map_err(|e| format!("acquire shared store lock: {e}"))?;
        Ok(StoreLock { file })
    }

    /// Acquire an exclusive lock on the store (used by `gc` and callers needing exclusive access).
    pub fn lock_exclusive(&self) -> Result<StoreLock> {
        let file = self.open_lock_file()?;
        lock_exclusive_file(&file)
            .map_err(|e| format!("acquire exclusive store lock: {e}"))?;
        Ok(StoreLock { file })
    }

    /// Path to a validated blob on disk.
    pub fn blob_path(&self, hash: &str) -> Result<PathBuf> {
        if !is_valid_hash(hash) {
            return Err(format!("invalid blob hash: {hash:?}"));
        }
        Ok(self.blobs_dir().join(hash))
    }

    pub fn has_blob(&self, hash: &str) -> bool {
        self.blob_path(hash).is_ok_and(|p| p.is_file())
    }

    /// Total bytes occupied by blobs, checkpoints, plans and journals.
    pub fn total_size(&self) -> Result<u64> {
        let mut total = 0u64;
        for dir in [
            self.blobs_dir(),
            self.checkpoints_dir(),
            self.plans_dir(),
            self.journal_dir(),
        ] {
            for entry in read_dir_entries(&dir)? {
                if is_temp_name(&entry.name) {
                    continue;
                }
                total = total.saturating_add(entry.size);
            }
        }
        Ok(total)
    }

    /// Return all saved plans sorted chronologically by `(created_ms, id)`.
    pub fn plans(&self) -> Result<Vec<Plan>> {
        let _lock = self.lock_shared()?;
        self.load_plans_unlocked()
            .map(|items| items.into_iter().map(|(_, p)| p).collect())
    }

    /// Return the most recent checkpoint, if any.
    pub fn latest_checkpoint(&self) -> Result<Option<Checkpoint>> {
        let mut cps = self.checkpoints()?;
        Ok(cps.pop())
    }

    /// Find a checkpoint by exact ID or by its latest matching `name`.
    pub fn find_checkpoint(&self, id_or_name: &str) -> Result<Option<Checkpoint>> {
        let cps = self.checkpoints()?;
        if let Some(exact) = cps.iter().find(|cp| cp.id == id_or_name) {
            return Ok(Some(exact.clone()));
        }
        Ok(cps
            .into_iter()
            .rev()
            .find(|cp| cp.name.as_deref() == Some(id_or_name)))
    }

    /// Read all journal entries across all writer files, sorted chronologically.
    pub fn journal_entries(&self) -> Result<Vec<JournalEntry>> {
        let _lock = self.lock_shared()?;
        let mut entries = Vec::new();
        for file in read_dir_entries(&self.journal_dir())? {
            if is_temp_name(&file.name) || !file.name.ends_with(".jsonl") {
                continue;
            }
            entries.extend(read_journal_file(&file.path)?);
        }
        entries.sort_by_key(JournalEntry::at_ms);
        Ok(entries)
    }

    fn append_journal_unlocked(&self, entry: &JournalEntry) -> Result<()> {
        let path = self.journal_dir().join(format!("{}.jsonl", self.writer_id));
        let mut line =
            serde_json::to_string(entry).map_err(|e| format!("serialize journal entry: {e}"))?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("open journal {}: {e}", path.display()))?;
        lock_exclusive_file(&file)
            .map_err(|e| format!("lock journal {}: {e}", path.display()))?;
        let write_res = file
            .write_all(line.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|e| format!("append journal {}: {e}", path.display()));
        let _ = unlock_file(&file);
        write_res
    }

    /// Background GC (e.g., on CLI startup): enforces age and store-size limits while preserving
    /// unreferenced blobs younger than `DEFAULT_GC_GRACE_MS` so concurrent in-flight captures or
    /// applies cannot lose newly written blobs before their checkpoint/journal record is committed.
    pub fn gc_background(&self) -> Result<u64> {
        self.gc_with_grace(DEFAULT_GC_GRACE_MS)
    }

    /// Run retention GC, preserving any unreferenced blob whose modification time is within
    /// `unreferenced_grace_ms` of `self.clock.now_ms()` (0 ms = sweep all unreferenced blobs).
    pub fn gc_with_grace(&self, unreferenced_grace_ms: u128) -> Result<u64> {
        let _lock = self.lock_exclusive()?;
        let now_ms = self.clock.now_ms();
        let cutoff_ms = now_ms.saturating_sub(u128::from(self.limits.max_age_days) * MS_PER_DAY);
        let mut freed = 0u64;

        // Clean any orphaned temp files left behind by crashed writers (safe under exclusive lock).
        for dir in [
            self.blobs_dir(),
            self.checkpoints_dir(),
            self.plans_dir(),
            self.journal_dir(),
        ] {
            for info in read_dir_entries(&dir)? {
                if is_temp_name(&info.name) && fs::remove_file(&info.path).is_ok() {
                    freed = freed.saturating_add(info.size);
                }
            }
        }

        // Phase 1: age-based eviction (> max_age_days).
        let mut checkpoints = Vec::new();
        for (info, cp) in self.load_checkpoints_unlocked()? {
            if cp.at_ms < cutoff_ms {
                remove_file_counting(&info.path, info.size, &mut freed)?;
            } else {
                checkpoints.push((info, cp));
            }
        }

        let mut plans = Vec::new();
        for (info, plan) in self.load_plans_unlocked()? {
            if plan.created_ms < cutoff_ms {
                remove_file_counting(&info.path, info.size, &mut freed)?;
            } else {
                plans.push((info, plan));
            }
        }

        let mut journals = Vec::new();
        for info in read_dir_entries(&self.journal_dir())? {
            if is_temp_name(&info.name) || !info.name.ends_with(".jsonl") {
                continue;
            }
            let all_entries = read_journal_file(&info.path)?;
            let orig_len = all_entries.len();
            let kept: Vec<JournalEntry> = all_entries
                .into_iter()
                .filter(|e| e.at_ms() >= cutoff_ms)
                .collect();
            if kept.is_empty() {
                remove_file_counting(&info.path, info.size, &mut freed)?;
            } else if kept.len() != orig_len {
                let new_size = rewrite_journal_file(&self.journal_dir(), &info.path, &kept)?;
                freed = freed.saturating_add(info.size.saturating_sub(new_size));
                journals.push(JournalState {
                    path: info.path,
                    size_on_disk: new_size,
                    entries: kept,
                    dirty: false,
                });
            } else {
                journals.push(JournalState {
                    path: info.path,
                    size_on_disk: info.size,
                    entries: kept,
                    dirty: false,
                });
            }
        }

        // Load current blob inventory and sweep unreferenced blobs (respecting grace window).
        let blobs_dir = self.blobs_dir();
        let mut blobs: HashMap<String, FileInfo> = HashMap::new();
        for info in read_dir_entries(&blobs_dir)? {
            if !is_temp_name(&info.name) {
                blobs.insert(info.name.clone(), info);
            }
        }
        sweep_unreferenced_blobs(
            &blobs_dir,
            &checkpoints,
            &plans,
            &journals,
            &mut blobs,
            now_ms,
            unreferenced_grace_ms,
            &mut freed,
        )?;

        // Phase 2: enforce total store size cap (evict oldest items until within max_store_bytes).
        while compute_store_bytes(&checkpoints, &plans, &journals, &blobs)
            > self.limits.max_store_bytes
        {
            let Some(victim) = pick_oldest_victim(&checkpoints, &plans, &journals) else {
                break;
            };
            match victim {
                Victim::Plan(idx) => {
                    let (info, _) = plans.remove(idx);
                    remove_file_counting(&info.path, info.size, &mut freed)?;
                }
                Victim::Checkpoint(idx) => {
                    let (info, _) = checkpoints.remove(idx);
                    remove_file_counting(&info.path, info.size, &mut freed)?;
                }
                Victim::JournalEntry { file_idx, entry_idx } => {
                    let j = &mut journals[file_idx];
                    j.entries.remove(entry_idx);
                    j.dirty = true;
                    if j.entries.is_empty() {
                        let removed = journals.remove(file_idx);
                        remove_file_counting(&removed.path, removed.size_on_disk, &mut freed)?;
                    }
                }
            }
            sweep_unreferenced_blobs(
                &blobs_dir,
                &checkpoints,
                &plans,
                &journals,
                &mut blobs,
                now_ms,
                unreferenced_grace_ms,
                &mut freed,
            )?;
        }

        // Persist any journal files that had entries evicted in Phase 2.
        for j in &mut journals {
            if j.dirty {
                let new_size = rewrite_journal_file(&self.journal_dir(), &j.path, &j.entries)?;
                freed = freed.saturating_add(j.size_on_disk.saturating_sub(new_size));
                j.size_on_disk = new_size;
                j.dirty = false;
            }
        }

        Ok(freed)
    }

    fn load_checkpoints_unlocked(&self) -> Result<Vec<(FileInfo, Checkpoint)>> {
        let mut out = Vec::new();
        for info in read_dir_entries(&self.checkpoints_dir())? {
            if is_temp_name(&info.name) || !info.name.ends_with(".json") {
                continue;
            }
            let bytes = fs::read(&info.path)
                .map_err(|e| format!("read checkpoint {}: {e}", info.path.display()))?;
            let cp: Checkpoint = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse checkpoint {}: {e}", info.path.display()))?;
            out.push((info, cp));
        }
        out.sort_by(|a, b| a.1.at_ms.cmp(&b.1.at_ms).then_with(|| a.1.id.cmp(&b.1.id)));
        Ok(out)
    }

    fn load_plans_unlocked(&self) -> Result<Vec<(FileInfo, Plan)>> {
        let mut out = Vec::new();
        for info in read_dir_entries(&self.plans_dir())? {
            if is_temp_name(&info.name) || !info.name.ends_with(".json") {
                continue;
            }
            let bytes = fs::read(&info.path)
                .map_err(|e| format!("read plan {}: {e}", info.path.display()))?;
            let plan: Plan = serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse plan {}: {e}", info.path.display()))?;
            out.push((info, plan));
        }
        out.sort_by(|a, b| {
            a.1.created_ms
                .cmp(&b.1.created_ms)
                .then_with(|| a.1.id.cmp(&b.1.id))
        });
        Ok(out)
    }
}

impl Store for FsStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobHash> {
        let len = bytes.len() as u64;
        if len > self.limits.max_pre_image_bytes {
            return Err(format!(
                "blob size {len} exceeds pre-image limit {}",
                self.limits.max_pre_image_bytes
            ));
        }
        let _lock = self.lock_shared()?;
        let now_ms = self.clock.now_ms();
        let hash = sha256_hex(bytes);
        let dest = self.blobs_dir().join(&hash);
        if dest.is_file() {
            touch_existing_blob(&dest, now_ms);
            return Ok(hash);
        }
        atomic_write_blob(&self.blobs_dir(), &dest, bytes, now_ms)?;
        Ok(hash)
    }

    fn put_file(&self, path: &Path) -> Result<BlobHash> {
        let mut src =
            File::open(path).map_err(|e| format!("open source file {}: {e}", path.display()))?;
        let meta = src
            .metadata()
            .map_err(|e| format!("stat source file {}: {e}", path.display()))?;
        if meta.len() > self.limits.max_pre_image_bytes {
            return Err(format!(
                "file {} size {} exceeds pre-image limit {}",
                path.display(),
                meta.len(),
                self.limits.max_pre_image_bytes
            ));
        }

        let _lock = self.lock_shared()?;
        let now_ms = self.clock.now_ms();
        let tmp_path = temp_path_in(&self.blobs_dir());
        let write_result: Result<BlobHash> = (|| {
            let mut tmp = File::create(&tmp_path)
                .map_err(|e| format!("create temp blob {}: {e}", tmp_path.display()))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; STREAM_BUF_SIZE];
            let mut total = 0u64;
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > self.limits.max_pre_image_bytes {
                    return Err(format!(
                        "file {} grew past pre-image limit {}",
                        path.display(),
                        self.limits.max_pre_image_bytes
                    ));
                }
                hasher.update(&buf[..n]);
                tmp.write_all(&buf[..n])
                    .map_err(|e| format!("write temp blob: {e}"))?;
            }
            tmp.flush().map_err(|e| format!("flush temp blob: {e}"))?;
            stamp_modified(&tmp, now_ms);
            Ok(encode_hex(&hasher.finalize()))
        })();

        let hash = match write_result {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

        let dest = self.blobs_dir().join(&hash);
        if dest.is_file() {
            let _ = fs::remove_file(&tmp_path);
            touch_existing_blob(&dest, now_ms);
            return Ok(hash);
        }
        finalize_blob_rename(&tmp_path, &dest, now_ms)?;
        Ok(hash)
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        let path = self.blob_path(hash)?;
        let _lock = self.lock_shared()?;
        let bytes = fs::read(&path).map_err(|e| format!("read blob {hash}: {e}"))?;
        let actual = sha256_hex(&bytes);
        if actual != hash {
            return Err(format!(
                "blob integrity mismatch for {hash}: actual sha256 {actual}"
            ));
        }
        Ok(bytes)
    }

    fn save_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
        if !is_valid_id(&checkpoint.id) {
            return Err(format!("invalid checkpoint id: {:?}", checkpoint.id));
        }
        let _lock = self.lock_shared()?;
        let bytes = serde_json::to_vec_pretty(checkpoint)
            .map_err(|e| format!("serialize checkpoint: {e}"))?;
        let dest = self.checkpoints_dir().join(format!("{}.json", checkpoint.id));
        atomic_write(&self.checkpoints_dir(), &dest, &bytes)?;

        let entry = JournalEntry::Checkpoint {
            id: checkpoint.id.clone(),
            name: checkpoint.name.clone(),
            at_ms: checkpoint.at_ms,
            tier: checkpoint.tier,
            actors: checkpoint.actors.iter().map(|a| a.name.clone()).collect(),
        };
        self.append_journal_unlocked(&entry)
    }

    fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
        let _lock = self.lock_shared()?;
        self.load_checkpoints_unlocked()
            .map(|items| items.into_iter().map(|(_, cp)| cp).collect())
    }

    fn save_plan(&self, plan: &Plan) -> Result<()> {
        if !is_valid_id(&plan.id) {
            return Err(format!("invalid plan id: {:?}", plan.id));
        }
        let _lock = self.lock_shared()?;
        let bytes =
            serde_json::to_vec_pretty(plan).map_err(|e| format!("serialize plan: {e}"))?;
        let dest = self.plans_dir().join(format!("{}.json", plan.id));
        atomic_write(&self.plans_dir(), &dest, &bytes)
    }

    fn load_plan(&self, id: &str) -> Result<Plan> {
        if !is_valid_id(id) {
            return Err(format!("invalid plan id: {id:?}"));
        }
        let _lock = self.lock_shared()?;
        let path = self.plans_dir().join(format!("{id}.json"));
        let bytes = fs::read(&path).map_err(|e| format!("read plan {id}: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("parse plan {id}: {e}"))
    }

    fn record(&self, plan: &Plan, reports: &[StepReport]) -> Result<()> {
        let _lock = self.lock_shared()?;
        let entry = JournalEntry::Apply {
            at_ms: self.clock.now_ms(),
            plan_id: plan.id.clone(),
            checkpoint_id: plan.checkpoint.clone(),
            reports: reports.to_vec(),
        };
        self.append_journal_unlocked(&entry)
    }

    fn gc(&self) -> Result<u64> {
        self.gc_with_grace(0)
    }
}

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> BlobHash {
    encode_hex(&Sha256::digest(bytes))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Clone, Debug)]
struct FileInfo {
    name: String,
    path: PathBuf,
    size: u64,
    modified_ms: Option<u128>,
}

struct JournalState {
    path: PathBuf,
    size_on_disk: u64,
    entries: Vec<JournalEntry>,
    dirty: bool,
}

enum Victim {
    Plan(usize),
    Checkpoint(usize),
    JournalEntry { file_idx: usize, entry_idx: usize },
}

fn is_temp_name(name: &str) -> bool {
    name.starts_with(".tmp-")
}

fn temp_path_in(dir: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".tmp-{}-{seq}", std::process::id()))
}

fn stamp_modified(file: &File, now_ms: u128) {
    if let Ok(ms) = u64::try_from(now_ms)
        && let Some(ts) = UNIX_EPOCH.checked_add(Duration::from_millis(ms))
    {
        let _ = file.set_modified(ts);
    }
}

fn touch_existing_blob(path: &Path, now_ms: u128) {
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        stamp_modified(&file, now_ms);
    }
}

fn atomic_write(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = temp_path_in(dir);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp file {}: {e}", tmp.display()));
    }
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {} -> {}: {e}", tmp.display(), dest.display()));
    }
    Ok(())
}

fn atomic_write_blob(dir: &Path, dest: &Path, bytes: &[u8], now_ms: u128) -> Result<()> {
    let tmp = temp_path_in(dir);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        stamp_modified(&f, now_ms);
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp blob {}: {e}", tmp.display()));
    }
    finalize_blob_rename(&tmp, dest, now_ms)
}

fn finalize_blob_rename(tmp: &Path, dest: &Path, now_ms: u128) -> Result<()> {
    match fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(tmp);
            // Content-addressed blobs are immutable: if another writer beat us to the same hash,
            // that write succeeded and we refresh its mtime for the grace window.
            if dest.is_file() {
                touch_existing_blob(dest, now_ms);
                Ok(())
            } else {
                Err(format!("commit blob {}: {e}", dest.display()))
            }
        }
    }
}

fn read_dir_entries(dir: &Path) -> Result<Vec<FileInfo>> {
    let mut out = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry in {}: {e}", dir.display()))?;
        let meta = entry
            .metadata()
            .map_err(|e| format!("metadata {}: {e}", entry.path().display()))?;
        if !meta.is_file() {
            continue;
        }
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis());
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push(FileInfo {
            name,
            path: entry.path(),
            size: meta.len(),
            modified_ms,
        });
    }
    Ok(out)
}

fn read_journal_file(path: &Path) -> Result<Vec<JournalEntry>> {
    let file = File::open(path).map_err(|e| format!("open journal {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| format!("read journal {}:{}: {e}", path.display(), idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: JournalEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse journal {}:{}: {e}", path.display(), idx + 1))?;
        entries.push(entry);
    }
    Ok(entries)
}

fn rewrite_journal_file(dir: &Path, dest: &Path, entries: &[JournalEntry]) -> Result<u64> {
    let mut buf = String::new();
    for entry in entries {
        let line =
            serde_json::to_string(entry).map_err(|e| format!("serialize journal entry: {e}"))?;
        buf.push_str(&line);
        buf.push('\n');
    }
    atomic_write(dir, dest, buf.as_bytes())?;
    Ok(buf.len() as u64)
}

fn remove_file_counting(path: &Path, size: u64, freed: &mut u64) -> Result<()> {
    fs::remove_file(path).map_err(|e| format!("remove {}: {e}", path.display()))?;
    *freed = freed.saturating_add(size);
    Ok(())
}

fn collect_referenced_blobs(
    blobs_dir: &Path,
    checkpoints: &[(FileInfo, Checkpoint)],
    plans: &[(FileInfo, Plan)],
    journals: &[JournalState],
) -> HashSet<String> {
    let mut refs = HashSet::new();
    let mut index_blobs = HashSet::new();

    for (_, cp) in checkpoints {
        for (_, hash) in &cp.manifests {
            refs.insert(hash.clone());
            index_blobs.insert(hash.as_str());
        }
        if let Some(hash) = &cp.registry {
            refs.insert(hash.clone());
            index_blobs.insert(hash.as_str());
        }
        if let Some(hash) = &cp.app_state {
            refs.insert(hash.clone());
            index_blobs.insert(hash.as_str());
        }
    }

    // Traverse indirect blob hashes inside live index blobs (`Manifest.entries[*].blob`,
    // `RegistryExport.keys[*].blob`, `AppStateSnapshot.clipboard.blob`, etc.) using a streaming
    // serde visitor so large registry exports don't build a DOM tree in memory.
    for index_hash in index_blobs {
        if !is_valid_hash(index_hash) {
            continue;
        }
        let path = blobs_dir.join(index_hash);
        if let Ok(file) = File::open(&path) {
            let reader = BufReader::new(file);
            let mut de = serde_json::Deserializer::from_reader(reader);
            let seed = BlobRefSeed {
                out: &mut refs,
                collect_strings: false,
                depth: 0,
            };
            let _ = serde::de::DeserializeSeed::deserialize(seed, &mut de);
        }
    }

    for (_, plan) in plans {
        for step in &plan.steps {
            match &step.action {
                RestoreAction::WriteFile {
                    from: PreImage::Blob(hash) | PreImage::RegBlob(hash),
                }
                | RestoreAction::SetRegValue { from: hash }
                | RestoreAction::RestoreRegKey { from: hash }
                | RestoreAction::SetClipboard { from: hash } => {
                    refs.insert(hash.clone());
                }
                _ => {}
            }
            if let Fingerprint::File {
                hash: Some(hash), ..
            } = &step.now
            {
                refs.insert(hash.clone());
            }
        }
    }
    for j in journals {
        for entry in &j.entries {
            entry.referenced_blobs(&mut refs);
        }
    }
    refs
}

struct BlobRefSeed<'a> {
    out: &'a mut HashSet<String>,
    collect_strings: bool,
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for BlobRefSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for BlobRefSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _v: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _v: i64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i128<E>(self, _v: i128) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _v: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u128<E>(self, _v: u128) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _v: f64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_some<D>(self, deserializer: D) -> std::result::Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<(), E> {
        if self.collect_strings && is_valid_hash(v) {
            self.out.insert(v.to_owned());
        }
        Ok(())
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<(), E> {
        if self.collect_strings && is_valid_hash(&v) {
            self.out.insert(v);
        }
        Ok(())
    }
    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        while next_depth <= MAX_INDEX_JSON_DEPTH
            && seq
                .next_element_seed(BlobRefSeed {
                    out: self.out,
                    collect_strings: self.collect_strings,
                    depth: next_depth,
                })?
                .is_some()
        {}
        // Drain remaining elements if depth cap exceeded so parser stays synchronized.
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(())
    }
    fn visit_map<A>(self, mut map: A) -> std::result::Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if next_depth > MAX_INDEX_JSON_DEPTH {
                let _ = map.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            let collect = key == "blob" || key == "blobs";
            map.next_value_seed(BlobRefSeed {
                out: self.out,
                collect_strings: collect,
                depth: next_depth,
            })?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn sweep_unreferenced_blobs(
    blobs_dir: &Path,
    checkpoints: &[(FileInfo, Checkpoint)],
    plans: &[(FileInfo, Plan)],
    journals: &[JournalState],
    blobs: &mut HashMap<String, FileInfo>,
    now_ms: u128,
    unreferenced_grace_ms: u128,
    freed: &mut u64,
) -> Result<()> {
    let referenced = collect_referenced_blobs(blobs_dir, checkpoints, plans, journals);
    let dead: Vec<String> = blobs
        .iter()
        .filter(|(hash, info)| {
            if referenced.contains(hash.as_str()) {
                return false;
            }
            if unreferenced_grace_ms > 0 {
                // Keep recently written (or future-timestamped) unreferenced blobs during
                // background GC so concurrent captures/applies can commit their references.
                match info.modified_ms {
                    None => return false,
                    Some(m) if m > now_ms || now_ms.saturating_sub(m) < unreferenced_grace_ms => {
                        return false;
                    }
                    Some(_) => {}
                }
            }
            true
        })
        .map(|(hash, _)| hash.clone())
        .collect();
    for hash in dead {
        if let Some(info) = blobs.remove(&hash) {
            remove_file_counting(&info.path, info.size, freed)?;
        }
    }
    Ok(())
}

fn compute_store_bytes(
    checkpoints: &[(FileInfo, Checkpoint)],
    plans: &[(FileInfo, Plan)],
    journals: &[JournalState],
    blobs: &HashMap<String, FileInfo>,
) -> u64 {
    let cp_bytes: u64 = checkpoints.iter().map(|(f, _)| f.size).sum();
    let plan_bytes: u64 = plans.iter().map(|(f, _)| f.size).sum();
    let journal_bytes: u64 = journals
        .iter()
        .map(|j| {
            if j.dirty {
                j.entries
                    .iter()
                    .map(|e| serde_json::to_string(e).map_or(0, |s| s.len() as u64 + 1))
                    .sum()
            } else {
                j.size_on_disk
            }
        })
        .sum();
    let blob_bytes: u64 = blobs.values().map(|f| f.size).sum();
    cp_bytes
        .saturating_add(plan_bytes)
        .saturating_add(journal_bytes)
        .saturating_add(blob_bytes)
}

fn pick_oldest_victim(
    checkpoints: &[(FileInfo, Checkpoint)],
    plans: &[(FileInfo, Plan)],
    journals: &[JournalState],
) -> Option<Victim> {
    // Priority key: (timestamp, tie_breaker) where plans < journal entries < checkpoints.
    let mut best: Option<(u128, u8, Victim)> = None;

    if let Some((idx, (_, plan))) = plans
        .iter()
        .enumerate()
        .min_by_key(|(_, (_, p))| p.created_ms)
    {
        best = Some((plan.created_ms, 0, Victim::Plan(idx)));
    }

    for (file_idx, j) in journals.iter().enumerate() {
        for (entry_idx, e) in j.entries.iter().enumerate() {
            let key = (e.at_ms(), 1u8);
            if best.as_ref().is_none_or(|b| key < (b.0, b.1)) {
                best = Some((key.0, key.1, Victim::JournalEntry { file_idx, entry_idx }));
            }
        }
    }

    if let Some((idx, (_, cp))) = checkpoints
        .iter()
        .enumerate()
        .min_by_key(|(_, (_, c))| c.at_ms)
    {
        let key = (cp.at_ms, 2u8);
        if best.as_ref().is_none_or(|b| key < (b.0, b.1)) {
            best = Some((key.0, key.1, Victim::Checkpoint(idx)));
        }
    }

    best.map(|(_, _, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::next_id_at;
    use std::sync::Mutex;

    struct FakeClock(Mutex<u128>);

    impl FakeClock {
        fn new(ms: u128) -> Arc<Self> {
            Arc::new(Self(Mutex::new(ms)))
        }
        fn set(&self, ms: u128) {
            *self.0.lock().unwrap() = ms;
        }
        fn advance_days(&self, days: u64) {
            *self.0.lock().unwrap() += u128::from(days) * MS_PER_DAY;
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u128 {
            *self.0.lock().unwrap()
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sysundo-core-test-{tag}-{}-{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_checkpoint(id: Id, name: Option<&str>, at_ms: u128, blob: Option<BlobHash>) -> Checkpoint {
        Checkpoint {
            id,
            name: name.map(str::to_owned),
            at_ms,
            tier: Tier::A,
            actors: vec![Actor {
                name: "claude".into(),
                pids: vec![100],
                session: None,
            }],
            marks: vec![],
            snapshots: vec![],
            manifests: blob
                .into_iter()
                .map(|h| (PathBuf::from(r"C:\work"), h))
                .collect(),
            registry: None,
            app_state: None,
        }
    }

    #[test]
    fn put_get_and_put_file_roundtrip_with_dedup() {
        let dir = TempDir::new("blobs");
        let store = FsStore::open(dir.path()).unwrap();

        let h1 = store.put(b"hello sysundo").unwrap();
        let h2 = store.put(b"hello sysundo").unwrap();
        assert_eq!(h1, h2);
        assert!(is_valid_hash(&h1));
        assert_eq!(store.get(&h1).unwrap(), b"hello sysundo");

        let src = dir.path().join("sample.bin");
        fs::write(&src, b"streamed content").unwrap();
        let hf = store.put_file(&src).unwrap();
        assert_eq!(store.get(&hf).unwrap(), b"streamed content");
    }

    #[test]
    fn blobs_over_pre_image_limit_are_rejected() {
        let dir = TempDir::new("cap");
        let clock = FakeClock::new(1_000);
        let limits = RetentionLimits {
            max_pre_image_bytes: 16,
            ..RetentionLimits::default()
        };
        let store = FsStore::open_with(dir.path(), clock, limits).unwrap();

        assert!(store.put(&[0u8; 16]).is_ok());
        assert!(store.put(&[0u8; 17]).is_err());

        let big = dir.path().join("big.bin");
        fs::write(&big, [1u8; 17]).unwrap();
        assert!(store.put_file(&big).is_err());
    }

    #[test]
    fn corrupted_blob_fails_integrity_check() {
        let dir = TempDir::new("corrupt");
        let store = FsStore::open(dir.path()).unwrap();
        let h = store.put(b"original").unwrap();
        fs::write(store.blob_path(&h).unwrap(), b"tampered").unwrap();
        let err = store.get(&h).unwrap_err();
        assert!(err.contains("integrity mismatch"), "{err}");
    }

    #[test]
    fn checkpoints_plans_and_journal_roundtrip_without_file_contents() {
        let dir = TempDir::new("roundtrip");
        let clock = FakeClock::new(10_000);
        let store = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default()).unwrap();

        let secret = b"TOP_SECRET_FILE_BODY_NEVER_IN_JOURNAL";
        let blob = store.put(secret).unwrap();

        let cp = make_checkpoint(next_id_at(10_000), Some("before-edit"), 10_000, Some(blob.clone()));
        store.save_checkpoint(&cp).unwrap();

        let cps = store.checkpoints().unwrap();
        assert_eq!(cps, vec![cp.clone()]);
        assert_eq!(store.find_checkpoint("before-edit").unwrap(), Some(cp.clone()));

        let plan = Plan {
            id: next_id_at(11_000),
            checkpoint: cp.id.clone(),
            created_ms: 11_000,
            steps: vec![PlanStep {
                change: Change {
                    target: Target::File {
                        path: PathBuf::from(r"C:\work\a.txt"),
                    },
                    kind: ChangeKind::Modified,
                    attribution: Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                    first_ms: 10_500,
                    last_ms: 10_500,
                    drift_before_checkpoint: false,
                },
                action: RestoreAction::WriteFile {
                    from: PreImage::Blob(blob.clone()),
                },
                class: Class::Exact,
                now: Fingerprint::Absent,
                blocked: None,
            }],
        };
        store.save_plan(&plan).unwrap();
        assert_eq!(store.load_plan(&plan.id).unwrap(), plan);

        clock.set(12_000);
        let redo_blob = store.put(b"REDO_SECRET_BODY").unwrap();
        let reports = vec![StepReport {
            target: Target::File {
                path: PathBuf::from(r"C:\work\a.txt"),
            },
            outcome: StepOutcome::Done,
            redo: Some(PreImage::Blob(redo_blob)),
        }];
        store.record(&plan, &reports).unwrap();

        let entries = store.journal_entries().unwrap();
        assert_eq!(entries.len(), 2);

        // Verify no raw file contents leaked into plans or journal files.
        let plan_json = fs::read_to_string(dir.path().join("plans").join(format!("{}.json", plan.id))).unwrap();
        assert!(!plan_json.contains("TOP_SECRET_FILE_BODY"));
        for j in read_dir_entries(&dir.path().join("journal")).unwrap() {
            let text = fs::read_to_string(&j.path).unwrap();
            assert!(!text.contains("TOP_SECRET_FILE_BODY"));
            assert!(!text.contains("REDO_SECRET_BODY"));
        }
    }

    #[test]
    fn gc_evicts_entries_older_than_max_age_days_and_their_blobs() {
        let dir = TempDir::new("gc-age");
        let day0 = 1_700_000_000_000u128;
        let clock = FakeClock::new(day0);
        let store = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default()).unwrap();

        let old_blob = store.put(&[b'A'; 1024]).unwrap();
        let shared_blob = store.put(&[b'S'; 512]).unwrap();
        let cp_old = make_checkpoint(next_id_at(day0), Some("old"), day0, Some(old_blob.clone()));
        store.save_checkpoint(&cp_old).unwrap();

        // Advance 5 days and add a newer checkpoint referencing shared_blob.
        clock.advance_days(5);
        let day5 = clock.now_ms();
        let cp_new = make_checkpoint(next_id_at(day5), Some("new"), day5, Some(shared_blob.clone()));
        store.save_checkpoint(&cp_new).unwrap();

        // Advance 3 more days (total 8 days since cp_old, 3 days since cp_new).
        clock.advance_days(3);
        let freed = store.gc().unwrap();
        assert!(freed >= 1024, "expected old blob + checkpoint freed, got {freed}");

        let cps = store.checkpoints().unwrap();
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].id, cp_new.id);
        assert!(!store.has_blob(&old_blob));
        assert!(store.has_blob(&shared_blob));

        // Journal should only retain the newer checkpoint entry.
        let entries = store.journal_entries().unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn gc_enforces_max_store_bytes_evicting_oldest_first() {
        let dir = TempDir::new("gc-size");
        let t0 = 1_700_000_000_000u128;
        let clock = FakeClock::new(t0);
        let limits = RetentionLimits {
            max_age_days: 7,
            max_store_bytes: 2_500,
            max_pre_image_bytes: 2_000,
            max_own_snapshots: 8,
        };
        let store = FsStore::open_with(dir.path(), clock.clone(), limits).unwrap();

        let b1 = store.put(&[1u8; 1_500]).unwrap();
        let cp1 = make_checkpoint(next_id_at(t0), Some("first"), t0, Some(b1.clone()));
        store.save_checkpoint(&cp1).unwrap();

        clock.set(t0 + 1_000);
        let b2 = store.put(&[2u8; 1_500]).unwrap();
        let cp2 = make_checkpoint(next_id_at(t0 + 1_000), Some("second"), t0 + 1_000, Some(b2.clone()));
        store.save_checkpoint(&cp2).unwrap();

        assert!(store.total_size().unwrap() > limits.max_store_bytes);

        let freed = store.gc().unwrap();
        assert!(freed >= 1_500);
        assert!(store.total_size().unwrap() <= limits.max_store_bytes);

        let cps = store.checkpoints().unwrap();
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].id, cp2.id);
        assert!(!store.has_blob(&b1));
        assert!(store.has_blob(&b2));
    }

    #[test]
    fn path_traversal_ids_and_hashes_are_rejected() {
        let dir = TempDir::new("traversal");
        let store = FsStore::open(dir.path()).unwrap();
        assert!(store.get("../escape").is_err());
        assert!(store.load_plan("../escape").is_err());
        let bad_cp = make_checkpoint("../escape".into(), None, 100, None);
        assert!(store.save_checkpoint(&bad_cp).is_err());
    }

    #[test]
    fn clamped_retention_never_raises_defaults() {
        let clamped = RetentionLimits::clamped(999, u64::MAX, u64::MAX, 100);
        assert_eq!(clamped, RetentionLimits::default());
        let lowered = RetentionLimits::clamped(3, 100_000, 10_000, 4);
        assert_eq!(lowered.max_age_days, 3);
        assert_eq!(lowered.max_store_bytes, 100_000);
        assert_eq!(lowered.max_pre_image_bytes, 10_000);
        assert_eq!(lowered.max_own_snapshots, 4);
    }

    #[test]
    fn multi_writer_journals_merge_chronologically_and_gc_cleans_orphans() {
        let dir = TempDir::new("multi-writer");
        let clock = FakeClock::new(10_000);
        let w1 = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default())
            .unwrap()
            .with_writer_id("writer-1")
            .unwrap();
        let w2 = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default())
            .unwrap()
            .with_writer_id("writer-2")
            .unwrap();

        let cp1 = make_checkpoint(next_id_at(10_000), Some("w1-first"), 10_000, None);
        w1.save_checkpoint(&cp1).unwrap();

        clock.set(11_000);
        let cp2 = make_checkpoint(next_id_at(11_000), Some("w2-second"), 11_000, None);
        w2.save_checkpoint(&cp2).unwrap();

        clock.set(12_000);
        let cp3 = make_checkpoint(next_id_at(12_000), Some("w1-third"), 12_000, None);
        w1.save_checkpoint(&cp3).unwrap();

        // Simulate an orphaned temp file left by a crashed writer and an unreferenced blob.
        let orphan_tmp = dir.path().join("blobs").join(".tmp-99999-0");
        fs::write(&orphan_tmp, b"partial crash data").unwrap();
        let orphan_blob = w1.put(b"never referenced").unwrap();

        // Temp file is invisible to total_size and reads; entries merge in chronological order.
        let entries = w1.journal_entries().unwrap();
        let times: Vec<u128> = entries.iter().map(JournalEntry::at_ms).collect();
        assert_eq!(times, vec![10_000, 11_000, 12_000]);
        assert!(dir.path().join("journal").join("writer-1.jsonl").is_file());
        assert!(dir.path().join("journal").join("writer-2.jsonl").is_file());

        // GC sweeps both the orphan temp file and the unreferenced blob.
        let freed = w1.gc().unwrap();
        assert!(freed >= 18 + 16);
        assert!(!orphan_tmp.exists());
        assert!(!w1.has_blob(&orphan_blob));
        assert_eq!(w1.checkpoints().unwrap().len(), 3);
    }

    #[test]
    fn gc_preserves_shared_blob_referenced_by_surviving_checkpoint() {
        let dir = TempDir::new("gc-shared-blob");
        let day0 = 1_700_000_000_000u128;
        let clock = FakeClock::new(day0);
        let store = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default()).unwrap();

        let shared = store.put(&[b'X'; 512]).unwrap();
        let cp_old = make_checkpoint(next_id_at(day0), Some("old"), day0, Some(shared.clone()));
        store.save_checkpoint(&cp_old).unwrap();

        clock.advance_days(4);
        let day4 = clock.now_ms();
        let cp_new = make_checkpoint(next_id_at(day4), Some("new"), day4, Some(shared.clone()));
        store.save_checkpoint(&cp_new).unwrap();

        // Day 8: cp_old expires, cp_new survives -> shared blob MUST stay intact.
        clock.advance_days(4);
        let _ = store.gc().unwrap();
        assert_eq!(store.checkpoints().unwrap().len(), 1);
        assert!(store.has_blob(&shared));
        assert_eq!(store.get(&shared).unwrap(), vec![b'X'; 512]);
    }

    #[test]
    fn exclusive_lock_blocks_concurrent_writer_until_released() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::new("lock-test");
        let store = Arc::new(FsStore::open(dir.path()).unwrap());
        let exclusive = store.lock_exclusive().unwrap();

        let (tx, rx) = mpsc::channel();
        let store_clone = Arc::clone(&store);
        let handle = std::thread::spawn(move || {
            let _shared = store_clone.lock_shared().unwrap();
            tx.send(()).unwrap();
        });

        // While exclusive lock is held, the spawned thread must not acquire the shared lock.
        assert!(rx.recv_timeout(Duration::from_millis(60)).is_err());

        // Dropping the exclusive lock unblocks the waiting thread.
        drop(exclusive);
        rx.recv_timeout(Duration::from_secs(2))
            .expect("shared lock should succeed once exclusive lock is dropped");
        handle.join().unwrap();
    }

    #[test]
    fn gc_preserves_indirect_blobs_inside_manifests_registry_and_app_state() {
        let dir = TempDir::new("gc-indirect");
        let day0 = 1_700_000_000_000u128;
        let clock = FakeClock::new(day0);
        let store = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default()).unwrap();

        // Write leaf blobs referenced indirectly by Manifest, RegistryExport, and AppStateSnapshot.
        let file_blob = store.put(b"file pre-image bytes").unwrap();
        let reg_key_blob = store.put(br#"{"key":"Software\\App","values":{}}"#).unwrap();
        let clip_blob = store.put(b"clipboard bytes").unwrap();
        let orphan_blob = store.put(b"unreferenced orphan").unwrap();

        let manifest_json = serde_json::json!({
            "root": "C:\\work",
            "captured_ms": day0,
            "entries": [
                { "path": "C:\\work\\a.txt", "blob": file_blob, "too_large": false },
                { "path": "C:\\work\\dir", "blob": null, "too_large": false }
            ]
        });
        let manifest_hash = store
            .put(&serde_json::to_vec(&manifest_json).unwrap())
            .unwrap();

        let reg_export_json = serde_json::json!({
            "roots": [{ "hive": "Hkcu", "key": "Software\\App" }],
            "keys": {
                "hkcu:software\\app": { "hive": "Hkcu", "key": "Software\\App", "blob": reg_key_blob }
            }
        });
        let reg_export_hash = store
            .put(&serde_json::to_vec(&reg_export_json).unwrap())
            .unwrap();

        let app_state_json = serde_json::json!({
            "windows": [],
            "clipboard": { "blob": clip_blob, "total_bytes": 15, "oversized": false, "formats": ["CF_TEXT"] },
            "processes": []
        });
        let app_state_hash = store
            .put(&serde_json::to_vec(&app_state_json).unwrap())
            .unwrap();

        let mut cp = make_checkpoint(next_id_at(day0), Some("live"), day0, None);
        cp.manifests = vec![(PathBuf::from(r"C:\work"), manifest_hash.clone())];
        cp.registry = Some(reg_export_hash.clone());
        cp.app_state = Some(app_state_hash.clone());
        store.save_checkpoint(&cp).unwrap();

        // Also test Plan + Journal RegBlob / RestoreRegKey / SetRegValue references.
        let set_reg_blob = store.put(br#"{"Sz":"v0"}"#).unwrap();
        let restore_key_blob = store.put(br#"{"hive":"Hkcu","root_key":"k","keys":{}}"#).unwrap();
        let redo_reg_blob = store.put(br#"{"Sz":"v1"}"#).unwrap();
        let plan = Plan {
            id: next_id_at(day0 + 10),
            checkpoint: cp.id.clone(),
            created_ms: day0 + 10,
            steps: vec![
                PlanStep {
                    change: Change {
                        target: Target::RegValue {
                            hive: Hive::Hkcu,
                            key: r"Software\App".into(),
                            name: "V".into(),
                        },
                        kind: ChangeKind::Modified,
                        attribution: Attribution::Unattributed,
                        first_ms: day0,
                        last_ms: day0,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::SetRegValue {
                        from: set_reg_blob.clone(),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: Target::RegKey {
                            hive: Hive::Hkcu,
                            key: r"Software\App\Sub".into(),
                        },
                        kind: ChangeKind::Deleted,
                        attribution: Attribution::Unattributed,
                        first_ms: day0,
                        last_ms: day0,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::RestoreRegKey {
                        from: restore_key_blob.clone(),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
            ],
        };
        store.save_plan(&plan).unwrap();
        store
            .record(
                &plan,
                &[StepReport {
                    target: plan.steps[0].change.target.clone(),
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::RegBlob(redo_reg_blob.clone())),
                }],
            )
            .unwrap();

        // Explicit gc() while checkpoint/plan/journal are live MUST keep all indirect + reg blobs
        // and only remove `orphan_blob`.
        let _ = store.gc().unwrap();
        assert!(store.has_blob(&manifest_hash));
        assert!(store.has_blob(&file_blob));
        assert!(store.has_blob(&reg_export_hash));
        assert!(store.has_blob(&reg_key_blob));
        assert!(store.has_blob(&app_state_hash));
        assert!(store.has_blob(&clip_blob));
        assert!(store.has_blob(&set_reg_blob));
        assert!(store.has_blob(&restore_key_blob));
        assert!(store.has_blob(&redo_reg_blob));
        assert!(!store.has_blob(&orphan_blob));

        // After > 7 days, checkpoint/plan/journal expire and ALL indirect + direct blobs are freed.
        clock.advance_days(8);
        let _ = store.gc().unwrap();
        assert!(!store.has_blob(&file_blob));
        assert!(!store.has_blob(&reg_key_blob));
        assert!(!store.has_blob(&clip_blob));
        assert!(!store.has_blob(&set_reg_blob));
        assert!(!store.has_blob(&restore_key_blob));
        assert!(!store.has_blob(&redo_reg_blob));
    }

    #[test]
    fn gc_background_respects_grace_window_while_explicit_gc_sweeps_immediately() {
        let dir = TempDir::new("gc-grace");
        let t0 = 1_700_000_000_000u128;
        let clock = FakeClock::new(t0);
        let store = FsStore::open_with(dir.path(), clock.clone(), RetentionLimits::default()).unwrap();

        let inflight = store.put(b"in-flight checkpoint blob").unwrap();

        // 2 minutes later (< 10 min grace): background GC must keep the in-flight blob.
        clock.set(t0 + 2 * 60 * 1000);
        let freed_bg = store.gc_background().unwrap();
        assert_eq!(freed_bg, 0);
        assert!(store.has_blob(&inflight));

        // Touching via dedup `put` refreshes the mtime at t0 + 9 min.
        clock.set(t0 + 9 * 60 * 1000);
        let dedup = store.put(b"in-flight checkpoint blob").unwrap();
        assert_eq!(dedup, inflight);

        // At t0 + 15 min (only 6 min after dedup touch): still protected by grace window.
        clock.set(t0 + 15 * 60 * 1000);
        assert_eq!(store.gc_background().unwrap(), 0);
        assert!(store.has_blob(&inflight));

        // At t0 + 20 min (11 min after touch): background GC sweeps it.
        clock.set(t0 + 20 * 60 * 1000);
        assert!(store.gc_background().unwrap() > 0);
        assert!(!store.has_blob(&inflight));

        // Explicit `store.gc()` (0 ms grace) sweeps a brand-new unreferenced blob immediately.
        let orphan = store.put(b"immediate sweep").unwrap();
        assert!(store.gc().unwrap() > 0);
        assert!(!store.has_blob(&orphan));
    }

    #[test]
    fn shared_transaction_lock_is_reentrant_for_writes_and_blocks_gc() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::new("tx-lock");
        let store = Arc::new(FsStore::open(dir.path()).unwrap());

        // Hold a shared transaction lock while performing writes (`put` + `save_checkpoint`).
        let tx_lock = store.lock_shared().unwrap();
        let now = SystemClock.now_ms();
        let h = store.put(b"tx blob").unwrap();
        let cp = make_checkpoint(next_id_at(now), Some("tx"), now, Some(h.clone()));
        store.save_checkpoint(&cp).unwrap();

        let (tx, rx) = mpsc::channel();
        let store_clone = Arc::clone(&store);
        let handle = std::thread::spawn(move || {
            let _ = store_clone.gc().unwrap();
            tx.send(()).unwrap();
        });

        // Concurrent `gc()` must wait until the shared transaction lock is dropped.
        assert!(rx.recv_timeout(Duration::from_millis(60)).is_err());
        drop(tx_lock);
        rx.recv_timeout(Duration::from_secs(2))
            .expect("gc should proceed once shared transaction lock is dropped");
        handle.join().unwrap();
        assert!(store.has_blob(&h));
    }
}
