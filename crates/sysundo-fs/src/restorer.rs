//! `ChangeSource` (Tier A) and `Restorer` (Tier A + Tier B) implementations for `Kind::Fs`.

use crate::manifest::{Manifest, ManifestEntry, capture_scope, diff_manifest, sha256_file};
use crate::snapshot::{NoSnapshotReader, SnapshotFileMeta, SnapshotReader};
use crate::win::{
    absolute_no_follow, apply_file_times_and_attrs, atomic_write_file, find_holding_processes,
    format_holding_processes, has_reparse_point_in_chain, normalize_path_key, query_file_meta,
    recycle_path, to_wide,
};
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use sysundo_core::denylist;
use sysundo_core::model::{
    Change, ChangeKind, Checkpoint, Class, Fingerprint, Kind, PlanStep, PreImage, RestoreAction,
    SnapshotRef, StepOutcome, StepReport, Target, Tier,
};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};
use windows::Win32::Storage::FileSystem::{
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
};
use windows::core::PCWSTR;

/// Cached file timestamps and attributes used to restore metadata alongside raw content blobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileMetaHint {
    created: i64,
    modified: i64,
    attributes: u32,
}

/// Tier A filesystem `ChangeSource`: captures protected-scope manifests and diffs them against
/// the live filesystem.
pub struct FsSource<S: Store> {
    store: Arc<S>,
    scopes: Vec<PathBuf>,
    max_pre_image_bytes: u64,
}

impl<S: Store> FsSource<S> {
    pub fn new(store: Arc<S>, scopes: Vec<PathBuf>) -> Self {
        Self {
            store,
            scopes,
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
        }
    }

    /// Lower the per-pre-image cap (useful for tests or tighter user config). Cannot exceed
    /// `MAX_PRE_IMAGE_BYTES`.
    pub fn with_max_pre_image_bytes(mut self, limit: u64) -> Self {
        self.max_pre_image_bytes = limit.min(MAX_PRE_IMAGE_BYTES);
        self
    }

    pub fn scopes(&self) -> &[PathBuf] {
        &self.scopes
    }
}

impl<S: Store> ChangeSource for FsSource<S> {
    fn kind(&self) -> Kind {
        Kind::Fs
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        for scope in &self.scopes {
            if path_or_canonical_parent_denied(scope).is_some()
                || has_reparse_point_in_chain(scope)?.is_some()
            {
                continue;
            }
            let manifest = capture_scope(scope, self.store.as_ref(), self.max_pre_image_bytes)?;
            let bytes = serde_json::to_vec(&manifest)
                .map_err(|e| format!("serialize manifest for {} failed: {e}", scope.display()))?;
            let hash = self.store.put(&bytes)?;
            checkpoint.manifests.push((manifest.root, hash));
        }
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let mut all = Vec::new();
        for (_root, manifest_hash) in &checkpoint.manifests {
            let bytes = self.store.get(manifest_hash)?;
            let manifest: Manifest = serde_json::from_slice(&bytes)
                .map_err(|e| format!("decode manifest {manifest_hash} failed: {e}"))?;
            let mut scope_changes =
                diff_manifest(&manifest, checkpoint.at_ms, self.max_pre_image_bytes)?;
            all.append(&mut scope_changes);
        }
        all.sort_by(|a, b| a.target.cmp(&b.target));
        Ok(all)
    }
}

/// Client-side filesystem `Restorer` for both Tier A (content-addressed blobs) and Tier B
/// (broker snapshot streams). Runs strictly with the caller's token.
pub struct FsRestorer<S: Store> {
    store: Arc<S>,
    snapshot_reader: Arc<dyn SnapshotReader>,
    max_pre_image_bytes: u64,
    no_redo: bool,
    /// In-memory metadata cache keyed by `(normalized_path, blob_hash)` populated during
    /// `plan_step`, with fallback lookup in `store.checkpoints()` for cross-process `--apply`.
    meta_cache: Mutex<HashMap<(String, String), FileMetaHint>>,
}

impl<S: Store> FsRestorer<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            snapshot_reader: Arc::new(NoSnapshotReader),
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
            no_redo: false,
            meta_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_snapshot_reader(mut self, reader: Arc<dyn SnapshotReader>) -> Self {
        self.snapshot_reader = reader;
        self
    }

    /// Lower the per-pre-image / redo blob cap (useful for tests or tighter user config). Cannot
    /// exceed `MAX_PRE_IMAGE_BYTES`.
    pub fn with_max_pre_image_bytes(mut self, limit: u64) -> Self {
        self.max_pre_image_bytes = limit.min(MAX_PRE_IMAGE_BYTES);
        self
    }

    /// Allow applying steps even when the replaced file exceeds the redo blob cap.
    pub fn with_no_redo(mut self, no_redo: bool) -> Self {
        self.no_redo = no_redo;
        self
    }

    fn lookup_manifest_entry(
        &self,
        checkpoint: &Checkpoint,
        path: &Path,
    ) -> Result<Option<ManifestEntry>> {
        for (_root, manifest_hash) in &checkpoint.manifests {
            let bytes = self.store.get(manifest_hash)?;
            let manifest: Manifest = serde_json::from_slice(&bytes)
                .map_err(|e| format!("decode manifest {manifest_hash} failed: {e}"))?;
            if let Some(entry) = manifest.find_entry(path) {
                return Ok(Some(entry.clone()));
            }
        }
        Ok(None)
    }

    fn cache_meta_hint(&self, path: &Path, blob_hash: &str, entry: &ManifestEntry) {
        if let Ok(mut guard) = self.meta_cache.lock() {
            guard.insert(
                (normalize_path_key(path), blob_hash.to_string()),
                FileMetaHint {
                    created: entry.created,
                    modified: entry.mtime,
                    attributes: entry.attributes,
                },
            );
        }
    }

    fn lookup_meta_hint(&self, path: &Path, blob_hash: &str) -> Option<FileMetaHint> {
        let key = (normalize_path_key(path), blob_hash.to_string());
        if let Ok(guard) = self.meta_cache.lock()
            && let Some(&hint) = guard.get(&key)
        {
            return Some(hint);
        }

        // Cross-process `--apply --plan ID`: search stored checkpoints newest-first for a
        // manifest entry matching `(path, blob_hash)`.
        let mut checkpoints = self.store.checkpoints().ok()?;
        checkpoints.sort_by_key(|cp| std::cmp::Reverse(cp.at_ms));
        for cp in checkpoints {
            for (_root, manifest_hash) in &cp.manifests {
                let Ok(bytes) = self.store.get(manifest_hash) else {
                    continue;
                };
                let Ok(manifest) = serde_json::from_slice::<Manifest>(&bytes) else {
                    continue;
                };
                if let Some(entry) = manifest.find_entry(path)
                    && entry.blob.as_deref() == Some(blob_hash)
                {
                    let hint = FileMetaHint {
                        created: entry.created,
                        modified: entry.mtime,
                        attributes: entry.attributes,
                    };
                    if let Ok(mut guard) = self.meta_cache.lock() {
                        guard.insert(key, hint);
                    }
                    return Some(hint);
                }
            }
        }
        None
    }

    fn resolve_file_pre_image(
        &self,
        checkpoint: &Checkpoint,
        pre_image_path: &Path,
    ) -> Result<(RestoreAction, Class, Option<String>)> {
        if let Some(entry) = self.lookup_manifest_entry(checkpoint, pre_image_path)? {
            if entry.too_large {
                let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                return Ok((
                    RestoreAction::Skip,
                    Class::None(reason.clone()),
                    Some(reason),
                ));
            }
            if let Some(hash) = &entry.blob {
                self.cache_meta_hint(pre_image_path, hash, &entry);
                return Ok((
                    RestoreAction::WriteFile {
                        from: PreImage::Blob(hash.clone()),
                    },
                    Class::Exact,
                    None,
                ));
            }
            let reason = entry
                .capture_error
                .unwrap_or_else(|| "no pre-image captured".to_string());
            return Ok((
                RestoreAction::Skip,
                Class::None(reason.clone()),
                Some(reason),
            ));
        }

        if checkpoint.tier == Tier::B
            && let Some(snap) = find_snapshot_for_path(&checkpoint.snapshots, pre_image_path)
        {
            return Ok((
                RestoreAction::WriteFile {
                    from: PreImage::Snapshot {
                        snapshot: snap.id.clone(),
                        path: pre_image_path.to_path_buf(),
                    },
                },
                Class::Exact,
                None,
            ));
        }

        let reason = "no pre-image: install the broker".to_string();
        Ok((
            RestoreAction::Skip,
            Class::None(reason.clone()),
            Some(reason),
        ))
    }

    fn save_redo_blob(&self, path: &Path) -> std::result::Result<Option<PreImage>, String> {
        let Some(meta) = query_file_meta(path)? else {
            return Ok(Some(PreImage::Absent));
        };
        if meta.is_reparse_point {
            return Err("refusing to follow reparse point / symlink".to_string());
        }
        if meta.is_dir {
            return Ok(None);
        }
        if meta.size > self.max_pre_image_bytes {
            if self.no_redo {
                return Ok(None);
            }
            return Err(format!(
                "current file exceeds {} redo cap (pass --no-redo to skip saving redo)",
                format_limit(self.max_pre_image_bytes)
            ));
        }
        let hash = self.store.put_file(path)?;
        Ok(Some(PreImage::Blob(hash)))
    }

    fn check_in_use(path: &Path) -> std::result::Result<(), String> {
        let procs = find_holding_processes(path)?;
        if !procs.is_empty() {
            return Err(format!(
                "file in use by {}",
                format_holding_processes(&procs)
            ));
        }
        Ok(())
    }

    fn write_pre_image_to_path(&self, dest: &Path, from: &PreImage) -> Result<()> {
        match from {
            PreImage::Blob(hash) => {
                let bytes = self.store.get(hash)?;
                if bytes.len() as u64 > self.max_pre_image_bytes {
                    return Err(format!(
                        "pre-image over {} limit",
                        format_limit(self.max_pre_image_bytes)
                    ));
                }
                let hint = self.lookup_meta_hint(dest, hash);
                atomic_write_file(
                    dest,
                    |file| {
                        file.write_all(&bytes)
                            .map_err(|e| format!("write blob to temp file failed: {e}"))
                    },
                    hint.map(|h| h.created),
                    hint.map(|h| h.modified),
                    hint.map(|h| h.attributes),
                )
            }
            PreImage::Snapshot { snapshot, path } => {
                let mut captured_meta: Option<SnapshotFileMeta> = None;
                atomic_write_file(
                    dest,
                    |file| {
                        let meta = self.snapshot_reader.read_snapshot_file(
                            snapshot,
                            path,
                            self.max_pre_image_bytes,
                            file,
                        )?;
                        captured_meta = Some(meta);
                        Ok(())
                    },
                    None,
                    None,
                    None,
                )?;
                if let Some(meta) = captured_meta {
                    apply_file_times_and_attrs(
                        dest,
                        Some(meta.created),
                        Some(meta.modified),
                        Some(meta.attributes),
                    )?;
                }
                Ok(())
            }
            PreImage::Absent | PreImage::RegBlob(_) => {
                Err("invalid PreImage variant for RestoreAction::WriteFile".to_string())
            }
        }
    }
}

impl<S: Store> Restorer for FsRestorer<S> {
    fn kind(&self) -> Kind {
        Kind::Fs
    }

    fn plan_step(&self, checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
        let target_path = match &change.target {
            Target::File { path } | Target::Dir { path } => path,
            other => {
                return Err(format!("FsRestorer cannot plan non-filesystem target: {other:?}"));
            }
        };

        // Denylist check on target path (including canonicalized ancestors + leaf).
        if let Some(why) = path_or_canonical_parent_denied(target_path) {
            let reason = format!("denied: {why}");
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None(reason.clone()),
                now: Fingerprint::Unknown,
                blocked: Some(reason),
            });
        }

        // Denylist check on rename source path as well.
        if let ChangeKind::Renamed { from } = &change.kind
            && let Some(why) = path_or_canonical_parent_denied(from)
        {
            let reason = format!("denied: {why}");
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None(reason.clone()),
                now: Fingerprint::Unknown,
                blocked: Some(reason),
            });
        }

        // Refuse reparse points / symlinks / junctions anywhere along target or rename source.
        if has_reparse_point_in_chain(target_path)?.is_some()
            || matches!(&change.kind, ChangeKind::Renamed { from } if has_reparse_point_in_chain(from)?.is_some())
        {
            let reason = "refusing to follow reparse point / symlink".to_string();
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None(reason.clone()),
                now: Fingerprint::Value("reparse_point".to_string()),
                blocked: Some(reason),
            });
        }

        let now = self.fingerprint(&change.target)?;

        // Check in-use via Restart Manager at preview time (re-checked again on apply).
        let mut in_use_block = None;
        if let Target::File { path } = &change.target
            && let Ok(procs) = find_holding_processes(path)
            && !procs.is_empty()
        {
            in_use_block = Some(format!("in use by {}", format_holding_processes(&procs)));
        }
        if in_use_block.is_none()
            && let ChangeKind::Renamed { from } = &change.kind
            && let Ok(procs) = find_holding_processes(from)
            && !procs.is_empty()
        {
            in_use_block = Some(format!("in use by {}", format_holding_processes(&procs)));
        }

        let (action, class, action_block) = match (&change.target, &change.kind) {
            (Target::Dir { .. }, ChangeKind::Created) => (RestoreAction::Recycle, Class::Exact, None),
            (Target::Dir { .. }, ChangeKind::Deleted) => (RestoreAction::MakeDir, Class::Exact, None),
            (Target::Dir { .. }, ChangeKind::Renamed { .. }) => {
                (RestoreAction::MakeDir, Class::Exact, None)
            }
            (Target::Dir { .. }, ChangeKind::Modified | ChangeKind::StateChanged) => (
                RestoreAction::Skip,
                Class::None("directory state change not restorable".to_string()),
                None,
            ),
            (Target::File { .. }, ChangeKind::Created) => {
                (RestoreAction::Recycle, Class::Exact, None)
            }
            (Target::File { path }, ChangeKind::Modified | ChangeKind::Deleted) => {
                self.resolve_file_pre_image(checkpoint, path)?
            }
            (Target::File { .. }, ChangeKind::Renamed { from }) => {
                self.resolve_file_pre_image(checkpoint, from)?
            }
            (Target::File { .. }, ChangeKind::StateChanged) => (
                RestoreAction::Skip,
                Class::None("unsupported filesystem state change".to_string()),
                None,
            ),
            _ => unreachable!("target already validated above"),
        };

        let blocked = action_block.or(in_use_block);

        Ok(PlanStep {
            change: change.clone(),
            action,
            class,
            now,
            blocked,
        })
    }

    fn fingerprint(&self, target: &Target) -> Result<Fingerprint> {
        match target {
            Target::File { path } => {
                if path_or_canonical_parent_denied(path).is_some() {
                    return Ok(Fingerprint::Unknown);
                }
                if has_reparse_point_in_chain(path)?.is_some() {
                    return Ok(Fingerprint::Value("reparse_point".to_string()));
                }
                let Some(meta) = query_file_meta(path)? else {
                    return Ok(Fingerprint::Absent);
                };
                if meta.is_reparse_point {
                    return Ok(Fingerprint::Value("reparse_point".to_string()));
                }
                if meta.is_dir {
                    return Ok(Fingerprint::Value("dir".to_string()));
                }
                let hash = if meta.size <= self.max_pre_image_bytes {
                    sha256_file(path).ok()
                } else {
                    None
                };
                Ok(Fingerprint::File {
                    size: meta.size,
                    mtime: meta.modified,
                    file_id: meta.file_id,
                    hash,
                })
            }
            Target::Dir { path } => {
                if path_or_canonical_parent_denied(path).is_some() {
                    return Ok(Fingerprint::Unknown);
                }
                if has_reparse_point_in_chain(path)?.is_some() {
                    return Ok(Fingerprint::Value("reparse_point".to_string()));
                }
                let Some(meta) = query_file_meta(path)? else {
                    return Ok(Fingerprint::Absent);
                };
                if meta.is_reparse_point {
                    return Ok(Fingerprint::Value("reparse_point".to_string()));
                }
                if meta.is_dir {
                    Ok(Fingerprint::Value(format!("dir:{}", meta.file_id)))
                } else {
                    Ok(Fingerprint::Value("file".to_string()))
                }
            }
            other => Err(format!("FsRestorer cannot fingerprint target: {other:?}")),
        }
    }

    fn check_apply_block(&self, step: &PlanStep) -> Option<String> {
        let target_path = match &step.change.target {
            Target::File { path } | Target::Dir { path } => path,
            _ => return None,
        };

        if let Some(why) = path_or_canonical_parent_denied(target_path) {
            return Some(format!("denied: {why}"));
        }
        if let ChangeKind::Renamed { from } = &step.change.kind
            && let Some(why) = path_or_canonical_parent_denied(from)
        {
            return Some(format!("denied: {why}"));
        }

        if has_reparse_point_in_chain(target_path).ok().flatten().is_some() {
            return Some("refusing to follow reparse point / symlink".to_string());
        }
        if let ChangeKind::Renamed { from } = &step.change.kind
            && has_reparse_point_in_chain(from).ok().flatten().is_some()
        {
            return Some("refusing to follow reparse point / symlink".to_string());
        }

        if !matches!(
            step.action,
            RestoreAction::WriteFile { .. } | RestoreAction::Recycle
        ) {
            return None;
        }
        let Target::File { path } = &step.change.target else {
            return None;
        };
        if query_file_meta(path)
            .ok()
            .flatten()
            .is_some_and(|m| !m.is_dir && !m.is_reparse_point)
            && let Err(reason) = Self::check_in_use(path)
        {
            return Some(reason);
        }
        if let ChangeKind::Renamed { from } = &step.change.kind
            && normalize_path_key(from) != normalize_path_key(path)
            && query_file_meta(from)
                .ok()
                .flatten()
                .is_some_and(|m| !m.is_dir && !m.is_reparse_point)
            && let Err(reason) = Self::check_in_use(from)
        {
            return Some(reason);
        }
        None
    }

    fn apply(&self, step: &PlanStep) -> StepReport {
        let target = step.change.target.clone();

        // Defense-in-depth denylist enforcement on every apply call.
        let target_path = match &step.change.target {
            Target::File { path } | Target::Dir { path } => path,
            other => {
                return StepReport {
                    target,
                    outcome: StepOutcome::Failed(format!(
                        "FsRestorer cannot apply non-filesystem target: {other:?}"
                    )),
                    redo: None,
                };
            }
        };

        if let Some(why) = path_or_canonical_parent_denied(target_path) {
            return StepReport {
                target,
                outcome: StepOutcome::Refused(format!("denied: {why}")),
                redo: None,
            };
        }
        if let ChangeKind::Renamed { from } = &step.change.kind
            && let Some(why) = path_or_canonical_parent_denied(from)
        {
            return StepReport {
                target,
                outcome: StepOutcome::Refused(format!("denied: {why}")),
                redo: None,
            };
        }

        // Refuse to follow or overwrite reparse points / symlinks / junctions anywhere in the chain.
        match has_reparse_point_in_chain(target_path) {
            Ok(Some(_)) => {
                return StepReport {
                    target,
                    outcome: StepOutcome::Refused(
                        "refusing to follow reparse point / symlink".into(),
                    ),
                    redo: None,
                };
            }
            Ok(None) => {}
            Err(e) => {
                return StepReport {
                    target,
                    outcome: StepOutcome::Failed(e),
                    redo: None,
                };
            }
        }
        if let ChangeKind::Renamed { from } = &step.change.kind {
            match has_reparse_point_in_chain(from) {
                Ok(Some(_)) => {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(
                            "refusing to follow reparse point / symlink".into(),
                        ),
                        redo: None,
                    };
                }
                Ok(None) => {}
                Err(e) => {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(e),
                        redo: None,
                    };
                }
            }
        }

        match &step.action {
            RestoreAction::Skip => StepReport {
                target,
                outcome: StepOutcome::Refused(
                    step.blocked
                        .clone()
                        .unwrap_or_else(|| "step marked Skip".to_string()),
                ),
                redo: None,
            },

            RestoreAction::MakeDir => {
                let (dir_to_create, recycle_new) = match &step.change.kind {
                    ChangeKind::Renamed { from } => (from.as_path(), Some(target_path.as_path())),
                    _ => (target_path.as_path(), None),
                };
                let existed = query_file_meta(dir_to_create).ok().flatten().is_some();
                if let Err(e) = std::fs::create_dir_all(dir_to_create) {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(format!(
                            "create directory {} failed: {e}",
                            dir_to_create.display()
                        )),
                        redo: None,
                    };
                }
                if let Some(new_dir) = recycle_new
                    && query_file_meta(new_dir).ok().flatten().is_some()
                    && normalize_path_key(new_dir) != normalize_path_key(dir_to_create)
                    && is_dir_empty(new_dir)
                    && let Err(e) = recycle_path(new_dir)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(format!(
                            "recreated {} but failed to recycle {}: {e}",
                            dir_to_create.display(),
                            new_dir.display()
                        )),
                        redo: if existed { None } else { Some(PreImage::Absent) },
                    };
                }
                StepReport {
                    target,
                    outcome: StepOutcome::Done,
                    redo: if existed { None } else { Some(PreImage::Absent) },
                }
            }

            RestoreAction::Recycle => {
                let exists = query_file_meta(target_path).ok().flatten().is_some();
                if !exists {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Done,
                        redo: None,
                    };
                }

                // Never recursively recycle a non-empty directory (protects untouched `Other`
                // files and any denied descendants that might sit inside).
                if matches!(target, Target::Dir { .. }) && !is_dir_empty(target_path) {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(
                            "directory is not empty (contains remaining files)".to_string(),
                        ),
                        redo: None,
                    };
                }

                if matches!(target, Target::File { .. })
                    && let Err(reason) = Self::check_in_use(target_path)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(reason),
                        redo: None,
                    };
                }

                let redo = if matches!(target, Target::File { .. }) {
                    match self.save_redo_blob(target_path) {
                        Ok(r) => r,
                        Err(reason) => {
                            return StepReport {
                                target,
                                outcome: StepOutcome::Refused(reason),
                                redo: None,
                            };
                        }
                    }
                } else {
                    None
                };

                match recycle_path(target_path) {
                    Ok(()) => StepReport {
                        target,
                        outcome: StepOutcome::Done,
                        redo,
                    },
                    Err(e) => StepReport {
                        target,
                        outcome: StepOutcome::Failed(e),
                        redo: None,
                    },
                }
            }

            RestoreAction::WriteFile { from } => {
                if !matches!(target, Target::File { .. }) {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(
                            "RestoreAction::WriteFile requires Target::File".to_string(),
                        ),
                        redo: None,
                    };
                }

                let (dest, recycle_after) = match &step.change.kind {
                    ChangeKind::Renamed { from: old_path } => {
                        (old_path.as_path(), Some(target_path.as_path()))
                    }
                    _ => (target_path.as_path(), None),
                };

                let dest_meta = match query_file_meta(dest) {
                    Ok(m) => m,
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };
                if let Some(m) = dest_meta {
                    if m.is_reparse_point {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(
                                "refusing to overwrite reparse point / symlink".into(),
                            ),
                            redo: None,
                        };
                    }
                    if m.is_dir {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(format!(
                                "refusing to overwrite directory {} with file",
                                dest.display()
                            )),
                            redo: None,
                        };
                    }
                }

                // Check in-use on destination and (for renames) the new path before mutating.
                if dest_meta.is_some()
                    && let Err(reason) = Self::check_in_use(dest)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(reason),
                        redo: None,
                    };
                }
                let recycle_exists = recycle_after
                    .filter(|p| normalize_path_key(p) != normalize_path_key(dest))
                    .and_then(|p| query_file_meta(p).ok().flatten().map(|_| p));
                if let Some(new_path) = recycle_exists
                    && let Err(reason) = Self::check_in_use(new_path)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(reason),
                        redo: None,
                    };
                }

                // Save redo blob BEFORE overwriting anything.
                // When undoing a rename whose original `dest` (`old_path`) was recreated on disk
                // (forced override), ALSO save `dest` to the blob store before overwriting it so
                // nothing is silently destroyed.
                if recycle_exists.is_some() && dest_meta.is_some()
                    && let Err(reason) = self.save_redo_blob(dest)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(reason),
                        redo: None,
                    };
                }

                let redo_source = recycle_exists.unwrap_or(dest);
                let redo = match self.save_redo_blob(redo_source) {
                    Ok(r) => r,
                    Err(reason) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(reason),
                            redo: None,
                        };
                    }
                };

                if let Err(e) = self.write_pre_image_to_path(dest, from) {
                    let outcome = if is_over_limit_error(&e) {
                        StepOutcome::Refused(e)
                    } else {
                        StepOutcome::Failed(e)
                    };
                    return StepReport {
                        target,
                        outcome,
                        redo: None,
                    };
                }

                if let Some(new_path) = recycle_exists
                    && let Err(e) = recycle_path(new_path)
                {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(format!(
                            "restored {} but failed to recycle {}: {e}",
                            dest.display(),
                            new_path.display()
                        )),
                        redo,
                    };
                }

                StepReport {
                    target,
                    outcome: StepOutcome::Done,
                    redo,
                }
            }

            other => StepReport {
                target,
                outcome: StepOutcome::Failed(format!(
                    "FsRestorer cannot execute action: {other:?}"
                )),
                redo: None,
            },
        }
    }
}

fn is_over_limit_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    (lower.contains("over ") && (lower.contains(" mb") || lower.contains(" limit")))
        || lower.contains("exceeded pre-image limit")
        || lower.contains("exceeds") && lower.contains("cap")
}

fn is_dir_empty(path: &Path) -> bool {
    std::fs::read_dir(path)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
}

fn format_limit(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Check `denylist::path_denied` on `path` itself, on its canonicalized leaf (if existing), AND
/// on its nearest existing canonicalized ancestor with all remaining relative suffix segments
/// re-joined (blocks junction/symlink parent escapes and 8.3 short-name bypasses).
pub(crate) fn path_or_canonical_parent_denied(path: &Path) -> Option<&'static str> {
    if let Some(why) = denylist::path_denied(path) {
        return Some(why);
    }

    let abs = absolute_no_follow(path);
    if let Some(why) = denylist::path_denied(&abs) {
        return Some(why);
    }

    // If the leaf itself exists, canonicalize it to catch 8.3 short names (e.g. `SING-B~1`) and
    // symlinks targeting a denied path.
    if query_file_meta(&abs).ok().flatten().is_some()
        && let Ok(canon_leaf) = std::fs::canonicalize(&abs)
        && let Some(why) = denylist::path_denied(&canon_leaf)
    {
        return Some(why);
    }

    // Walk upward collecting trailing suffix segments until we find the nearest existing ancestor;
    // canonicalize that ancestor and re-join the remaining relative suffix before checking denylist.
    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = abs.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if query_file_meta(parent).ok().flatten().is_some() {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                if let Some(why) = denylist::path_denied(&canon_parent) {
                    return Some(why);
                }
                let mut rejoined = canon_parent;
                for seg in suffix.iter().rev() {
                    rejoined.push(seg);
                }
                if let Some(why) = denylist::path_denied(&rejoined) {
                    return Some(why);
                }
            }
            break;
        }
        cur = parent;
    }

    None
}

/// Match a file path to the corresponding `SnapshotRef` by Windows volume GUID path
/// (`\\?\Volume{GUID}\`), falling back to drive-letter prefix match.
fn find_snapshot_for_path<'a>(
    snapshots: &'a [SnapshotRef],
    path: &Path,
) -> Option<&'a SnapshotRef> {
    if snapshots.is_empty() {
        return None;
    }

    if let Some(vol_guid) = volume_guid_for_path(path) {
        let needle = vol_guid.to_lowercase();
        if let Some(found) = snapshots
            .iter()
            .find(|s| s.volume.to_lowercase() == needle)
        {
            return Some(found);
        }
    }

    // Fallback: match drive prefix (e.g. `C:\`) or single snapshot.
    let norm = normalize_path_key(path);
    if let Some(found) = snapshots.iter().find(|s| {
        let v = s.volume.replace('/', "\\").to_lowercase();
        norm.starts_with(v.trim_end_matches('\\'))
    }) {
        return Some(found);
    }

    if snapshots.len() == 1 {
        return snapshots.first();
    }
    None
}

fn volume_guid_for_path(path: &Path) -> Option<String> {
    let wide = to_wide(path.as_os_str());
    let mut mount_point = vec![0u16; 260];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `mount_point` is a writable UTF-16 buffer.
    unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut mount_point) }.ok()?;

    let mut vol_name = vec![0u16; 64];
    // SAFETY: `mount_point` was NUL-terminated by `GetVolumePathNameW` and `vol_name` is writable.
    unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(mount_point.as_ptr()), &mut vol_name) }
        .ok()?;

    let end = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
    Some(String::from_utf16_lossy(&vol_name[..end]))
}
