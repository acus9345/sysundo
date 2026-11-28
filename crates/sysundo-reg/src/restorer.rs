//! `ChangeSource` (Tier A) and `Restorer` (Tier A + Tier B) implementations for `Kind::Reg`.

use crate::export::{
    KeySnapshot, RegRootScope, RegSubtreeExport, RegistryExport, diff_export, diff_snapshot_key,
    export_scopes, export_subtree, find_value_ci, sha256_hex,
};
use crate::snapshot::{NoSnapshotRegReader, SnapshotRegReader};
use crate::win::{
    delete_key_tree, delete_single_value, is_process_elevated, key_exists, normalize_key_path,
    read_key_contents, read_single_value, write_single_value,
};
use std::collections::BTreeMap;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sysundo_core::denylist;
use sysundo_core::model::{
    Attribution, Change, ChangeKind, Checkpoint, Class, Fingerprint, Hive, Kind, PlanStep,
    PreImage, RegData, RestoreAction, SnapshotRef, StepOutcome, StepReport, Target, Tier,
};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};
use windows::Win32::Storage::FileSystem::{
    GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
};
use windows::core::PCWSTR;

/// Tier A registry `ChangeSource`: exports configured scopes (default: full HKCU with per-key
/// SHA-256 deduplication) and diffs against the live registry.
pub struct RegSource<S: Store> {
    store: Arc<S>,
    scopes: Vec<RegRootScope>,
    max_pre_image_bytes: u64,
}

impl<S: Store> RegSource<S> {
    /// Default Tier A registry source exporting all of HKCU (minus denylist).
    pub fn hkcu(store: Arc<S>) -> Self {
        Self::new(store, vec![RegRootScope::hkcu_full()])
    }

    pub fn new(store: Arc<S>, scopes: Vec<RegRootScope>) -> Self {
        Self {
            store,
            scopes,
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
        }
    }

    pub fn with_max_pre_image_bytes(mut self, limit: u64) -> Self {
        self.max_pre_image_bytes = limit.min(MAX_PRE_IMAGE_BYTES);
        self
    }
}

impl<S: Store> ChangeSource for RegSource<S> {
    fn kind(&self) -> Kind {
        Kind::Reg
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        let export = export_scopes(&self.scopes, self.store.as_ref(), self.max_pre_image_bytes)?;
        let bytes = serde_json::to_vec(&export)
            .map_err(|e| format!("serialize RegistryExport failed: {e}"))?;
        let hash = self.store.put(&bytes)?;
        checkpoint.registry = Some(hash);
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let Some(ref export_hash) = checkpoint.registry else {
            return Ok(Vec::new());
        };
        let bytes = self.store.get(export_hash)?;
        let export: RegistryExport = serde_json::from_slice(&bytes)
            .map_err(|e| format!("decode RegistryExport {export_hash} failed: {e}"))?;
        diff_export(&export, self.store.as_ref())
    }
}

enum PreImageLookup {
    /// The value existed at checkpoint time with this data.
    Found(RegData),
    /// Confirmed absent at checkpoint time (e.g. newly created since checkpoint in Tier B).
    AbsentAtCheckpoint,
    /// Key exceeded pre-image cap at capture time.
    TooLarge,
    /// No pre-image source available for this key/hive.
    Unavailable(String),
}

/// Client-side registry `Restorer` for Tier A (HKCU export) and Tier B (broker snapshot hive
/// values). Runs strictly with the caller's token; HKLM writes require an elevated process.
pub struct RegRestorer<S: Store> {
    store: Arc<S>,
    snapshot_reader: Arc<dyn SnapshotRegReader>,
    max_pre_image_bytes: u64,
    no_redo: bool,
    /// Optional elevation override for deterministic unit tests.
    elevated_override: Option<bool>,
}

impl<S: Store> RegRestorer<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            snapshot_reader: Arc::new(NoSnapshotRegReader),
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
            no_redo: false,
            elevated_override: None,
        }
    }

    pub fn with_snapshot_reader(mut self, reader: Arc<dyn SnapshotRegReader>) -> Self {
        self.snapshot_reader = reader;
        self
    }

    pub fn with_max_pre_image_bytes(mut self, limit: u64) -> Self {
        self.max_pre_image_bytes = limit.min(MAX_PRE_IMAGE_BYTES);
        self
    }

    pub fn with_no_redo(mut self, no_redo: bool) -> Self {
        self.no_redo = no_redo;
        self
    }

    /// Override process elevation detection (intended for tests verifying HKLM refusal even when
    /// running in an elevated terminal).
    pub fn with_elevated_override(mut self, elevated: Option<bool>) -> Self {
        self.elevated_override = elevated;
        self
    }

    /// Diff a Tier B ETW-reported key against its snapshot hive values from the broker.
    pub fn diff_tier_b_key(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        attribution: Attribution,
        now_ms: u128,
    ) -> Result<Vec<Change>> {
        diff_tier_b_key_with(
            |snap_id, h, k| self.snapshot_reader.read_snapshot_key(snap_id, h, k),
            checkpoint,
            hive,
            key,
            attribution,
            now_ms,
        )
    }

    fn is_elevated(&self) -> bool {
        self.elevated_override.unwrap_or_else(is_process_elevated)
    }

    fn lookup_tier_a_entry(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
    ) -> Result<Option<crate::export::ExportKeyEntry>> {
        let Some(ref export_hash) = checkpoint.registry else {
            return Ok(None);
        };
        let export_bytes = self.store.get(export_hash)?;
        let export: RegistryExport = serde_json::from_slice(&export_bytes)
            .map_err(|e| format!("decode RegistryExport {export_hash} failed: {e}"))?;
        Ok(export.find_entry(hive, key).cloned())
    }

    fn lookup_tier_a_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<PreImageLookup> {
        let Some(entry) = self.lookup_tier_a_entry(checkpoint, hive, key)? else {
            return Ok(PreImageLookup::Unavailable(
                "no pre-image for registry value".to_string(),
            ));
        };
        if entry.too_large {
            return Ok(PreImageLookup::TooLarge);
        }
        let Some(ref blob_hash) = entry.blob else {
            return Ok(PreImageLookup::Unavailable(
                "no pre-image for registry value".to_string(),
            ));
        };
        let key_bytes = self.store.get(blob_hash)?;
        let snap: KeySnapshot = serde_json::from_slice(&key_bytes)
            .map_err(|e| format!("decode KeySnapshot {blob_hash} failed: {e}"))?;
        match find_value_ci(&snap.values, name).cloned() {
            Some(v) => Ok(PreImageLookup::Found(v)),
            None => Ok(PreImageLookup::AbsentAtCheckpoint),
        }
    }

    fn lookup_tier_b_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<PreImageLookup> {
        let Some(snap) = find_snapshot_for_hive(&checkpoint.snapshots, hive) else {
            return Ok(PreImageLookup::Unavailable(
                "no matching snapshot for registry hive".to_string(),
            ));
        };
        let Some(values) = self
            .snapshot_reader
            .read_snapshot_key(&snap.id, hive, key)?
        else {
            // Key did not exist in the snapshot hive at all => value was absent at checkpoint.
            return Ok(PreImageLookup::AbsentAtCheckpoint);
        };
        let map: BTreeMap<String, RegData> = values.into_iter().collect();
        match find_value_ci(&map, name).cloned() {
            Some(v) => Ok(PreImageLookup::Found(v)),
            None => Ok(PreImageLookup::AbsentAtCheckpoint),
        }
    }

    fn resolve_pre_image_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<PreImageLookup> {
        if checkpoint.registry.is_some() {
            let res = self.lookup_tier_a_value(checkpoint, hive, key, name)?;
            if !matches!(res, PreImageLookup::Unavailable(_)) {
                return Ok(res);
            }
        }
        if checkpoint.tier == Tier::B {
            return self.lookup_tier_b_value(checkpoint, hive, key, name);
        }
        Ok(PreImageLookup::Unavailable(
            "no pre-image for registry value".to_string(),
        ))
    }
}

impl<S: Store> Restorer for RegRestorer<S> {
    fn kind(&self) -> Kind {
        Kind::Reg
    }

    fn plan_step(&self, checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
        let (hive, key) = match &change.target {
            Target::RegKey { hive, key } | Target::RegValue { hive, key, .. } => (*hive, key),
            other => {
                return Err(format!("RegRestorer cannot plan non-registry target: {other:?}"));
            }
        };

        // Denylist check FIRST (never read or touch denied keys).
        if let Some(why) = denylist::reg_denied(hive, key) {
            let reason = format!("denied: {why}");
            return Ok(PlanStep {
                change: change.clone(),
                action: RestoreAction::Skip,
                class: Class::None(reason.clone()),
                now: Fingerprint::Unknown,
                blocked: Some(reason),
            });
        }

        let now = self.fingerprint(&change.target)?;
        let elevation_block = if hive == Hive::HklmSoftware && !self.is_elevated() {
            Some("needs an elevated sysundo".to_string())
        } else {
            None
        };

        let (action, class, action_block) = match (&change.target, &change.kind) {
            (Target::RegValue { .. }, ChangeKind::Created) => {
                (RestoreAction::DeleteRegValue, Class::Exact, None)
            }
            (
                Target::RegValue { hive, key, name },
                ChangeKind::Modified | ChangeKind::Deleted,
            ) => match self.resolve_pre_image_value(checkpoint, *hive, key, name)? {
                PreImageLookup::Found(data) => {
                    let encoded = serde_json::to_vec(&data)
                        .map_err(|e| format!("encode reg value pre-image failed: {e}"))?;
                    if reg_data_byte_len(&data) > self.max_pre_image_bytes
                        || encoded.len() as u64 > self.max_pre_image_bytes
                    {
                        let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                        (
                            RestoreAction::Skip,
                            Class::None(reason.clone()),
                            Some(reason),
                        )
                    } else {
                        let hash = self.store.put(&encoded)?;
                        (RestoreAction::SetRegValue { from: hash }, Class::Exact, None)
                    }
                }
                PreImageLookup::AbsentAtCheckpoint => {
                    // Confirmed absent at checkpoint time (e.g. Tier B ETW `SetValueKey` emitted
                    // `Modified` for a newly created value). If present live, undo deletes it.
                    if now != Fingerprint::Absent && now != Fingerprint::Unknown {
                        (RestoreAction::DeleteRegValue, Class::Exact, None)
                    } else {
                        let reason = "value absent in both checkpoint and live registry".to_string();
                        (
                            RestoreAction::Skip,
                            Class::None(reason.clone()),
                            Some(reason),
                        )
                    }
                }
                PreImageLookup::TooLarge => {
                    let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                }
                PreImageLookup::Unavailable(reason) => (
                    RestoreAction::Skip,
                    Class::None(reason.clone()),
                    Some(reason),
                ),
            },
            (Target::RegKey { hive, key }, ChangeKind::Created) => {
                if normalize_key_path(key).is_empty() {
                    let reason = "refusing to delete hive root".to_string();
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else if let Some(why) = denylist::reg_has_denied_descendant(*hive, key) {
                    let reason = format!("denied: subtree contains {why}");
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else if checkpoint.tier == Tier::B
                    && let Some(snap) = find_snapshot_for_hive(&checkpoint.snapshots, *hive)
                    && self
                        .snapshot_reader
                        .read_snapshot_key(&snap.id, *hive, key)?
                        .is_some()
                {
                    // Guard against deleting a key that already existed in the Tier B snapshot.
                    let reason = "registry key already existed at checkpoint".to_string();
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else {
                    (RestoreAction::DeleteRegKey, Class::Exact, None)
                }
            }
            (Target::RegKey { hive, key }, ChangeKind::Modified) => {
                if let Some(entry) = self.lookup_tier_a_entry(checkpoint, *hive, key)?
                    && entry.too_large
                {
                    let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else if checkpoint.tier == Tier::B
                    && let Some(snap) = find_snapshot_for_hive(&checkpoint.snapshots, *hive)
                    && self
                        .snapshot_reader
                        .read_snapshot_key(&snap.id, *hive, key)?
                        .is_none()
                    && now != Fingerprint::Absent
                    && now != Fingerprint::Unknown
                {
                    if let Some(why) = denylist::reg_has_denied_descendant(*hive, key) {
                        let reason = format!("denied: subtree contains {why}");
                        (
                            RestoreAction::Skip,
                            Class::None(reason.clone()),
                            Some(reason),
                        )
                    } else if normalize_key_path(key).is_empty() {
                        let reason = "refusing to delete hive root".to_string();
                        (
                            RestoreAction::Skip,
                            Class::None(reason.clone()),
                            Some(reason),
                        )
                    } else {
                        (RestoreAction::DeleteRegKey, Class::Exact, None)
                    }
                } else {
                    (
                        RestoreAction::Skip,
                        Class::None("registry key modification requires value-level diff".to_string()),
                        None,
                    )
                }
            }
            (Target::RegKey { hive, key }, ChangeKind::Deleted) => {
                if let Some(entry) = self.lookup_tier_a_entry(checkpoint, *hive, key)?
                    && entry.too_large
                {
                    let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else if checkpoint.tier == Tier::B
                    && let Some(snap) = find_snapshot_for_hive(&checkpoint.snapshots, *hive)
                    && let Some(vals) = self
                        .snapshot_reader
                        .read_snapshot_key(&snap.id, *hive, key)?
                    && !vals.is_empty()
                {
                    let clean_key = normalize_key_path(key);
                    let mut keys = BTreeMap::new();
                    keys.insert(clean_key.clone(), vals.into_iter().collect());
                    let subtree = RegSubtreeExport {
                        hive: *hive,
                        root_key: clean_key,
                        keys,
                    };
                    let encoded = serde_json::to_vec(&subtree)
                        .map_err(|e| format!("encode Tier B RegSubtreeExport failed: {e}"))?;
                    if encoded.len() as u64 > self.max_pre_image_bytes {
                        let reason = format!("over {}", format_limit(self.max_pre_image_bytes));
                        (
                            RestoreAction::Skip,
                            Class::None(reason.clone()),
                            Some(reason),
                        )
                    } else {
                        let hash = self.store.put(&encoded)?;
                        (RestoreAction::RestoreRegKey { from: hash }, Class::Exact, None)
                    }
                } else {
                    (
                        RestoreAction::Skip,
                        Class::None(
                            "empty registry key deleted (values restore parent keys)".to_string(),
                        ),
                        Some("empty key recreation unsupported".to_string()),
                    )
                }
            }
            _ => (
                RestoreAction::Skip,
                Class::None("unsupported registry change kind".to_string()),
                None,
            ),
        };

        let blocked = action_block.or(elevation_block);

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
            Target::RegValue { hive, key, name } => {
                if denylist::reg_denied(*hive, key).is_some() {
                    return Ok(Fingerprint::Unknown);
                }
                match read_single_value(*hive, key, name)? {
                    None => Ok(Fingerprint::Absent),
                    Some(data) => {
                        let bytes = serde_json::to_vec(&data)
                            .map_err(|e| format!("encode reg value fingerprint failed: {e}"))?;
                        Ok(Fingerprint::Value(sha256_hex(&bytes)))
                    }
                }
            }
            Target::RegKey { hive, key } => {
                if denylist::reg_denied(*hive, key).is_some() {
                    return Ok(Fingerprint::Unknown);
                }
                match export_subtree(*hive, key)? {
                    None => Ok(Fingerprint::Absent),
                    Some(subtree) => {
                        let bytes = serde_json::to_vec(&subtree)
                            .map_err(|e| format!("encode reg key fingerprint failed: {e}"))?;
                        Ok(Fingerprint::Value(sha256_hex(&bytes)))
                    }
                }
            }
            other => Err(format!("RegRestorer cannot fingerprint target: {other:?}")),
        }
    }

    fn apply(&self, step: &PlanStep) -> StepReport {
        let target = step.change.target.clone();
        let (hive, key) = match &step.change.target {
            Target::RegKey { hive, key } | Target::RegValue { hive, key, .. } => (*hive, key),
            other => {
                return StepReport {
                    target,
                    outcome: StepOutcome::Failed(format!(
                        "RegRestorer cannot apply non-registry target: {other:?}"
                    )),
                    redo: None,
                };
            }
        };

        // Defense-in-depth denylist check.
        if let Some(why) = denylist::reg_denied(hive, key) {
            return StepReport {
                target,
                outcome: StepOutcome::Refused(format!("denied: {why}")),
                redo: None,
            };
        }

        // HKLM writes require an elevated process token.
        if hive == Hive::HklmSoftware && !self.is_elevated() {
            return StepReport {
                target,
                outcome: StepOutcome::Refused("needs an elevated sysundo".to_string()),
                redo: None,
            };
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

            RestoreAction::SetRegValue { from } => {
                let Target::RegValue { hive, key, name } = &step.change.target else {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(
                            "SetRegValue requires Target::RegValue".to_string(),
                        ),
                        redo: None,
                    };
                };

                let data: RegData = match self.store.get(from).and_then(|bytes| {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("decode reg value blob {from} failed: {e}"))
                }) {
                    Ok(d) => d,
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };

                if reg_data_byte_len(&data) > self.max_pre_image_bytes {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(format!(
                            "pre-image over {} limit",
                            format_limit(self.max_pre_image_bytes)
                        )),
                        redo: None,
                    };
                }

                // Capture current value as a content-addressed redo blob before overwriting.
                let redo = match read_single_value(*hive, key, name) {
                    Ok(Some(existing)) => match save_reg_value_redo_blob(
                        self.store.as_ref(),
                        &existing,
                        self.max_pre_image_bytes,
                        self.no_redo,
                    ) {
                        Ok(r) => r,
                        Err(reason) => {
                            return StepReport {
                                target,
                                outcome: StepOutcome::Refused(reason),
                                redo: None,
                            };
                        }
                    },
                    Ok(None) => Some(PreImage::Absent),
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };

                match write_single_value(*hive, key, name, &data) {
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

            RestoreAction::DeleteRegValue => {
                let Target::RegValue { hive, key, name } = &step.change.target else {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(
                            "DeleteRegValue requires Target::RegValue".to_string(),
                        ),
                        redo: None,
                    };
                };

                let redo = match read_single_value(*hive, key, name) {
                    Ok(Some(existing)) => match save_reg_value_redo_blob(
                        self.store.as_ref(),
                        &existing,
                        self.max_pre_image_bytes,
                        self.no_redo,
                    ) {
                        Ok(r) => r,
                        Err(reason) => {
                            return StepReport {
                                target,
                                outcome: StepOutcome::Refused(reason),
                                redo: None,
                            };
                        }
                    },
                    Ok(None) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Done,
                            redo: None,
                        };
                    }
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };

                match delete_single_value(*hive, key, name) {
                    Ok(_) => StepReport {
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

            RestoreAction::DeleteRegKey => {
                let Target::RegKey { hive, key } = &step.change.target else {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(
                            "DeleteRegKey requires Target::RegKey".to_string(),
                        ),
                        redo: None,
                    };
                };

                if normalize_key_path(key).is_empty() {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(
                            "refusing to delete hive root".to_string(),
                        ),
                        redo: None,
                    };
                }

                // Refuse deleting an ancestor of any compiled-in denied key (e.g. ADR-006).
                if let Some(why) = denylist::reg_has_denied_descendant(*hive, key) {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(format!("denied: subtree contains {why}")),
                        redo: None,
                    };
                }

                match key_exists(*hive, key) {
                    Ok(false) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Done,
                            redo: None,
                        };
                    }
                    Ok(true) => {}
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                }

                // Export the entire created key subtree to a redo blob BEFORE deleting.
                let subtree = match export_subtree(*hive, key) {
                    Ok(Some(s)) => s,
                    Ok(None) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Done,
                            redo: None,
                        };
                    }
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };

                let redo = match save_subtree_redo_blob(
                    self.store.as_ref(),
                    &subtree,
                    self.max_pre_image_bytes,
                    self.no_redo,
                ) {
                    Ok(r) => r,
                    Err(reason) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(reason),
                            redo: None,
                        };
                    }
                };

                match delete_key_tree(*hive, key) {
                    Ok(_) => StepReport {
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

            RestoreAction::RestoreRegKey { from } => {
                let Target::RegKey { hive, key } = &step.change.target else {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Failed(
                            "RestoreRegKey requires Target::RegKey".to_string(),
                        ),
                        redo: None,
                    };
                };

                let subtree: RegSubtreeExport = match self.store.get(from).and_then(|bytes| {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("decode RegSubtreeExport blob {from} failed: {e}"))
                }) {
                    Ok(s) => s,
                    Err(e) => {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Failed(e),
                            redo: None,
                        };
                    }
                };

                // Verify subtree integrity: matching hive, every key within target key, and
                // zero denylist hits (blocks tampered-blob escape).
                if subtree.hive != *hive {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(
                            "subtree blob hive does not match target hive".to_string(),
                        ),
                        redo: None,
                    };
                }
                let target_norm = denylist::normalize_reg_key(key);
                if target_norm.is_empty() {
                    return StepReport {
                        target,
                        outcome: StepOutcome::Refused(
                            "refusing to restore hive root".to_string(),
                        ),
                        redo: None,
                    };
                }
                for subkey in subtree.keys.keys() {
                    if let Some(why) = denylist::reg_denied(*hive, subkey) {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(format!("denied: {why}")),
                            redo: None,
                        };
                    }
                    let sub_norm = denylist::normalize_reg_key(subkey);
                    let within = sub_norm == target_norm
                        || sub_norm
                            .strip_prefix(&target_norm)
                            .is_some_and(|rest| rest.starts_with('\\'));
                    if !within {
                        return StepReport {
                            target,
                            outcome: StepOutcome::Refused(format!(
                                "subtree blob key `{subkey}` escapes target `{key}`"
                            )),
                            redo: None,
                        };
                    }
                }

                let existed = key_exists(*hive, key).unwrap_or(false);
                match crate::export::restore_reg_subtree(&subtree) {
                    Ok(()) => StepReport {
                        target,
                        outcome: StepOutcome::Done,
                        redo: if existed { None } else { Some(PreImage::Absent) },
                    },
                    Err(e) => StepReport {
                        target,
                        outcome: StepOutcome::Failed(e),
                        redo: None,
                    },
                }
            }

            other => StepReport {
                target,
                outcome: StepOutcome::Failed(format!(
                    "RegRestorer cannot execute action: {other:?}"
                )),
                redo: None,
            },
        }
    }
}

/// Find the VSS snapshot covering the volume where `hive`'s backing file resides
/// (`%SystemRoot%\System32\config\SOFTWARE`, `%USERPROFILE%\NTUSER.DAT`, or
/// `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`).
pub(crate) fn find_snapshot_for_hive(
    snapshots: &[SnapshotRef],
    hive: Hive,
) -> Option<&SnapshotRef> {
    if snapshots.is_empty() {
        return None;
    }

    let anchor = hive_anchor_path(hive);

    // 1. Match exact volume GUID (`\\?\Volume{GUID}\`).
    if let Some(vol_guid) = volume_guid_for_path(&anchor) {
        let needle = vol_guid.to_lowercase();
        if let Some(found) = snapshots
            .iter()
            .find(|s| s.volume.to_lowercase() == needle)
        {
            return Some(found);
        }
    }

    // 2. Match drive letter prefix (e.g. `C:\` vs `C:\Windows`).
    if let Some(drive) = drive_prefix_lower(&anchor)
        && let Some(found) = snapshots.iter().find(|s| {
            let v = s.volume.replace('/', "\\").to_lowercase();
            let v = v.strip_prefix(r"\\?\").unwrap_or(&v);
            v.trim_end_matches('\\') == drive
        })
    {
        return Some(found);
    }

    // 3. Only fall back to `first()` if there is a single snapshot in the checkpoint.
    if snapshots.len() == 1 {
        return snapshots.first();
    }
    None
}

fn hive_anchor_path(hive: Hive) -> PathBuf {
    match hive {
        Hive::HklmSoftware => std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows")),
        Hive::Hkcu => std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("SystemRoot"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\")),
        Hive::HkcuClasses => std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .or_else(|| std::env::var_os("SystemRoot"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\")),
    }
}

fn drive_prefix_lower(path: &Path) -> Option<String> {
    let s = path.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(stripped[..2].to_ascii_lowercase())
    } else {
        None
    }
}

fn volume_guid_for_path(path: &Path) -> Option<String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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

fn format_limit(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Diff a Tier B ETW-reported key against its snapshot hive values via `read_snapshot_key`.
pub fn diff_tier_b_key_with<F>(
    read_snapshot_key: F,
    checkpoint: &Checkpoint,
    hive: Hive,
    key: &str,
    attribution: Attribution,
    now_ms: u128,
) -> Result<Vec<Change>>
where
    F: FnOnce(&str, Hive, &str) -> Result<Option<Vec<(String, RegData)>>>,
{
    if denylist::reg_denied(hive, key).is_some() {
        return Ok(Vec::new());
    }
    let Some(snap) = find_snapshot_for_hive(&checkpoint.snapshots, hive) else {
        return Err(format!("no snapshot found for registry hive {hive:?}"));
    };
    let snap_vals = read_snapshot_key(&snap.id, hive, key)?;
    let live_vals = read_key_contents(hive, key, false)?.map(|(vals, _)| vals);
    Ok(diff_snapshot_key(
        hive,
        key,
        snap_vals.as_deref(),
        live_vals.as_ref(),
        attribution,
        now_ms,
    ))
}

fn save_reg_value_redo_blob(
    store: &dyn Store,
    existing: &RegData,
    max_bytes: u64,
    no_redo: bool,
) -> Result<Option<PreImage>> {
    let bytes =
        serde_json::to_vec(existing).map_err(|e| format!("serialize RegData redo failed: {e}"))?;
    if reg_data_byte_len(existing) > max_bytes || bytes.len() as u64 > max_bytes {
        if no_redo {
            return Ok(None);
        }
        return Err(format!(
            "current registry value exceeds {} redo cap",
            format_limit(max_bytes)
        ));
    }
    let hash = store.put(&bytes)?;
    Ok(Some(PreImage::RegBlob(hash)))
}

fn save_subtree_redo_blob(
    store: &dyn Store,
    subtree: &RegSubtreeExport,
    max_bytes: u64,
    no_redo: bool,
) -> Result<Option<PreImage>> {
    let bytes =
        serde_json::to_vec(subtree).map_err(|e| format!("serialize RegSubtreeExport failed: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        if no_redo {
            return Ok(None);
        }
        return Err(format!(
            "created registry key subtree exceeds {} redo cap",
            format_limit(max_bytes)
        ));
    }
    let hash = store.put(&bytes)?;
    Ok(Some(PreImage::Blob(hash)))
}

fn reg_data_byte_len(data: &RegData) -> u64 {
    match data {
        RegData::Sz(s) | RegData::ExpandSz(s) => ((s.len() + 1) * 2) as u64,
        RegData::MultiSz(v) => v.iter().map(|s| ((s.len() + 1) * 2) as u64).sum::<u64>() + 2,
        RegData::Dword(_) => 4,
        RegData::Qword(_) => 8,
        RegData::Binary(b) | RegData::Other { bytes: b, .. } => b.len() as u64,
    }
}
