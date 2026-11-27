//! `ChangeSource` (Tier A) and `Restorer` (Tier A + Tier B) implementations for `Kind::Reg`.

use crate::export::{
    KeySnapshot, RegRootScope, RegSubtreeExport, RegistryExport, diff_export, export_scopes,
    export_subtree, find_value_ci, sha256_hex,
};
use crate::snapshot::{NoSnapshotRegReader, SnapshotRegReader};
use crate::win::{
    delete_key_tree, delete_single_value, is_process_elevated, key_exists, normalize_key_path,
    read_single_value, write_single_value,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use sysundo_core::denylist;
use sysundo_core::model::{
    Change, ChangeKind, Checkpoint, Class, Fingerprint, Hive, Kind, PlanStep, PreImage, RegData,
    RestoreAction, StepOutcome, StepReport, Target, Tier,
};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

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

    fn is_elevated(&self) -> bool {
        self.elevated_override.unwrap_or_else(is_process_elevated)
    }

    fn lookup_tier_a_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<Option<RegData>> {
        let Some(ref export_hash) = checkpoint.registry else {
            return Ok(None);
        };
        let export_bytes = self.store.get(export_hash)?;
        let export: RegistryExport = serde_json::from_slice(&export_bytes)
            .map_err(|e| format!("decode RegistryExport {export_hash} failed: {e}"))?;
        let Some(entry) = export.find_entry(hive, key) else {
            return Ok(None);
        };
        let key_bytes = self.store.get(&entry.blob)?;
        let snap: KeySnapshot = serde_json::from_slice(&key_bytes)
            .map_err(|e| format!("decode KeySnapshot {} failed: {e}", entry.blob))?;
        Ok(find_value_ci(&snap.values, name).cloned())
    }

    fn lookup_tier_b_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<Option<RegData>> {
        let Some(snap) = checkpoint.snapshots.first() else {
            return Ok(None);
        };
        let Some(values) = self
            .snapshot_reader
            .read_snapshot_key(&snap.id, hive, key)?
        else {
            return Ok(None);
        };
        let map: BTreeMap<String, RegData> = values.into_iter().collect();
        Ok(find_value_ci(&map, name).cloned())
    }

    fn resolve_pre_image_value(
        &self,
        checkpoint: &Checkpoint,
        hive: Hive,
        key: &str,
        name: &str,
    ) -> Result<Option<RegData>> {
        if checkpoint.registry.is_some()
            && let Some(val) = self.lookup_tier_a_value(checkpoint, hive, key, name)?
        {
            return Ok(Some(val));
        }
        if checkpoint.tier == Tier::B {
            return self.lookup_tier_b_value(checkpoint, hive, key, name);
        }
        Ok(None)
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
                Some(data) => {
                    let encoded = serde_json::to_vec(&data)
                        .map_err(|e| format!("encode reg value pre-image failed: {e}"))?;
                    if reg_data_byte_len(&data) > self.max_pre_image_bytes
                        || encoded.len() as u64 > self.max_pre_image_bytes
                    {
                        let reason = format!(
                            "over {} MB",
                            self.max_pre_image_bytes / (1024 * 1024)
                        );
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
                None => {
                    let reason = "no pre-image for registry value".to_string();
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                }
            },
            (Target::RegKey { key, .. }, ChangeKind::Created) => {
                if normalize_key_path(key).is_empty() {
                    let reason = "refusing to delete hive root".to_string();
                    (
                        RestoreAction::Skip,
                        Class::None(reason.clone()),
                        Some(reason),
                    )
                } else {
                    (RestoreAction::DeleteRegKey, Class::Exact, None)
                }
            }
            (Target::RegKey { .. }, ChangeKind::Deleted) => (
                RestoreAction::Skip,
                Class::None("empty registry key deleted (values restore parent keys)".to_string()),
                Some("empty key recreation unsupported".to_string()),
            ),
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
                            "pre-image over {} MB limit",
                            self.max_pre_image_bytes / (1024 * 1024)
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
            "current registry value exceeds {} MB redo cap",
            max_bytes / (1024 * 1024)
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
            "created registry key subtree exceeds {} MB redo cap",
            max_bytes / (1024 * 1024)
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
