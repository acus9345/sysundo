//! Registry export with per-key SHA-256 deduplication, Tier A & Tier B diffing, and subtree
//! export/restore for redo of `DeleteRegKey`.

use crate::win::{
    create_key, key_lookup_id, normalize_key_path, read_key_contents, write_single_value,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use sysundo_core::denylist;
use sysundo_core::model::{Attribution, BlobHash, Change, ChangeKind, Hive, RegData, Target};
use sysundo_core::traits::{Result, Store};

/// Maximum recursion depth when walking registry trees.
const MAX_REG_DEPTH: usize = 64;

/// A registry subtree scope to export at Tier A checkpoint time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegRootScope {
    pub hive: Hive,
    /// Relative subkey path under `hive` (`""` means the whole hive root, e.g. all of HKCU).
    pub key: String,
}

impl RegRootScope {
    pub fn hkcu_full() -> Self {
        Self {
            hive: Hive::Hkcu,
            key: String::new(),
        }
    }

    pub fn new(hive: Hive, key: impl Into<String>) -> Self {
        Self {
            hive,
            key: normalize_key_path(&key.into()),
        }
    }
}

/// Snapshot of a single registry key's values, stored as a content-addressed JSON blob so
/// unchanged keys deduplicate across checkpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySnapshot {
    pub key: String,
    pub values: BTreeMap<String, RegData>,
}

impl KeySnapshot {
    pub fn to_bytes_and_hash(&self) -> Result<(Vec<u8>, BlobHash)> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| format!("serialize KeySnapshot failed: {e}"))?;
        let hash = sha256_hex(&bytes);
        Ok((bytes, hash))
    }
}

/// Index entry inside `RegistryExport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportKeyEntry {
    pub hive: Hive,
    pub key: String,
    /// SHA-256 blob hash in `Store`, or `None` when `too_large` is true.
    pub blob: Option<BlobHash>,
    /// True when the serialized key exceeded `max_pre_image_bytes` at capture time so it is never
    /// misclassified as newly `Created` -> `DeleteRegKey`.
    #[serde(default)]
    pub too_large: bool,
    /// Unstored SHA-256 digest of the serialized `KeySnapshot` when `too_large` is true, used to
    /// detect whether an oversized key changed without writing a > 50 MB blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Tier A registry export stored as a single index blob referenced by `Checkpoint.registry`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryExport {
    pub roots: Vec<RegRootScope>,
    /// Keyed by `export_map_key(hive, key)` (string map key for JSON compatibility).
    pub keys: BTreeMap<String, ExportKeyEntry>,
}

impl RegistryExport {
    pub fn find_entry(&self, hive: Hive, key: &str) -> Option<&ExportKeyEntry> {
        self.keys.get(&export_map_key(hive, key))
    }
}

/// Full subtree export saved as a redo blob before `DeleteRegKey` deletes a newly created key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegSubtreeExport {
    pub hive: Hive,
    pub root_key: String,
    /// Relative key paths (full path under `hive`) -> values.
    pub keys: BTreeMap<String, BTreeMap<String, RegData>>,
}

pub fn sha256_hex(bytes: &[u8]) -> BlobHash {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn now_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn hive_tag(hive: Hive) -> &'static str {
    match hive {
        Hive::Hkcu => "hkcu",
        Hive::HkcuClasses => "hkcu_classes",
        Hive::HklmSoftware => "hklm_software",
    }
}

pub fn export_map_key(hive: Hive, key: &str) -> String {
    format!("{}:{}", hive_tag(hive), key_lookup_id(key))
}

fn join_subkey(parent: &str, child: &str) -> String {
    let p = normalize_key_path(parent);
    if p.is_empty() {
        child.to_string()
    } else {
        format!("{p}\\{child}")
    }
}

/// Export all configured scopes into `store` with per-key SHA-256 deduplication.
/// Denied keys (`denylist::reg_denied`) and `REG_LINK` symlinks are never opened or exported.
/// Oversized keys (> `max_pre_image_bytes`) are recorded with `blob: None, too_large: true` so
/// they are never misclassified as newly created during diffing.
pub fn export_scopes(
    roots: &[RegRootScope],
    store: &dyn Store,
    max_pre_image_bytes: u64,
) -> Result<RegistryExport> {
    let mut keys = BTreeMap::new();
    for root in roots {
        let clean_root = normalize_key_path(&root.key);
        if !clean_root.is_empty() && denylist::reg_denied(root.hive, &clean_root).is_some() {
            continue;
        }
        walk_export(
            root.hive,
            &clean_root,
            0,
            store,
            max_pre_image_bytes,
            &mut keys,
        )?;
    }
    Ok(RegistryExport {
        roots: roots.to_vec(),
        keys,
    })
}

fn walk_export(
    hive: Hive,
    key: &str,
    depth: usize,
    store: &dyn Store,
    max_pre_image_bytes: u64,
    out: &mut BTreeMap<String, ExportKeyEntry>,
) -> Result<()> {
    if depth >= MAX_REG_DEPTH {
        return Ok(());
    }
    if !key.is_empty() && denylist::reg_denied(hive, key).is_some() {
        return Ok(());
    }

    let Some((values, subkeys)) = read_key_contents(hive, key, true)? else {
        return Ok(());
    };

    let snap = KeySnapshot {
        key: key.to_string(),
        values,
    };
    let (bytes, content_hash) = snap.to_bytes_and_hash()?;
    let (blob, too_large, digest) = if bytes.len() as u64 <= max_pre_image_bytes {
        (Some(store.put(&bytes)?), false, None)
    } else {
        (None, true, Some(content_hash))
    };

    out.insert(
        export_map_key(hive, key),
        ExportKeyEntry {
            hive,
            key: key.to_string(),
            blob,
            too_large,
            digest,
        },
    );

    for sub in subkeys {
        let child = join_subkey(key, &sub);
        walk_export(hive, &child, depth + 1, store, max_pre_image_bytes, out)?;
    }

    Ok(())
}

/// Snapshot a live registry subtree in memory (used both for `RegKey` fingerprinting and for
/// saving redo blobs before `DeleteRegKey`).
pub fn export_subtree(hive: Hive, root_key: &str) -> Result<Option<RegSubtreeExport>> {
    let clean = normalize_key_path(root_key);
    if !clean.is_empty() && denylist::reg_denied(hive, &clean).is_some() {
        return Ok(None);
    }

    let mut keys = BTreeMap::new();
    if !walk_subtree(hive, &clean, 0, &mut keys)? {
        return Ok(None);
    }

    Ok(Some(RegSubtreeExport {
        hive,
        root_key: clean,
        keys,
    }))
}

fn walk_subtree(
    hive: Hive,
    key: &str,
    depth: usize,
    out: &mut BTreeMap<String, BTreeMap<String, RegData>>,
) -> Result<bool> {
    if depth >= MAX_REG_DEPTH {
        return Ok(false);
    }
    if !key.is_empty() && denylist::reg_denied(hive, key).is_some() {
        return Ok(false);
    }

    let Some((values, subkeys)) = read_key_contents(hive, key, true)? else {
        return Ok(false);
    };

    out.insert(key.to_string(), values);
    for sub in subkeys {
        let child = join_subkey(key, &sub);
        let _ = walk_subtree(hive, &child, depth + 1, out)?;
    }
    Ok(true)
}

/// Restore a previously exported registry subtree (used for redo of `DeleteRegKey`).
pub fn restore_reg_subtree(subtree: &RegSubtreeExport) -> Result<()> {
    if let Some(why) = denylist::reg_denied(subtree.hive, &subtree.root_key) {
        return Err(format!("denied: {why}"));
    }
    for (key, values) in &subtree.keys {
        if let Some(why) = denylist::reg_denied(subtree.hive, key) {
            return Err(format!("denied: {why}"));
        }
        create_key(subtree.hive, key)?;
        for (name, data) in values {
            write_single_value(subtree.hive, key, name, data)?;
        }
    }
    Ok(())
}

struct LiveKeyEntry {
    hive: Hive,
    key: String,
    hash: BlobHash,
    values: BTreeMap<String, RegData>,
}

/// Diff a Tier A `RegistryExport` against the live registry. Uses per-key SHA-256 fast-path so
/// unchanged keys never load their baseline blobs from `store`.
pub fn diff_export(export: &RegistryExport, store: &dyn Store) -> Result<Vec<Change>> {
    let now_ms = now_unix_ms();
    let mut live_map: BTreeMap<String, LiveKeyEntry> = BTreeMap::new();

    for root in &export.roots {
        let clean = normalize_key_path(&root.key);
        if !clean.is_empty() && denylist::reg_denied(root.hive, &clean).is_some() {
            continue;
        }
        walk_live(root.hive, &clean, 0, &mut live_map)?;
    }

    let mut changes = Vec::new();
    let mut created_keys: Vec<(String, Hive, String)> = Vec::new();

    // 1. Compare keys in live registry against baseline export.
    for (map_id, live) in &live_map {
        match export.keys.get(map_id) {
            Some(old_entry) => {
                if old_entry.too_large || old_entry.blob.is_none() {
                    // Existing key exceeded cap at capture time: NEVER treat as newly Created.
                    // Only report Modified if its digest actually changed.
                    if old_entry
                        .digest
                        .as_deref()
                        .is_some_and(|d| d != live.hash)
                    {
                        changes.push(Change {
                            target: Target::RegKey {
                                hive: live.hive,
                                key: live.key.clone(),
                            },
                            kind: ChangeKind::Modified,
                            attribution: Attribution::Unattributed,
                            first_ms: now_ms,
                            last_ms: now_ms,
                            drift_before_checkpoint: false,
                        });
                    }
                    continue;
                }
                let Some(ref old_blob) = old_entry.blob else {
                    continue;
                };
                // Per-key SHA-256 fast path: skip unchanged keys without reading store blob.
                if *old_blob == live.hash {
                    continue;
                }
                let blob_bytes = store.get(old_blob)?;
                let old_snap: KeySnapshot = serde_json::from_slice(&blob_bytes)
                    .map_err(|e| format!("decode KeySnapshot {old_blob} failed: {e}"))?;
                diff_values_in_key(
                    live.hive,
                    &live.key,
                    &old_snap.values,
                    &live.values,
                    Attribution::Unattributed,
                    now_ms,
                    &mut changes,
                );
            }
            None => {
                created_keys.push((map_id.clone(), live.hive, live.key.clone()));
            }
        }
    }

    // 2. Collapse newly created subtrees to their top-most created key so `DeleteRegKey`
    // exports and removes the entire subtree cleanly.
    let created_set: HashSet<&str> = created_keys.iter().map(|(id, _, _)| id.as_str()).collect();
    for (_map_id, hive, key) in &created_keys {
        if has_created_ancestor(*hive, key, &created_set) {
            continue;
        }
        changes.push(Change {
            target: Target::RegKey {
                hive: *hive,
                key: key.clone(),
            },
            kind: ChangeKind::Created,
            attribution: Attribution::Unattributed,
            first_ms: now_ms,
            last_ms: now_ms,
            drift_before_checkpoint: false,
        });
    }

    // 3. Keys present in baseline export but absent in live registry (deleted keys).
    for (map_id, old_entry) in &export.keys {
        if live_map.contains_key(map_id) {
            continue;
        }
        if old_entry.too_large || old_entry.blob.is_none() {
            changes.push(Change {
                target: Target::RegKey {
                    hive: old_entry.hive,
                    key: old_entry.key.clone(),
                },
                kind: ChangeKind::Deleted,
                attribution: Attribution::Unattributed,
                first_ms: now_ms,
                last_ms: now_ms,
                drift_before_checkpoint: false,
            });
            continue;
        }
        let Some(ref old_blob) = old_entry.blob else {
            continue;
        };
        let blob_bytes = store.get(old_blob)?;
        let old_snap: KeySnapshot = serde_json::from_slice(&blob_bytes)
            .map_err(|e| format!("decode KeySnapshot {old_blob} failed: {e}"))?;

        if old_snap.values.is_empty() {
            changes.push(Change {
                target: Target::RegKey {
                    hive: old_entry.hive,
                    key: old_entry.key.clone(),
                },
                kind: ChangeKind::Deleted,
                attribution: Attribution::Unattributed,
                first_ms: now_ms,
                last_ms: now_ms,
                drift_before_checkpoint: false,
            });
        } else {
            for name in old_snap.values.keys() {
                changes.push(Change {
                    target: Target::RegValue {
                        hive: old_entry.hive,
                        key: old_entry.key.clone(),
                        name: name.clone(),
                    },
                    kind: ChangeKind::Deleted,
                    attribution: Attribution::Unattributed,
                    first_ms: now_ms,
                    last_ms: now_ms,
                    drift_before_checkpoint: false,
                });
            }
        }
    }

    changes.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(changes)
}

fn walk_live(
    hive: Hive,
    key: &str,
    depth: usize,
    out: &mut BTreeMap<String, LiveKeyEntry>,
) -> Result<()> {
    if depth >= MAX_REG_DEPTH {
        return Ok(());
    }
    if !key.is_empty() && denylist::reg_denied(hive, key).is_some() {
        return Ok(());
    }
    let Some((values, subkeys)) = read_key_contents(hive, key, true)? else {
        return Ok(());
    };
    let snap = KeySnapshot {
        key: key.to_string(),
        values,
    };
    let (_bytes, hash) = snap.to_bytes_and_hash()?;
    out.insert(
        export_map_key(hive, key),
        LiveKeyEntry {
            hive,
            key: key.to_string(),
            hash,
            values: snap.values,
        },
    );
    for sub in subkeys {
        let child = join_subkey(key, &sub);
        walk_live(hive, &child, depth + 1, out)?;
    }
    Ok(())
}

fn has_created_ancestor(hive: Hive, key: &str, created_set: &HashSet<&str>) -> bool {
    let mut cur = normalize_key_path(key);
    while let Some(pos) = cur.rfind('\\') {
        cur.truncate(pos);
        let parent_id = export_map_key(hive, &cur);
        if created_set.contains(parent_id.as_str()) {
            return true;
        }
    }
    false
}

/// Diff values inside a single key (case-insensitive value names on Windows).
pub fn diff_values_in_key(
    hive: Hive,
    key: &str,
    old_values: &BTreeMap<String, RegData>,
    new_values: &BTreeMap<String, RegData>,
    attribution: Attribution,
    now_ms: u128,
    out: &mut Vec<Change>,
) {
    let old_ci: BTreeMap<String, (&str, &RegData)> = old_values
        .iter()
        .map(|(k, v)| (k.to_lowercase(), (k.as_str(), v)))
        .collect();
    let new_ci: BTreeMap<String, (&str, &RegData)> = new_values
        .iter()
        .map(|(k, v)| (k.to_lowercase(), (k.as_str(), v)))
        .collect();

    for (low, (old_name, old_data)) in &old_ci {
        match new_ci.get(low) {
            Some((new_name, new_data)) => {
                if old_data != new_data {
                    out.push(Change {
                        target: Target::RegValue {
                            hive,
                            key: key.to_string(),
                            name: (*new_name).to_string(),
                        },
                        kind: ChangeKind::Modified,
                        attribution: attribution.clone(),
                        first_ms: now_ms,
                        last_ms: now_ms,
                        drift_before_checkpoint: false,
                    });
                }
            }
            None => {
                out.push(Change {
                    target: Target::RegValue {
                        hive,
                        key: key.to_string(),
                        name: (*old_name).to_string(),
                    },
                    kind: ChangeKind::Deleted,
                    attribution: attribution.clone(),
                    first_ms: now_ms,
                    last_ms: now_ms,
                    drift_before_checkpoint: false,
                });
            }
        }
    }

    for (low, (new_name, _)) in &new_ci {
        if !old_ci.contains_key(low) {
            out.push(Change {
                target: Target::RegValue {
                    hive,
                    key: key.to_string(),
                    name: (*new_name).to_string(),
                },
                kind: ChangeKind::Created,
                attribution: attribution.clone(),
                first_ms: now_ms,
                last_ms: now_ms,
                drift_before_checkpoint: false,
            });
        }
    }
}

/// Diff a single key's snapshot hive values (from broker `ReadSnapshotKey`) against the live
/// registry values for Tier B.
pub fn diff_snapshot_key(
    hive: Hive,
    key: &str,
    snapshot_values: Option<&[(String, RegData)]>,
    live_values: Option<&BTreeMap<String, RegData>>,
    attribution: Attribution,
    now_ms: u128,
) -> Vec<Change> {
    if denylist::reg_denied(hive, key).is_some() {
        return Vec::new();
    }
    let clean_key = normalize_key_path(key);
    let mut changes = Vec::new();

    match (snapshot_values, live_values) {
        (None, Some(_)) => {
            changes.push(Change {
                target: Target::RegKey {
                    hive,
                    key: clean_key,
                },
                kind: ChangeKind::Created,
                attribution,
                first_ms: now_ms,
                last_ms: now_ms,
                drift_before_checkpoint: false,
            });
        }
        (Some(snap), None) => {
            if snap.is_empty() {
                changes.push(Change {
                    target: Target::RegKey {
                        hive,
                        key: clean_key,
                    },
                    kind: ChangeKind::Deleted,
                    attribution,
                    first_ms: now_ms,
                    last_ms: now_ms,
                    drift_before_checkpoint: false,
                });
            } else {
                for (name, _) in snap {
                    changes.push(Change {
                        target: Target::RegValue {
                            hive,
                            key: clean_key.clone(),
                            name: name.clone(),
                        },
                        kind: ChangeKind::Deleted,
                        attribution: attribution.clone(),
                        first_ms: now_ms,
                        last_ms: now_ms,
                        drift_before_checkpoint: false,
                    });
                }
            }
        }
        (Some(snap), Some(live)) => {
            let old_map: BTreeMap<String, RegData> = snap.iter().cloned().collect();
            diff_values_in_key(
                hive,
                &clean_key,
                &old_map,
                live,
                attribution,
                now_ms,
                &mut changes,
            );
        }
        (None, None) => {}
    }

    changes
}

/// Case-insensitive value lookup in a `BTreeMap<String, RegData>`.
pub fn find_value_ci<'a>(values: &'a BTreeMap<String, RegData>, name: &str) -> Option<&'a RegData> {
    if let Some(v) = values.get(name) {
        return Some(v);
    }
    let lower = name.to_lowercase();
    values
        .iter()
        .find(|(k, _)| k.to_lowercase() == lower)
        .map(|(_, v)| v)
}
