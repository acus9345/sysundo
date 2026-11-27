//! Tier A filesystem manifests, baseline capture, and diffing for protected scopes.

use crate::win::{
    WinFileMeta, absolute_no_follow, filetime_to_unix_ms, has_reparse_point_in_chain,
    normalize_path_key, now_unix_ms, query_file_meta, strip_verbatim_prefix,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use sysundo_core::denylist;
use sysundo_core::model::{Attribution, BlobHash, Change, ChangeKind, Target};
use sysundo_core::retention::MAX_PRE_IMAGE_BYTES;
use sysundo_core::traits::{Result, Store};
use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

/// Directory names always skipped during Tier A scope walks (case-insensitive).
pub const SKIP_DIR_NAMES: &[&str] = &["node_modules", "target", "dist", ".venv"];

/// Maximum directory recursion depth to guard against malformed trees.
const MAX_WALK_DEPTH: usize = 64;

/// Window around checkpoint time (ms) where same-size, same-mtime files are still hashed to defeat
/// Windows' ~15.6 ms filesystem timestamp granularity.
const SAME_TICK_GUARD_MS: u128 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Dir,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: PathBuf,
    pub kind: EntryKind,
    pub size: u64,
    /// Creation timestamp (Windows FILETIME, 100 ns ticks).
    pub created: i64,
    /// Last-write timestamp (Windows FILETIME, 100 ns ticks).
    pub mtime: i64,
    /// Win32 file attributes bitmask.
    pub attributes: u32,
    /// NTFS 128-bit (or fallback 64-bit) file ID for rename pairing.
    pub file_id: u128,
    /// SHA-256 content blob hash stored in `Store` (None for directories, > 50 MB, or read failure).
    pub blob: Option<BlobHash>,
    /// True when the file exceeded `max_pre_image_bytes` at capture time.
    pub too_large: bool,
    /// Error recorded if the file couldn't be read at capture time (never blocks checkpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub root: PathBuf,
    pub captured_ms: u128,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Look up a file/dir entry in this manifest by case-insensitive normalized path.
    pub fn find_entry(&self, path: &Path) -> Option<&ManifestEntry> {
        let needle = normalize_path_key(path);
        self.entries
            .iter()
            .find(|e| normalize_path_key(&e.path) == needle)
    }
}

/// Default Tier A protected scopes per spec: registered agents' cwds plus standard user config
/// directories (`~\.claude`, `~\.gemini`, `~\.config`, `~\Documents\PowerShell`,
/// `%APPDATA%\Code\User`). Only existing, non-denied paths are returned, deduplicated.
pub fn default_protected_scopes(agent_cwds: &[PathBuf]) -> Vec<PathBuf> {
    let mut raw = Vec::new();
    raw.extend(agent_cwds.iter().cloned());

    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        raw.push(profile.join(".claude"));
        raw.push(profile.join(".gemini"));
        raw.push(profile.join(".config"));
        raw.push(profile.join("Documents").join("PowerShell"));
    }
    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        raw.push(appdata.join("Code").join("User"));
    }

    let mut seen = HashMap::<String, ()>::new();
    let mut out = Vec::new();
    for p in raw {
        if denylist::path_denied(&p).is_some()
            || has_reparse_point_in_chain(&p).unwrap_or(Some(p.clone())).is_some()
            || query_file_meta(&p).ok().flatten().is_none()
        {
            continue;
        }
        let canonical = canonical_clean(&p);
        if denylist::path_denied(&canonical).is_some() {
            continue;
        }
        let key = normalize_path_key(&canonical);
        if seen.insert(key, ()).is_none() {
            out.push(canonical);
        }
    }
    out
}

pub fn canonical_clean(path: &Path) -> PathBuf {
    std::fs::canonicalize(path)
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(path))
}

pub fn is_skipped_dir_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    SKIP_DIR_NAMES.iter().any(|&skip| skip == lower)
}

/// Stream a file through SHA-256 and return lowercase hex digest.
/// Uses `FILE_FLAG_OPEN_REPARSE_POINT` and refuses reparse points/symlinks.
pub fn sha256_file(path: &Path) -> Result<BlobHash> {
    if let Some(meta) = query_file_meta(path)?
        && meta.is_reparse_point
    {
        return Err(format!(
            "refusing to hash reparse point / symlink {}",
            path.display()
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|e| format!("open {} for hashing failed: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {} for hashing failed: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Capture a Tier A baseline manifest for `root`, storing content blobs ≤ `max_pre_image_bytes`
/// into `store`. Denied paths, reparse points/symlinks, and excluded build directories are skipped
/// without following or reading them.
pub fn capture_scope(root: &Path, store: &dyn Store, max_pre_image_bytes: u64) -> Result<Manifest> {
    let abs_root = absolute_no_follow(root);
    let captured_ms = now_unix_ms();
    let mut entries = Vec::new();

    if denylist::path_denied(&abs_root).is_some()
        || has_reparse_point_in_chain(&abs_root)?.is_some()
    {
        return Ok(Manifest {
            root: abs_root,
            captured_ms,
            entries,
        });
    }

    let clean_root = canonical_clean(&abs_root);
    if denylist::path_denied(&clean_root).is_some() {
        return Ok(Manifest {
            root: clean_root,
            captured_ms,
            entries,
        });
    }

    if let Some(root_meta) = query_file_meta(&clean_root)? {
        if root_meta.is_reparse_point {
            return Ok(Manifest {
                root: clean_root,
                captured_ms,
                entries,
            });
        }
        if root_meta.is_dir {
            walk_capture(
                &clean_root,
                0,
                store,
                max_pre_image_bytes,
                &mut entries,
            )?;
        } else {
            entries.push(capture_file_entry(
                clean_root.clone(),
                root_meta,
                store,
                max_pre_image_bytes,
            ));
        }
    }

    entries.sort_by_key(|e| normalize_path_key(&e.path));
    Ok(Manifest {
        root: clean_root,
        captured_ms,
        entries,
    })
}

fn walk_capture(
    dir: &Path,
    depth: usize,
    store: &dyn Store,
    max_pre_image_bytes: u64,
    entries: &mut Vec<ManifestEntry>,
) -> Result<()> {
    if depth >= MAX_WALK_DEPTH {
        return Ok(());
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };

    for item in read_dir {
        let Ok(de) = item else { continue };
        let path = de.path();
        if denylist::path_denied(&path).is_some() {
            continue;
        }
        let Ok(Some(meta)) = query_file_meta(&path) else {
            continue;
        };
        if meta.is_reparse_point {
            continue;
        }
        if meta.is_dir {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && is_skipped_dir_name(name)
            {
                continue;
            }
            entries.push(ManifestEntry {
                path: path.clone(),
                kind: EntryKind::Dir,
                size: 0,
                created: meta.created,
                mtime: meta.modified,
                attributes: meta.attributes,
                file_id: meta.file_id,
                blob: None,
                too_large: false,
                capture_error: None,
            });
            walk_capture(&path, depth + 1, store, max_pre_image_bytes, entries)?;
        } else {
            entries.push(capture_file_entry(path, meta, store, max_pre_image_bytes));
        }
    }

    Ok(())
}

fn capture_file_entry(
    path: PathBuf,
    meta: WinFileMeta,
    store: &dyn Store,
    max_pre_image_bytes: u64,
) -> ManifestEntry {
    if meta.size > max_pre_image_bytes {
        return ManifestEntry {
            path,
            kind: EntryKind::File,
            size: meta.size,
            created: meta.created,
            mtime: meta.modified,
            attributes: meta.attributes,
            file_id: meta.file_id,
            blob: None,
            too_large: true,
            capture_error: None,
        };
    }

    let (blob, capture_error) = match store.put_file(&path) {
        Ok(hash) => (Some(hash), None),
        Err(err) => (None, Some(err)),
    };

    ManifestEntry {
        path,
        kind: EntryKind::File,
        size: meta.size,
        created: meta.created,
        mtime: meta.modified,
        attributes: meta.attributes,
        file_id: meta.file_id,
        blob,
        too_large: false,
        capture_error,
    }
}

/// Fast metadata-only scan of `root` for diffing against a baseline manifest.
fn scan_metadata(root: &Path) -> Result<Vec<ManifestEntry>> {
    let abs_root = absolute_no_follow(root);
    let mut entries = Vec::new();
    if denylist::path_denied(&abs_root).is_some()
        || has_reparse_point_in_chain(&abs_root)?.is_some()
    {
        return Ok(entries);
    }

    let clean_root = canonical_clean(&abs_root);
    if denylist::path_denied(&clean_root).is_some() {
        return Ok(entries);
    }

    let Some(root_meta) = query_file_meta(&clean_root)? else {
        return Ok(entries);
    };
    if root_meta.is_reparse_point {
        return Ok(entries);
    }

    if root_meta.is_dir {
        walk_scan(&clean_root, 0, &mut entries)?;
    } else {
        entries.push(ManifestEntry {
            path: clean_root,
            kind: EntryKind::File,
            size: root_meta.size,
            created: root_meta.created,
            mtime: root_meta.modified,
            attributes: root_meta.attributes,
            file_id: root_meta.file_id,
            blob: None,
            too_large: root_meta.size > MAX_PRE_IMAGE_BYTES,
            capture_error: None,
        });
    }
    Ok(entries)
}

fn walk_scan(dir: &Path, depth: usize, entries: &mut Vec<ManifestEntry>) -> Result<()> {
    if depth >= MAX_WALK_DEPTH {
        return Ok(());
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(()),
    };

    for item in read_dir {
        let Ok(de) = item else { continue };
        let path = de.path();
        if denylist::path_denied(&path).is_some() {
            continue;
        }
        let Ok(Some(meta)) = query_file_meta(&path) else {
            continue;
        };
        if meta.is_reparse_point {
            continue;
        }
        if meta.is_dir {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && is_skipped_dir_name(name)
            {
                continue;
            }
            entries.push(ManifestEntry {
                path: path.clone(),
                kind: EntryKind::Dir,
                size: 0,
                created: meta.created,
                mtime: meta.modified,
                attributes: meta.attributes,
                file_id: meta.file_id,
                blob: None,
                too_large: false,
                capture_error: None,
            });
            walk_scan(&path, depth + 1, entries)?;
        } else {
            entries.push(ManifestEntry {
                path,
                kind: EntryKind::File,
                size: meta.size,
                created: meta.created,
                mtime: meta.modified,
                attributes: meta.attributes,
                file_id: meta.file_id,
                blob: None,
                too_large: meta.size > MAX_PRE_IMAGE_BYTES,
                capture_error: None,
            });
        }
    }
    Ok(())
}

/// Diff a Tier A baseline manifest against the live filesystem under `baseline.root`.
/// Detects created, modified, deleted, and renamed (same NTFS `file_id`) files and directories.
pub fn diff_manifest(
    baseline: &Manifest,
    checkpoint_ms: u128,
    max_pre_image_bytes: u64,
) -> Result<Vec<Change>> {
    let now_ms = now_unix_ms();
    let current = scan_metadata(&baseline.root)?;

    let mut old_map: BTreeMap<String, &ManifestEntry> = BTreeMap::new();
    for e in &baseline.entries {
        old_map.insert(normalize_path_key(&e.path), e);
    }

    let mut new_map: BTreeMap<String, &ManifestEntry> = BTreeMap::new();
    for e in &current {
        new_map.insert(normalize_path_key(&e.path), e);
    }

    let mut changes = Vec::new();
    let mut deleted: Vec<&ManifestEntry> = Vec::new();
    let mut created: Vec<&ManifestEntry> = Vec::new();

    // 1. Entries present at the same path in both baseline and current.
    for (key, old_e) in &old_map {
        match new_map.get(key) {
            Some(new_e) => {
                if old_e.kind != new_e.kind {
                    // File replaced by dir or vice versa: treat as delete + create.
                    deleted.push(old_e);
                    created.push(new_e);
                } else if old_e.kind == EntryKind::File
                    && file_changed(old_e, new_e, checkpoint_ms, max_pre_image_bytes)
                {
                    let ts = filetime_to_unix_ms(new_e.mtime).max(checkpoint_ms);
                    changes.push(Change {
                        target: Target::File {
                            path: new_e.path.clone(),
                        },
                        kind: ChangeKind::Modified,
                        attribution: Attribution::Unattributed,
                        first_ms: ts,
                        last_ms: ts,
                        drift_before_checkpoint: false,
                    });
                }
            }
            None => deleted.push(old_e),
        }
    }

    // 2. Entries only in current.
    for (key, new_e) in &new_map {
        if !old_map.contains_key(key) {
            created.push(new_e);
        }
    }

    // 3. Pair renames by unique non-zero NTFS file_id + EntryKind.
    let mut del_by_id: HashMap<(EntryKind, u128), Vec<usize>> = HashMap::new();
    for (i, e) in deleted.iter().enumerate() {
        if e.file_id != 0 {
            del_by_id.entry((e.kind, e.file_id)).or_default().push(i);
        }
    }
    let mut cre_by_id: HashMap<(EntryKind, u128), Vec<usize>> = HashMap::new();
    for (i, e) in created.iter().enumerate() {
        if e.file_id != 0 {
            cre_by_id.entry((e.kind, e.file_id)).or_default().push(i);
        }
    }

    let mut matched_del = vec![false; deleted.len()];
    let mut matched_cre = vec![false; created.len()];

    for (id_key, del_indices) in &del_by_id {
        if del_indices.len() == 1
            && let Some(cre_indices) = cre_by_id.get(id_key)
            && cre_indices.len() == 1
        {
            let di = del_indices[0];
            let ci = cre_indices[0];
            matched_del[di] = true;
            matched_cre[ci] = true;
            let old_e = deleted[di];
            let new_e = created[ci];
            let ts = filetime_to_unix_ms(new_e.mtime).max(checkpoint_ms);
            let target = match new_e.kind {
                EntryKind::File => Target::File {
                    path: new_e.path.clone(),
                },
                EntryKind::Dir => Target::Dir {
                    path: new_e.path.clone(),
                },
            };
            changes.push(Change {
                target,
                kind: ChangeKind::Renamed {
                    from: old_e.path.clone(),
                },
                attribution: Attribution::Unattributed,
                first_ms: ts,
                last_ms: ts,
                drift_before_checkpoint: false,
            });
        }
    }

    // 4. Emit remaining unmatched deletes and creates.
    for (i, old_e) in deleted.iter().enumerate() {
        if matched_del[i] {
            continue;
        }
        let target = match old_e.kind {
            EntryKind::File => Target::File {
                path: old_e.path.clone(),
            },
            EntryKind::Dir => Target::Dir {
                path: old_e.path.clone(),
            },
        };
        changes.push(Change {
            target,
            kind: ChangeKind::Deleted,
            attribution: Attribution::Unattributed,
            first_ms: now_ms,
            last_ms: now_ms,
            drift_before_checkpoint: false,
        });
    }

    for (i, new_e) in created.iter().enumerate() {
        if matched_cre[i] {
            continue;
        }
        let ts = filetime_to_unix_ms(new_e.mtime).max(checkpoint_ms);
        let target = match new_e.kind {
            EntryKind::File => Target::File {
                path: new_e.path.clone(),
            },
            EntryKind::Dir => Target::Dir {
                path: new_e.path.clone(),
            },
        };
        changes.push(Change {
            target,
            kind: ChangeKind::Created,
            attribution: Attribution::Unattributed,
            first_ms: ts,
            last_ms: ts,
            drift_before_checkpoint: false,
        });
    }

    changes.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(changes)
}

fn file_changed(
    old: &ManifestEntry,
    new: &ManifestEntry,
    checkpoint_ms: u128,
    max_pre_image_bytes: u64,
) -> bool {
    if old.size != new.size {
        return true;
    }

    // Check if timestamps might share a coarse ~15.6 ms NTFS tick with the checkpoint.
    let old_mtime_ms = filetime_to_unix_ms(old.mtime);
    let near_checkpoint = old_mtime_ms.abs_diff(checkpoint_ms) <= SAME_TICK_GUARD_MS;

    let ambiguous = old.mtime != new.mtime || old.file_id != new.file_id || near_checkpoint;
    if !ambiguous {
        return false;
    }

    // Disambiguate using SHA-256 when we have a baseline blob hash and the file is within cap.
    if new.size <= max_pre_image_bytes
        && let Some(ref expected_hash) = old.blob
        && let Ok(actual_hash) = sha256_file(&new.path)
    {
        return actual_hash != *expected_hash;
    }

    // Without a baseline hash (e.g. > 50 MB file), fall back to metadata comparison.
    old.mtime != new.mtime || old.file_id != new.file_id
}
