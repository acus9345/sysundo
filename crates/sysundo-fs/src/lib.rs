//! S4a. Runs with the caller's token. Tier A protected-scope manifests and baselines; restore
//! writer for both tiers (content, attributes, timestamps), redo blobs, Recycle Bin.
//! Implements `ChangeSource` (Tier A) and `Restorer` for `Kind::Fs`. See spec §S4.

#![cfg(windows)]

pub mod manifest;
pub mod restorer;
pub mod snapshot;
pub mod win;

#[cfg(test)]
mod tests;

pub use manifest::{
    EntryKind, Manifest, ManifestEntry, SKIP_DIR_NAMES, capture_scope, default_protected_scopes,
    diff_manifest, sha256_file,
};
pub use restorer::{FsRestorer, FsSource};
pub use snapshot::{NoSnapshotReader, PipeSnapshotReader, SnapshotFileMeta, SnapshotReader};
pub use win::{
    HoldingProcess, WinFileMeta, apply_file_times_and_attrs, atomic_write_file,
    find_holding_processes, query_file_meta, recycle_path,
};
