//! S4b. HKCU export/diff (Tier A), snapshot-hive diff via broker values (Tier B), restore with the
//! caller's token. Implements `ChangeSource` + `Restorer` for `Kind::Reg`. See spec §S4.

#![cfg(windows)]

pub mod export;
pub mod restorer;
pub mod snapshot;
pub mod win;

#[cfg(test)]
mod tests;

pub use export::{
    ExportKeyEntry, KeySnapshot, RegRootScope, RegSubtreeExport, RegistryExport, diff_export,
    diff_snapshot_key, export_scopes, export_subtree, restore_reg_subtree,
};
pub use restorer::{RegRestorer, RegSource, diff_tier_b_key_with};
pub use snapshot::{
    CLIENT_PIPE_ACCESS, NoSnapshotRegReader, PipeSnapshotRegReader, SnapshotRegReader,
    is_missing_key_error,
};
pub use win::{
    create_key, decode_reg_data, delete_key_tree, delete_single_value, encode_reg_data,
    is_process_elevated, key_exists, read_key_contents, read_single_value,
    reject_reg_link_in_chain, write_single_value,
};
