//! Retention defaults (confirmed by the user on GITH-2). Config may lower them, never raise the
//! per-pre-image cap above `MAX_PRE_IMAGE_BYTES` without an explicit flag.

/// Journal entries, checkpoints and own VSS snapshots older than this are removed by `gc`.
pub const MAX_AGE_DAYS: u64 = 7;
/// Total size of the sysundo store (journal, redo blobs, Tier A baselines, HKCU exports, clipboard).
/// VSS diff-area space is managed by Windows and reported separately by `status`.
pub const MAX_STORE_BYTES: u64 = 1024 * 1024 * 1024;
/// A single pre-image or redo blob larger than this is not kept; the step is classed `None`.
pub const MAX_PRE_IMAGE_BYTES: u64 = 50 * 1024 * 1024;
/// Own client-accessible VSS snapshots kept at once (oldest deleted first).
pub const MAX_OWN_SNAPSHOTS: usize = 8;
/// A new VSS snapshot is taken at most this often; checkpoints in between reuse the latest one.
pub const MIN_SNAPSHOT_INTERVAL_SECS: u64 = 10 * 60;
