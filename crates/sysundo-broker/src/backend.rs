//! Dependency-injection seam between `sysundo-broker` (S3) and `sysundo-snap` (S2).
//!
//! At slice merge, `sysundo-snap`'s concrete VSS/USN implementation plugs into [`SnapshotBackend`]
//! without requiring changes to broker pipe handling, security checks, or service lifecycle.
use sysundo_core::model::{Change, SnapshotRef, VolumeMark};

/// Used / allocated / max shadow storage for one volume, as reported by VSS.
pub type DiffArea = (String, u64, u64, u64);

/// Volume and VSS diff-area status returned by [`SnapshotBackend::status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendStatus {
    pub volumes: Vec<String>,
    pub diff_area: Vec<DiffArea>,
}

/// Elevated snapshot and USN operations performed on behalf of the broker.
pub trait SnapshotBackend: Send + Sync {
    /// Query current USN journal marks (`FSCTL_QUERY_USN_JOURNAL`) for all fixed NTFS volumes.
    fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String>;

    /// Create a new client-accessible VSS snapshot set across all fixed NTFS volumes and tag it
    /// as owned by sysundo.
    fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String>;

    /// List all sysundo-owned snapshots (never System Restore points or third-party shadows).
    fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String>;

    /// Delete one sysundo-owned snapshot by ID. Must refuse IDs not owned by sysundo.
    fn delete_own_snapshot(&self, id: &str) -> Result<(), String>;

    /// Read USN journal changes since `marks`, resolving FRNs against live NTFS / `snapshots`.
    fn read_usn_changes(
        &self,
        marks: &[VolumeMark],
        snapshots: &[SnapshotRef],
    ) -> Result<Vec<Change>, String>;

    /// Report watched fixed NTFS volumes and VSS diff-area usage.
    fn status(&self) -> Result<BackendStatus, String>;
}

/// Placeholder backend used before `sysundo-snap` (S2) is wired in at merge.
#[derive(Default)]
pub struct StubSnapshotBackend;

impl SnapshotBackend for StubSnapshotBackend {
    fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String> {
        Err("snapshot backend not wired (awaiting sysundo-snap S2 integration)".to_string())
    }

    fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String> {
        Err("snapshot backend not wired (awaiting sysundo-snap S2 integration)".to_string())
    }

    fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String> {
        Ok(Vec::new())
    }

    fn delete_own_snapshot(&self, id: &str) -> Result<(), String> {
        Err(format!("snapshot {id} not found (snapshot backend not wired)"))
    }

    fn read_usn_changes(
        &self,
        _marks: &[VolumeMark],
        _snapshots: &[SnapshotRef],
    ) -> Result<Vec<Change>, String> {
        Err("snapshot backend not wired (awaiting sysundo-snap S2 integration)".to_string())
    }

    fn status(&self) -> Result<BackendStatus, String> {
        Ok(BackendStatus::default())
    }
}
