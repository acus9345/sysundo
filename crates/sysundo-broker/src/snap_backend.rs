//! Concrete [`SnapshotBackend`] backed by `sysundo-snap` (S2): VSS client-accessible snapshots,
//! per-volume USN marks and USN change collapse. Registered by the `sysundo` binary through
//! [`crate::set_service_backend_factory`] before the service starts.
use crate::backend::{BackendStatus, SnapshotBackend};
use std::sync::Arc;
use sysundo_core::model::{Change, Checkpoint, SnapshotRef, Tier, VolumeMark};
use sysundo_core::traits::ChangeSource;
use sysundo_snap::{
    SnapChangeSource, SnapshotManager, VolumeUsnProvider, VssBackend, WinVolumeUsnProvider,
    WinVssBackend, now_unix_ms,
};

/// `sysundo-snap` behind the broker's [`SnapshotBackend`] seam. Generic so tests can use fakes.
pub struct SnapBackend<B: VssBackend = WinVssBackend, P: VolumeUsnProvider + Clone = WinVolumeUsnProvider> {
    source: SnapChangeSource<B, P>,
    provider: P,
}

impl SnapBackend<WinVssBackend, WinVolumeUsnProvider> {
    /// Production backend: Windows VSS + USN, default registry `C:\ProgramData\sysundo\snapshots.json`.
    pub fn open_default() -> Result<Self, String> {
        Ok(Self { source: SnapChangeSource::open_default()?, provider: WinVolumeUsnProvider })
    }
}

impl<B: VssBackend, P: VolumeUsnProvider + Clone> SnapBackend<B, P> {
    pub fn new(manager: SnapshotManager<B>, provider: P) -> Self {
        Self { source: SnapChangeSource::new(manager, provider.clone()), provider }
    }

    fn volume_guids(&self) -> Result<Vec<String>, String> {
        Ok(self.provider.fixed_ntfs_volumes()?.into_iter().map(|v| v.volume_guid).collect())
    }
}

impl<B, P> SnapshotBackend for SnapBackend<B, P>
where
    B: VssBackend + Send,
    P: VolumeUsnProvider + Clone + Send + Sync,
{
    fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String> {
        self.volume_guids()?
            .iter()
            .map(|guid| self.provider.mark_volume(guid).map_err(String::from))
            .collect()
    }

    fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String> {
        // The broker handler already applied the 10-minute reuse rule; create unconditionally.
        let guids = self.volume_guids()?;
        let marks = self.query_volume_marks()?;
        Ok(self.source.with_manager(|m| m.ensure_snapshots(&guids, &marks, true, now_unix_ms()))?)
    }

    fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String> {
        Ok(self.source.with_manager(|m| m.list_own_snapshots())?)
    }

    fn delete_own_snapshot(&self, id: &str) -> Result<(), String> {
        Ok(self.source.with_manager(|m| m.delete_own_snapshot(id))?)
    }

    fn read_usn_changes(&self, marks: &[VolumeMark], snapshots: &[SnapshotRef]) -> Result<Vec<Change>, String> {
        let checkpoint = Checkpoint {
            id: String::new(),
            name: None,
            at_ms: 0,
            tier: Tier::B,
            actors: Vec::new(),
            marks: marks.to_vec(),
            snapshots: snapshots.to_vec(),
            manifests: Vec::new(),
            registry: None,
            app_state: None,
        };
        self.source.changes(&checkpoint)
    }

    fn status(&self) -> Result<BackendStatus, String> {
        let volumes = self.volume_guids()?;
        let diff_area = self.source.with_manager(|m| m.diff_area(&volumes))?;
        Ok(BackendStatus { volumes, diff_area })
    }
}

/// Backend used when `sysundo-snap` could not start (e.g. registry file unreadable); every
/// snapshot operation reports why instead of silently doing nothing.
pub struct UnavailableBackend(pub String);

impl SnapshotBackend for UnavailableBackend {
    fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String> {
        Err(self.0.clone())
    }
    fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String> {
        Err(self.0.clone())
    }
    fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String> {
        Err(self.0.clone())
    }
    fn delete_own_snapshot(&self, _id: &str) -> Result<(), String> {
        Err(self.0.clone())
    }
    fn read_usn_changes(&self, _marks: &[VolumeMark], _snapshots: &[SnapshotRef]) -> Result<Vec<Change>, String> {
        Err(self.0.clone())
    }
    fn status(&self) -> Result<BackendStatus, String> {
        Err(self.0.clone())
    }
}

/// Factory for [`crate::set_service_backend_factory`]: the real backend, or a backend that
/// explains why it is unavailable.
pub fn default_backend() -> Arc<dyn SnapshotBackend> {
    match SnapBackend::open_default() {
        Ok(backend) => Arc::new(backend),
        Err(err) => Arc::new(UnavailableBackend(format!("snapshot backend unavailable: {err}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_backend_reports_reason_on_every_call() {
        let b = UnavailableBackend("no registry".into());
        assert_eq!(b.query_volume_marks().unwrap_err(), "no registry");
        assert_eq!(b.create_snapshot_set().unwrap_err(), "no registry");
        assert_eq!(b.list_own_snapshots().unwrap_err(), "no registry");
        assert_eq!(b.delete_own_snapshot("x").unwrap_err(), "no registry");
        assert_eq!(b.read_usn_changes(&[], &[]).unwrap_err(), "no registry");
        assert_eq!(b.status().unwrap_err(), "no registry");
    }
}
