//! Tier B filesystem `ChangeSource` implementation combining fixed NTFS volume marks, VSS
//! snapshots, and USN journal change collapse (with pre-checkpoint drift detection).
use crate::usn::{
    CollapseOptions, WinPathResolver, collapse_usn_records, mark_volume, read_usn_journal_raw,
};
use crate::volumes::{VolumeInfo, canonical_volume_key, enumerate_fixed_ntfs_volumes};
use crate::vss::{SnapshotManager, SnapshotRegistry, VssBackend, WinVssBackend};
use crate::{SnapError, now_unix_ms};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use sysundo_core::traits::{ChangeSource, Result as CoreResult};
use sysundo_core::{Change, Checkpoint, Kind, Tier, VolumeMark};

/// Abstraction over volume discovery and USN reads so `SnapChangeSource` can be unit-tested
/// cleanly without elevated volume handles.
pub trait VolumeUsnProvider {
    fn fixed_ntfs_volumes(&self) -> Result<Vec<VolumeInfo>, SnapError>;
    fn mark_volume(&self, volume_guid: &str) -> Result<VolumeMark, SnapError>;
    fn read_changes(
        &self,
        volume: &VolumeInfo,
        read_from: &VolumeMark,
        checkpoint_usn: i64,
        snapshot_device: Option<&str>,
    ) -> Result<Vec<Change>, SnapError>;
}

/// Live Windows volume/USN provider backed by Win32 volume enumeration, `FSCTL_QUERY_USN_JOURNAL`,
/// `FSCTL_READ_USN_JOURNAL`, and `OpenFileById`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WinVolumeUsnProvider;

impl VolumeUsnProvider for WinVolumeUsnProvider {
    fn fixed_ntfs_volumes(&self) -> Result<Vec<VolumeInfo>, SnapError> {
        enumerate_fixed_ntfs_volumes()
    }

    fn mark_volume(&self, volume_guid: &str) -> Result<VolumeMark, SnapError> {
        mark_volume(volume_guid)
    }

    fn read_changes(
        &self,
        volume: &VolumeInfo,
        read_from: &VolumeMark,
        checkpoint_usn: i64,
        snapshot_device: Option<&str>,
    ) -> Result<Vec<Change>, SnapError> {
        let records = read_usn_journal_raw(&volume.volume_guid, read_from, None)?;
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut resolver = WinPathResolver::open(
            &volume.volume_guid,
            volume.preferred_root(),
            snapshot_device,
        )?;
        let opts = CollapseOptions {
            checkpoint_usn,
            filter_denied: true,
        };
        Ok(collapse_usn_records(&records, &mut resolver, &opts))
    }
}

/// Tier B `ChangeSource` for `Kind::Fs`, managing VSS snapshots and per-volume USN marks.
pub struct SnapChangeSource<B: VssBackend = WinVssBackend, P: VolumeUsnProvider = WinVolumeUsnProvider> {
    manager: Mutex<SnapshotManager<B>>,
    provider: P,
    force_snapshot: bool,
    clock: Arc<dyn Fn() -> u128 + Send + Sync>,
}

impl SnapChangeSource<WinVssBackend, WinVolumeUsnProvider> {
    /// Construct the production Tier B filesystem source backed by Windows VSS and USN journals
    /// using the default snapshot registry (`C:\ProgramData\sysundo\snapshots.json`).
    pub fn open_default() -> Result<Self, SnapError> {
        let registry = SnapshotRegistry::load_default()?;
        Ok(Self::new(
            SnapshotManager::new(WinVssBackend, registry),
            WinVolumeUsnProvider,
        ))
    }
}

impl<B: VssBackend, P: VolumeUsnProvider> SnapChangeSource<B, P> {
    pub fn new(manager: SnapshotManager<B>, provider: P) -> Self {
        Self {
            manager: Mutex::new(manager),
            provider,
            force_snapshot: false,
            clock: Arc::new(now_unix_ms),
        }
    }

    /// Always create a fresh VSS snapshot on `capture()` instead of reusing one younger than
    /// `MIN_SNAPSHOT_INTERVAL_SECS`.
    pub fn with_force_snapshot(mut self, force: bool) -> Self {
        self.force_snapshot = force;
        self
    }

    /// Inject a deterministic clock (primarily for unit tests).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u128 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Access the underlying `SnapshotManager` (e.g. for broker `ListSnapshots` / `DeleteSnapshot`
    /// / `Status` diff-area queries).
    pub fn with_manager<F, R>(&self, f: F) -> Result<R, SnapError>
    where
        F: FnOnce(&mut SnapshotManager<B>) -> Result<R, SnapError>,
    {
        let mut guard = self
            .manager
            .lock()
            .map_err(|_| SnapError::Other("snapshot manager mutex poisoned".into()))?;
        f(&mut guard)
    }
}

impl<B: VssBackend, P: VolumeUsnProvider> ChangeSource for SnapChangeSource<B, P> {
    fn kind(&self) -> Kind {
        Kind::Fs
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> CoreResult<()> {
        let volumes = self.provider.fixed_ntfs_volumes()?;
        let mut marks = Vec::with_capacity(volumes.len());
        let mut vol_guids = Vec::with_capacity(volumes.len());
        for vol in &volumes {
            let mark = self.provider.mark_volume(&vol.volume_guid)?;
            marks.push(mark);
            vol_guids.push(vol.volume_guid.clone());
        }

        let now = (self.clock)();
        let snapshots = self.with_manager(|mgr| {
            mgr.ensure_snapshots(&vol_guids, &marks, self.force_snapshot, now)
        })?;

        checkpoint.tier = Tier::B;
        checkpoint.marks = marks;
        checkpoint.snapshots = snapshots;
        Ok(())
    }

    fn changes(&self, checkpoint: &Checkpoint) -> CoreResult<Vec<Change>> {
        let volumes = self.provider.fixed_ntfs_volumes()?;
        let vols_by_key: HashMap<String, VolumeInfo> = volumes
            .into_iter()
            .map(|v| (canonical_volume_key(&v.volume_guid), v))
            .collect();

        let mut all_changes = Vec::new();
        for mark in &checkpoint.marks {
            let key = canonical_volume_key(&mark.volume);
            let Some(vol) = vols_by_key.get(&key) else {
                continue;
            };

            let matching_snap = checkpoint
                .snapshots
                .iter()
                .find(|s| canonical_volume_key(&s.volume) == key);

            // If this checkpoint reused an older snapshot whose recorded USN mark precedes
            // `mark.next_usn` on the same journal, start reading from the snapshot USN so
            // `collapse_usn_records` can flag `drift_before_checkpoint` accurately.
            let read_from = match matching_snap {
                Some(snap) => {
                    let snap_mark = self
                        .with_manager(|mgr| Ok(mgr.snapshot_usn_mark(&snap.id).cloned()))?;
                    match snap_mark {
                        Some(sm)
                            if sm.journal_id == mark.journal_id && sm.next_usn < mark.next_usn =>
                        {
                            sm
                        }
                        _ => mark.clone(),
                    }
                }
                None => mark.clone(),
            };

            let snap_device = matching_snap.map(|s| s.device.as_str());
            let vol_changes =
                self.provider
                    .read_changes(vol, &read_from, mark.next_usn, snap_device)?;
            all_changes.extend(vol_changes);
        }

        all_changes.sort_by(|a, b| a.target.cmp(&b.target));
        Ok(all_changes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usn::{FileId, PathResolver, UsnRecord};
    use crate::vss::{CreatedSnapshot, VssSnapshotInfo};
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use sysundo_core::{ChangeKind, Target};
    use windows::Win32::System::Ioctl::{USN_REASON_DATA_OVERWRITE, USN_REASON_FILE_CREATE};

    struct StubVss {
        live: RefCell<Vec<VssSnapshotInfo>>,
        counter: AtomicU64,
    }

    impl StubVss {
        fn new() -> Self {
            Self {
                live: RefCell::new(Vec::new()),
                counter: AtomicU64::new(0),
            }
        }
    }

    impl VssBackend for StubVss {
        fn create_snapshot_set(&self, volumes: &[String]) -> Result<Vec<CreatedSnapshot>, SnapError> {
            let n = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
            let set_id = format!("{{22222222-0000-0000-0000-{n:012x}}}");
            let mut out = Vec::new();
            for (i, v) in volumes.iter().enumerate() {
                let id = format!("{{33333333-0000-0000-{i:04x}-{n:012x}}}");
                let dev = format!(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{n}");
                self.live.borrow_mut().push(VssSnapshotInfo {
                    id: id.clone(),
                    set_id: set_id.clone(),
                    device: dev.clone(),
                    volume: v.clone(),
                    created_ms: 0,
                });
                out.push(CreatedSnapshot {
                    id,
                    set_id: set_id.clone(),
                    device: dev,
                    volume: v.clone(),
                    created_ms: 0,
                });
            }
            Ok(out)
        }

        fn list_all_snapshots(&self) -> Result<Vec<VssSnapshotInfo>, SnapError> {
            Ok(self.live.borrow().clone())
        }

        fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SnapError> {
            self.live.borrow_mut().retain(|s| s.id != snapshot_id);
            Ok(())
        }

        fn query_diff_area(
            &self,
            _volumes: &[String],
        ) -> Result<Vec<(String, u64, u64, u64)>, SnapError> {
            Ok(Vec::new())
        }
    }

    struct StubResolver {
        root: PathBuf,
        map: HashMap<FileId, PathBuf>,
    }

    impl PathResolver for StubResolver {
        fn resolve_file_id(&mut self, file_id: FileId) -> Option<PathBuf> {
            self.map.get(&file_id).cloned()
        }
        fn volume_root(&self) -> &Path {
            &self.root
        }
    }

    struct StubProvider {
        vol: VolumeInfo,
        next_usn: Mutex<i64>,
        records: Mutex<Vec<UsnRecord>>,
    }

    impl VolumeUsnProvider for StubProvider {
        fn fixed_ntfs_volumes(&self) -> Result<Vec<VolumeInfo>, SnapError> {
            Ok(vec![self.vol.clone()])
        }

        fn mark_volume(&self, volume_guid: &str) -> Result<VolumeMark, SnapError> {
            Ok(VolumeMark {
                volume: volume_guid.to_string(),
                journal_id: 555,
                next_usn: *self.next_usn.lock().unwrap(),
            })
        }

        fn read_changes(
            &self,
            volume: &VolumeInfo,
            read_from: &VolumeMark,
            checkpoint_usn: i64,
            _snapshot_device: Option<&str>,
        ) -> Result<Vec<Change>, SnapError> {
            let recs: Vec<UsnRecord> = self
                .records
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.usn >= read_from.next_usn)
                .cloned()
                .collect();
            let mut map = HashMap::new();
            map.insert(FileId::V2(10), PathBuf::from(r"C:\work"));
            let mut resolver = StubResolver {
                root: volume.preferred_root(),
                map,
            };
            Ok(collapse_usn_records(
                &recs,
                &mut resolver,
                &CollapseOptions {
                    checkpoint_usn,
                    filter_denied: true,
                },
            ))
        }
    }

    fn empty_checkpoint(id: &str, at_ms: u128) -> Checkpoint {
        Checkpoint {
            id: id.into(),
            name: None,
            at_ms,
            tier: Tier::A,
            actors: Vec::new(),
            marks: Vec::new(),
            snapshots: Vec::new(),
            manifests: Vec::new(),
            registry: None,
            app_state: None,
        }
    }

    #[test]
    fn change_source_reuses_snapshot_and_flags_drift_before_checkpoint() {
        let mut reg_path = std::env::temp_dir();
        reg_path.push(format!(
            "sysundo-snap-src-{}-{}.json",
            std::process::id(),
            now_unix_ms()
        ));
        let reg = SnapshotRegistry::load(&reg_path, false).unwrap();
        let mgr = SnapshotManager::new(StubVss::new(), reg);

        let vol = VolumeInfo {
            volume_guid: r"\\?\Volume{cccccccc-cccc-cccc-cccc-cccccccccccc}\".into(),
            mount_points: vec![PathBuf::from(r"C:\")],
            filesystem: "NTFS".into(),
            is_fixed: true,
        };
        let provider = StubProvider {
            vol,
            next_usn: Mutex::new(100),
            records: Mutex::new(Vec::new()),
        };

        let clock_ms = Arc::new(AtomicU64::new(10_000_000));
        let clock_clone = Arc::clone(&clock_ms);
        let source = SnapChangeSource::new(mgr, provider)
            .with_clock(Arc::new(move || u128::from(clock_clone.load(Ordering::Relaxed))));

        assert_eq!(source.kind(), Kind::Fs);

        // Checkpoint 1 at t=10_000_000, USN=100 -> creates snapshot S1 with usn_mark=100.
        let mut cp1 = empty_checkpoint("cp-1", 10_000_000);
        source.capture(&mut cp1).unwrap();
        assert_eq!(cp1.tier, Tier::B);
        assert_eq!(cp1.marks.len(), 1);
        assert_eq!(cp1.snapshots.len(), 1);

        // File 1000 is modified at USN=150 (between cp1/S1 and cp2).
        source.provider.records.lock().unwrap().push(UsnRecord {
            file_id: FileId::V2(1000),
            parent_file_id: FileId::V2(10),
            usn: 150,
            timestamp_ms: 10_050_000,
            reason: USN_REASON_DATA_OVERWRITE,
            file_attributes: 0x20,
            file_name: "notes.md".into(),
        });

        // Checkpoint 2 at t+2 min, USN=200 -> reuses snapshot S1!
        clock_ms.store(10_120_000, Ordering::Relaxed);
        *source.provider.next_usn.lock().unwrap() = 200;
        let mut cp2 = empty_checkpoint("cp-2", 10_120_000);
        source.capture(&mut cp2).unwrap();
        assert_eq!(cp2.snapshots[0].id, cp1.snapshots[0].id);

        // After cp2: notes.md is modified again (USN=250) and fresh.txt is created (USN=260).
        {
            let mut recs = source.provider.records.lock().unwrap();
            recs.push(UsnRecord {
                file_id: FileId::V2(1000),
                parent_file_id: FileId::V2(10),
                usn: 250,
                timestamp_ms: 10_200_000,
                reason: USN_REASON_DATA_OVERWRITE,
                file_attributes: 0x20,
                file_name: "notes.md".into(),
            });
            recs.push(UsnRecord {
                file_id: FileId::V2(1001),
                parent_file_id: FileId::V2(10),
                usn: 260,
                timestamp_ms: 10_210_000,
                reason: USN_REASON_FILE_CREATE,
                file_attributes: 0x20,
                file_name: "fresh.txt".into(),
            });
        }

        let changes = source.changes(&cp2).unwrap();
        assert_eq!(changes.len(), 2);

        assert_eq!(
            changes[0].target,
            Target::File {
                path: PathBuf::from(r"C:\work\fresh.txt")
            }
        );
        assert_eq!(changes[0].kind, ChangeKind::Created);
        assert!(!changes[0].drift_before_checkpoint);

        assert_eq!(
            changes[1].target,
            Target::File {
                path: PathBuf::from(r"C:\work\notes.md")
            }
        );
        assert_eq!(changes[1].kind, ChangeKind::Modified);
        assert!(changes[1].drift_before_checkpoint);

        let _ = std::fs::remove_file(&reg_path);
    }
}
