use super::*;
use crate::manifest::hex_lower;
use crate::win::{apply_file_times_and_attrs, query_file_meta};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use sysundo_core::model::*;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};
use tempfile::TempDir;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_READONLY,
};

#[derive(Default)]
struct MemStore {
    blobs: Mutex<HashMap<BlobHash, Vec<u8>>>,
    checkpoints: Mutex<Vec<Checkpoint>>,
    plans: Mutex<HashMap<Id, Plan>>,
}

impl MemStore {
    fn blob_count(&self) -> usize {
        self.blobs.lock().unwrap().len()
    }
}

impl Store for MemStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobHash> {
        let hash = hex_lower(&Sha256::digest(bytes));
        self.blobs
            .lock()
            .unwrap()
            .insert(hash.clone(), bytes.to_vec());
        Ok(hash)
    }

    fn put_file(&self, path: &Path) -> Result<BlobHash> {
        let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        self.put(&bytes)
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        self.blobs
            .lock()
            .unwrap()
            .get(hash)
            .cloned()
            .ok_or_else(|| format!("blob not found: {hash}"))
    }

    fn save_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()> {
        self.checkpoints.lock().unwrap().push(checkpoint.clone());
        Ok(())
    }

    fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
        Ok(self.checkpoints.lock().unwrap().clone())
    }

    fn save_plan(&self, plan: &Plan) -> Result<()> {
        self.plans.lock().unwrap().insert(plan.id.clone(), plan.clone());
        Ok(())
    }

    fn load_plan(&self, id: &str) -> Result<Plan> {
        self.plans
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| format!("plan not found: {id}"))
    }

    fn record(&self, _plan: &Plan, _reports: &[StepReport]) -> Result<()> {
        Ok(())
    }

    fn gc(&self) -> Result<u64> {
        Ok(0)
    }
}

fn new_checkpoint(tier: Tier) -> Checkpoint {
    Checkpoint {
        id: "cp-1".to_string(),
        name: Some("test".to_string()),
        at_ms: crate::win::now_unix_ms(),
        tier,
        actors: Vec::new(),
        marks: Vec::new(),
        snapshots: Vec::new(),
        manifests: Vec::new(),
        registry: None,
        app_state: None,
    }
}

#[test]
fn round_trip_create_recycle_and_redo() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();
    store.save_checkpoint(&cp).unwrap();

    // Create a new file after checkpoint.
    let created = dir.path().join("created.txt");
    fs::write(&created, b"brand new content").unwrap();

    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Created);

    let step = restorer.plan_step(&cp, &changes[0]).unwrap();
    assert_eq!(step.action, RestoreAction::Recycle);
    assert_eq!(step.class, Class::Exact);
    assert!(step.blocked.is_none());

    // Apply undo -> file goes to Recycle Bin, redo blob saved.
    let report = restorer.apply(&step);
    assert_eq!(report.outcome, StepOutcome::Done);
    assert!(!created.exists(), "created file should be recycled");
    let redo_blob = match report.redo {
        Some(PreImage::Blob(h)) => h,
        other => panic!("expected redo blob, got {other:?}"),
    };
    assert_eq!(store.get(&redo_blob).unwrap(), b"brand new content");

    // Redo restores the created file back.
    let redo_step = PlanStep {
        change: Change {
            target: Target::File {
                path: created.clone(),
            },
            kind: ChangeKind::Deleted,
            attribution: Attribution::Unattributed,
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        },
        action: RestoreAction::WriteFile {
            from: PreImage::Blob(redo_blob),
        },
        class: Class::Exact,
        now: Fingerprint::Absent,
        blocked: None,
    };
    let redo_report = restorer.apply(&redo_step);
    assert_eq!(redo_report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&created).unwrap(), b"brand new content");
}

#[test]
fn round_trip_modify_preserves_content_attrs_timestamps_and_redo() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("doc.txt");
    fs::write(&file, b"original-12345").unwrap();

    // Set specific historical timestamps and HIDDEN + READONLY attributes.
    let orig_created: i64 = 132_537_600_000_000_000; // 2021-01-01T00:00:00Z
    let orig_modified: i64 = 132_852_960_000_000_000; // 2022-01-01T00:00:00Z
    let orig_attrs = FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_ARCHIVE.0;
    apply_file_times_and_attrs(&file, Some(orig_created), Some(orig_modified), Some(orig_attrs))
        .unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();
    store.save_checkpoint(&cp).unwrap();

    // Clear readonly and modify with the EXACT same length (tests fast same-size modification too).
    apply_file_times_and_attrs(&file, None, None, Some(FILE_ATTRIBUTE_ARCHIVE.0)).unwrap();
    fs::write(&file, b"modified-99999").unwrap();

    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Modified);

    // Plan with one restorer, then apply with a FRESH restorer (simulates cross-process `--apply`).
    let planner_restorer = FsRestorer::new(store.clone());
    let step = planner_restorer.plan_step(&cp, &changes[0]).unwrap();
    assert_eq!(step.class, Class::Exact);
    assert!(matches!(step.action, RestoreAction::WriteFile { .. }));

    let fresh_restorer = FsRestorer::new(store.clone());
    let report = fresh_restorer.apply(&step);
    assert_eq!(report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&file).unwrap(), b"original-12345");

    let restored_meta = query_file_meta(&file).unwrap().unwrap();
    assert_eq!(restored_meta.created, orig_created);
    assert_eq!(restored_meta.modified, orig_modified);
    assert_ne!(restored_meta.attributes & FILE_ATTRIBUTE_HIDDEN.0, 0);
    assert_ne!(restored_meta.attributes & FILE_ATTRIBUTE_READONLY.0, 0);

    // Clear readonly on cleanup so TempDir drops cleanly.
    let redo_blob = match report.redo {
        Some(PreImage::Blob(h)) => h,
        other => panic!("expected redo blob, got {other:?}"),
    };
    assert_eq!(store.get(&redo_blob).unwrap(), b"modified-99999");

    // Apply redo (must handle readonly target automatically!).
    let redo_step = PlanStep {
        change: changes[0].clone(),
        action: RestoreAction::WriteFile {
            from: PreImage::Blob(redo_blob),
        },
        class: Class::Exact,
        now: fresh_restorer.fingerprint(&changes[0].target).unwrap(),
        blocked: None,
    };
    let redo_report = fresh_restorer.apply(&redo_step);
    assert_eq!(redo_report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&file).unwrap(), b"modified-99999");

    // Ensure TempDir cleanup succeeds even if attributes had readonly.
    apply_file_times_and_attrs(&file, None, None, Some(FILE_ATTRIBUTE_ARCHIVE.0)).unwrap();
}

#[test]
fn round_trip_delete_and_rename() {
    let dir = TempDir::new().unwrap();
    let del_path = dir.path().join("will_delete.txt");
    let old_name = dir.path().join("before.txt");
    let new_name = dir.path().join("after.txt");
    fs::write(&del_path, b"deleted-content").unwrap();
    fs::write(&old_name, b"renamed-original").unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();
    store.save_checkpoint(&cp).unwrap();

    // Delete one file, rename AND edit the other.
    fs::remove_file(&del_path).unwrap();
    fs::rename(&old_name, &new_name).unwrap();
    fs::write(&new_name, b"renamed-and-edited").unwrap();

    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), 2, "changes: {changes:?}");

    let del_change = changes
        .iter()
        .find(|c| c.kind == ChangeKind::Deleted)
        .expect("expected Deleted change");
    let ren_change = changes
        .iter()
        .find(|c| matches!(c.kind, ChangeKind::Renamed { .. }))
        .expect("expected Renamed change");

    assert_eq!(
        ren_change.kind,
        ChangeKind::Renamed {
            from: crate::manifest::canonical_clean(&old_name)
        }
    );

    // Undo delete.
    let del_step = restorer.plan_step(&cp, del_change).unwrap();
    let del_report = restorer.apply(&del_step);
    assert_eq!(del_report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&del_path).unwrap(), b"deleted-content");
    assert_eq!(del_report.redo, Some(PreImage::Absent));

    // Undo rename (restores old_name with pre-edit bytes AND recycles new_name).
    let ren_step = restorer.plan_step(&cp, ren_change).unwrap();
    let ren_report = restorer.apply(&ren_step);
    assert_eq!(ren_report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&old_name).unwrap(), b"renamed-original");
    assert!(!new_name.exists(), "renamed destination should be recycled");
    let redo_blob = match ren_report.redo {
        Some(PreImage::Blob(h)) => h,
        other => panic!("expected redo blob of post-rename file, got {other:?}"),
    };
    assert_eq!(store.get(&redo_blob).unwrap(), b"renamed-and-edited");
}

#[test]
fn skips_build_dirs_denylist_and_oversized_files() {
    let dir = TempDir::new().unwrap();
    for skip in ["node_modules", "target", "dist", ".venv", ".git", ".sysundo"] {
        let sub = dir.path().join(skip);
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("ignored.txt"), b"skip me").unwrap();
    }
    fs::write(dir.path().join("proxy-tray.exe"), b"denied adr-006").unwrap();
    fs::write(dir.path().join("small.txt"), b"ok").unwrap();
    let big = dir.path().join("big.bin");
    fs::write(&big, vec![0xABu8; 2048]).unwrap();

    let store = Arc::new(MemStore::default());
    // Use 1024-byte cap to verify > limit behavior without writing 51 MB to disk.
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()])
        .with_max_pre_image_bytes(1024);
    let restorer = FsRestorer::new(store.clone()).with_max_pre_image_bytes(1024);

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();

    // Only 2 blobs stored: `small.txt` + the manifest JSON itself. `big.bin` and skipped dirs were NOT stored.
    assert_eq!(store.blob_count(), 2);

    // Modifying skipped dirs produces zero changes; modifying `big.bin` produces a Change classed None.
    fs::write(dir.path().join("node_modules").join("new.js"), b"x").unwrap();
    fs::write(dir.path().join("target").join("a.o"), b"x").unwrap();
    fs::write(&big, vec![0xCDu8; 2048]).unwrap();

    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].target,
        Target::File {
            path: crate::manifest::canonical_clean(&big)
        }
    );

    let step = restorer.plan_step(&cp, &changes[0]).unwrap();
    assert_eq!(step.action, RestoreAction::Skip);
    assert!(matches!(step.class, Class::None(ref r) if r.contains("over ")));
    assert!(step.blocked.is_some());
}

#[test]
fn denylist_refused_in_plan_fingerprint_and_apply() {
    let store = Arc::new(MemStore::default());
    let restorer = FsRestorer::new(store);
    let cp = new_checkpoint(Tier::A);

    for denied_path in [
        r"C:\Users\User\Tools\sing-box\config.json",
        r"C:\Users\User\Tools\singbox-watch\state.json",
        r"C:\temp\proxy-tray.exe",
        r"C:\repo\.git\HEAD",
    ] {
        let change = Change {
            target: Target::File {
                path: PathBuf::from(denied_path),
            },
            kind: ChangeKind::Modified,
            attribution: Attribution::Agent {
                actors: vec!["test".to_string()],
            },
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        };

        assert_eq!(
            restorer.fingerprint(&change.target).unwrap(),
            Fingerprint::Unknown
        );

        let step = restorer.plan_step(&cp, &change).unwrap();
        assert_eq!(step.action, RestoreAction::Skip);
        assert!(
            matches!(step.class, Class::None(ref msg) if msg.starts_with("denied:")),
            "expected denied class for {denied_path}, got {:?}",
            step.class
        );

        // Even if someone forces a WriteFile action on a denied path, `apply` must refuse it.
        let forged = PlanStep {
            action: RestoreAction::Recycle,
            ..step
        };
        let report = restorer.apply(&forged);
        assert!(
            matches!(report.outcome, StepOutcome::Refused(ref msg) if msg.starts_with("denied:")),
            "expected Refused for {denied_path}, got {:?}",
            report.outcome
        );
    }
}

#[test]
fn in_use_file_is_refused_with_holding_process_name() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("locked.txt");
    fs::write(&file, b"v1").unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();

    fs::write(&file, b"v2").unwrap();
    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), 1);

    // Hold an open write handle on `file` so Restart Manager reports this test process.
    let _open_handle = OpenOptions::new().read(true).write(true).open(&file).unwrap();

    let step = restorer.plan_step(&cp, &changes[0]).unwrap();
    assert!(
        step.blocked
            .as_deref()
            .is_some_and(|b| b.contains("in use")),
        "expected in-use block in plan_step, got {:?}",
        step.blocked
    );

    let report = restorer.apply(&step);
    match &report.outcome {
        StepOutcome::Refused(msg) => {
            assert!(
                msg.contains("in use"),
                "expected in-use refusal message, got: {msg}"
            );
        }
        other => panic!("expected StepOutcome::Refused, got {other:?}"),
    }
    // Verify file content was NOT modified while locked.
    drop(_open_handle);
    assert_eq!(fs::read(&file).unwrap(), b"v2");
}

#[test]
fn fingerprint_detects_edit_after_preview() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("drift.txt");
    fs::write(&file, b"aaaa").unwrap();

    let store = Arc::new(MemStore::default());
    let restorer = FsRestorer::new(store);
    let target = Target::File { path: file.clone() };

    let fp1 = restorer.fingerprint(&target).unwrap();
    // Same-length immediate edit within same tick.
    fs::write(&file, b"bbbb").unwrap();
    let fp2 = restorer.fingerprint(&target).unwrap();

    assert_ne!(fp1, fp2, "same-size edit must change fingerprint");
}

#[test]
fn tier_b_snapshot_stream_restore_applies_bytes_and_metadata() {
    struct MockSnapshotReader {
        bytes: Vec<u8>,
        meta: SnapshotFileMeta,
    }
    impl SnapshotReader for MockSnapshotReader {
        fn read_snapshot_file(
            &self,
            _snapshot: &str,
            _path: &Path,
            max_bytes: u64,
            out: &mut dyn Write,
        ) -> Result<SnapshotFileMeta> {
            if self.bytes.len() as u64 > max_bytes {
                return Err("over 50 MB".to_string());
            }
            out.write_all(&self.bytes).map_err(|e| e.to_string())?;
            Ok(self.meta)
        }
    }

    let dir = TempDir::new().unwrap();
    let file = dir.path().join("tierb.txt");
    fs::write(&file, b"agent broke this").unwrap();

    let expected_created: i64 = 133_000_000_000_000_000;
    let expected_modified: i64 = 133_100_000_000_000_000;
    let mock = Arc::new(MockSnapshotReader {
        bytes: b"from vss snapshot".to_vec(),
        meta: SnapshotFileMeta {
            size: 17,
            attributes: FILE_ATTRIBUTE_ARCHIVE.0 | FILE_ATTRIBUTE_HIDDEN.0,
            created: expected_created,
            modified: expected_modified,
        },
    });

    let store = Arc::new(MemStore::default());
    let restorer = FsRestorer::new(store.clone()).with_snapshot_reader(mock);

    let mut cp = new_checkpoint(Tier::B);
    cp.snapshots.push(SnapshotRef {
        id: "snap-guid-1".to_string(),
        device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\".to_string(),
        volume: r"C:\".to_string(),
        created_ms: cp.at_ms,
    });

    let change = Change {
        target: Target::File { path: file.clone() },
        kind: ChangeKind::Modified,
        attribution: Attribution::Agent {
            actors: vec!["claude".to_string()],
        },
        first_ms: cp.at_ms,
        last_ms: cp.at_ms,
        drift_before_checkpoint: false,
    };

    let step = restorer.plan_step(&cp, &change).unwrap();
    assert_eq!(step.class, Class::Exact);
    assert!(matches!(
        step.action,
        RestoreAction::WriteFile {
            from: PreImage::Snapshot { .. }
        }
    ));

    let report = restorer.apply(&step);
    assert_eq!(report.outcome, StepOutcome::Done);
    assert_eq!(fs::read(&file).unwrap(), b"from vss snapshot");

    let meta = query_file_meta(&file).unwrap().unwrap();
    assert_eq!(meta.created, expected_created);
    assert_eq!(meta.modified, expected_modified);
    assert_ne!(meta.attributes & FILE_ATTRIBUTE_HIDDEN.0, 0);
}

#[test]
fn directory_round_trip_and_non_empty_recycle_refusal() {
    let dir = TempDir::new().unwrap();
    let existing_sub = dir.path().join("kept_dir");
    fs::create_dir(&existing_sub).unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();

    // Delete `kept_dir`, create an empty dir, and create a non-empty dir.
    fs::remove_dir(&existing_sub).unwrap();
    let empty_new = dir.path().join("empty_new");
    fs::create_dir(&empty_new).unwrap();
    let non_empty_new = dir.path().join("non_empty_new");
    fs::create_dir(&non_empty_new).unwrap();
    fs::write(non_empty_new.join("user_file.txt"), b"keep me").unwrap();

    let changes = src.changes(&cp).unwrap();

    // 1. Undo deleted dir -> recreated.
    let del_dir_ch = changes
        .iter()
        .find(|c| matches!(&c.target, Target::Dir { path } if path.ends_with("kept_dir")))
        .expect("expected deleted kept_dir");
    let del_step = restorer.plan_step(&cp, del_dir_ch).unwrap();
    assert_eq!(del_step.action, RestoreAction::MakeDir);
    assert_eq!(restorer.apply(&del_step).outcome, StepOutcome::Done);
    assert!(existing_sub.is_dir());

    // 2. Undo empty created dir -> recycled.
    let empty_ch = changes
        .iter()
        .find(|c| matches!(&c.target, Target::Dir { path } if path.ends_with("empty_new")))
        .expect("expected created empty_new");
    let empty_step = restorer.plan_step(&cp, empty_ch).unwrap();
    assert_eq!(empty_step.action, RestoreAction::Recycle);
    assert_eq!(restorer.apply(&empty_step).outcome, StepOutcome::Done);
    assert!(!empty_new.exists());

    // 3. Undo non-empty created dir directly (without recycling its child) -> refused!
    let non_empty_ch = changes
        .iter()
        .find(|c| matches!(&c.target, Target::Dir { path } if path.ends_with("non_empty_new")))
        .expect("expected created non_empty_new");
    let non_empty_step = restorer.plan_step(&cp, non_empty_ch).unwrap();
    let rep = restorer.apply(&non_empty_step);
    assert!(
        matches!(rep.outcome, StepOutcome::Refused(ref m) if m.contains("not empty")),
        "expected non-empty dir recycle refusal, got {:?}",
        rep.outcome
    );
    assert!(non_empty_new.join("user_file.txt").exists());
}

#[test]
fn restore_without_explicit_attrs_clears_hidden_and_temporary() {
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TEMPORARY;

    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("restored_no_attrs.txt");

    // Simulate restoring a deleted file or redo blob with no `FileMetaHint` (`attributes: None`).
    atomic_write_file(
        &dest,
        |f| f.write_all(b"plain user content").map_err(|e| e.to_string()),
        None,
        None,
        None,
    )
    .unwrap();

    let meta = query_file_meta(&dest).unwrap().unwrap();
    assert_eq!(
        meta.attributes & FILE_ATTRIBUTE_HIDDEN.0,
        0,
        "restored file must not inherit staging HIDDEN bit (attrs={:#x})",
        meta.attributes
    );
    assert_eq!(
        meta.attributes & FILE_ATTRIBUTE_TEMPORARY.0,
        0,
        "restored file must not inherit staging TEMPORARY bit (attrs={:#x})",
        meta.attributes
    );
    assert_eq!(fs::read(&dest).unwrap(), b"plain user content");
}

#[test]
fn atomic_write_refuses_overwriting_directory() {
    let dir = TempDir::new().unwrap();
    let subdir = dir.path().join("existing_dir");
    fs::create_dir(&subdir).unwrap();

    let err = atomic_write_file(
        &subdir,
        |f| f.write_all(b"nope").map_err(|e| e.to_string()),
        None,
        None,
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("directory"),
        "expected directory refusal error, got: {err}"
    );
    assert!(subdir.is_dir());
}

#[test]
fn rename_undo_and_swapped_redo_recycles_old_path_and_preserves_clobbered_dest() {
    use sysundo_core::ids::SystemClock;
    use sysundo_core::plan::{apply_plan, build_plan, build_redo_plan};

    let dir = TempDir::new().unwrap();
    let old_name = dir.path().join("orig.txt");
    let new_name = dir.path().join("moved.txt");
    fs::write(&old_name, b"before-rename").unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();
    store.save_checkpoint(&cp).unwrap();

    fs::rename(&old_name, &new_name).unwrap();
    fs::write(&new_name, b"after-rename").unwrap();

    let scope = Scope {
        all: true,
        ..Default::default()
    };
    let sources: [&dyn ChangeSource; 1] = [&src];
    let restorers: [&dyn Restorer; 1] = [&restorer];

    // 1. Undo via planner: restores `old_name` and recycles `new_name`.
    let undo_plan = build_plan(&cp, &sources, &restorers, &scope).unwrap();
    let undo_reports = apply_plan(&undo_plan, &restorers, store.as_ref(), &scope).unwrap();
    assert_eq!(undo_reports.len(), 1);
    assert_eq!(undo_reports[0].outcome, StepOutcome::Done);
    assert_eq!(fs::read(&old_name).unwrap(), b"before-rename");
    assert!(!new_name.exists());

    // 2. Redo via `fix-core`'s swapped rename redo step: recreates `new_name` AND recycles `old_name`!
    let redo_plan = build_redo_plan(&undo_plan, &undo_reports, &restorers, &SystemClock).unwrap();
    let redo_reports = apply_plan(&redo_plan, &restorers, store.as_ref(), &scope).unwrap();
    assert_eq!(redo_reports.len(), 1);
    assert_eq!(redo_reports[0].outcome, StepOutcome::Done);
    assert_eq!(fs::read(&new_name).unwrap(), b"after-rename");
    assert!(
        !old_name.exists(),
        "rename redo must recycle old_name so no duplicate file is left behind"
    );

    // 3. Forced rename undo when a separate file was recreated at `old_name` after preview:
    //    `old_name`'s bytes MUST be saved to `store` before overwriting!
    let dir2 = TempDir::new().unwrap();
    let old2 = dir2.path().join("orig2.txt");
    let new2 = dir2.path().join("moved2.txt");
    fs::write(&old2, b"orig2-content").unwrap();

    let src2 = FsSource::new(store.clone(), vec![dir2.path().to_path_buf()]);
    let mut cp2 = new_checkpoint(Tier::A);
    cp2.id = "cp-2".to_string();
    src2.capture(&mut cp2).unwrap();
    store.save_checkpoint(&cp2).unwrap();

    fs::rename(&old2, &new2).unwrap();
    let sources2: [&dyn ChangeSource; 1] = [&src2];
    let undo_plan2 = build_plan(&cp2, &sources2, &restorers, &scope).unwrap();
    assert_eq!(undo_plan2.steps.len(), 1);
    assert!(matches!(
        undo_plan2.steps[0].change.kind,
        ChangeKind::Renamed { .. }
    ));

    fs::write(&old2, b"recreated-at-old-path").unwrap();
    let expected_clobbered_hash = hex_lower(&Sha256::digest(b"recreated-at-old-path"));

    // Without `--force`, planner refuses because rename destination (`old2`) now exists.
    let refused_reports = apply_plan(&undo_plan2, &restorers, store.as_ref(), &scope).unwrap();
    assert!(
        matches!(refused_reports[0].outcome, StepOutcome::Refused(_)),
        "expected refusal when old2 exists without --force, got {:?}",
        refused_reports[0].outcome
    );

    // With `--force`, restorer saves `old2` to blob store before overwriting it.
    let force_scope = Scope {
        all: true,
        force: true,
        ..Default::default()
    };
    let forced_reports =
        apply_plan(&undo_plan2, &restorers, store.as_ref(), &force_scope).unwrap();
    assert_eq!(forced_reports[0].outcome, StepOutcome::Done);
    assert_eq!(fs::read(&old2).unwrap(), b"orig2-content");
    assert_eq!(
        store.get(&expected_clobbered_hash).unwrap(),
        b"recreated-at-old-path",
        "overwritten old_path content must be preserved in the blob store"
    );
}

#[test]
fn locked_file_after_preview_surfaces_holder_before_drift_without_force() {
    use std::os::windows::fs::OpenOptionsExt;
    use sysundo_core::plan::{apply_plan, build_plan};

    let dir = TempDir::new().unwrap();
    let file = dir.path().join("lock_after_preview.txt");
    fs::write(&file, b"v1").unwrap();

    let store = Arc::new(MemStore::default());
    let src = FsSource::new(store.clone(), vec![dir.path().to_path_buf()]);
    let restorer = FsRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();
    store.save_checkpoint(&cp).unwrap();

    fs::write(&file, b"v2").unwrap();

    let scope = Scope {
        all: true,
        force: false,
        ..Default::default()
    };
    let sources: [&dyn ChangeSource; 1] = [&src];
    let restorers: [&dyn Restorer; 1] = [&restorer];

    // Preview while file is UNLOCKED.
    let plan = build_plan(&cp, &sources, &restorers, &scope).unwrap();
    assert_eq!(plan.steps.len(), 1);
    assert!(plan.steps[0].blocked.is_none());

    // Now lock the file exclusively (`share_mode(0)`) so even hashing would fail.
    let _exclusive = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&file)
        .unwrap();

    // `apply_plan` WITHOUT `--force` must surface the open-file holder via `check_apply_block`
    // rather than misreporting "target changed since preview".
    let reports = apply_plan(&plan, &restorers, store.as_ref(), &scope).unwrap();
    assert_eq!(reports.len(), 1);
    match &reports[0].outcome {
        StepOutcome::Refused(msg) => {
            assert!(
                msg.contains("in use"),
                "expected open-file refusal, got: {msg}"
            );
            assert!(
                !msg.contains("changed since preview"),
                "must not misreport locked file as drift: {msg}"
            );
        }
        other => panic!("expected StepOutcome::Refused, got {other:?}"),
    }
}

#[test]
fn junction_ancestor_and_suffix_rejoin_refused() {
    use std::process::Command;

    let dir = TempDir::new().unwrap();
    let real_sub = dir.path().join("real_target");
    fs::create_dir(&real_sub).unwrap();
    fs::write(real_sub.join("inside.txt"), b"secret").unwrap();

    // Create a junction to `real_target` (does not require elevation on Windows).
    let junc = dir.path().join("junc_link");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc.to_string_lossy(),
            &real_sub.to_string_lossy(),
        ])
        .output()
        .expect("run mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    // Also create a junction to `C:\Windows` (read-only test of suffix re-join onto canonical
    // ancestor; removed cleanly via `remove_dir` which deletes only the junction itself).
    let win_junc = dir.path().join("win_junc");
    let status2 = Command::new("cmd")
        .args(["/C", "mklink", "/J", &win_junc.to_string_lossy(), r"C:\Windows"])
        .output()
        .expect("run mklink /J C:\\Windows");
    assert!(status2.status.success());

    // 1. Suffix re-join catches nonexistent path through a junction pointing to a denied dir.
    let escaped = win_junc.join("nonexistent_subdir").join("payload.dll");
    assert!(
        crate::restorer::path_or_canonical_parent_denied(&escaped).is_some(),
        "expected denied for suffix through junction to C:\\Windows"
    );

    // 2. Ancestor reparse point detection rejects paths through `junc`.
    let through_junc = junc.join("inside.txt");
    assert!(has_reparse_point_in_chain(&through_junc).unwrap().is_some());

    // 3. `capture_scope` on junction root must NOT follow the junction.
    let store = Arc::new(MemStore::default());
    let manifest = capture_scope(&junc, store.as_ref(), 1024 * 1024).unwrap();
    assert!(manifest.entries.is_empty());

    // 4. `atomic_write_file` and `recycle_path` refuse operating through `junc`.
    assert!(
        atomic_write_file(
            &through_junc,
            |f| f.write_all(b"evil").map_err(|e| e.to_string()),
            None,
            None,
            None,
        )
        .is_err()
    );
    assert!(recycle_path(&through_junc).is_err());

    // 5. `FsRestorer::apply` refuses writing through a junction.
    let restorer = FsRestorer::new(store.clone());
    let blob = store.put(b"evil").unwrap();
    let step = PlanStep {
        change: Change {
            target: Target::File {
                path: through_junc.clone(),
            },
            kind: ChangeKind::Modified,
            attribution: Attribution::Unattributed,
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        },
        action: RestoreAction::WriteFile {
            from: PreImage::Blob(blob),
        },
        class: Class::Exact,
        now: Fingerprint::Unknown,
        blocked: None,
    };
    let report = restorer.apply(&step);
    assert!(matches!(report.outcome, StepOutcome::Refused(_)));
    assert_eq!(fs::read(real_sub.join("inside.txt")).unwrap(), b"secret");

    // Clean up junctions before TempDir drops.
    let _ = fs::remove_dir(&win_junc);
    let _ = fs::remove_dir(&junc);
}

#[test]
fn over_limit_snapshot_stream_is_classified_as_refused() {
    struct OverLimitReader;
    impl SnapshotReader for OverLimitReader {
        fn read_snapshot_file(
            &self,
            _snapshot: &str,
            _path: &Path,
            _max_bytes: u64,
            _out: &mut dyn Write,
        ) -> Result<SnapshotFileMeta> {
            Err("pre-image over 50 MB limit: snapshot stream exceeded cap".to_string())
        }
    }

    let dir = TempDir::new().unwrap();
    let file = dir.path().join("huge.bin");
    fs::write(&file, b"small").unwrap();

    let store = Arc::new(MemStore::default());
    let restorer = FsRestorer::new(store).with_snapshot_reader(Arc::new(OverLimitReader));

    let step = PlanStep {
        change: Change {
            target: Target::File { path: file.clone() },
            kind: ChangeKind::Modified,
            attribution: Attribution::Agent {
                actors: vec!["claude".to_string()],
            },
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        },
        action: RestoreAction::WriteFile {
            from: PreImage::Snapshot {
                snapshot: "snap-1".to_string(),
                path: file,
            },
        },
        class: Class::Exact,
        now: Fingerprint::Unknown,
        blocked: None,
    };

    let report = restorer.apply(&step);
    assert!(
        matches!(report.outcome, StepOutcome::Refused(ref m) if m.contains("over 50 MB")),
        "over-limit snapshot error must be Refused, got {:?}",
        report.outcome
    );
}

#[test]
fn snapshot_stream_verifies_exact_size_and_rejects_truncation_and_overflow() {
    use std::io::Cursor;
    use sysundo_core::protocol::Response;

    fn encode_frames(frames: &[Response]) -> Vec<u8> {
        let mut buf = Vec::new();
        for f in frames {
            let payload = serde_json::to_vec(f).unwrap();
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(&payload);
        }
        buf
    }

    // 1. Exact match succeeds.
    let ok_wire = encode_frames(&[
        Response::FileMeta {
            size: 11,
            attributes: 0x20,
            created: 1,
            modified: 2,
        },
        Response::Chunk {
            bytes: b"hello ".to_vec(),
            last: false,
        },
        Response::Chunk {
            bytes: b"world".to_vec(),
            last: true,
        },
    ]);
    let mut out = Vec::new();
    let meta =
        crate::snapshot::read_snapshot_stream(&mut Cursor::new(ok_wire), 1024, &mut out).unwrap();
    assert_eq!(meta.size, 11);
    assert_eq!(out, b"hello world");

    // 2. Truncated stream (`written < meta.size` on `last: true`) fails.
    let trunc_wire = encode_frames(&[
        Response::FileMeta {
            size: 11,
            attributes: 0x20,
            created: 1,
            modified: 2,
        },
        Response::Chunk {
            bytes: b"hello".to_vec(),
            last: true,
        },
    ]);
    let err =
        crate::snapshot::read_snapshot_stream(&mut Cursor::new(trunc_wire), 1024, &mut Vec::new())
            .unwrap_err();
    assert!(err.contains("truncated"), "expected truncation error, got: {err}");

    // 3. Stream exceeding cap returns over-limit error.
    let big_wire = encode_frames(&[
        Response::FileMeta {
            size: 2048,
            attributes: 0x20,
            created: 1,
            modified: 2,
        },
    ]);
    let err =
        crate::snapshot::read_snapshot_stream(&mut Cursor::new(big_wire), 1024, &mut Vec::new())
            .unwrap_err();
    assert!(err.contains("over ") && err.contains(" limit"), "got: {err}");

    // 4. Verify `CLIENT_PIPE_ACCESS` omits `FILE_CREATE_PIPE_INSTANCE` (0x0004).
    assert_eq!(CLIENT_PIPE_ACCESS, 0x0012_019b);
    assert_eq!(CLIENT_PIPE_ACCESS & 0x0004, 0);
}
