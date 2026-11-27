use super::*;
use crate::export::sha256_hex;
use crate::win::is_key_empty;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use sysundo_core::model::*;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};
use windows::Win32::System::Registry::{REG_DWORD_BIG_ENDIAN, REG_NONE};

const TEST_BASE_KEY: &str = r"Software\sysundo-test";
static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII test key guard under `HKCU\Software\sysundo-test\<name>-<pid>-<seq>`.
/// Cleans up its subtree on drop and removes `HKCU\Software\sysundo-test` once empty.
struct RegTestKey {
    key: String,
}

impl RegTestKey {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let key = format!("{TEST_BASE_KEY}\\{label}-{}-{seq}", std::process::id());
        let _ = delete_key_tree(Hive::Hkcu, &key);
        create_key(Hive::Hkcu, &key).expect("create test reg key");
        Self { key }
    }

    fn sub(&self, child: &str) -> String {
        format!("{}\\{child}", self.key)
    }
}

impl Drop for RegTestKey {
    fn drop(&mut self) {
        let _ = delete_key_tree(Hive::Hkcu, &self.key);
        if is_key_empty(Hive::Hkcu, TEST_BASE_KEY).unwrap_or(false) {
            let _ = delete_key_tree(Hive::Hkcu, TEST_BASE_KEY);
        }
    }
}

#[derive(Default)]
struct MemStore {
    blobs: Mutex<HashMap<BlobHash, Vec<u8>>>,
}

impl MemStore {
    fn blob_count(&self) -> usize {
        self.blobs.lock().unwrap().len()
    }
}

impl Store for MemStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobHash> {
        let hash = sha256_hex(bytes);
        self.blobs
            .lock()
            .unwrap()
            .insert(hash.clone(), bytes.to_vec());
        Ok(hash)
    }

    fn put_file(&self, _path: &Path) -> Result<BlobHash> {
        Err("put_file unused in reg tests".to_string())
    }

    fn get(&self, hash: &str) -> Result<Vec<u8>> {
        self.blobs
            .lock()
            .unwrap()
            .get(hash)
            .cloned()
            .ok_or_else(|| format!("blob not found: {hash}"))
    }

    fn save_checkpoint(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
        Ok(Vec::new())
    }

    fn save_plan(&self, _plan: &Plan) -> Result<()> {
        Ok(())
    }

    fn load_plan(&self, _id: &str) -> Result<Plan> {
        Err("unused".to_string())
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
        id: "cp-reg-1".to_string(),
        name: Some("reg-test".to_string()),
        at_ms: crate::export::now_unix_ms(),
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
fn round_trip_every_reg_value_type_and_default_value() {
    let guard = RegTestKey::new("all-types");
    let cases: Vec<(&str, RegData, RegData)> = vec![
        (
            "",
            RegData::Sz("default-before".to_string()),
            RegData::Sz("default-after".to_string()),
        ),
        (
            "v_sz",
            RegData::Sz("hello 世界".to_string()),
            RegData::Sz("changed".to_string()),
        ),
        (
            "v_expand",
            RegData::ExpandSz(r"%USERPROFILE%\bin".to_string()),
            RegData::ExpandSz(r"%TEMP%\other".to_string()),
        ),
        (
            "v_multi",
            RegData::MultiSz(vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()]),
            RegData::MultiSz(vec!["only-one".to_string()]),
        ),
        (
            "v_multi_empty",
            RegData::MultiSz(Vec::new()),
            RegData::MultiSz(vec!["non-empty".to_string()]),
        ),
        ("v_dword", RegData::Dword(0xDEAD_BEEF), RegData::Dword(42)),
        (
            "v_qword",
            RegData::Qword(0x0123_4567_89AB_CDEF),
            RegData::Qword(7),
        ),
        (
            "v_binary",
            RegData::Binary(vec![0, 1, 2, 255, 128]),
            RegData::Binary(Vec::new()),
        ),
        (
            "v_other_be",
            RegData::Other {
                kind: REG_DWORD_BIG_ENDIAN.0,
                bytes: vec![0x12, 0x34, 0x56, 0x78],
            },
            RegData::Other {
                kind: REG_NONE.0,
                bytes: vec![0xAA, 0xBB],
            },
        ),
    ];

    for (name, before, _) in &cases {
        write_single_value(Hive::Hkcu, &guard.key, name, before).unwrap();
    }

    let store = Arc::new(MemStore::default());
    let src = RegSource::new(
        store.clone(),
        vec![RegRootScope::new(Hive::Hkcu, &guard.key)],
    );
    let restorer = RegRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();

    // Mutate every single value, plus create one and delete one.
    for (name, _, after) in &cases {
        write_single_value(Hive::Hkcu, &guard.key, name, after).unwrap();
    }
    write_single_value(
        Hive::Hkcu,
        &guard.key,
        "v_created",
        &RegData::Sz("created-after-cp".to_string()),
    )
    .unwrap();
    delete_single_value(Hive::Hkcu, &guard.key, "v_dword").unwrap();

    let changes = src.changes(&cp).unwrap();
    assert_eq!(changes.len(), cases.len() + 1);

    // Plan and apply every step.
    let mut redo_steps = Vec::new();
    for ch in &changes {
        let step = restorer.plan_step(&cp, ch).unwrap();
        assert_eq!(step.class, Class::Exact, "step: {step:?}");
        assert!(step.blocked.is_none());
        let report = restorer.apply(&step);
        assert_eq!(report.outcome, StepOutcome::Done, "report: {report:?}");
        redo_steps.push((ch.clone(), report.redo));
    }

    // Verify all values are byte/value-identical to pre-checkpoint state, and `v_created` is gone.
    for (name, before, _) in &cases {
        let actual = read_single_value(Hive::Hkcu, &guard.key, name).unwrap();
        assert_eq!(actual.as_ref(), Some(before), "mismatch for value '{name}'");
    }
    assert_eq!(
        read_single_value(Hive::Hkcu, &guard.key, "v_created").unwrap(),
        None
    );

    // Apply redo for each value to confirm post-state is reproduced!
    for (ch, redo) in redo_steps {
        let redo_action = match redo {
            Some(PreImage::RegBlob(from)) => RestoreAction::SetRegValue { from },
            Some(PreImage::Absent) => RestoreAction::DeleteRegValue,
            other => panic!("unexpected redo pre-image: {other:?}"),
        };
        let redo_step = PlanStep {
            change: ch,
            action: redo_action,
            class: Class::Exact,
            now: Fingerprint::Unknown,
            blocked: None,
        };
        let rep = restorer.apply(&redo_step);
        assert_eq!(rep.outcome, StepOutcome::Done);
    }

    assert_eq!(
        read_single_value(Hive::Hkcu, &guard.key, "v_created").unwrap(),
        Some(RegData::Sz("created-after-cp".to_string()))
    );
    assert_eq!(
        read_single_value(Hive::Hkcu, &guard.key, "v_dword").unwrap(),
        None
    );
    assert_eq!(
        read_single_value(Hive::Hkcu, &guard.key, "v_sz").unwrap(),
        Some(RegData::Sz("changed".to_string()))
    );
}

#[test]
fn round_trip_created_key_export_delete_and_deleted_key_recreate() {
    let guard = RegTestKey::new("keys");
    let existing_sub = guard.sub("existing_sub");
    write_single_value(
        Hive::Hkcu,
        &existing_sub,
        "keep",
        &RegData::Dword(99),
    )
    .unwrap();

    let store = Arc::new(MemStore::default());
    let src = RegSource::new(
        store.clone(),
        vec![RegRootScope::new(Hive::Hkcu, &guard.key)],
    );
    let restorer = RegRestorer::new(store.clone());

    let mut cp = new_checkpoint(Tier::A);
    src.capture(&mut cp).unwrap();

    // 1. Create a nested key subtree after checkpoint.
    let created_sub = guard.sub("created_sub");
    let created_nested = format!("{created_sub}\\nested");
    write_single_value(
        Hive::Hkcu,
        &created_sub,
        "a",
        &RegData::Sz("one".to_string()),
    )
    .unwrap();
    write_single_value(
        Hive::Hkcu,
        &created_nested,
        "b",
        &RegData::Qword(123456),
    )
    .unwrap();

    // 2. Delete the previously existing subkey.
    delete_key_tree(Hive::Hkcu, &existing_sub).unwrap();

    let changes = src.changes(&cp).unwrap();
    // Expect: 1 Created RegKey (`created_sub`, collapsing `nested`), 1 Deleted RegValue (`existing_sub\keep`).
    assert_eq!(changes.len(), 2, "changes: {changes:?}");

    let created_ch = changes
        .iter()
        .find(|c| matches!(c.target, Target::RegKey { .. }) && c.kind == ChangeKind::Created)
        .expect("expected created RegKey");
    let deleted_val_ch = changes
        .iter()
        .find(|c| matches!(c.target, Target::RegValue { .. }) && c.kind == ChangeKind::Deleted)
        .expect("expected deleted RegValue");

    // Undo created key -> exports redo blob and deletes entire subtree.
    let del_key_step = restorer.plan_step(&cp, created_ch).unwrap();
    assert_eq!(del_key_step.action, RestoreAction::DeleteRegKey);
    let del_key_report = restorer.apply(&del_key_step);
    assert_eq!(del_key_report.outcome, StepOutcome::Done);
    assert!(!key_exists(Hive::Hkcu, &created_sub).unwrap());

    let redo_subtree_hash = match del_key_report.redo {
        Some(PreImage::Blob(h)) => h,
        other => panic!("expected exported subtree redo blob, got {other:?}"),
    };

    // Undo deleted value -> recreates `existing_sub` and restores `keep = 99`.
    let set_val_step = restorer.plan_step(&cp, deleted_val_ch).unwrap();
    let set_val_report = restorer.apply(&set_val_step);
    assert_eq!(set_val_report.outcome, StepOutcome::Done);
    assert_eq!(
        read_single_value(Hive::Hkcu, &existing_sub, "keep").unwrap(),
        Some(RegData::Dword(99))
    );

    // Redo the deleted created key from its exported subtree blob!
    let subtree_bytes = store.get(&redo_subtree_hash).unwrap();
    let subtree: RegSubtreeExport = serde_json::from_slice(&subtree_bytes).unwrap();
    restore_reg_subtree(&subtree).unwrap();
    assert_eq!(
        read_single_value(Hive::Hkcu, &created_sub, "a").unwrap(),
        Some(RegData::Sz("one".to_string()))
    );
    assert_eq!(
        read_single_value(Hive::Hkcu, &created_nested, "b").unwrap(),
        Some(RegData::Qword(123456))
    );
}

#[test]
fn per_key_hash_deduplication_across_checkpoints() {
    let guard = RegTestKey::new("dedup");
    let k1 = guard.sub("unchanged");
    let k2 = guard.sub("changing");
    write_single_value(Hive::Hkcu, &k1, "x", &RegData::Dword(1)).unwrap();
    write_single_value(Hive::Hkcu, &k2, "y", &RegData::Dword(10)).unwrap();

    let store = Arc::new(MemStore::default());
    let src = RegSource::new(
        store.clone(),
        vec![RegRootScope::new(Hive::Hkcu, &guard.key)],
    );

    let mut cp1 = new_checkpoint(Tier::A);
    src.capture(&mut cp1).unwrap();
    let blobs_after_cp1 = store.blob_count();

    // Second checkpoint with NO changes adds zero new blobs!
    let mut cp2 = new_checkpoint(Tier::A);
    src.capture(&mut cp2).unwrap();
    assert_eq!(store.blob_count(), blobs_after_cp1);
    assert_eq!(cp1.registry, cp2.registry);

    // Mutate only `k2`: only `k2`'s KeySnapshot + new RegistryExport index are added (2 blobs).
    write_single_value(Hive::Hkcu, &k2, "y", &RegData::Dword(20)).unwrap();
    let mut cp3 = new_checkpoint(Tier::A);
    src.capture(&mut cp3).unwrap();
    assert_eq!(store.blob_count(), blobs_after_cp1 + 2);
}

#[test]
fn denylist_and_unelevated_hklm_refusals() {
    let store = Arc::new(MemStore::default());
    let restorer = RegRestorer::new(store).with_elevated_override(Some(false));
    let cp = new_checkpoint(Tier::A);

    // ADR-006 / OS denylist keys must be refused in plan_step, fingerprint, and apply.
    let denied_targets = [
        Target::RegValue {
            hive: Hive::Hkcu,
            key: r"Software\Microsoft\Windows\CurrentVersion\Internet Settings".to_string(),
            name: "ProxyEnable".to_string(),
        },
        Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\sing-box".to_string(),
        },
        Target::RegKey {
            hive: Hive::HklmSoftware,
            key: r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\sing-box-tun"
                .to_string(),
        },
    ];

    for target in denied_targets {
        assert_eq!(
            restorer.fingerprint(&target).unwrap(),
            Fingerprint::Unknown
        );
        let ch = Change {
            target: target.clone(),
            kind: ChangeKind::Modified,
            attribution: Attribution::Agent {
                actors: vec!["test".to_string()],
            },
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        };
        let step = restorer.plan_step(&cp, &ch).unwrap();
        assert_eq!(step.action, RestoreAction::Skip);
        assert!(matches!(step.class, Class::None(ref r) if r.starts_with("denied:")));

        let forged = PlanStep {
            action: RestoreAction::DeleteRegKey,
            ..step
        };
        let report = restorer.apply(&forged);
        assert!(matches!(
            report.outcome,
            StepOutcome::Refused(ref r) if r.starts_with("denied:")
        ));
    }

    // Unelevated HKLM\SOFTWARE write must be refused with "needs an elevated sysundo".
    let hklm_change = Change {
        target: Target::RegValue {
            hive: Hive::HklmSoftware,
            key: r"sysundo-test-nonexistent".to_string(),
            name: "foo".to_string(),
        },
        kind: ChangeKind::Created,
        attribution: Attribution::Agent {
            actors: vec!["test".to_string()],
        },
        first_ms: 0,
        last_ms: 0,
        drift_before_checkpoint: false,
    };
    let hklm_step = restorer.plan_step(&cp, &hklm_change).unwrap();
    assert_eq!(
        hklm_step.blocked.as_deref(),
        Some("needs an elevated sysundo")
    );
    let hklm_report = restorer.apply(&hklm_step);
    assert_eq!(
        hklm_report.outcome,
        StepOutcome::Refused("needs an elevated sysundo".to_string())
    );
}

#[test]
fn fingerprint_detects_registry_drift_and_tier_b_snapshot_restore() {
    struct MockSnapReg {
        values: Vec<(String, RegData)>,
    }
    impl SnapshotRegReader for MockSnapReg {
        fn read_snapshot_key(
            &self,
            _snapshot: &str,
            _hive: Hive,
            _key: &str,
        ) -> Result<Option<Vec<(String, RegData)>>> {
            Ok(Some(self.values.clone()))
        }
    }

    let guard = RegTestKey::new("tierb");
    write_single_value(
        Hive::Hkcu,
        &guard.key,
        "setting",
        &RegData::Sz("live-v1".to_string()),
    )
    .unwrap();

    let store = Arc::new(MemStore::default());
    let mock = Arc::new(MockSnapReg {
        values: vec![("setting".to_string(), RegData::Sz("snapshot-v0".to_string()))],
    });
    let restorer = RegRestorer::new(store.clone()).with_snapshot_reader(mock);

    let target = Target::RegValue {
        hive: Hive::Hkcu,
        key: guard.key.clone(),
        name: "setting".to_string(),
    };
    let fp1 = restorer.fingerprint(&target).unwrap();
    write_single_value(
        Hive::Hkcu,
        &guard.key,
        "setting",
        &RegData::Sz("live-v2".to_string()),
    )
    .unwrap();
    let fp2 = restorer.fingerprint(&target).unwrap();
    assert_ne!(fp1, fp2, "value edit must change fingerprint");

    // Tier B diff + plan_step + apply restores from snapshot hive reader.
    let (live_vals, _) = read_key_contents(Hive::Hkcu, &guard.key, false)
        .unwrap()
        .unwrap();
    let changes = diff_snapshot_key(
        Hive::Hkcu,
        &guard.key,
        Some(&[("setting".to_string(), RegData::Sz("snapshot-v0".to_string()))]),
        Some(&live_vals),
        Attribution::Agent {
            actors: vec!["claude".to_string()],
        },
        100,
    );
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Modified);

    let mut cp = new_checkpoint(Tier::B);
    cp.snapshots.push(SnapshotRef {
        id: "snap-1".to_string(),
        device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\".to_string(),
        volume: r"C:\".to_string(),
        created_ms: cp.at_ms,
    });

    let step = restorer.plan_step(&cp, &changes[0]).unwrap();
    let expected_blob = match &step.action {
        RestoreAction::SetRegValue { from } => from.clone(),
        other => panic!("expected SetRegValue, got {other:?}"),
    };
    let decoded_pre: RegData = serde_json::from_slice(&store.get(&expected_blob).unwrap()).unwrap();
    assert_eq!(decoded_pre, RegData::Sz("snapshot-v0".to_string()));

    let report = restorer.apply(&step);
    assert_eq!(report.outcome, StepOutcome::Done);
    assert_eq!(
        read_single_value(Hive::Hkcu, &guard.key, "setting").unwrap(),
        Some(RegData::Sz("snapshot-v0".to_string()))
    );
    let redo_hash = match &report.redo {
        Some(PreImage::RegBlob(h)) => h,
        other => panic!("expected RegBlob redo, got {other:?}"),
    };
    let decoded_redo: RegData = serde_json::from_slice(&store.get(redo_hash).unwrap()).unwrap();
    assert_eq!(decoded_redo, RegData::Sz("live-v2".to_string()));
}
