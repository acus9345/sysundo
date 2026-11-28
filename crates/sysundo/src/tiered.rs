//! Picks the capture layer by checkpoint tier: Tier A checkpoints use the local user-mode layer
//! (`sysundo-fs` manifests, `sysundo-reg` HKCU export); Tier B checkpoints ask the broker, which
//! already recorded USN marks, the VSS snapshot and ETW attribution when it created them.
use crate::broker_client::BrokerClient;
use std::collections::HashSet;
use std::sync::Arc;
use sysundo_core::denylist;
use sysundo_core::model::{Change, ChangeKind, Checkpoint, Hive, Kind, RegData, Target, Tier};
use sysundo_core::protocol::{Request, Response};
use sysundo_core::traits::{ChangeSource, Result};
use sysundo_reg::{diff_tier_b_key_with, is_missing_key_error};

fn read_snapshot_key_via_broker(
    broker: &dyn BrokerClient,
    snapshot: &str,
    hive: Hive,
    key: &str,
) -> Result<Option<Vec<(String, RegData)>>> {
    if let Some(why) = denylist::reg_denied(hive, key) {
        return Err(format!("denied: {why}"));
    }
    let req = Request::ReadSnapshotKey {
        snapshot: snapshot.to_string(),
        hive,
        key: key.to_string(),
    };
    match broker.request(&req)? {
        Response::Values(values) => Ok(Some(values)),
        Response::Error(msg) if is_missing_key_error(&msg) => Ok(None),
        Response::Error(msg) => Err(format!("broker refused snapshot key read: {msg}")),
        other => Err(format!(
            "unexpected broker response to ReadSnapshotKey: {other:?}"
        )),
    }
}

pub struct TieredSource {
    kind: Kind,
    local: Box<dyn ChangeSource>,
    broker: Arc<dyn BrokerClient>,
}

impl TieredSource {
    /// `kind` must be `Kind::Fs` or `Kind::Reg` (the layers the broker reports).
    pub fn new(kind: Kind, local: Box<dyn ChangeSource>, broker: Arc<dyn BrokerClient>) -> Self {
        debug_assert!(matches!(kind, Kind::Fs | Kind::Reg));
        Self { kind, local, broker }
    }

    fn broker_changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let checkpoint_id = checkpoint.id.clone();
        let req = match self.kind {
            Kind::Reg => Request::RegChanges { checkpoint: checkpoint_id },
            _ => Request::FileChanges { checkpoint: checkpoint_id },
        };
        let changes = match self.broker.request(&req)? {
            Response::Changes(changes) => changes,
            Response::Error(msg) => return Err(format!("broker {:?} changes failed: {msg}", self.kind)),
            other => return Err(format!("unexpected broker response: {other:?}")),
        };
        if self.kind != Kind::Reg {
            return Ok(changes);
        }
        Ok(self.expand_deleted_reg_keys(checkpoint, changes))
    }

    /// In Tier B, deleting a non-empty registry key via `RegDeleteTreeW` may emit only a
    /// key-level `DeleteKey` ETW event without individual `DeleteValueKey` events. Expand any
    /// `Target::RegKey { Deleted }` via `diff_tier_b_key_with_reader` so its pre-checkpoint
    /// values are restored cleanly (parity with Tier A).
    fn expand_deleted_reg_keys(
        &self,
        checkpoint: &Checkpoint,
        changes: Vec<Change>,
    ) -> Vec<Change> {
        let existing_values: HashSet<(Hive, String, String)> = changes
            .iter()
            .filter_map(|c| match &c.target {
                Target::RegValue { hive, key, name } => Some((
                    *hive,
                    denylist::normalize_reg_key(key),
                    name.to_lowercase(),
                )),
                _ => None,
            })
            .collect();

        let mut out = Vec::with_capacity(changes.len());
        let mut seen_values = existing_values;

        for change in changes {
            if let (Target::RegKey { hive, key }, ChangeKind::Deleted) =
                (&change.target, &change.kind)
            {
                match diff_tier_b_key_with(
                    |snap_id, h, k| read_snapshot_key_via_broker(self.broker.as_ref(), snap_id, h, k),
                    checkpoint,
                    *hive,
                    key,
                    change.attribution.clone(),
                    change.last_ms,
                ) {
                    Ok(expanded) => {
                        for mut sub in expanded {
                            sub.first_ms = change.first_ms;
                            sub.drift_before_checkpoint = change.drift_before_checkpoint;
                            if let Target::RegValue { hive, key, name } = &sub.target {
                                let dedup_key = (
                                    *hive,
                                    denylist::normalize_reg_key(key),
                                    name.to_lowercase(),
                                );
                                if !seen_values.insert(dedup_key) {
                                    continue;
                                }
                            }
                            out.push(sub);
                        }
                        continue;
                    }
                    Err(_) => {
                        // No snapshot for this hive or broker refused; keep the original change.
                    }
                }
            }
            out.push(change);
        }

        out
    }
}

impl ChangeSource for TieredSource {
    fn kind(&self) -> Kind {
        self.kind
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        match checkpoint.tier {
            // The broker filled marks/snapshots and started attribution for this checkpoint.
            Tier::B => Ok(()),
            Tier::A => self.local.capture(checkpoint),
        }
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        match checkpoint.tier {
            Tier::B => self.broker_changes(checkpoint),
            Tier::A => self.local.changes(checkpoint),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use sysundo_core::model::{Attribution, ChangeKind, Target};

    struct Local;
    impl ChangeSource for Local {
        fn kind(&self) -> Kind {
            Kind::Fs
        }
        fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
            checkpoint.manifests.push(("C:\\scope".into(), "h".into()));
            Ok(())
        }
        fn changes(&self, _: &Checkpoint) -> Result<Vec<Change>> {
            Ok(vec![change("C:\\local.txt")])
        }
    }

    struct Broker(Mutex<Vec<Request>>);
    impl BrokerClient for Broker {
        fn request(&self, req: &Request) -> std::result::Result<Response, String> {
            self.0.lock().unwrap().push(req.clone());
            Ok(Response::Changes(vec![change("C:\\broker.txt")]))
        }
    }

    fn change(path: &str) -> Change {
        Change {
            target: Target::File { path: path.into() },
            kind: ChangeKind::Modified,
            attribution: Attribution::Unattributed,
            first_ms: 0,
            last_ms: 0,
            drift_before_checkpoint: false,
        }
    }

    fn checkpoint(tier: Tier) -> Checkpoint {
        Checkpoint {
            id: "cp1".into(),
            name: None,
            at_ms: 0,
            tier,
            actors: vec![],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        }
    }

    #[test]
    fn tier_a_uses_local_layer_and_never_calls_broker() {
        let broker = Arc::new(Broker(Mutex::new(vec![])));
        let src = TieredSource::new(Kind::Fs, Box::new(Local), broker.clone());
        let mut cp = checkpoint(Tier::A);
        src.capture(&mut cp).unwrap();
        assert_eq!(cp.manifests.len(), 1);
        assert_eq!(src.changes(&cp).unwrap()[0].target, change("C:\\local.txt").target);
        assert!(broker.0.lock().unwrap().is_empty());
    }

    #[test]
    fn tier_b_asks_broker_for_the_right_kind() {
        let broker = Arc::new(Broker(Mutex::new(vec![])));
        let fs = TieredSource::new(Kind::Fs, Box::new(Local), broker.clone());
        let reg = TieredSource::new(Kind::Reg, Box::new(Local), broker.clone());
        let mut cp = checkpoint(Tier::B);
        fs.capture(&mut cp).unwrap();
        assert!(cp.manifests.is_empty(), "Tier B skips local baselines");
        assert_eq!(fs.changes(&cp).unwrap()[0].target, change("C:\\broker.txt").target);
        reg.changes(&cp).unwrap();
        let sent = broker.0.lock().unwrap();
        assert_eq!(sent[0], Request::FileChanges { checkpoint: "cp1".into() });
        assert_eq!(sent[1], Request::RegChanges { checkpoint: "cp1".into() });
    }

    #[test]
    fn tier_b_deleted_non_empty_reg_key_expands_into_value_changes() {
        use sysundo_core::model::SnapshotRef;

        struct RegBroker;
        impl BrokerClient for RegBroker {
            fn request(&self, req: &Request) -> std::result::Result<Response, String> {
                match req {
                    Request::RegChanges { .. } => Ok(Response::Changes(vec![
                        Change {
                            target: Target::RegKey {
                                hive: Hive::Hkcu,
                                key: r"Software\sysundo-tierb-deleted-nonexistent-9999".into(),
                            },
                            kind: ChangeKind::Deleted,
                            attribution: Attribution::Agent {
                                actors: vec!["claude".into()],
                            },
                            first_ms: 10,
                            last_ms: 20,
                            drift_before_checkpoint: true,
                        },
                        Change {
                            target: Target::RegKey {
                                hive: Hive::Hkcu,
                                key: r"Software\sysundo-tierb-empty-nonexistent-9999".into(),
                            },
                            kind: ChangeKind::Deleted,
                            attribution: Attribution::Agent {
                                actors: vec!["claude".into()],
                            },
                            first_ms: 15,
                            last_ms: 25,
                            drift_before_checkpoint: false,
                        },
                    ])),
                    Request::ReadSnapshotKey { key, .. }
                        if key.contains("deleted-nonexistent") =>
                    {
                        Ok(Response::Values(vec![
                            ("alpha".into(), RegData::Sz("one".into())),
                            ("beta".into(), RegData::Dword(2)),
                        ]))
                    }
                    Request::ReadSnapshotKey { key, .. }
                        if key.contains("empty-nonexistent") =>
                    {
                        Ok(Response::Values(Vec::new()))
                    }
                    other => Err(format!("unexpected request: {other:?}")),
                }
            }
        }

        let reg = TieredSource::new(Kind::Reg, Box::new(Local), Arc::new(RegBroker));
        let mut cp = checkpoint(Tier::B);
        cp.snapshots.push(SnapshotRef {
            id: "snap-c".into(),
            device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\".into(),
            volume: r"C:\".into(),
            created_ms: 1,
        });

        let changes = reg.changes(&cp).unwrap();
        assert_eq!(changes.len(), 3, "expected 2 expanded values + 1 empty key: {changes:?}");
        assert!(changes.iter().any(|c| {
            matches!(&c.target, Target::RegValue { name, .. } if name == "alpha")
                && c.kind == ChangeKind::Deleted
                && c.first_ms == 10
                && c.drift_before_checkpoint
        }));
        assert!(changes.iter().any(|c| {
            matches!(&c.target, Target::RegValue { name, .. } if name == "beta")
                && c.kind == ChangeKind::Deleted
        }));
        assert!(changes.iter().any(|c| {
            matches!(&c.target, Target::RegKey { key, .. } if key.contains("empty-nonexistent"))
                && c.kind == ChangeKind::Deleted
        }));
    }
}
