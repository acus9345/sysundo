//! Picks the capture layer by checkpoint tier: Tier A checkpoints use the local user-mode layer
//! (`sysundo-fs` manifests, `sysundo-reg` HKCU export); Tier B checkpoints ask the broker, which
//! already recorded USN marks, the VSS snapshot and ETW attribution when it created them.
use crate::broker_client::BrokerClient;
use std::sync::Arc;
use sysundo_core::model::{Change, Checkpoint, Kind, Tier};
use sysundo_core::protocol::{Request, Response};
use sysundo_core::traits::{ChangeSource, Result};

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
        match self.broker.request(&req)? {
            Response::Changes(changes) => Ok(changes),
            Response::Error(msg) => Err(format!("broker {:?} changes failed: {msg}", self.kind)),
            other => Err(format!("unexpected broker response: {other:?}")),
        }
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
}
