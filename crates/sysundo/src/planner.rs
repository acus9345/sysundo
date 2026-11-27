//! `Planner` seam used by the CLI and MCP server, backed by `sysundo_core::plan` (S1).
//!
//! The adapter adds two things the core planner leaves to the caller: read-only deskcrew log
//! enrichment of attribution, and counts of changes hidden by the default agent-only scope (so
//! the preview can say "N unattributed changes hidden, pass --all").
use std::cell::Cell;
use sysundo_app::{DeskcrewLogEntry, WindowRecord, enrich_attribution};
use sysundo_core::ids::SystemClock;
use sysundo_core::model::{
    Attribution, Change, Checkpoint, Class, Id, Kind, Plan, PreImage, RestoreAction, Scope, StepReport, Target,
};
use sysundo_core::plan;
use sysundo_core::store::JournalEntry;
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

/// One applied undo/redo, read back from the store journal.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JournalRecord {
    pub at_ms: u128,
    pub plan_id: Id,
    pub checkpoint_id: Id,
    pub reports: Vec<StepReport>,
}

impl JournalRecord {
    /// The `Apply` entries of a journal, oldest first.
    pub fn from_entries(entries: Vec<JournalEntry>) -> Vec<Self> {
        let mut records: Vec<Self> = entries
            .into_iter()
            .filter_map(|entry| match entry {
                JournalEntry::Apply { at_ms, plan_id, checkpoint_id, reports } => {
                    Some(Self { at_ms, plan_id, checkpoint_id, reports })
                }
                JournalEntry::Checkpoint { .. } => None,
            })
            .collect();
        records.sort_by(|a, b| a.at_ms.cmp(&b.at_ms).then_with(|| a.plan_id.cmp(&b.plan_id)));
        records
    }
}

/// Result of building a plan, including counts of changes excluded by the default scope
/// (Tier A `Unattributed` and `Other` changes when `--all` was not passed).
#[derive(Clone, Debug)]
pub struct PlanBuildOutput {
    pub plan: Plan,
    pub filtered_unattributed: usize,
    pub filtered_other: usize,
}

pub trait Planner {
    fn build_plan(
        &self,
        checkpoint: &Checkpoint,
        sources: &[&dyn ChangeSource],
        restorers: &[&dyn Restorer],
        scope: &Scope,
        deskcrew_entries: &[DeskcrewLogEntry],
    ) -> Result<PlanBuildOutput>;

    fn apply_plan(
        &self,
        plan: &Plan,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
        scope: &Scope,
    ) -> Result<Vec<StepReport>>;

    fn build_redo_plan(
        &self,
        record: &JournalRecord,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
    ) -> Result<Plan>;
}

/// Delegates to `sysundo_core::plan::{build_plan, apply_plan, build_redo_plan}`.
#[derive(Default, Debug, Clone, Copy)]
pub struct CorePlanner;

/// Wraps a source so its changes are enriched from the deskcrew log and the ones the scope
/// will hide are counted, without listing changes twice.
struct Counting<'a> {
    inner: &'a dyn ChangeSource,
    deskcrew: &'a [DeskcrewLogEntry],
    scope: &'a Scope,
    unattributed: Cell<usize>,
    other: Cell<usize>,
}

impl ChangeSource for Counting<'_> {
    fn kind(&self) -> Kind {
        self.inner.kind()
    }

    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        self.inner.capture(checkpoint)
    }

    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>> {
        let mut changes = self.inner.changes(checkpoint)?;
        if !self.deskcrew.is_empty() {
            enrich_attribution(&mut changes, self.deskcrew);
        }
        if !self.scope.all {
            for change in &changes {
                if !self.scope.kinds.is_empty() && !self.scope.kinds.contains(&plan::target_kind(&change.target)) {
                    continue;
                }
                match change.attribution {
                    Attribution::Unattributed => self.unattributed.set(self.unattributed.get() + 1),
                    Attribution::Other { .. } => self.other.set(self.other.get() + 1),
                    _ => {}
                }
            }
        }
        Ok(changes)
    }
}

impl Planner for CorePlanner {
    fn build_plan(
        &self,
        checkpoint: &Checkpoint,
        sources: &[&dyn ChangeSource],
        restorers: &[&dyn Restorer],
        scope: &Scope,
        deskcrew_entries: &[DeskcrewLogEntry],
    ) -> Result<PlanBuildOutput> {
        let wrapped: Vec<Counting<'_>> = sources
            .iter()
            .map(|inner| Counting {
                inner: *inner,
                deskcrew: deskcrew_entries,
                scope,
                unattributed: Cell::new(0),
                other: Cell::new(0),
            })
            .collect();
        let refs: Vec<&dyn ChangeSource> = wrapped.iter().map(|w| w as &dyn ChangeSource).collect();
        let plan = plan::build_plan(checkpoint, &refs, restorers, scope)?;
        Ok(PlanBuildOutput {
            plan,
            filtered_unattributed: wrapped.iter().map(|w| w.unattributed.get()).sum(),
            filtered_other: wrapped.iter().map(|w| w.other.get()).sum(),
        })
    }

    fn apply_plan(
        &self,
        plan: &Plan,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
        scope: &Scope,
    ) -> Result<Vec<StepReport>> {
        plan::apply_plan(plan, restorers, store, scope)
    }

    fn build_redo_plan(
        &self,
        record: &JournalRecord,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
    ) -> Result<Plan> {
        let original = store.load_plan(&record.plan_id)?;
        let mut redo = plan::build_redo_plan(&original, &record.reports, restorers, &SystemClock)?;
        // Core can't decode window redo blobs (their format belongs to sysundo-app), so it
        // marks them unsupported; turn them back into a background-only `PlaceWindow`.
        for step in &mut redo.steps {
            if !matches!(step.change.target, Target::Window { .. }) || !matches!(step.action, RestoreAction::Skip) {
                continue;
            }
            let Some(StepReport { redo: Some(PreImage::Blob(hash)), .. }) =
                record.reports.iter().find(|r| r.target == step.change.target)
            else {
                continue;
            };
            let Ok(window) = store.get(hash).and_then(|bytes| {
                serde_json::from_slice::<WindowRecord>(&bytes).map_err(|e| format!("window redo blob: {e}"))
            }) else {
                continue;
            };
            step.action = RestoreAction::PlaceWindow { rect: window.rect, show_cmd: window.show_cmd };
            step.class = Class::BestEffort;
            step.blocked = None;
            if let Some(restorer) = restorers.iter().find(|r| r.kind() == Kind::Windows) {
                step.now = restorer.fingerprint(&step.change.target)?;
            }
        }
        Ok(redo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysundo_core::model::{StepOutcome, Target};

    #[test]
    fn journal_records_keep_only_applies_in_time_order() {
        let report = StepReport { target: Target::Clipboard, outcome: StepOutcome::Done, redo: None };
        let entries = vec![
            JournalEntry::Apply { at_ms: 20, plan_id: "p2".into(), checkpoint_id: "c".into(), reports: vec![report.clone()] },
            JournalEntry::Checkpoint { id: "c".into(), name: None, at_ms: 5, tier: sysundo_core::model::Tier::A, actors: vec![] },
            JournalEntry::Apply { at_ms: 10, plan_id: "p1".into(), checkpoint_id: "c".into(), reports: vec![report] },
        ];
        let records = JournalRecord::from_entries(entries);
        assert_eq!(records.iter().map(|r| r.plan_id.as_str()).collect::<Vec<_>>(), ["p1", "p2"]);
    }
}
