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
        // marks them unsupported (`RestoreAction::Skip`, phase 8); turn them back into a
        // background-only `PlaceWindow` and re-sort them into phase 5 (after registry, before
        // clipboard/close-new/skip).
        let mut patched_window = false;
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
            patched_window = true;
        }
        if patched_window {
            redo.steps.sort_by_key(redo_step_phase);
        }
        Ok(redo)
    }
}

/// Phase ordering matching `sysundo_core::plan::step_sort_key` so patched `PlaceWindow` steps
/// move from phase 8 (`Skip`) into phase 5 while preserving core's relative order in all phases
/// (including renamed `Dir`s with `MakeDir` staying in phase 2 after renamed `File`s).
fn redo_step_phase(step: &sysundo_core::model::PlanStep) -> u8 {
    if matches!(step.action, RestoreAction::Skip) || matches!(step.class, Class::None(_)) {
        return 8;
    }
    if matches!(step.change.kind, sysundo_core::model::ChangeKind::Renamed { .. }) {
        return 2;
    }
    match &step.action {
        RestoreAction::MakeDir => 0,
        RestoreAction::WriteFile { .. } => 1,
        RestoreAction::Recycle => 3,
        RestoreAction::RestoreRegKey { .. }
        | RestoreAction::SetRegValue { .. }
        | RestoreAction::DeleteRegValue
        | RestoreAction::DeleteRegKey => 4,
        RestoreAction::PlaceWindow { .. } => 5,
        RestoreAction::SetClipboard { .. } => 6,
        RestoreAction::CloseWindows => 7,
        RestoreAction::Skip => 8,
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

    #[test]
    fn redo_plan_resorts_patched_window_step_to_phase_five() {
        use std::path::PathBuf;
        use sysundo_core::model::{ChangeKind, Fingerprint, PlanStep};
        use sysundo_core::store::FsStore;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let store = FsStore::open(dir.path().to_path_buf()).unwrap();

        let file_blob = store.put(b"after-file").unwrap();
        let clip_blob = store.put(b"after-clip").unwrap();
        let win_rec = WindowRecord {
            image: "notepad.exe".into(),
            class: "Notepad".into(),
            title: "Notes".into(),
            rect: (50, 60, 700, 500),
            show_cmd: 1,
        };
        let win_blob = store.put(&serde_json::to_vec(&win_rec).unwrap()).unwrap();

        let file_target = Target::File {
            path: PathBuf::from(r"C:\work\a.txt"),
        };
        let win_target = win_rec.target();
        let clip_target = Target::Clipboard;

        let original_plan = Plan {
            id: "plan-orig".into(),
            checkpoint: "cp-1".into(),
            created_ms: 100,
            steps: vec![
                PlanStep {
                    change: Change {
                        target: file_target.clone(),
                        kind: ChangeKind::Modified,
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob(file_blob.clone()),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: win_target.clone(),
                        kind: ChangeKind::StateChanged,
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::PlaceWindow {
                        rect: (0, 0, 500, 400),
                        show_cmd: 1,
                    },
                    class: Class::BestEffort,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: clip_target.clone(),
                        kind: ChangeKind::StateChanged,
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::SetClipboard {
                        from: clip_blob.clone(),
                    },
                    class: Class::BestEffort,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
            ],
        };
        store.save_plan(&original_plan).unwrap();

        let rec = JournalRecord {
            at_ms: 200,
            plan_id: original_plan.id.clone(),
            checkpoint_id: "cp-1".into(),
            reports: vec![
                StepReport {
                    target: file_target.clone(),
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Blob(file_blob)),
                },
                StepReport {
                    target: win_target.clone(),
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Blob(win_blob)),
                },
                StepReport {
                    target: clip_target.clone(),
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Blob(clip_blob)),
                },
            ],
        };

        let redo = CorePlanner.build_redo_plan(&rec, &[], &store).unwrap();
        assert_eq!(redo.steps.len(), 3);
        // Phase 1: WriteFile, Phase 5: PlaceWindow (patched from Skip phase 8), Phase 6: SetClipboard.
        assert!(matches!(redo.steps[0].action, RestoreAction::WriteFile { .. }));
        assert_eq!(
            redo.steps[1].action,
            RestoreAction::PlaceWindow {
                rect: (50, 60, 700, 500),
                show_cmd: 1
            }
        );
        assert!(matches!(redo.steps[2].action, RestoreAction::SetClipboard { .. }));
    }

    #[test]
    fn redo_plan_with_patched_window_keeps_renamed_dir_in_phase_two_after_renamed_file() {
        use std::path::PathBuf;
        use sysundo_core::model::{ChangeKind, Fingerprint, PlanStep};
        use sysundo_core::store::FsStore;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let store = FsStore::open(dir.path().to_path_buf()).unwrap();

        let file_blob = store.put(b"renamed-file-after").unwrap();
        let win_rec = WindowRecord {
            image: "notepad.exe".into(),
            class: "Notepad".into(),
            title: "Draft".into(),
            rect: (10, 20, 640, 480),
            show_cmd: 1,
        };
        let win_blob = store.put(&serde_json::to_vec(&win_rec).unwrap()).unwrap();

        let renamed_dir_new = Target::Dir {
            path: PathBuf::from(r"C:\work\dir-new"),
        };
        let renamed_file_new = Target::File {
            path: PathBuf::from(r"C:\work\dir-new\child.txt"),
        };
        let win_target = win_rec.target();

        let original_plan = Plan {
            id: "plan-ren-win".into(),
            checkpoint: "cp-1".into(),
            created_ms: 100,
            steps: vec![
                PlanStep {
                    change: Change {
                        target: renamed_file_new.clone(),
                        kind: ChangeKind::Renamed {
                            from: PathBuf::from(r"C:\work\dir-old\child.txt"),
                        },
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob(file_blob.clone()),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: renamed_dir_new.clone(),
                        kind: ChangeKind::Renamed {
                            from: PathBuf::from(r"C:\work\dir-old"),
                        },
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::MakeDir,
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: win_target.clone(),
                        kind: ChangeKind::StateChanged,
                        attribution: Attribution::Unattributed,
                        first_ms: 1,
                        last_ms: 1,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::PlaceWindow {
                        rect: (0, 0, 500, 400),
                        show_cmd: 1,
                    },
                    class: Class::BestEffort,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
            ],
        };
        store.save_plan(&original_plan).unwrap();

        let rec = JournalRecord {
            at_ms: 200,
            plan_id: original_plan.id.clone(),
            checkpoint_id: "cp-1".into(),
            reports: vec![
                StepReport {
                    target: renamed_file_new,
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Blob(file_blob)),
                },
                StepReport {
                    target: renamed_dir_new,
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Absent),
                },
                StepReport {
                    target: win_target,
                    outcome: StepOutcome::Done,
                    redo: Some(PreImage::Blob(win_blob)),
                },
            ],
        };

        let redo = CorePlanner.build_redo_plan(&rec, &[], &store).unwrap();
        assert_eq!(redo.steps.len(), 3);
        // Phase 2: renamed File BEFORE renamed Dir (MakeDir), then Phase 5: PlaceWindow.
        assert!(matches!(redo.steps[0].change.target, Target::File { .. }));
        assert!(matches!(redo.steps[1].change.target, Target::Dir { .. }));
        assert_eq!(redo.steps[1].action, RestoreAction::MakeDir);
        assert!(matches!(redo.steps[2].action, RestoreAction::PlaceWindow { .. }));
    }
}
