//! Standalone `Planner` seam and local implementation until S1's `sysundo-core::plan` merges.
//!
//! MERGE SEAM (S1): Swap `LocalPlanner` in `wiring.rs` to delegate directly to S1's
//! `sysundo_core::plan::{build_plan, apply_plan}`.

use crate::local_store::{JournalRecord, next_id, now_ms};
use sysundo_app::WindowRecord;
use sysundo_core::denylist;
use sysundo_core::model::{
    Attribution, Change, ChangeKind, Checkpoint, Class, Fingerprint, Kind, Plan, PlanStep,
    PreImage, RestoreAction, Scope, StepOutcome, StepReport, Target,
};
use sysundo_core::traits::{ChangeSource, Restorer, Result, Store};

/// Result of building a plan, including counts of changes excluded by default scope filters
/// (e.g. Tier A `Unattributed` changes when `--all` was not passed).
#[derive(Clone, Debug)]
pub struct PlanBuildOutput {
    pub plan: Plan,
    pub filtered_unattributed: usize,
    pub filtered_other: usize,
}

/// Planning & execution seam matching S1's spec signatures.
pub trait Planner {
    fn build_plan(
        &self,
        checkpoint: &Checkpoint,
        sources: &[&dyn ChangeSource],
        restorers: &[&dyn Restorer],
        scope: &Scope,
        deskcrew_entries: &[sysundo_app::DeskcrewLogEntry],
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

/// Local planner implementing scope filtering, denylist checks, `Mixed`/drift blocking,
/// spec step ordering, and fingerprint re-checking on `--apply`.
#[derive(Default, Debug, Clone, Copy)]
pub struct LocalPlanner;

impl Planner for LocalPlanner {
    fn build_plan(
        &self,
        checkpoint: &Checkpoint,
        sources: &[&dyn ChangeSource],
        restorers: &[&dyn Restorer],
        scope: &Scope,
        deskcrew_entries: &[sysundo_app::DeskcrewLogEntry],
    ) -> Result<PlanBuildOutput> {
        let mut all_changes: Vec<(Kind, Change)> = Vec::new();
        for src in sources {
            let k = src.kind();
            if !scope.kinds.is_empty() && !scope.kinds.contains(&k) {
                continue;
            }
            let mut changes = src.changes(checkpoint)?;
            if !deskcrew_entries.is_empty() {
                sysundo_app::enrich_attribution(&mut changes, deskcrew_entries);
            }
            for ch in changes {
                all_changes.push((k, ch));
            }
        }

        let mut filtered_unattributed = 0usize;
        let mut filtered_other = 0usize;
        let mut steps = Vec::new();

        for (kind, change) in all_changes {
            if !scope.only.is_empty() && !matches_any_glob(&change.target, &scope.only) {
                continue;
            }

            // Attribution scope filtering (default: agent-attributed only).
            if !scope.all {
                match &change.attribution {
                    Attribution::Unattributed => {
                        filtered_unattributed += 1;
                        continue;
                    }
                    Attribution::Other { .. } => {
                        filtered_other += 1;
                        continue;
                    }
                    Attribution::Agent { actors } | Attribution::Mixed { actors, .. } => {
                        if let Some(want) = &scope.actor {
                            if !actors.iter().any(|a| a.eq_ignore_ascii_case(want)) {
                                continue;
                            }
                        }
                    }
                }
            } else if let Some(want) = &scope.actor {
                let matched = match &change.attribution {
                    Attribution::Agent { actors } | Attribution::Mixed { actors, .. } => {
                        actors.iter().any(|a| a.eq_ignore_ascii_case(want))
                    }
                    _ => false,
                };
                if !matched {
                    continue;
                }
            }

            // Hard built-in denylist check (never overridable).
            if let Some(reason) = target_denied_reason(&change.target) {
                steps.push(PlanStep {
                    change,
                    action: RestoreAction::Skip,
                    class: Class::None(format!("denied: {reason}")),
                    now: Fingerprint::Unknown,
                    blocked: Some(format!("denied: {reason}")),
                });
                continue;
            }

            let Some(restorer) = restorers.iter().find(|r| r.kind() == kind) else {
                steps.push(PlanStep {
                    change,
                    action: RestoreAction::Skip,
                    class: Class::None("no restorer wired for kind".into()),
                    now: Fingerprint::Unknown,
                    blocked: Some("no restorer wired for kind".into()),
                });
                continue;
            };

            let mut step = restorer.plan_step(checkpoint, &change)?;

            // Apply planner-level blocks.
            if step.blocked.is_none() {
                if matches!(step.action, RestoreAction::CloseWindows) && !scope.close_new {
                    step.blocked = Some("needs --close-new".into());
                } else if matches!(step.change.attribution, Attribution::Mixed { .. })
                    && !scope.force
                {
                    step.blocked = Some("mixed attribution (use --force)".into());
                } else if step.change.drift_before_checkpoint && !scope.force {
                    step.blocked = Some("drift_before_checkpoint (use --force)".into());
                }
            }

            steps.push(step);
        }

        // Spec restore ordering:
        // recreate dirs -> write files -> renames/recycle -> registry -> window -> clipboard -> close-new
        steps.sort_by_key(step_order_key);

        let plan = Plan {
            id: next_id(),
            checkpoint: checkpoint.id.clone(),
            created_ms: now_ms(),
            steps,
        };

        Ok(PlanBuildOutput {
            plan,
            filtered_unattributed,
            filtered_other,
        })
    }

    fn apply_plan(
        &self,
        plan: &Plan,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
        scope: &Scope,
    ) -> Result<Vec<StepReport>> {
        let mut reports = Vec::with_capacity(plan.steps.len());

        for step in &plan.steps {
            // Hard denylist is NEVER overridable even with `--force`.
            if let Some(reason) = target_denied_reason(&step.change.target) {
                reports.push(StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Refused(format!("denied: {reason}")),
                    redo: None,
                });
                continue;
            }

            if step.action == RestoreAction::Skip {
                let reason = step
                    .blocked
                    .clone()
                    .unwrap_or_else(|| "skipped in plan".into());
                reports.push(StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Refused(reason),
                    redo: None,
                });
                continue;
            }

            if matches!(step.action, RestoreAction::CloseWindows) && !scope.close_new {
                reports.push(StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Refused("needs --close-new".into()),
                    redo: None,
                });
                continue;
            }

            if let Some(block) = &step.blocked {
                let overridable = block.contains("mixed")
                    || block.contains("drift")
                    || block.contains("fingerprint");
                if !(scope.force && overridable) {
                    reports.push(StepReport {
                        target: step.change.target.clone(),
                        outcome: StepOutcome::Refused(block.clone()),
                        redo: None,
                    });
                    continue;
                }
            }

            let kind = target_kind(&step.change.target);
            let Some(restorer) = restorers.iter().find(|r| r.kind() == kind) else {
                reports.push(StepReport {
                    target: step.change.target.clone(),
                    outcome: StepOutcome::Failed("no restorer for target kind".into()),
                    redo: None,
                });
                continue;
            };

            // Re-check current fingerprint against preview fingerprint unless `--force`.
            if !scope.force && step.now != Fingerprint::Unknown {
                match restorer.fingerprint(&step.change.target) {
                    Ok(live_fp) if live_fp != step.now => {
                        reports.push(StepReport {
                            target: step.change.target.clone(),
                            outcome: StepOutcome::Refused(
                                "target changed since preview (use --force)".into(),
                            ),
                            redo: None,
                        });
                        continue;
                    }
                    Err(e) => {
                        reports.push(StepReport {
                            target: step.change.target.clone(),
                            outcome: StepOutcome::Failed(format!("fingerprint check failed: {e}")),
                            redo: None,
                        });
                        continue;
                    }
                    Ok(_) => {}
                }
            }

            reports.push(restorer.apply(step));
        }

        store.record(plan, &reports)?;
        Ok(reports)
    }

    fn build_redo_plan(
        &self,
        record: &JournalRecord,
        restorers: &[&dyn Restorer],
        store: &dyn Store,
    ) -> Result<Plan> {
        let mut steps = Vec::new();
        let ts = now_ms();

        for rep in &record.reports {
            if rep.outcome != StepOutcome::Done {
                continue;
            }
            let Some(redo_pre) = &rep.redo else {
                continue;
            };

            let kind = target_kind(&rep.target);
            let now = restorers
                .iter()
                .find(|r| r.kind() == kind)
                .and_then(|r| r.fingerprint(&rep.target).ok())
                .unwrap_or(Fingerprint::Unknown);

            let (action, class) = match (&rep.target, redo_pre) {
                (Target::File { .. }, PreImage::Absent) => (RestoreAction::Recycle, Class::Exact),
                (Target::File { .. }, pre) => (
                    RestoreAction::WriteFile { from: pre.clone() },
                    Class::Exact,
                ),
                (Target::Dir { .. }, PreImage::Absent) => (RestoreAction::Recycle, Class::Exact),
                (Target::Dir { .. }, _) => (RestoreAction::MakeDir, Class::Exact),
                (Target::RegValue { .. }, PreImage::Absent) => {
                    (RestoreAction::DeleteRegValue, Class::Exact)
                }
                (Target::RegValue { .. }, PreImage::Reg(data)) => (
                    RestoreAction::SetRegValue { data: data.clone() },
                    Class::Exact,
                ),
                (Target::RegKey { .. }, PreImage::Absent) => {
                    (RestoreAction::DeleteRegKey, Class::Exact)
                }
                (Target::Window { .. }, PreImage::Blob(hash)) => {
                    if let Ok(bytes) = store.get(hash) {
                        if let Ok(rec) = serde_json::from_slice::<WindowRecord>(&bytes) {
                            (
                                RestoreAction::PlaceWindow {
                                    rect: rec.rect,
                                    show_cmd: rec.show_cmd,
                                },
                                Class::BestEffort,
                            )
                        } else {
                            (RestoreAction::Skip, Class::None("corrupt window redo".into()))
                        }
                    } else {
                        (RestoreAction::Skip, Class::None("missing window redo blob".into()))
                    }
                }
                (Target::Clipboard, PreImage::Blob(hash)) => (
                    RestoreAction::SetClipboard { from: hash.clone() },
                    Class::BestEffort,
                ),
                _ => (RestoreAction::Skip, Class::None("no redo action".into())),
            };

            steps.push(PlanStep {
                change: Change {
                    target: rep.target.clone(),
                    kind: ChangeKind::StateChanged,
                    attribution: Attribution::Unattributed,
                    first_ms: ts,
                    last_ms: ts,
                    drift_before_checkpoint: false,
                },
                action,
                class,
                now,
                blocked: None,
            });
        }

        steps.sort_by_key(step_order_key);
        Ok(Plan {
            id: next_id(),
            checkpoint: record.checkpoint_id.clone(),
            created_ms: ts,
            steps,
        })
    }
}

pub fn target_kind(target: &Target) -> Kind {
    match target {
        Target::File { .. } | Target::Dir { .. } => Kind::Fs,
        Target::RegKey { .. } | Target::RegValue { .. } => Kind::Reg,
        Target::Window { .. } => Kind::Windows,
        Target::Clipboard => Kind::Clipboard,
        Target::Process { .. } => Kind::Processes,
    }
}

pub fn target_denied_reason(target: &Target) -> Option<&'static str> {
    match target {
        Target::File { path } | Target::Dir { path } => denylist::path_denied(path),
        Target::RegKey { hive, key } | Target::RegValue { hive, key, .. } => {
            denylist::reg_denied(*hive, key)
        }
        Target::Window { image, .. } | Target::Process { image, .. } => {
            denylist::process_denied(image).then_some("ADR-006/runtime protected process")
        }
        Target::Clipboard => None,
    }
}

fn step_order_key(step: &PlanStep) -> u8 {
    match &step.action {
        RestoreAction::MakeDir => 0,
        RestoreAction::WriteFile { .. } => 1,
        RestoreAction::Recycle => 2,
        RestoreAction::SetRegValue { .. } => 3,
        RestoreAction::DeleteRegValue => 4,
        RestoreAction::DeleteRegKey => 5,
        RestoreAction::PlaceWindow { .. } => 6,
        RestoreAction::SetClipboard { .. } => 7,
        RestoreAction::CloseWindows => 8,
        RestoreAction::Skip => 9,
    }
}

fn matches_any_glob(target: &Target, globs: &[String]) -> bool {
    let text = match target {
        Target::File { path } | Target::Dir { path } => path.to_string_lossy().into_owned(),
        Target::RegKey { key, .. } => key.clone(),
        Target::RegValue { key, name, .. } => format!("{key}\\{name}"),
        Target::Window {
            image,
            class,
            title,
        } => format!("{image}:{class}:{title}"),
        Target::Clipboard => "clipboard".into(),
        Target::Process { image, .. } => image.clone(),
    };
    let lower = text.to_lowercase();
    globs
        .iter()
        .any(|pat| wildcard_match(&pat.to_lowercase(), &lower))
}

/// Simple `*` / `?` glob matcher (case-insensitive via lowercased inputs).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
