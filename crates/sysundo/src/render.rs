//! Human-readable table formatting and privacy-safe JSON views for plans, reports, history,
//! status, and MCP replies.
//!
//! Privacy rule (spec §Acceptance criteria): NEVER include raw file contents, registry raw value
//! payloads, or clipboard contents in preview tables, JSON plan views, logs, or MCP replies.

use crate::planner::{JournalRecord, PlanBuildOutput};
use serde::Serialize;
use sysundo_core::model::{
    Attribution, ChangeKind, Checkpoint, Class, Hive, Plan, PlanStep, RestoreAction, StepOutcome,
    StepReport, Target, Tier,
};

/// Privacy-safe summary of a single plan step (no file/clipboard/registry data contents).
#[derive(Clone, Debug, Serialize)]
pub struct SafePlanStepView {
    pub kind: String,
    pub target: String,
    pub change: String,
    pub action: String,
    pub class: String,
    pub attribution: String,
    pub blocked: Option<String>,
}

/// Privacy-safe summary of a previewed plan for `--json` and MCP `undo_preview`.
#[derive(Clone, Debug, Serialize)]
pub struct SafePlanView {
    pub plan_id: String,
    pub checkpoint: String,
    pub created_ms: u128,
    pub runnable_steps: usize,
    pub blocked_steps: usize,
    pub filtered_unattributed: usize,
    pub filtered_other: usize,
    pub steps: Vec<SafePlanStepView>,
}

/// Privacy-safe summary of an applied step report.
#[derive(Clone, Debug, Serialize)]
pub struct SafeStepReportView {
    pub target: String,
    pub outcome: String,
    pub reason: Option<String>,
    pub has_redo: bool,
}

/// Privacy-safe summary of a checkpoint for `--json` and MCP `history`.
#[derive(Clone, Debug, Serialize)]
pub struct SafeCheckpointView {
    pub id: String,
    pub name: Option<String>,
    pub tier: Tier,
    pub at_ms: u128,
    pub actors: Vec<String>,
}

/// Privacy-safe summary of one applied undo/redo journal record (no raw `PreImage` / `RegData`).
#[derive(Clone, Debug, Serialize)]
pub struct SafeAppliedView {
    pub plan_id: String,
    pub checkpoint_id: String,
    pub at_ms: u128,
    pub done: usize,
    pub refused: usize,
    pub failed: usize,
    pub total: usize,
    pub reports: Vec<SafeStepReportView>,
}

/// Privacy-safe history response shared by `sysundo history --json` and MCP `history`.
#[derive(Clone, Debug, Serialize)]
pub struct SafeHistoryView {
    pub checkpoints: Vec<SafeCheckpointView>,
    pub applied: Vec<SafeAppliedView>,
}

impl SafeHistoryView {
    pub fn from_history(checkpoints: &[Checkpoint], records: &[JournalRecord], limit: usize) -> Self {
        let checkpoints = checkpoints
            .iter()
            .rev()
            .take(limit)
            .map(|cp| SafeCheckpointView {
                id: cp.id.clone(),
                name: cp.name.clone(),
                tier: cp.tier,
                at_ms: cp.at_ms,
                actors: cp.actors.iter().map(|a| a.name.clone()).collect(),
            })
            .collect();

        let applied = records
            .iter()
            .rev()
            .take(limit)
            .map(|rec| {
                let done = rec
                    .reports
                    .iter()
                    .filter(|r| r.outcome == StepOutcome::Done)
                    .count();
                let refused = rec
                    .reports
                    .iter()
                    .filter(|r| matches!(r.outcome, StepOutcome::Refused(_)))
                    .count();
                let failed = rec
                    .reports
                    .iter()
                    .filter(|r| matches!(r.outcome, StepOutcome::Failed(_)))
                    .count();
                let reports = rec
                    .reports
                    .iter()
                    .map(SafeStepReportView::from_report)
                    .collect();
                SafeAppliedView {
                    plan_id: rec.plan_id.clone(),
                    checkpoint_id: rec.checkpoint_id.clone(),
                    at_ms: rec.at_ms,
                    done,
                    refused,
                    failed,
                    total: rec.reports.len(),
                    reports,
                }
            })
            .collect();

        Self {
            checkpoints,
            applied,
        }
    }
}

impl SafePlanView {
    pub fn from_output(out: &PlanBuildOutput) -> Self {
        let mut runnable = 0usize;
        let mut blocked = 0usize;
        let steps = out
            .plan
            .steps
            .iter()
            .map(|s| {
                if s.blocked.is_some() || s.action == RestoreAction::Skip {
                    blocked += 1;
                } else {
                    runnable += 1;
                }
                SafePlanStepView::from_step(s)
            })
            .collect();

        Self {
            plan_id: out.plan.id.clone(),
            checkpoint: out.plan.checkpoint.clone(),
            created_ms: out.plan.created_ms,
            runnable_steps: runnable,
            blocked_steps: blocked,
            filtered_unattributed: out.filtered_unattributed,
            filtered_other: out.filtered_other,
            steps,
        }
    }

    pub fn from_plan(plan: &Plan) -> Self {
        Self::from_output(&PlanBuildOutput {
            plan: plan.clone(),
            filtered_unattributed: 0,
            filtered_other: 0,
        })
    }
}

impl SafePlanStepView {
    pub fn from_step(step: &PlanStep) -> Self {
        Self {
            kind: format_target_kind(&step.change.target).to_string(),
            target: format_target(&step.change.target),
            change: format_change_kind(&step.change.kind),
            action: format_action(&step.action),
            class: format_class(&step.class),
            attribution: format_attribution(&step.change.attribution),
            blocked: step.blocked.clone(),
        }
    }
}

impl SafeStepReportView {
    pub fn from_report(rep: &StepReport) -> Self {
        let (outcome, reason) = match &rep.outcome {
            StepOutcome::Done => ("done".to_string(), None),
            StepOutcome::Refused(r) => ("refused".to_string(), Some(r.clone())),
            StepOutcome::Failed(r) => ("failed".to_string(), Some(r.clone())),
        };
        Self {
            target: format_target(&rep.target),
            outcome,
            reason,
            has_redo: rep.redo.is_some(),
        }
    }
}

pub fn format_tier(tier: Tier) -> &'static str {
    match tier {
        Tier::A => "A (user-mode)",
        Tier::B => "B (broker VSS+USN+ETW)",
    }
}

pub fn format_target_kind(target: &Target) -> &'static str {
    match target {
        Target::File { .. } | Target::Dir { .. } => "fs",
        Target::RegKey { .. } | Target::RegValue { .. } => "reg",
        Target::Window { .. } => "windows",
        Target::Clipboard => "clipboard",
        Target::Process { .. } => "processes",
    }
}

pub fn format_hive(hive: Hive) -> &'static str {
    match hive {
        Hive::Hkcu => "HKCU",
        Hive::HkcuClasses => r"HKCU\Software\Classes",
        Hive::HklmSoftware => r"HKLM\SOFTWARE",
    }
}

pub fn format_target(target: &Target) -> String {
    match target {
        Target::File { path } => path.to_string_lossy().into_owned(),
        Target::Dir { path } => format!("{}\\", path.to_string_lossy()),
        Target::RegKey { hive, key } => format!("{}\\{key}", format_hive(*hive)),
        Target::RegValue { hive, key, name } => {
            let val = if name.is_empty() { "(Default)" } else { name };
            format!("{}\\{key}\\{val}", format_hive(*hive))
        }
        Target::Window {
            image,
            class,
            title,
        } => format!("{image} [{class}] \"{title}\""),
        Target::Clipboard => "Clipboard".into(),
        Target::Process { pid, image } => format!("{image} (pid {pid})"),
    }
}

pub fn format_change_kind(kind: &ChangeKind) -> String {
    match kind {
        ChangeKind::Created => "created".into(),
        ChangeKind::Modified => "modified".into(),
        ChangeKind::Deleted => "deleted".into(),
        ChangeKind::Renamed { from } => format!("renamed from {}", from.to_string_lossy()),
        ChangeKind::StateChanged => "changed".into(),
    }
}

/// Format action WITHOUT exposing file/registry/clipboard contents.
pub fn format_action(action: &RestoreAction) -> String {
    match action {
        RestoreAction::WriteFile { .. } => "restore file".into(),
        RestoreAction::Recycle => "recycle".into(),
        RestoreAction::MakeDir => "recreate dir".into(),
        RestoreAction::SetRegValue { .. } => "restore reg value".into(),
        RestoreAction::DeleteRegValue => "delete reg value".into(),
        RestoreAction::DeleteRegKey => "export+delete reg key".into(),
        RestoreAction::RestoreRegKey { .. } => "restore reg key".into(),
        RestoreAction::PlaceWindow { rect, show_cmd } => {
            format!(
                "place ({},{},{},{}) cmd={show_cmd}",
                rect.0, rect.1, rect.2, rect.3
            )
        }
        RestoreAction::SetClipboard { .. } => "restore clipboard".into(),
        RestoreAction::CloseWindows => "send WM_CLOSE".into(),
        RestoreAction::Skip => "skip".into(),
    }
}

pub fn format_class(class: &Class) -> String {
    match class {
        Class::Exact => "exact".into(),
        Class::BestEffort => "best-effort".into(),
        Class::None(why) => format!("none ({why})"),
    }
}

pub fn format_attribution(attr: &Attribution) -> String {
    match attr {
        Attribution::Agent { actors } => format!("agent:{}", actors.join(",")),
        Attribution::Other { images } => format!("other:{}", images.join(",")),
        Attribution::Mixed { actors, images } => {
            format!("mixed:{}+{}", actors.join(","), images.join(","))
        }
        Attribution::Unattributed => "unattributed".into(),
    }
}

/// Render a preview plan as a clean human-readable table.
pub fn render_plan_table(out: &PlanBuildOutput) -> String {
    let view = SafePlanView::from_output(out);
    let mut buf = String::new();
    use std::fmt::Write;

    let _ = writeln!(
        buf,
        "Plan {} (checkpoint {}) — {} runnable, {} blocked",
        view.plan_id, view.checkpoint, view.runnable_steps, view.blocked_steps
    );

    if view.steps.is_empty() {
        let _ = writeln!(buf, "  (no changes in scope)");
    } else {
        let headers = ["KIND", "CLASS", "ATTRIBUTION", "ACTION", "TARGET", "BLOCKED"];
        let rows: Vec<[String; 6]> = view
            .steps
            .iter()
            .map(|s| {
                [
                    s.kind.clone(),
                    s.class.clone(),
                    s.attribution.clone(),
                    s.action.clone(),
                    s.target.clone(),
                    s.blocked.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();

        let mut widths = [0usize; 6];
        for (i, h) in headers.iter().enumerate() {
            widths[i] = h.len();
        }
        for row in &rows {
            for (i, col) in row.iter().enumerate() {
                widths[i] = widths[i].max(col.len());
            }
        }

        let _ = writeln!(
            buf,
            "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            headers[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        );
        let _ = writeln!(
            buf,
            "  {}  {}  {}  {}  {}  {}",
            "-".repeat(widths[0]),
            "-".repeat(widths[1]),
            "-".repeat(widths[2]),
            "-".repeat(widths[3]),
            "-".repeat(widths[4]),
            "-".repeat(widths[5]),
        );
        for row in &rows {
            let _ = writeln!(
                buf,
                "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            );
        }
    }

    if view.filtered_unattributed > 0 || view.filtered_other > 0 {
        let _ = writeln!(
            buf,
            "Note: {} unattributed and {} non-agent change(s) hidden (Tier A changes are unattributed; pass --all to include them).",
            view.filtered_unattributed, view.filtered_other
        );
    }

    if view.runnable_steps > 0 {
        let _ = writeln!(
            buf,
            "Preview only. Run `sysundo undo --plan {} --apply` to execute.",
            view.plan_id
        );
    }

    buf
}

/// Render the results of applying a plan.
pub fn render_apply_reports(plan_id: &str, reports: &[StepReport]) -> String {
    let mut buf = String::new();
    use std::fmt::Write;
    let done = reports
        .iter()
        .filter(|r| r.outcome == StepOutcome::Done)
        .count();
    let refused = reports
        .iter()
        .filter(|r| matches!(r.outcome, StepOutcome::Refused(_)))
        .count();
    let failed = reports
        .iter()
        .filter(|r| matches!(r.outcome, StepOutcome::Failed(_)))
        .count();

    let _ = writeln!(
        buf,
        "Applied plan {plan_id}: {done} done, {refused} refused, {failed} failed"
    );
    for rep in reports {
        let target = format_target(&rep.target);
        match &rep.outcome {
            StepOutcome::Done => {
                let redo_tag = if rep.redo.is_some() { " (redo saved)" } else { "" };
                let _ = writeln!(buf, "  [OK]      {target}{redo_tag}");
            }
            StepOutcome::Refused(why) => {
                let _ = writeln!(buf, "  [REFUSED] {target} — {why}");
            }
            StepOutcome::Failed(why) => {
                let _ = writeln!(buf, "  [FAILED]  {target} — {why}");
            }
        }
    }
    buf
}

/// Render checkpoint and applied-undo history.
pub fn render_history(checkpoints: &[Checkpoint], records: &[JournalRecord], limit: usize) -> String {
    let mut buf = String::new();
    use std::fmt::Write;

    let _ = writeln!(buf, "Checkpoints (newest first):");
    if checkpoints.is_empty() {
        let _ = writeln!(buf, "  (none)");
    } else {
        for cp in checkpoints.iter().rev().take(limit) {
            let name = cp.name.as_deref().unwrap_or("-");
            let actors: Vec<&str> = cp.actors.iter().map(|a| a.name.as_str()).collect();
            let actor_str = if actors.is_empty() {
                "-".to_string()
            } else {
                actors.join(",")
            };
            let _ = writeln!(
                buf,
                "  {}  tier={:?}  name={}  actors={}  at_ms={}",
                cp.id, cp.tier, name, actor_str, cp.at_ms
            );
        }
    }

    let _ = writeln!(buf, "\nApplied undos / redos (newest first):");
    if records.is_empty() {
        let _ = writeln!(buf, "  (none)");
    } else {
        for rec in records.iter().rev().take(limit) {
            let ok = rec
                .reports
                .iter()
                .filter(|r| r.outcome == StepOutcome::Done)
                .count();
            let _ = writeln!(
                buf,
                "  plan={}  checkpoint={}  steps={}/{} done  at_ms={}",
                rec.plan_id,
                rec.checkpoint_id,
                ok,
                rec.reports.len(),
                rec.at_ms
            );
        }
    }

    buf
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use sysundo_core::model::{Change, Fingerprint, PreImage};

    #[test]
    fn preview_table_never_leaks_contents_and_shows_tier_a_hint() {
        let secret = "SUPER_SECRET_PASSWORD_12345";
        let plan = Plan {
            id: "plan-1".into(),
            checkpoint: "cp-1".into(),
            created_ms: 1000,
            steps: vec![
                PlanStep {
                    change: Change {
                        target: Target::File {
                            path: PathBuf::from(r"C:\work\app.rs"),
                        },
                        kind: ChangeKind::Modified,
                        attribution: Attribution::Agent {
                            actors: vec!["claude".into()],
                        },
                        first_ms: 1,
                        last_ms: 2,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob("deadbeef".into()),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: None,
                },
                PlanStep {
                    change: Change {
                        target: Target::RegValue {
                            hive: Hive::Hkcu,
                            key: r"Software\App".into(),
                            name: "Token".into(),
                        },
                        kind: ChangeKind::Modified,
                        attribution: Attribution::Mixed {
                            actors: vec!["claude".into()],
                            images: vec!["notepad.exe".into()],
                        },
                        first_ms: 1,
                        last_ms: 2,
                        drift_before_checkpoint: false,
                    },
                    action: RestoreAction::SetRegValue {
                        from: "cafebabe".repeat(8),
                    },
                    class: Class::Exact,
                    now: Fingerprint::Unknown,
                    blocked: Some("mixed attribution (use --force)".into()),
                },
            ],
        };

        let out = PlanBuildOutput {
            plan,
            filtered_unattributed: 3,
            filtered_other: 1,
        };
        let rendered = render_plan_table(&out);
        assert!(rendered.contains("plan-1"));
        assert!(rendered.contains("1 runnable, 1 blocked"));
        assert!(rendered.contains("pass --all"));
        assert!(!rendered.contains(secret));

        let safe_json = serde_json::to_string(&SafePlanView::from_output(&out)).unwrap();
        assert!(!safe_json.contains(secret));
    }

    #[test]
    fn safe_history_view_never_leaks_raw_preimage_or_internal_details() {
        let secret_blob = "deadbeef".repeat(8);
        let cp = Checkpoint {
            id: "cp-1".into(),
            name: Some("before".into()),
            at_ms: 100,
            tier: Tier::A,
            actors: vec![],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        };
        let rec = JournalRecord {
            at_ms: 200,
            plan_id: "plan-1".into(),
            checkpoint_id: "cp-1".into(),
            reports: vec![StepReport {
                target: Target::RegValue {
                    hive: Hive::Hkcu,
                    key: r"Software\App".into(),
                    name: "ApiKey".into(),
                },
                outcome: StepOutcome::Done,
                redo: Some(PreImage::RegBlob(secret_blob.clone())),
            }],
        };

        let view = SafeHistoryView::from_history(&[cp], &[rec], 10);
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains(&secret_blob));
        assert_eq!(view.checkpoints.len(), 1);
        assert_eq!(view.applied.len(), 1);
        assert_eq!(view.applied[0].done, 1);
        assert!(view.applied[0].reports[0].has_redo);
    }
}
