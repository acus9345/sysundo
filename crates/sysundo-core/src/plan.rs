//! Undo/redo planner and executor.
//!
//! Talks strictly to `ChangeSource`, `Restorer` and `Store` traits so every rule (scope filtering,
//! denylist, Mixed/drift/in-use blocks, step ordering, fingerprint re-check, redo recording) can
//! be tested deterministically with fakes and an injected clock.
use crate::denylist;
use crate::ids::{Clock, SystemClock, next_id_from};
use crate::model::*;
use crate::traits::{ChangeSource, Restorer, Result, Store};
use std::path::Path;

/// Map any `Target` to its `Kind`.
pub fn target_kind(target: &Target) -> Kind {
    match target {
        Target::File { .. } | Target::Dir { .. } => Kind::Fs,
        Target::RegKey { .. } | Target::RegValue { .. } => Kind::Reg,
        Target::Window { .. } => Kind::Windows,
        Target::Clipboard => Kind::Clipboard,
        Target::Process { .. } => Kind::Processes,
    }
}

/// Check compiled-in safety denylist rules against a change's target (and rename source, if any).
/// Returns `"denied: <reason>"` when the target must never be captured or restored.
pub fn target_denied(target: &Target, kind: Option<&ChangeKind>) -> Option<String> {
    if let Some(ChangeKind::Renamed { from }) = kind
        && let Some(why) = denylist::path_denied(from)
    {
        return Some(format!("denied: {why}"));
    }
    match target {
        Target::File { path } | Target::Dir { path } => {
            denylist::path_denied(path).map(|why| format!("denied: {why}"))
        }
        Target::RegKey { hive, key } | Target::RegValue { hive, key, .. } => {
            denylist::reg_denied(*hive, key).map(|why| format!("denied: {why}"))
        }
        Target::Process { image, .. } => denylist::process_denied(image)
            .then(|| format!("denied: protected process {image}")),
        Target::Window { image, .. } => {
            // Never touch ADR-006 sing-box windows either.
            let lower = image.replace('/', "\\").to_ascii_lowercase();
            let base = lower.rsplit('\\').next().unwrap_or("");
            if matches!(base, "sing-box.exe" | "singbox-watch.exe" | "proxy-tray.exe") {
                Some(format!("denied: ADR-006 {base}"))
            } else {
                None
            }
        }
        Target::Clipboard => None,
    }
}

/// Build an undo `Plan` using `SystemClock`.
pub fn build_plan(
    checkpoint: &Checkpoint,
    sources: &[&dyn ChangeSource],
    restorers: &[&dyn Restorer],
    scope: &Scope,
) -> Result<Plan> {
    build_plan_with_clock(checkpoint, sources, restorers, scope, &SystemClock)
}

/// Build an undo `Plan` with an injected clock.
pub fn build_plan_with_clock(
    checkpoint: &Checkpoint,
    sources: &[&dyn ChangeSource],
    restorers: &[&dyn Restorer],
    scope: &Scope,
    clock: &dyn Clock,
) -> Result<Plan> {
    let mut steps = Vec::new();

    for source in sources {
        if !scope.kinds.is_empty() && !scope.kinds.contains(&source.kind()) {
            continue;
        }
        for change in source.changes(checkpoint)? {
            let kind = target_kind(&change.target);
            if !scope.kinds.is_empty() && !scope.kinds.contains(&kind) {
                continue;
            }
            if !matches_attribution(&change.attribution, scope) {
                continue;
            }
            if !matches_only(&change.target, &change.kind, &scope.only) {
                continue;
            }

            // Denylist is compiled-in and non-overridable: surface as Class::None("denied: ..."),
            // never query a restorer for it.
            if let Some(reason) = target_denied(&change.target, Some(&change.kind)) {
                steps.push(PlanStep {
                    change,
                    action: RestoreAction::Skip,
                    class: Class::None(reason.clone()),
                    now: Fingerprint::Unknown,
                    blocked: Some(reason),
                });
                continue;
            }

            let Some(restorer) = find_restorer(restorers, kind) else {
                let reason = format!("no restorer for {kind:?}");
                steps.push(PlanStep {
                    change,
                    action: RestoreAction::Skip,
                    class: Class::None(reason.clone()),
                    now: Fingerprint::Unknown,
                    blocked: Some(reason),
                });
                continue;
            };

            let mut step = restorer.plan_step(checkpoint, &change)?;
            // Guard DeleteRegKey against deleting an ancestor of any compiled-in denied key.
            if matches!(step.action, RestoreAction::DeleteRegKey)
                && let Target::RegKey { hive, key } = &step.change.target
                && let Some(why) = denylist::reg_has_denied_descendant(*hive, key)
            {
                let reason = format!("denied: subtree contains {why}");
                step.action = RestoreAction::Skip;
                step.class = Class::None(reason.clone());
                step.blocked = Some(reason);
            }
            // Guard rename undo when the original (`from`) path already exists on disk.
            if !matches!(step.action, RestoreAction::Skip)
                && !matches!(step.class, Class::None(_))
                && let Some(from_target) = rename_source_target(&step.change.target, &step.change.kind)
            {
                let from_fp = restorer.fingerprint(&from_target)?;
                if from_fp != Fingerprint::Absent && from_fp != Fingerprint::Unknown {
                    append_block(
                        &mut step.blocked,
                        "drift: rename destination already exists",
                    );
                }
            }
            apply_block_rules(&mut step);
            steps.push(step);
        }
    }

    sort_steps(&mut steps);

    Ok(Plan {
        id: next_id_from(clock),
        checkpoint: checkpoint.id.clone(),
        created_ms: clock.now_ms(),
        steps,
    })
}

/// Execute a previously built `Plan`: re-checks denylist, block flags, and target fingerprints,
/// invokes each matching `Restorer`, and records the `StepReport`s in `store`.
pub fn apply_plan(
    plan: &Plan,
    restorers: &[&dyn Restorer],
    store: &dyn Store,
    scope: &Scope,
) -> Result<Vec<StepReport>> {
    let mut reports = Vec::with_capacity(plan.steps.len());

    for step in &plan.steps {
        let target = &step.change.target;

        // 1. Denylist is never overridable, even if a plan file on disk was edited or --force set.
        if let Some(reason) = target_denied(target, Some(&step.change.kind)) {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(reason),
                redo: None,
            });
            continue;
        }
        if matches!(step.action, RestoreAction::DeleteRegKey)
            && let Target::RegKey { hive, key } = target
            && let Some(why) = denylist::reg_has_denied_descendant(*hive, key)
        {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(format!("denied: subtree contains {why}")),
                redo: None,
            });
            continue;
        }

        // 2. Class::None and RestoreAction::Skip cannot be applied or forced.
        if let Class::None(reason) = &step.class {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(reason.clone()),
                redo: None,
            });
            continue;
        }
        if matches!(step.action, RestoreAction::Skip) {
            let reason = step
                .blocked
                .clone()
                .unwrap_or_else(|| "skipped".to_string());
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(reason),
                redo: None,
            });
            continue;
        }

        // 3. Closing new processes requires --close-new (separate from --force).
        if matches!(step.action, RestoreAction::CloseWindows) && !scope.close_new {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused("requires --close-new".to_string()),
                redo: None,
            });
            continue;
        }

        // 4. Evaluate recorded block reasons plus structural Mixed/drift guards (defense in depth
        //    if a Plan was constructed or edited outside `build_plan`). Only explicit overridable
        //    blocks (mixed, drift, requires --close-new) can be cleared; in-use, over-50MB, denied,
        //    elevation, etc. are never overridable.
        let mut remaining: Vec<String> = step
            .blocked
            .as_deref()
            .map(|b| {
                unoverridden_blocks(b, scope)
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if !scope.force
            && matches!(step.change.attribution, Attribution::Mixed { .. })
            && !remaining
                .iter()
                .any(|r| r.to_ascii_lowercase().starts_with("mixed"))
        {
            remaining.push("mixed: touched by agent and other".to_string());
        }
        if !scope.force
            && step.change.drift_before_checkpoint
            && !remaining
                .iter()
                .any(|r| r.to_ascii_lowercase().starts_with("drift"))
        {
            remaining.push("drift: changed between snapshot and checkpoint".to_string());
        }
        if !remaining.is_empty() {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(remaining.join("; ")),
                redo: None,
            });
            continue;
        }

        // 5. Find the restorer for this target kind.
        let kind = target_kind(target);
        let Some(restorer) = find_restorer(restorers, kind) else {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Failed(format!("no restorer for {kind:?}")),
                redo: None,
            });
            continue;
        };

        // 5b. Non-overridable pre-apply block check (e.g., open-file Restart Manager check) runs
        //     BEFORE fingerprint drift so exclusively locked files report their holder rather than
        //     misleading post-preview drift.
        if let Some(reason) = restorer.check_apply_block(step) {
            reports.push(StepReport {
                target: target.clone(),
                outcome: StepOutcome::Refused(reason),
                redo: None,
            });
            continue;
        }

        // 6. Re-check fingerprint against preview state (refuse on drift unless --force).
        match restorer.fingerprint(target) {
            Ok(current_fp) => {
                if step.now != Fingerprint::Unknown && current_fp != step.now && !scope.force {
                    reports.push(StepReport {
                        target: target.clone(),
                        outcome: StepOutcome::Refused(
                            "target changed since preview (pass --force to override)".to_string(),
                        ),
                        redo: None,
                    });
                    continue;
                }
            }
            Err(err) => {
                reports.push(StepReport {
                    target: target.clone(),
                    outcome: StepOutcome::Failed(format!("fingerprint check failed: {err}")),
                    redo: None,
                });
                continue;
            }
        }

        // 6b. For renames, also ensure the restored destination (`from`) is still absent unless
        //     `--force` was passed, so an unrelated file created at `from` is never clobbered.
        if !scope.force
            && let Some(from_target) = rename_source_target(target, &step.change.kind)
        {
            match restorer.fingerprint(&from_target) {
                Ok(fp) if fp != Fingerprint::Absent && fp != Fingerprint::Unknown => {
                    reports.push(StepReport {
                        target: target.clone(),
                        outcome: StepOutcome::Refused(
                            "rename destination path already exists (changed since preview; pass --force to override)".to_string(),
                        ),
                        redo: None,
                    });
                    continue;
                }
                Ok(_) => {}
                Err(err) => {
                    reports.push(StepReport {
                        target: target.clone(),
                        outcome: StepOutcome::Failed(format!(
                            "rename destination fingerprint check failed: {err}"
                        )),
                        redo: None,
                    });
                    continue;
                }
            }
        }

        // 7. Apply step (restorer saves redo blob and mutates under caller's token).
        reports.push(restorer.apply(step));
    }

    store.record(plan, &reports)?;
    Ok(reports)
}

/// Build a redo `Plan` from a previously applied plan's `StepReport`s so `sysundo redo --apply`
/// runs through the exact same preview + fingerprint re-check + apply pipeline.
pub fn build_redo_plan(
    original_plan: &Plan,
    reports: &[StepReport],
    restorers: &[&dyn Restorer],
    clock: &dyn Clock,
) -> Result<Plan> {
    let now_ms = clock.now_ms();
    let mut steps = Vec::new();

    for report in reports {
        if report.outcome != StepOutcome::Done {
            continue;
        }
        let Some(redo) = &report.redo else {
            continue;
        };

        let orig_step = original_plan
            .steps
            .iter()
            .find(|s| s.change.target == report.target);

        // If the original undone step was a rename (`old_path -> new_path`), redo swaps `target`
        // and `from` so the restorer writes/recreates `new_path` (`from`) and recycles `old_path`
        // (`target`) atomically.
        let (redo_target, redo_kind, is_rename_redo) = match (orig_step, &report.target) {
            (
                Some(PlanStep {
                    change:
                        Change {
                            kind: ChangeKind::Renamed { from: old_path },
                            ..
                        },
                    ..
                }),
                Target::File { path: new_path },
            ) if !paths_equal_ci(old_path, new_path) => (
                Target::File {
                    path: old_path.clone(),
                },
                ChangeKind::Renamed {
                    from: new_path.clone(),
                },
                true,
            ),
            (
                Some(PlanStep {
                    change:
                        Change {
                            kind: ChangeKind::Renamed { from: old_path },
                            ..
                        },
                    ..
                }),
                Target::Dir { path: new_path },
            ) if !paths_equal_ci(old_path, new_path) => (
                Target::Dir {
                    path: old_path.clone(),
                },
                ChangeKind::Renamed {
                    from: new_path.clone(),
                },
                true,
            ),
            _ => (
                report.target.clone(),
                redo_change_kind(&report.target, redo),
                false,
            ),
        };

        let change = Change {
            target: redo_target.clone(),
            kind: redo_kind.clone(),
            attribution: Attribution::Agent {
                actors: vec!["sysundo-redo".to_string()],
            },
            first_ms: now_ms,
            last_ms: now_ms,
            drift_before_checkpoint: false,
        };

        if let Some(reason) = target_denied(&redo_target, Some(&redo_kind)) {
            steps.push(PlanStep {
                change,
                action: RestoreAction::Skip,
                class: Class::None(reason.clone()),
                now: Fingerprint::Unknown,
                blocked: Some(reason),
            });
            continue;
        }

        let (mut action, mut class) = if is_rename_redo {
            match (&redo_target, redo.clone()) {
                (Target::File { .. }, from @ (PreImage::Blob(_) | PreImage::Snapshot { .. })) => {
                    (RestoreAction::WriteFile { from }, Class::Exact)
                }
                (Target::Dir { .. }, _) => (RestoreAction::MakeDir, Class::Exact),
                (_, other) => redo_action_and_class(&redo_target, other),
            }
        } else {
            redo_action_and_class(&redo_target, redo.clone())
        };
        let mut blocked = match &class {
            Class::None(reason) => Some(reason.clone()),
            _ => None,
        };

        if matches!(action, RestoreAction::DeleteRegKey)
            && let Target::RegKey { hive, key } = &redo_target
            && let Some(why) = denylist::reg_has_denied_descendant(*hive, key)
        {
            let reason = format!("denied: subtree contains {why}");
            action = RestoreAction::Skip;
            class = Class::None(reason.clone());
            blocked = Some(reason);
        }

        let kind = target_kind(&redo_target);
        let now = if matches!(action, RestoreAction::Skip) {
            Fingerprint::Unknown
        } else if let Some(restorer) = find_restorer(restorers, kind) {
            if let Some(from_target) = rename_source_target(&redo_target, &redo_kind) {
                let from_fp = restorer.fingerprint(&from_target)?;
                if from_fp != Fingerprint::Absent && from_fp != Fingerprint::Unknown {
                    append_block(&mut blocked, "drift: rename destination already exists");
                }
            }
            restorer.fingerprint(&redo_target)?
        } else {
            Fingerprint::Unknown
        };

        steps.push(PlanStep {
            change,
            action,
            class,
            now,
            blocked,
        });
    }

    sort_steps(&mut steps);

    Ok(Plan {
        id: next_id_from(clock),
        checkpoint: original_plan.checkpoint.clone(),
        created_ms: now_ms,
        steps,
    })
}

fn redo_change_kind(target: &Target, redo: &PreImage) -> ChangeKind {
    match (target, redo) {
        (_, PreImage::Absent) => ChangeKind::Created,
        (Target::Clipboard | Target::Window { .. } | Target::Process { .. }, _) => {
            ChangeKind::StateChanged
        }
        _ => ChangeKind::Modified,
    }
}

fn redo_action_and_class(target: &Target, redo: PreImage) -> (RestoreAction, Class) {
    match (target, redo) {
        (Target::File { .. }, PreImage::Absent) => (RestoreAction::Recycle, Class::Exact),
        (Target::File { .. }, from @ (PreImage::Blob(_) | PreImage::Snapshot { .. })) => {
            (RestoreAction::WriteFile { from }, Class::Exact)
        }
        (Target::Dir { .. }, PreImage::Absent) => (RestoreAction::Recycle, Class::Exact),
        (Target::Dir { .. }, _) => (RestoreAction::MakeDir, Class::Exact),
        (Target::RegValue { .. }, PreImage::RegBlob(from) | PreImage::Blob(from)) => {
            (RestoreAction::SetRegValue { from }, Class::Exact)
        }
        (Target::RegValue { .. }, PreImage::Absent) => {
            (RestoreAction::DeleteRegValue, Class::Exact)
        }
        (Target::RegKey { .. }, PreImage::Blob(from)) => {
            (RestoreAction::RestoreRegKey { from }, Class::Exact)
        }
        (Target::RegKey { .. }, PreImage::Absent) => (RestoreAction::DeleteRegKey, Class::Exact),
        (Target::Clipboard, PreImage::Blob(from)) => {
            (RestoreAction::SetClipboard { from }, Class::BestEffort)
        }
        _ => (
            RestoreAction::Skip,
            Class::None("redo not supported for this target/pre-image".to_string()),
        ),
    }
}

fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    denylist::normalize_path(a) == denylist::normalize_path(b)
}

fn rename_source_target(target: &Target, kind: &ChangeKind) -> Option<Target> {
    let ChangeKind::Renamed { from } = kind else {
        return None;
    };
    match target {
        Target::File { path } if !paths_equal_ci(path, from) => {
            Some(Target::File { path: from.clone() })
        }
        Target::Dir { path } if !paths_equal_ci(path, from) => {
            Some(Target::Dir { path: from.clone() })
        }
        _ => None,
    }
}

fn find_restorer<'a>(restorers: &'a [&'a dyn Restorer], kind: Kind) -> Option<&'a dyn Restorer> {
    restorers.iter().copied().find(|r| r.kind() == kind)
}

fn matches_attribution(attr: &Attribution, scope: &Scope) -> bool {
    match attr {
        Attribution::Agent { actors } | Attribution::Mixed { actors, .. } => match &scope.actor {
            Some(wanted) => actors.iter().any(|a| a.eq_ignore_ascii_case(wanted)),
            None => true,
        },
        Attribution::Other { .. } | Attribution::Unattributed => scope.all && scope.actor.is_none(),
    }
}

fn apply_block_rules(step: &mut PlanStep) {
    if let Class::None(reason) = &step.class {
        step.action = RestoreAction::Skip;
        append_block(&mut step.blocked, reason);
        return;
    }

    if matches!(step.action, RestoreAction::CloseWindows) {
        append_block(&mut step.blocked, "requires --close-new");
    }

    if let Attribution::Mixed { actors, images } = &step.change.attribution {
        let reason = format!(
            "mixed: agent ({}) and other ({})",
            actors.join(", "),
            images.join(", ")
        );
        append_block(&mut step.blocked, &reason);
    }

    if step.change.drift_before_checkpoint {
        append_block(
            &mut step.blocked,
            "drift: changed between snapshot and checkpoint",
        );
    }
}

fn append_block(slot: &mut Option<String>, reason: &str) {
    match slot {
        Some(existing) => {
            if !existing.split("; ").any(|part| part == reason) {
                existing.push_str("; ");
                existing.push_str(reason);
            }
        }
        None => *slot = Some(reason.to_string()),
    }
}

fn unoverridden_blocks<'a>(blocked: &'a str, scope: &Scope) -> Vec<&'a str> {
    blocked
        .split("; ")
        .filter(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return false;
            }
            let lower = trimmed.to_ascii_lowercase();
            if (lower.starts_with("mixed") || lower.starts_with("drift")) && scope.force {
                return false;
            }
            if lower == "requires --close-new" && scope.close_new {
                return false;
            }
            true
        })
        .collect()
}

fn sort_steps(steps: &mut [PlanStep]) {
    steps.sort_by(|a, b| step_sort_key(a).cmp(&step_sort_key(b)));
}

/// Phase order from spec:
/// 0. MakeDir (shallowest first)
/// 1. WriteFile (non-rename)
/// 2. Renames (`ChangeKind::Renamed`: files first, then dirs deepest-first so recycled parent dirs are empty)
/// 3. Recycle (deepest first, files before dirs)
/// 4. Registry (`RestoreRegKey` shallowest -> `SetRegValue` shallowest -> `DeleteRegValue` -> `DeleteRegKey` deepest)
/// 5. PlaceWindow
/// 6. SetClipboard
/// 7. CloseWindows
/// 8. Skip / denied / Class::None
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct StepKey<'a> {
    phase: u8,
    sub_order: u8,
    depth_key: usize,
    target: &'a Target,
}

fn step_sort_key(step: &PlanStep) -> StepKey<'_> {
    if matches!(step.action, RestoreAction::Skip) || matches!(step.class, Class::None(_)) {
        return StepKey {
            phase: 8,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        };
    }

    if matches!(step.change.kind, ChangeKind::Renamed { .. }) {
        let (sub_order, depth_key) = match &step.change.target {
            Target::File { .. } => (0, 0),
            Target::Dir { .. } => (1, usize::MAX - target_path_depth(&step.change.target)),
            _ => (2, 0),
        };
        return StepKey {
            phase: 2,
            sub_order,
            depth_key,
            target: &step.change.target,
        };
    }

    match &step.action {
        RestoreAction::MakeDir => StepKey {
            phase: 0,
            sub_order: 0,
            depth_key: target_path_depth(&step.change.target),
            target: &step.change.target,
        },
        RestoreAction::WriteFile { .. } => StepKey {
            phase: 1,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        },
        RestoreAction::Recycle => {
            let depth = target_path_depth(&step.change.target);
            let sub = match step.change.target {
                Target::File { .. } => 0,
                Target::Dir { .. } => 1,
                _ => 2,
            };
            StepKey {
                phase: 3,
                sub_order: sub,
                depth_key: usize::MAX - depth,
                target: &step.change.target,
            }
        }
        RestoreAction::RestoreRegKey { .. } => StepKey {
            phase: 4,
            sub_order: 0,
            depth_key: target_reg_depth(&step.change.target),
            target: &step.change.target,
        },
        RestoreAction::SetRegValue { .. } => StepKey {
            phase: 4,
            sub_order: 1,
            depth_key: target_reg_depth(&step.change.target),
            target: &step.change.target,
        },
        RestoreAction::DeleteRegValue => StepKey {
            phase: 4,
            sub_order: 2,
            depth_key: usize::MAX - target_reg_depth(&step.change.target),
            target: &step.change.target,
        },
        RestoreAction::DeleteRegKey => StepKey {
            phase: 4,
            sub_order: 3,
            depth_key: usize::MAX - target_reg_depth(&step.change.target),
            target: &step.change.target,
        },
        RestoreAction::PlaceWindow { .. } => StepKey {
            phase: 5,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        },
        RestoreAction::SetClipboard { .. } => StepKey {
            phase: 6,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        },
        RestoreAction::CloseWindows => StepKey {
            phase: 7,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        },
        RestoreAction::Skip => StepKey {
            phase: 8,
            sub_order: 0,
            depth_key: 0,
            target: &step.change.target,
        },
    }
}

fn target_path_depth(target: &Target) -> usize {
    match target {
        Target::File { path } | Target::Dir { path } => path_depth(path),
        _ => 0,
    }
}

fn path_depth(path: &Path) -> usize {
    path.to_string_lossy()
        .replace('/', "\\")
        .split('\\')
        .filter(|s| !s.is_empty())
        .count()
}

fn target_reg_depth(target: &Target) -> usize {
    match target {
        Target::RegKey { key, .. } | Target::RegValue { key, .. } => key
            .replace('/', "\\")
            .split('\\')
            .filter(|s| !s.is_empty())
            .count(),
        _ => 0,
    }
}

fn matches_only(target: &Target, kind: &ChangeKind, globs: &[String]) -> bool {
    if globs.is_empty() {
        return true;
    }
    let candidates = target_match_strings(target, kind);
    globs
        .iter()
        .any(|pat| candidates.iter().any(|cand| glob_matches(pat, cand)))
}

fn hive_prefix(hive: Hive) -> &'static str {
    match hive {
        Hive::Hkcu => "hkcu",
        Hive::HkcuClasses => "hkcu_classes",
        Hive::HklmSoftware => r"hklm\software",
    }
}

fn target_match_strings(target: &Target, kind: &ChangeKind) -> Vec<String> {
    let mut out = Vec::new();
    match target {
        Target::File { path } | Target::Dir { path } => {
            out.push(path.to_string_lossy().into_owned());
            if let ChangeKind::Renamed { from } = kind {
                out.push(from.to_string_lossy().into_owned());
            }
        }
        Target::RegKey { hive, key } => {
            out.push(format!("{}\\{key}", hive_prefix(*hive)));
            out.push(key.clone());
        }
        Target::RegValue { hive, key, name } => {
            out.push(format!("{}\\{key}\\{name}", hive_prefix(*hive)));
            out.push(format!("{key}\\{name}"));
        }
        Target::Window { image, title, .. } => {
            out.push(image.clone());
            out.push(title.clone());
        }
        Target::Clipboard => out.push("clipboard".to_string()),
        Target::Process { image, .. } => out.push(image.clone()),
    }
    out
}

/// Case-insensitive path/key glob matcher supporting `**` (any chars incl. `\`), `*` (within a
/// single segment), and `?` (one non-separator char). A pattern without separators also matches
/// against the final path segment (basename).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat = pattern.replace('/', "\\").to_lowercase();
    let txt = text.replace('/', "\\").to_lowercase();
    let txt = txt.strip_prefix(r"\\?\").unwrap_or(&txt);

    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    if glob_dp(&p, &t) {
        return true;
    }
    if !pat.contains('\\')
        && let Some(base) = txt.rsplit('\\').next()
    {
        let b: Vec<char> = base.chars().collect();
        return glob_dp(&p, &b);
    }
    false
}

fn glob_dp(p: &[char], t: &[char]) -> bool {
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    glob_rec(p, t, 0, 0, &mut memo)
}

fn glob_rec(p: &[char], t: &[char], pi: usize, ti: usize, memo: &mut [Vec<Option<bool>>]) -> bool {
    if let Some(res) = memo[pi][ti] {
        return res;
    }
    let ans = if pi == p.len() {
        ti == t.len()
    } else if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
        // Collapse consecutive '*' beyond '**' and allow matching across path separators.
        let mut next_pi = pi + 2;
        while next_pi < p.len() && p[next_pi] == '*' {
            next_pi += 1;
        }
        // Optional trailing separator after '**' so `**\foo` matches `foo` as well as `a\foo`.
        let skip_sep = next_pi < p.len()
            && p[next_pi] == '\\'
            && glob_rec(p, t, next_pi + 1, ti, memo);
        skip_sep
            || glob_rec(p, t, next_pi, ti, memo)
            || (ti < t.len() && glob_rec(p, t, pi, ti + 1, memo))
    } else if p[pi] == '*' {
        glob_rec(p, t, pi + 1, ti, memo)
            || (ti < t.len() && t[ti] != '\\' && glob_rec(p, t, pi, ti + 1, memo))
    } else if p[pi] == '?' {
        ti < t.len() && t[ti] != '\\' && glob_rec(p, t, pi + 1, ti + 1, memo)
    } else {
        ti < t.len() && p[pi] == t[ti] && glob_rec(p, t, pi + 1, ti + 1, memo)
    };
    memo[pi][ti] = Some(ans);
    ans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{FsStore, RetentionLimits};
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct FixedClock(u128);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u128 {
            self.0
        }
    }

    struct FakeSource {
        kind: Kind,
        changes: Vec<Change>,
    }

    impl ChangeSource for FakeSource {
        fn kind(&self) -> Kind {
            self.kind
        }
        fn capture(&self, _checkpoint: &mut Checkpoint) -> Result<()> {
            Ok(())
        }
        fn changes(&self, _checkpoint: &Checkpoint) -> Result<Vec<Change>> {
            Ok(self.changes.clone())
        }
    }

    #[derive(Clone)]
    struct PlannedSpec {
        action: RestoreAction,
        class: Class,
        blocked: Option<String>,
        redo: Option<PreImage>,
    }

    struct FakeRestorer {
        kind: Kind,
        specs: HashMap<Target, PlannedSpec>,
        fingerprints: Mutex<HashMap<Target, Fingerprint>>,
        apply_blocks: Mutex<HashMap<Target, String>>,
        applied: Mutex<Vec<Target>>,
    }

    impl FakeRestorer {
        fn new(kind: Kind) -> Self {
            Self {
                kind,
                specs: HashMap::new(),
                fingerprints: Mutex::new(HashMap::new()),
                apply_blocks: Mutex::new(HashMap::new()),
                applied: Mutex::new(Vec::new()),
            }
        }
        fn with_target(
            mut self,
            target: Target,
            fp: Fingerprint,
            action: RestoreAction,
            class: Class,
            blocked: Option<&str>,
            redo: Option<PreImage>,
        ) -> Self {
            self.fingerprints.lock().unwrap().insert(target.clone(), fp);
            self.specs.insert(
                target,
                PlannedSpec {
                    action,
                    class,
                    blocked: blocked.map(str::to_owned),
                    redo,
                },
            );
            self
        }
        fn set_fingerprint(&self, target: &Target, fp: Fingerprint) {
            self.fingerprints.lock().unwrap().insert(target.clone(), fp);
        }
        fn set_apply_block(&self, target: &Target, reason: &str) {
            self.apply_blocks
                .lock()
                .unwrap()
                .insert(target.clone(), reason.to_string());
        }
        fn applied(&self) -> Vec<Target> {
            self.applied.lock().unwrap().clone()
        }
    }

    impl Restorer for FakeRestorer {
        fn kind(&self) -> Kind {
            self.kind
        }
        fn plan_step(&self, _checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep> {
            let spec = self.specs.get(&change.target).cloned().unwrap_or(PlannedSpec {
                action: RestoreAction::Skip,
                class: Class::None("unplanned in fake".into()),
                blocked: Some("unplanned".into()),
                redo: None,
            });
            let now = self.fingerprint(&change.target)?;
            Ok(PlanStep {
                change: change.clone(),
                action: spec.action,
                class: spec.class,
                now,
                blocked: spec.blocked,
            })
        }
        fn fingerprint(&self, target: &Target) -> Result<Fingerprint> {
            Ok(self
                .fingerprints
                .lock()
                .unwrap()
                .get(target)
                .cloned()
                .unwrap_or(Fingerprint::Unknown))
        }
        fn check_apply_block(&self, step: &PlanStep) -> Option<String> {
            self.apply_blocks
                .lock()
                .unwrap()
                .get(&step.change.target)
                .cloned()
        }
        fn apply(&self, step: &PlanStep) -> StepReport {
            self.applied.lock().unwrap().push(step.change.target.clone());
            let redo = self
                .specs
                .get(&step.change.target)
                .and_then(|s| s.redo.clone());
            StepReport {
                target: step.change.target.clone(),
                outcome: StepOutcome::Done,
                redo,
            }
        }
    }

    struct MemStore {
        records: Mutex<Vec<(Id, Vec<StepReport>)>>,
    }

    impl MemStore {
        fn new() -> Self {
            Self {
                records: Mutex::new(Vec::new()),
            }
        }
    }

    impl Store for MemStore {
        fn put(&self, _bytes: &[u8]) -> Result<BlobHash> {
            Ok("0".repeat(64))
        }
        fn put_file(&self, _path: &Path) -> Result<BlobHash> {
            Ok("0".repeat(64))
        }
        fn get(&self, _hash: &str) -> Result<Vec<u8>> {
            Ok(vec![])
        }
        fn save_checkpoint(&self, _checkpoint: &Checkpoint) -> Result<()> {
            Ok(())
        }
        fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
            Ok(vec![])
        }
        fn save_plan(&self, _plan: &Plan) -> Result<()> {
            Ok(())
        }
        fn load_plan(&self, _id: &str) -> Result<Plan> {
            Err("not found".into())
        }
        fn record(&self, plan: &Plan, reports: &[StepReport]) -> Result<()> {
            self.records
                .lock()
                .unwrap()
                .push((plan.id.clone(), reports.to_vec()));
            Ok(())
        }
        fn gc(&self) -> Result<u64> {
            Ok(0)
        }
    }

    fn dummy_checkpoint() -> Checkpoint {
        Checkpoint {
            id: "cp-1".into(),
            name: Some("start".into()),
            at_ms: 1_000,
            tier: Tier::B,
            actors: vec![Actor {
                name: "claude".into(),
                pids: vec![10],
                session: None,
            }],
            marks: vec![],
            snapshots: vec![],
            manifests: vec![],
            registry: None,
            app_state: None,
        }
    }

    fn file_target(p: &str) -> Target {
        Target::File {
            path: PathBuf::from(p),
        }
    }

    fn dir_target(p: &str) -> Target {
        Target::Dir {
            path: PathBuf::from(p),
        }
    }

    fn fp_val(s: &str) -> Fingerprint {
        Fingerprint::Value(s.to_string())
    }

    fn change(target: Target, kind: ChangeKind, attribution: Attribution) -> Change {
        Change {
            target,
            kind,
            attribution,
            first_ms: 1_500,
            last_ms: 1_500,
            drift_before_checkpoint: false,
        }
    }

    #[test]
    fn scope_filters_attribution_actor_kinds_and_only_globs() {
        let cp = dummy_checkpoint();
        let f_claude = file_target(r"C:\proj\src\lib.rs");
        let f_gemini = file_target(r"C:\proj\README.md");
        let f_other = file_target(r"C:\proj\notes.txt");
        let f_unattr = file_target(r"C:\proj\draft.rs");
        let r_agent = Target::RegValue {
            hive: Hive::Hkcu,
            key: r"Software\MyApp".into(),
            name: "Theme".into(),
        };

        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![
                change(
                    f_claude.clone(),
                    ChangeKind::Modified,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
                change(
                    f_gemini.clone(),
                    ChangeKind::Modified,
                    Attribution::Agent {
                        actors: vec!["gemini".into()],
                    },
                ),
                change(
                    f_other.clone(),
                    ChangeKind::Modified,
                    Attribution::Other {
                        images: vec!["notepad.exe".into()],
                    },
                ),
                change(f_unattr.clone(), ChangeKind::Modified, Attribution::Unattributed),
            ],
        };
        let reg_src = FakeSource {
            kind: Kind::Reg,
            changes: vec![change(
                r_agent.clone(),
                ChangeKind::Modified,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };

        let fs_rest = FakeRestorer::new(Kind::Fs)
            .with_target(
                f_claude.clone(),
                fp_val("v1"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("a".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                f_gemini.clone(),
                fp_val("v1"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("b".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                f_other.clone(),
                fp_val("v1"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("c".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                f_unattr.clone(),
                fp_val("v1"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("d".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            );
        let reg_rest = FakeRestorer::new(Kind::Reg).with_target(
            r_agent.clone(),
            fp_val("dark"),
            RestoreAction::SetRegValue {
                from: "e".repeat(64),
            },
            Class::Exact,
            None,
            None,
        );

        let sources: [&dyn ChangeSource; 2] = [&fs_src, &reg_src];
        let restorers: [&dyn Restorer; 2] = [&fs_rest, &reg_rest];
        let clock = FixedClock(2_000);

        // Default scope: Agent only (excludes Other and Unattributed).
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &clock).unwrap();
        let targets: Vec<&Target> = plan.steps.iter().map(|s| &s.change.target).collect();
        assert_eq!(targets, vec![&f_gemini, &f_claude, &r_agent]);

        // --all includes Other and Unattributed.
        let all_scope = Scope {
            all: true,
            ..Scope::default()
        };
        let plan_all = build_plan_with_clock(&cp, &sources, &restorers, &all_scope, &clock).unwrap();
        assert_eq!(plan_all.steps.len(), 5);

        // --actor claude filters to claude only (even if --all is also set).
        let actor_scope = Scope {
            all: true,
            actor: Some("CLAUDE".into()),
            ..Scope::default()
        };
        let plan_actor =
            build_plan_with_clock(&cp, &sources, &restorers, &actor_scope, &clock).unwrap();
        let targets: Vec<&Target> = plan_actor.steps.iter().map(|s| &s.change.target).collect();
        assert_eq!(targets, vec![&f_claude, &r_agent]);

        // --kind fs + --only *.rs
        let only_scope = Scope {
            all: true,
            kinds: vec![Kind::Fs],
            only: vec!["*.rs".into()],
            ..Scope::default()
        };
        let plan_only =
            build_plan_with_clock(&cp, &sources, &restorers, &only_scope, &clock).unwrap();
        let targets: Vec<&Target> = plan_only.steps.iter().map(|s| &s.change.target).collect();
        assert_eq!(targets, vec![&f_unattr, &f_claude]);
    }

    #[test]
    fn step_ordering_matches_spec() {
        let cp = dummy_checkpoint();

        let dir_parent = dir_target(r"C:\work\a");
        let dir_child = dir_target(r"C:\work\a\b");
        let file_write = file_target(r"C:\work\a\b\restored.txt");
        let file_renamed = file_target(r"C:\work\new_name.txt");
        let dir_renamed_parent = dir_target(r"C:\work\rnew");
        let dir_renamed_child = dir_target(r"C:\work\rnew\sub");
        let file_created_deep = file_target(r"C:\work\tmp\inner\new.txt");
        let dir_created_deep = dir_target(r"C:\work\tmp\inner");
        let dir_created_shallow = dir_target(r"C:\work\tmp");
        let reg_restore_key_parent = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\App\Restored".into(),
        };
        let reg_restore_key_child = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\App\Restored\Child".into(),
        };
        let reg_set = Target::RegValue {
            hive: Hive::Hkcu,
            key: r"Software\App".into(),
            name: "V".into(),
        };
        let reg_del_val = Target::RegValue {
            hive: Hive::Hkcu,
            key: r"Software\App".into(),
            name: "Extra".into(),
        };
        let reg_del_key_parent = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\App\Created".into(),
        };
        let reg_del_key_child = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\App\Created\Sub".into(),
        };
        let win = Target::Window {
            image: "notepad.exe".into(),
            class: "Notepad".into(),
            title: "Untitled".into(),
        };
        let clip = Target::Clipboard;
        let proc_new = Target::Process {
            pid: 9999,
            image: "calc.exe".into(),
        };
        let denied_file = file_target(r"C:\Users\User\Tools\sing-box\config.json");

        let agent = || Attribution::Agent {
            actors: vec!["claude".into()],
        };

        // Feed in deliberately scrambled order.
        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![
                change(denied_file.clone(), ChangeKind::Modified, agent()),
                change(dir_created_shallow.clone(), ChangeKind::Created, agent()),
                change(dir_created_deep.clone(), ChangeKind::Created, agent()),
                change(file_created_deep.clone(), ChangeKind::Created, agent()),
                change(
                    dir_renamed_parent.clone(),
                    ChangeKind::Renamed {
                        from: PathBuf::from(r"C:\work\rold"),
                    },
                    agent(),
                ),
                change(
                    dir_renamed_child.clone(),
                    ChangeKind::Renamed {
                        from: PathBuf::from(r"C:\work\rold\sub"),
                    },
                    agent(),
                ),
                change(
                    file_renamed.clone(),
                    ChangeKind::Renamed {
                        from: PathBuf::from(r"C:\work\old_name.txt"),
                    },
                    agent(),
                ),
                change(file_write.clone(), ChangeKind::Modified, agent()),
                change(dir_child.clone(), ChangeKind::Deleted, agent()),
                change(dir_parent.clone(), ChangeKind::Deleted, agent()),
            ],
        };
        let reg_src = FakeSource {
            kind: Kind::Reg,
            changes: vec![
                change(reg_del_key_parent.clone(), ChangeKind::Created, agent()),
                change(reg_del_key_child.clone(), ChangeKind::Created, agent()),
                change(reg_del_val.clone(), ChangeKind::Created, agent()),
                change(reg_set.clone(), ChangeKind::Modified, agent()),
                change(reg_restore_key_child.clone(), ChangeKind::Deleted, agent()),
                change(reg_restore_key_parent.clone(), ChangeKind::Deleted, agent()),
            ],
        };
        let win_src = FakeSource {
            kind: Kind::Windows,
            changes: vec![change(win.clone(), ChangeKind::StateChanged, agent())],
        };
        let clip_src = FakeSource {
            kind: Kind::Clipboard,
            changes: vec![change(clip.clone(), ChangeKind::StateChanged, agent())],
        };
        let proc_src = FakeSource {
            kind: Kind::Processes,
            changes: vec![change(proc_new.clone(), ChangeKind::StateChanged, agent())],
        };

        let fs_rest = FakeRestorer::new(Kind::Fs)
            .with_target(dir_parent.clone(), Fingerprint::Absent, RestoreAction::MakeDir, Class::Exact, None, None)
            .with_target(dir_child.clone(), Fingerprint::Absent, RestoreAction::MakeDir, Class::Exact, None, None)
            .with_target(
                file_write.clone(),
                fp_val("now"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("1".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                file_renamed.clone(),
                fp_val("now"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("2".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(dir_renamed_parent.clone(), fp_val("d1"), RestoreAction::MakeDir, Class::Exact, None, None)
            .with_target(dir_renamed_child.clone(), fp_val("d2"), RestoreAction::MakeDir, Class::Exact, None, None)
            .with_target(file_created_deep.clone(), fp_val("now"), RestoreAction::Recycle, Class::Exact, None, None)
            .with_target(dir_created_deep.clone(), fp_val("now"), RestoreAction::Recycle, Class::Exact, None, None)
            .with_target(dir_created_shallow.clone(), fp_val("now"), RestoreAction::Recycle, Class::Exact, None, None);

        let reg_rest = FakeRestorer::new(Kind::Reg)
            .with_target(
                reg_restore_key_parent.clone(),
                Fingerprint::Absent,
                RestoreAction::RestoreRegKey {
                    from: "4".repeat(64),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                reg_restore_key_child.clone(),
                Fingerprint::Absent,
                RestoreAction::RestoreRegKey {
                    from: "5".repeat(64),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                reg_set.clone(),
                fp_val("new"),
                RestoreAction::SetRegValue {
                    from: "6".repeat(64),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(reg_del_val.clone(), fp_val("x"), RestoreAction::DeleteRegValue, Class::Exact, None, None)
            .with_target(reg_del_key_parent.clone(), fp_val("k"), RestoreAction::DeleteRegKey, Class::Exact, None, None)
            .with_target(reg_del_key_child.clone(), fp_val("k"), RestoreAction::DeleteRegKey, Class::Exact, None, None);

        let win_rest = FakeRestorer::new(Kind::Windows).with_target(
            win.clone(),
            Fingerprint::Unknown,
            RestoreAction::PlaceWindow {
                rect: (0, 0, 800, 600),
                show_cmd: 1,
            },
            Class::BestEffort,
            None,
            None,
        );
        let clip_rest = FakeRestorer::new(Kind::Clipboard).with_target(
            clip.clone(),
            Fingerprint::Unknown,
            RestoreAction::SetClipboard {
                from: "3".repeat(64),
            },
            Class::BestEffort,
            None,
            None,
        );
        let proc_rest = FakeRestorer::new(Kind::Processes).with_target(
            proc_new.clone(),
            Fingerprint::Unknown,
            RestoreAction::CloseWindows,
            Class::BestEffort,
            None,
            None,
        );

        let sources: [&dyn ChangeSource; 5] = [&proc_src, &clip_src, &win_src, &reg_src, &fs_src];
        let restorers: [&dyn Restorer; 5] = [&fs_rest, &reg_rest, &win_rest, &clip_rest, &proc_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(5_000)).unwrap();

        let ordered: Vec<Target> = plan.steps.into_iter().map(|s| s.change.target).collect();
        assert_eq!(
            ordered,
            vec![
                dir_parent,
                dir_child,
                file_write,
                file_renamed,
                dir_renamed_child,
                dir_renamed_parent,
                file_created_deep,
                dir_created_deep,
                dir_created_shallow,
                reg_restore_key_parent,
                reg_restore_key_child,
                reg_set,
                reg_del_val,
                reg_del_key_child,
                reg_del_key_parent,
                win,
                clip,
                proc_new,
                denied_file,
            ]
        );
    }

    #[test]
    fn block_rules_and_force_override_boundaries() {
        let cp = dummy_checkpoint();

        let f_mixed = file_target(r"C:\work\mixed.txt");
        let f_drift = file_target(r"C:\work\drift.txt");
        let f_in_use = file_target(r"C:\work\locked.txt");
        let f_over_50mb = file_target(r"C:\work\huge.bin");
        let f_denied = file_target(r"C:\Users\User\Tools\sing-box\config.json");
        let p_proxy = Target::Process {
            pid: 55,
            image: r"C:\Users\User\Tools\sing-box\proxy-tray.exe".into(),
        };
        let p_calc = Target::Process {
            pid: 56,
            image: "calc.exe".into(),
        };

        let mut drift_change = change(
            f_drift.clone(),
            ChangeKind::Modified,
            Attribution::Agent {
                actors: vec!["claude".into()],
            },
        );
        drift_change.drift_before_checkpoint = true;

        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![
                change(
                    f_mixed.clone(),
                    ChangeKind::Modified,
                    Attribution::Mixed {
                        actors: vec!["claude".into()],
                        images: vec!["notepad.exe".into()],
                    },
                ),
                drift_change,
                // Both Mixed AND in-use: --force must NOT override in-use!
                change(
                    f_in_use.clone(),
                    ChangeKind::Modified,
                    Attribution::Mixed {
                        actors: vec!["claude".into()],
                        images: vec!["word.exe".into()],
                    },
                ),
                change(
                    f_over_50mb.clone(),
                    ChangeKind::Modified,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
                change(
                    f_denied.clone(),
                    ChangeKind::Modified,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
            ],
        };
        let proc_src = FakeSource {
            kind: Kind::Processes,
            changes: vec![
                change(
                    p_proxy.clone(),
                    ChangeKind::StateChanged,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
                change(
                    p_calc.clone(),
                    ChangeKind::StateChanged,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
            ],
        };

        let fs_rest = FakeRestorer::new(Kind::Fs)
            .with_target(
                f_mixed.clone(),
                fp_val("a"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("1".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                f_drift.clone(),
                fp_val("b"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("2".repeat(64)),
                },
                Class::Exact,
                None,
                None,
            )
            .with_target(
                f_in_use.clone(),
                fp_val("c"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob("3".repeat(64)),
                },
                Class::Exact,
                Some("in use: word.exe"),
                None,
            )
            .with_target(
                f_over_50mb.clone(),
                fp_val("d"),
                RestoreAction::Skip,
                Class::None("over 50 MB".into()),
                None,
                None,
            );
        let proc_rest = FakeRestorer::new(Kind::Processes).with_target(
            p_calc.clone(),
            Fingerprint::Unknown,
            RestoreAction::CloseWindows,
            Class::BestEffort,
            None,
            None,
        );

        let sources: [&dyn ChangeSource; 2] = [&fs_src, &proc_src];
        let restorers: [&dyn Restorer; 2] = [&fs_rest, &proc_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(10_000)).unwrap();

        // Denied items show as Class::None("denied: ...").
        let denied_step = plan.steps.iter().find(|s| s.change.target == f_denied).unwrap();
        assert!(matches!(&denied_step.class, Class::None(m) if m.starts_with("denied: ADR-006")));
        let proxy_step = plan.steps.iter().find(|s| s.change.target == p_proxy).unwrap();
        assert!(matches!(&proxy_step.class, Class::None(m) if m.starts_with("denied:")));

        // Apply without --force or --close-new: everything blocked is refused.
        let store = MemStore::new();
        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert!(reports.iter().all(|r| matches!(r.outcome, StepOutcome::Refused(_))));
        assert!(fs_rest.applied().is_empty());
        assert!(proc_rest.applied().is_empty());

        // Apply WITH --force and --close-new:
        // - f_mixed, f_drift, p_calc succeed
        // - f_in_use, f_over_50mb, f_denied, p_proxy remain REFUSED!
        let force_scope = Scope {
            force: true,
            close_new: true,
            ..Scope::default()
        };
        let reports = apply_plan(&plan, &restorers, &store, &force_scope).unwrap();
        let outcome_of = |t: &Target| -> &StepOutcome {
            &reports.iter().find(|r| &r.target == t).unwrap().outcome
        };
        assert_eq!(outcome_of(&f_mixed), &StepOutcome::Done);
        assert_eq!(outcome_of(&f_drift), &StepOutcome::Done);
        assert_eq!(outcome_of(&p_calc), &StepOutcome::Done);
        assert!(matches!(outcome_of(&f_in_use), StepOutcome::Refused(m) if m.contains("in use")));
        assert!(matches!(outcome_of(&f_over_50mb), StepOutcome::Refused(m) if m.contains("50 MB")));
        assert!(matches!(outcome_of(&f_denied), StepOutcome::Refused(m) if m.contains("ADR-006")));
        assert!(matches!(outcome_of(&p_proxy), StepOutcome::Refused(m) if m.contains("denied")));
    }

    #[test]
    fn fingerprint_recheck_refuses_mutated_target_unless_forced() {
        let cp = dummy_checkpoint();
        let f = file_target(r"C:\work\edited.txt");
        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![change(
                f.clone(),
                ChangeKind::Modified,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let fs_rest = FakeRestorer::new(Kind::Fs).with_target(
            f.clone(),
            Fingerprint::File {
                size: 10,
                mtime: 100,
                file_id: 1,
                hash: None,
            },
            RestoreAction::WriteFile {
                from: PreImage::Blob("a".repeat(64)),
            },
            Class::Exact,
            None,
            Some(PreImage::Blob("b".repeat(64))),
        );

        let sources: [&dyn ChangeSource; 1] = [&fs_src];
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(3_000)).unwrap();

        // Simulate the person editing the file between preview and --apply.
        fs_rest.set_fingerprint(
            &f,
            Fingerprint::File {
                size: 12,
                mtime: 200,
                file_id: 1,
                hash: None,
            },
        );

        let store = MemStore::new();
        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(reports.len(), 1);
        assert!(matches!(&reports[0].outcome, StepOutcome::Refused(m) if m.contains("changed since preview")));
        assert!(fs_rest.applied().is_empty());

        // With --force, apply proceeds and records the redo blob.
        let force_scope = Scope {
            force: true,
            ..Scope::default()
        };
        let reports = apply_plan(&plan, &restorers, &store, &force_scope).unwrap();
        assert_eq!(reports[0].outcome, StepOutcome::Done);
        assert_eq!(reports[0].redo, Some(PreImage::Blob("b".repeat(64))));
        assert_eq!(fs_rest.applied(), vec![f]);
    }

    #[test]
    fn redo_plan_roundtrip_and_store_recording() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sysundo-plan-redo-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let clock = Arc::new(FixedClock(4_000));
        let store = FsStore::open_with(&dir, clock.clone(), RetentionLimits::default()).unwrap();
        let cp = dummy_checkpoint();
        store.save_checkpoint(&cp).unwrap();

        let f = file_target(r"C:\work\file.txt");
        let pre_hash = store.put(b"before").unwrap();
        let post_hash = store.put(b"after").unwrap();

        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![change(
                f.clone(),
                ChangeKind::Modified,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let fs_rest = FakeRestorer::new(Kind::Fs).with_target(
            f.clone(),
            fp_val("after"),
            RestoreAction::WriteFile {
                from: PreImage::Blob(pre_hash),
            },
            Class::Exact,
            None,
            Some(PreImage::Blob(post_hash.clone())),
        );

        let sources: [&dyn ChangeSource; 1] = [&fs_src];
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), clock.as_ref()).unwrap();
        store.save_plan(&plan).unwrap();

        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(reports[0].outcome, StepOutcome::Done);

        // Now fingerprint reflects restored ("before") state; build redo plan and apply it.
        fs_rest.set_fingerprint(&f, fp_val("before"));
        let redo_plan = build_redo_plan(&plan, &reports, &restorers, clock.as_ref()).unwrap();
        assert_eq!(redo_plan.steps.len(), 1);
        assert_eq!(
            redo_plan.steps[0].action,
            RestoreAction::WriteFile {
                from: PreImage::Blob(post_hash)
            }
        );

        let redo_reports = apply_plan(&redo_plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(redo_reports[0].outcome, StepOutcome::Done);
        assert_eq!(store.journal_entries().unwrap().len(), 3); // checkpoint + undo + redo

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_matcher_handles_windows_paths_wildcards_and_globs() {
        assert!(glob_matches("*.rs", r"C:\proj\src\lib.rs"));
        assert!(glob_matches(r"C:\proj\**\*.rs", r"C:\proj\src\nested\lib.rs"));
        assert!(glob_matches(r"c:/proj/**/lib.rs", r"\\?\C:\proj\lib.rs"));
        assert!(!glob_matches(r"C:\proj\*.rs", r"C:\proj\src\lib.rs"));
        assert!(glob_matches(r"HKCU\Software\MyApp\*", r"hkcu\software\myapp\theme"));
        assert!(glob_matches("file?.txt", r"C:\tmp\file1.txt"));
        assert!(!glob_matches("file?.txt", r"C:\tmp\file10.txt"));
    }

    #[test]
    fn tampered_plan_cannot_bypass_denylist_or_mixed_or_drift() {
        let f_denied = file_target(r"C:\Users\User\Tools\sing-box\config.json");
        let f_rename_from_denied = file_target(r"C:\work\copied.json");
        let f_mixed = file_target(r"C:\work\mixed.txt");
        let f_drift = file_target(r"C:\work\drift.txt");

        let mut drift_chg = change(
            f_drift.clone(),
            ChangeKind::Modified,
            Attribution::Agent {
                actors: vec!["claude".into()],
            },
        );
        drift_chg.drift_before_checkpoint = true;

        // Deliberately clear `blocked` and set `Class::Exact` to simulate a tampered plan file.
        let plan = Plan {
            id: "tampered-1".into(),
            checkpoint: "cp-1".into(),
            created_ms: 1_000,
            steps: vec![
                PlanStep {
                    change: change(
                        f_denied.clone(),
                        ChangeKind::Modified,
                        Attribution::Agent {
                            actors: vec!["claude".into()],
                        },
                    ),
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob("1".repeat(64)),
                    },
                    class: Class::Exact,
                    now: fp_val("v1"),
                    blocked: None,
                },
                PlanStep {
                    change: change(
                        f_rename_from_denied.clone(),
                        ChangeKind::Renamed {
                            from: PathBuf::from(r"C:\Users\User\Tools\sing-box\orig.json"),
                        },
                        Attribution::Agent {
                            actors: vec!["claude".into()],
                        },
                    ),
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob("2".repeat(64)),
                    },
                    class: Class::Exact,
                    now: fp_val("v1"),
                    blocked: None,
                },
                PlanStep {
                    change: change(
                        f_mixed.clone(),
                        ChangeKind::Modified,
                        Attribution::Mixed {
                            actors: vec!["claude".into()],
                            images: vec!["notepad.exe".into()],
                        },
                    ),
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob("3".repeat(64)),
                    },
                    class: Class::Exact,
                    now: fp_val("v1"),
                    blocked: None,
                },
                PlanStep {
                    change: drift_chg,
                    action: RestoreAction::WriteFile {
                        from: PreImage::Blob("4".repeat(64)),
                    },
                    class: Class::Exact,
                    now: fp_val("v1"),
                    blocked: None,
                },
            ],
        };

        let fs_rest = FakeRestorer::new(Kind::Fs)
            .with_target(f_denied.clone(), fp_val("v1"), RestoreAction::Skip, Class::Exact, None, None)
            .with_target(f_rename_from_denied.clone(), fp_val("v1"), RestoreAction::Skip, Class::Exact, None, None)
            .with_target(f_mixed.clone(), fp_val("v1"), RestoreAction::Skip, Class::Exact, None, None)
            .with_target(f_drift.clone(), fp_val("v1"), RestoreAction::Skip, Class::Exact, None, None);
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let store = MemStore::new();

        // Without --force: all 4 refused.
        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert!(reports.iter().all(|r| matches!(r.outcome, StepOutcome::Refused(_))));
        assert!(fs_rest.applied().is_empty());

        // With --force: mixed & drift run, denied & rename-from-denied STILL refused!
        let force = Scope {
            force: true,
            ..Scope::default()
        };
        let reports = apply_plan(&plan, &restorers, &store, &force).unwrap();
        assert!(matches!(reports[0].outcome, StepOutcome::Refused(ref m) if m.contains("ADR-006")));
        assert!(matches!(reports[1].outcome, StepOutcome::Refused(ref m) if m.contains("ADR-006")));
        assert_eq!(reports[2].outcome, StepOutcome::Done);
        assert_eq!(reports[3].outcome, StepOutcome::Done);
        assert_eq!(fs_rest.applied(), vec![f_mixed, f_drift]);
    }

    #[test]
    fn fingerprint_absent_at_preview_refuses_newly_created_file() {
        let cp = dummy_checkpoint();
        let f = file_target(r"C:\work\deleted.txt");
        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![change(
                f.clone(),
                ChangeKind::Deleted,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let fs_rest = FakeRestorer::new(Kind::Fs).with_target(
            f.clone(),
            Fingerprint::Absent,
            RestoreAction::WriteFile {
                from: PreImage::Blob("a".repeat(64)),
            },
            Class::Exact,
            None,
            None,
        );
        let sources: [&dyn ChangeSource; 1] = [&fs_src];
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(100)).unwrap();

        // Someone created a new file at that path after preview.
        fs_rest.set_fingerprint(&f, fp_val("new-user-file"));
        let store = MemStore::new();
        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert!(matches!(reports[0].outcome, StepOutcome::Refused(ref m) if m.contains("changed since preview")));
    }

    #[test]
    fn redo_plan_skips_refused_and_maps_absent_reg_key_and_clipboard() {
        let orig_plan = Plan {
            id: "plan-1".into(),
            checkpoint: "cp-1".into(),
            created_ms: 1_000,
            steps: vec![],
        };
        let f_created = file_target(r"C:\work\created.txt");
        let reg_val = Target::RegValue {
            hive: Hive::Hkcu,
            key: r"Software\App".into(),
            name: "Count".into(),
        };
        let reg_key = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\App\NewSubKey".into(),
        };
        let reg_blob = "a".repeat(64);
        let reg_key_blob = "b".repeat(64);
        let clip_hash = "c".repeat(64);
        let reports = vec![
            StepReport {
                target: f_created.clone(),
                outcome: StepOutcome::Done,
                redo: Some(PreImage::Absent),
            },
            StepReport {
                target: reg_val.clone(),
                outcome: StepOutcome::Done,
                redo: Some(PreImage::RegBlob(reg_blob.clone())),
            },
            StepReport {
                target: reg_key.clone(),
                outcome: StepOutcome::Done,
                redo: Some(PreImage::Blob(reg_key_blob.clone())),
            },
            StepReport {
                target: Target::Clipboard,
                outcome: StepOutcome::Done,
                redo: Some(PreImage::Blob(clip_hash.clone())),
            },
            StepReport {
                target: file_target(r"C:\work\refused.txt"),
                outcome: StepOutcome::Refused("in use".into()),
                redo: Some(PreImage::Absent),
            },
        ];

        let fs_rest = FakeRestorer::new(Kind::Fs);
        let reg_rest = FakeRestorer::new(Kind::Reg);
        let clip_rest = FakeRestorer::new(Kind::Clipboard);
        let restorers: [&dyn Restorer; 3] = [&fs_rest, &reg_rest, &clip_rest];

        let redo = build_redo_plan(&orig_plan, &reports, &restorers, &FixedClock(2_000)).unwrap();
        assert_eq!(redo.steps.len(), 4);
        assert_eq!(redo.steps[0].target_action(), (&f_created, &RestoreAction::Recycle));
        // Phase 4: RestoreRegKey comes BEFORE SetRegValue.
        assert_eq!(
            redo.steps[1].target_action(),
            (&reg_key, &RestoreAction::RestoreRegKey { from: reg_key_blob })
        );
        assert_eq!(
            redo.steps[2].target_action(),
            (&reg_val, &RestoreAction::SetRegValue { from: reg_blob })
        );
        assert_eq!(
            redo.steps[3].target_action(),
            (&Target::Clipboard, &RestoreAction::SetClipboard { from: clip_hash })
        );
    }

    #[test]
    fn rename_undo_guards_from_path_and_redo_carries_swapped_from() {
        let cp = dummy_checkpoint();
        let old_path = PathBuf::from(r"C:\work\rename-src.txt");
        let new_path = PathBuf::from(r"C:\work\rename-dst.txt");
        let old_target = Target::File {
            path: old_path.clone(),
        };
        let new_target = Target::File {
            path: new_path.clone(),
        };
        let pre_hash = "1".repeat(64);
        let redo_hash = "2".repeat(64);

        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![change(
                new_target.clone(),
                ChangeKind::Renamed {
                    from: old_path.clone(),
                },
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let fs_rest = FakeRestorer::new(Kind::Fs)
            .with_target(
                new_target.clone(),
                fp_val("dst-v1"),
                RestoreAction::WriteFile {
                    from: PreImage::Blob(pre_hash),
                },
                Class::Exact,
                None,
                Some(PreImage::Blob(redo_hash.clone())),
            );
        fs_rest.set_fingerprint(&old_target, Fingerprint::Absent);

        let sources: [&dyn ChangeSource; 1] = [&fs_src];
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(100)).unwrap();
        assert!(plan.steps[0].blocked.is_none());

        // If an unrelated file appears at `old_path` after preview, apply refuses without `--force`.
        fs_rest.set_fingerprint(&old_target, fp_val("unrelated-user-file"));
        let store = MemStore::new();
        let refused = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert!(
            matches!(&refused[0].outcome, StepOutcome::Refused(m) if m.contains("rename destination path already exists")),
            "got {:?}",
            refused[0].outcome
        );

        // Once `old_path` is absent again, undo succeeds.
        fs_rest.set_fingerprint(&old_target, Fingerprint::Absent);
        let undo_reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(undo_reports[0].outcome, StepOutcome::Done);

        // After undo: `old_path` exists and `new_path` is absent.
        fs_rest.set_fingerprint(&old_target, fp_val("src-restored"));
        fs_rest.set_fingerprint(&new_target, Fingerprint::Absent);

        // Redo plan swaps `target = old_path` and `kind = Renamed { from: new_path }` so
        // `FsRestorer::apply` restores `new_path` and recycles `old_path`.
        let redo_plan = build_redo_plan(&plan, &undo_reports, &restorers, &FixedClock(200)).unwrap();
        assert_eq!(redo_plan.steps.len(), 1);
        assert_eq!(redo_plan.steps[0].change.target, old_target);
        assert_eq!(
            redo_plan.steps[0].change.kind,
            ChangeKind::Renamed {
                from: new_path.clone()
            }
        );
        assert_eq!(
            redo_plan.steps[0].action,
            RestoreAction::WriteFile {
                from: PreImage::Blob(redo_hash)
            }
        );
        assert_eq!(redo_plan.steps[0].now, fp_val("src-restored"));
        assert!(redo_plan.steps[0].blocked.is_none());

        // Applying redo runs cleanly when `new_path` is absent.
        let redo_reports = apply_plan(&redo_plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(redo_reports[0].outcome, StepOutcome::Done);
    }

    #[test]
    fn delete_reg_key_with_denied_descendant_is_refused_even_with_force() {
        let cp = dummy_checkpoint();
        let ancestor = Target::RegKey {
            hive: Hive::Hkcu,
            key: r"Software\Microsoft\Windows\CurrentVersion".into(),
        };
        let reg_src = FakeSource {
            kind: Kind::Reg,
            changes: vec![change(
                ancestor.clone(),
                ChangeKind::Created,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let reg_rest = FakeRestorer::new(Kind::Reg).with_target(
            ancestor.clone(),
            fp_val("k"),
            RestoreAction::DeleteRegKey,
            Class::Exact,
            None,
            None,
        );
        let sources: [&dyn ChangeSource; 1] = [&reg_src];
        let restorers: [&dyn Restorer; 1] = [&reg_rest];

        // build_plan marks it Class::None("denied: subtree contains ADR-006 ...").
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(100)).unwrap();
        assert_eq!(plan.steps[0].action, RestoreAction::Skip);
        assert!(matches!(&plan.steps[0].class, Class::None(m) if m.contains("ADR-006")));

        // Even a forged/tampered plan with DeleteRegKey + force=true is refused by apply_plan.
        let forged = Plan {
            id: "forged-reg".into(),
            checkpoint: cp.id,
            created_ms: 100,
            steps: vec![PlanStep {
                change: change(
                    ancestor,
                    ChangeKind::Created,
                    Attribution::Agent {
                        actors: vec!["claude".into()],
                    },
                ),
                action: RestoreAction::DeleteRegKey,
                class: Class::Exact,
                now: fp_val("k"),
                blocked: None,
            }],
        };
        let store = MemStore::new();
        let force = Scope {
            force: true,
            ..Scope::default()
        };
        let reports = apply_plan(&forged, &restorers, &store, &force).unwrap();
        assert!(matches!(&reports[0].outcome, StepOutcome::Refused(m) if m.contains("ADR-006")));
        assert!(reg_rest.applied().is_empty());
    }

    #[test]
    fn locked_file_check_surfaces_before_fingerprint_drift() {
        let cp = dummy_checkpoint();
        let f = file_target(r"C:\work\locked.txt");
        let fs_src = FakeSource {
            kind: Kind::Fs,
            changes: vec![change(
                f.clone(),
                ChangeKind::Modified,
                Attribution::Agent {
                    actors: vec!["claude".into()],
                },
            )],
        };
        let fs_rest = FakeRestorer::new(Kind::Fs).with_target(
            f.clone(),
            Fingerprint::File {
                size: 10,
                mtime: 100,
                file_id: 1,
                hash: Some("a".repeat(64)),
            },
            RestoreAction::WriteFile {
                from: PreImage::Blob("b".repeat(64)),
            },
            Class::Exact,
            None,
            None,
        );
        let sources: [&dyn ChangeSource; 1] = [&fs_src];
        let restorers: [&dyn Restorer; 1] = [&fs_rest];
        let plan = build_plan_with_clock(&cp, &sources, &restorers, &Scope::default(), &FixedClock(100)).unwrap();

        // Simulate locking the file after preview: hashing fails (`hash: None`) AND Restart Manager
        // reports the holder. Even without `--force`, apply_plan must report the holder instead of
        // misleading post-preview drift.
        fs_rest.set_fingerprint(
            &f,
            Fingerprint::File {
                size: 10,
                mtime: 100,
                file_id: 1,
                hash: None,
            },
        );
        fs_rest.set_apply_block(&f, "file in use by powershell.exe (PID 1234)");

        let store = MemStore::new();
        let reports = apply_plan(&plan, &restorers, &store, &Scope::default()).unwrap();
        assert_eq!(
            reports[0].outcome,
            StepOutcome::Refused("file in use by powershell.exe (PID 1234)".to_string())
        );
        assert!(fs_rest.applied().is_empty());
    }

    trait StepExt {
        fn target_action(&self) -> (&Target, &RestoreAction);
    }
    impl StepExt for PlanStep {
        fn target_action(&self) -> (&Target, &RestoreAction) {
            (&self.change.target, &self.action)
        }
    }
}
