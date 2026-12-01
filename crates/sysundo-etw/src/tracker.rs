//! Process-tree and per-target attribution engine (`Agent` / `Other` / `Mixed` / `Unattributed`).
use crate::events::EtwEvent;
use crate::normalize::{drive_prefix_lower, normalize_file_key, normalize_reg_key};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use sysundo_core::model::{Actor, Attribution, Change, ChangeKind, Hive, Id, Target};

/// Configuration controlling memory bounds and volume filtering for [`AttributionTracker`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrackerConfig {
    /// Lowercase drive prefixes to track (e.g. `"c:"`, `"d:"`). Empty means track all volumes.
    pub watched_volumes: HashSet<String>,
    /// Maximum active checkpoints retained in memory simultaneously.
    pub max_checkpoints: usize,
    /// Maximum distinct file targets tracked per checkpoint (coalesced per path).
    pub max_file_targets_per_checkpoint: usize,
    /// Maximum distinct registry targets tracked per checkpoint (coalesced per key/value).
    pub max_reg_targets_per_checkpoint: usize,
    /// Maximum exited processes retained in the process table before pruning oldest.
    pub max_dead_processes: usize,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            watched_volumes: HashSet::new(),
            max_checkpoints: 32,
            max_file_targets_per_checkpoint: 100_000,
            max_reg_targets_per_checkpoint: 50_000,
            max_dead_processes: 10_000,
        }
    }
}

/// Process record observed via Toolhelp snapshot or `Kernel-Process` ETW events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub image: String,
    pub alive: bool,
    pub started_ms: u128,
    pub exited_ms: Option<u128>,
    /// True when created as an image-only stub by [`AttributionTracker::remember_process_image`]
    /// before a real `ProcessStart` event was observed. A delayed real `ProcessStart` for a
    /// synthetic stub is NOT treated as PID reuse.
    #[serde(default)]
    pub synthetic: bool,
}

/// Maximum raw `(pid, image)` entries kept per target to support retroactive `RegisterActor`.
const MAX_PIDS_PER_TOUCH: usize = 16;

/// Coalesced touch record for a single file or registry target within a checkpoint window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchRecord {
    pub first_ms: u128,
    pub last_ms: u128,
    pub actors: BTreeSet<String>,
    pub other_images: BTreeSet<String>,
    /// Non-actor `(pid, image)` pairs that touched this target, allowing late `RegisterActor`
    /// calls (e.g. a SessionStart hook running slightly after spawn) to reclassify touches.
    pub other_pids: BTreeSet<(u32, String)>,
}

impl TouchRecord {
    fn new(timestamp_ms: u128) -> Self {
        Self {
            first_ms: timestamp_ms,
            last_ms: timestamp_ms,
            actors: BTreeSet::new(),
            other_images: BTreeSet::new(),
            other_pids: BTreeSet::new(),
        }
    }

    fn record_touch(
        &mut self,
        pid: u32,
        actor_names: Option<&BTreeSet<String>>,
        image: &str,
        timestamp_ms: u128,
    ) {
        if timestamp_ms < self.first_ms {
            self.first_ms = timestamp_ms;
        }
        if timestamp_ms > self.last_ms {
            self.last_ms = timestamp_ms;
        }
        match actor_names {
            Some(names) if !names.is_empty() => {
                for n in names {
                    self.actors.insert(n.clone());
                }
            }
            _ => {
                self.other_images.insert(image.to_string());
                if self.other_pids.len() < MAX_PIDS_PER_TOUCH {
                    self.other_pids.insert((pid, image.to_string()));
                }
            }
        }
    }

    /// Reclassify previously recorded `other_pids` if any now belong to a registered actor.
    fn reclassify_actor(&mut self, newly_actor_pids: &HashSet<u32>, actor_name: &str) {
        let mut matched_any = false;
        let mut remaining_pids = BTreeSet::new();
        for (pid, img) in &self.other_pids {
            if newly_actor_pids.contains(pid) {
                matched_any = true;
            } else {
                remaining_pids.insert((*pid, img.clone()));
            }
        }
        if matched_any {
            self.actors.insert(actor_name.to_string());
            self.other_pids = remaining_pids;
            // Rebuild `other_images` from remaining non-actor PIDs when we have full PID coverage.
            if self.other_pids.len() < MAX_PIDS_PER_TOUCH {
                self.other_images =
                    self.other_pids.iter().map(|(_, img)| img.clone()).collect();
            }
        }
    }

    /// Replace any placeholder `"pid:<pid>"` recorded before the process image was resolved
    /// (e.g. out-of-order ETW buffers or short-lived helper processes) with `real_image`.
    fn upgrade_pid_image(&mut self, pid: u32, real_image: &str) {
        let placeholder = format!("pid:{pid}");
        if !self.other_images.contains(&placeholder) {
            return;
        }
        let mut upgraded = false;
        let mut updated_pids = BTreeSet::new();
        for (p, img) in &self.other_pids {
            if *p == pid && *img == placeholder {
                upgraded = true;
                updated_pids.insert((*p, real_image.to_string()));
            } else {
                updated_pids.insert((*p, img.clone()));
            }
        }
        if upgraded {
            self.other_pids = updated_pids;
        }
        self.other_images.remove(&placeholder);
        self.other_images.insert(real_image.to_string());
    }

    pub fn attribution(&self) -> Attribution {
        match (!self.actors.is_empty(), !self.other_images.is_empty()) {
            (true, false) => Attribution::Agent { actors: self.actors.iter().cloned().collect() },
            (false, true) => {
                Attribution::Other { images: self.other_images.iter().cloned().collect() }
            }
            (true, true) => Attribution::Mixed {
                actors: self.actors.iter().cloned().collect(),
                images: self.other_images.iter().cloned().collect(),
            },
            (false, false) => Attribution::Unattributed,
        }
    }

    fn has_actor(&self) -> bool {
        !self.actors.is_empty()
    }
}

/// Coalesced key/value registry touch within a checkpoint window.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RegTouchKey {
    pub hive: Hive,
    pub norm_key: String,
    /// `None` for key create/delete, `Some(lowercase_name)` for value set/delete.
    pub norm_value: Option<String>,
    pub user_sid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegTouchRecord {
    pub hive: Hive,
    pub key: String,
    pub value_name: Option<String>,
    pub user_sid: Option<String>,
    pub kind: ChangeKind,
    pub touch: TouchRecord,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointWindow {
    pub id: Id,
    pub started_ms: u128,
    pub actors: Vec<Actor>,
    /// PID -> set of actor names for this checkpoint (includes live descendants).
    pub actor_pids: HashMap<u32, BTreeSet<String>>,
    /// Normalized file path -> coalesced touch record.
    pub file_touches: HashMap<String, TouchRecord>,
    /// Coalesced registry mutations.
    pub reg_touches: BTreeMap<RegTouchKey, RegTouchRecord>,
    pub dropped_events: u64,
}

impl CheckpointWindow {
    fn new(id: Id, started_ms: u128) -> Self {
        Self {
            id,
            started_ms,
            actors: Vec::new(),
            actor_pids: HashMap::new(),
            file_touches: HashMap::new(),
            reg_touches: BTreeMap::new(),
            dropped_events: 0,
        }
    }
}

/// Serializable state persisted periodically to disk for crash recovery.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrackerSnapshot {
    pub version: u32,
    pub processes: HashMap<u32, ProcessRecord>,
    pub checkpoints: Vec<CheckpointWindow>,
}

pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// In-memory ETW attribution tracker shared between the ETW consumer thread,
/// persistence thread, and broker pipe handlers.
pub struct AttributionTracker {
    config: TrackerConfig,
    processes: HashMap<u32, ProcessRecord>,
    checkpoints: Vec<CheckpointWindow>,
    /// PIDs for which at least one active touch currently holds a `"pid:<N>"` placeholder image,
    /// allowing [`Self::upgrade_placeholder_images`] to short-circuit in O(1) on the common path.
    placeholder_pids: HashSet<u32>,
    dirty: bool,
}

impl AttributionTracker {
    pub fn new(config: TrackerConfig) -> Self {
        Self {
            config,
            processes: HashMap::new(),
            checkpoints: Vec::new(),
            placeholder_pids: HashSet::new(),
            dirty: false,
        }
    }

    pub fn from_snapshot(config: TrackerConfig, snapshot: TrackerSnapshot) -> Self {
        let mut checkpoints = snapshot.checkpoints;
        if checkpoints.len() > config.max_checkpoints {
            let drain = checkpoints.len() - config.max_checkpoints;
            checkpoints.drain(..drain);
        }
        let mut placeholder_pids = HashSet::new();
        for cp in &checkpoints {
            for touch in cp.file_touches.values() {
                collect_placeholder_pids(touch, &mut placeholder_pids);
            }
            for reg in cp.reg_touches.values() {
                collect_placeholder_pids(&reg.touch, &mut placeholder_pids);
            }
        }
        Self {
            config,
            processes: snapshot.processes,
            checkpoints,
            placeholder_pids,
            dirty: false,
        }
    }

    pub fn snapshot(&self) -> TrackerSnapshot {
        TrackerSnapshot {
            version: SNAPSHOT_FORMAT_VERSION,
            processes: self.processes.clone(),
            checkpoints: self.checkpoints.clone(),
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    pub fn config(&self) -> &TrackerConfig {
        &self.config
    }

    /// Seed the process table from a point-in-time process enumeration (e.g. Toolhelp32).
    pub fn seed_processes(&mut self, procs: impl IntoIterator<Item = ProcessRecord>) {
        for p in procs {
            self.processes.entry(p.pid).or_insert(p);
        }
        self.dirty = true;
    }

    /// Begin tracking a new checkpoint window and expand its registered actors' process trees.
    pub fn start_checkpoint(&mut self, id: Id, started_ms: u128, actors: Vec<Actor>) {
        self.checkpoints.retain(|cp| cp.id != id);
        if self.checkpoints.len() >= self.config.max_checkpoints && !self.checkpoints.is_empty() {
            self.checkpoints.remove(0);
        }
        let mut window = CheckpointWindow::new(id, started_ms);
        for actor in actors {
            let pids = self.collect_descendants(&actor.pids);
            for pid in pids {
                window.actor_pids.entry(pid).or_default().insert(actor.name.clone());
            }
            window.actors.push(actor);
        }
        self.checkpoints.push(window);
        self.dirty = true;
    }

    /// Add an actor (and its live descendant tree) to an existing checkpoint,
    /// retroactively reclassifying any touches already observed from those PIDs.
    pub fn register_actor(&mut self, checkpoint_id: &str, actor: Actor) -> Result<(), String> {
        let descendants = self.collect_descendants(&actor.pids);
        let cp = self
            .checkpoints
            .iter_mut()
            .find(|c| c.id == checkpoint_id)
            .ok_or_else(|| format!("unknown checkpoint: {checkpoint_id}"))?;

        for &pid in &descendants {
            cp.actor_pids.entry(pid).or_default().insert(actor.name.clone());
        }
        for touch in cp.file_touches.values_mut() {
            touch.reclassify_actor(&descendants, &actor.name);
        }
        for reg in cp.reg_touches.values_mut() {
            reg.touch.reclassify_actor(&descendants, &actor.name);
        }
        cp.actors.push(actor);
        self.dirty = true;
        Ok(())
    }

    pub fn has_checkpoint(&self, checkpoint_id: &str) -> bool {
        self.checkpoints.iter().any(|c| c.id == checkpoint_id)
    }

    pub fn remove_checkpoint(&mut self, checkpoint_id: &str) {
        let before = self.checkpoints.len();
        self.checkpoints.retain(|c| c.id != checkpoint_id);
        if self.checkpoints.len() != before {
            self.dirty = true;
        }
    }

    /// Return true if the tracker already knows a real image basename (not `"pid:<N>"`) for `pid`.
    pub fn has_process_image(&self, pid: u32) -> bool {
        self.processes
            .get(&pid)
            .is_some_and(|p| !p.image.is_empty() && !p.image.starts_with("pid:"))
    }

    /// Record a resolved image path/basename for `pid` (e.g. from `QueryFullProcessImageNameW`
    /// fallback) and retroactively upgrade any `"pid:<pid>"` placeholders in active checkpoints.
    pub fn remember_process_image(&mut self, pid: u32, image: &str, timestamp_ms: u128) {
        let image_name = basename(image);
        if image_name.is_empty() || image_name.starts_with("pid:") {
            return;
        }
        match self.processes.get_mut(&pid) {
            Some(proc) => {
                if proc.image.is_empty() || proc.image.starts_with("pid:") {
                    proc.image = image_name.clone();
                }
            }
            None => {
                self.processes.insert(
                    pid,
                    ProcessRecord {
                        pid,
                        parent_pid: 0,
                        image: image_name.clone(),
                        alive: true,
                        started_ms: timestamp_ms,
                        exited_ms: None,
                        synthetic: true,
                    },
                );
            }
        }
        self.upgrade_placeholder_images(pid, &image_name);
        self.dirty = true;
    }

    fn upgrade_placeholder_images(&mut self, pid: u32, real_image: &str) {
        if real_image.is_empty() || real_image.starts_with("pid:") {
            return;
        }
        if !self.placeholder_pids.remove(&pid) {
            return;
        }
        for cp in &mut self.checkpoints {
            for touch in cp.file_touches.values_mut() {
                touch.upgrade_pid_image(pid, real_image);
            }
            for reg in cp.reg_touches.values_mut() {
                reg.touch.upgrade_pid_image(pid, real_image);
            }
        }
    }

    /// Feed a single ETW event into the tracker.
    pub fn on_event(&mut self, event: EtwEvent) {
        match event {
            EtwEvent::ProcessStart { pid, parent_pid, image, timestamp_ms } => {
                let was_real_process = self.processes.get(&pid).is_some_and(|p| !p.synthetic);
                let image_name = basename(&image);
                self.processes.insert(
                    pid,
                    ProcessRecord {
                        pid,
                        parent_pid,
                        image: image_name.clone(),
                        alive: true,
                        started_ms: timestamp_ms,
                        exited_ms: None,
                        synthetic: false,
                    },
                );
                // Update per-checkpoint actor trees. If `pid` already had a real process record
                // (e.g. an exited process whose PID Windows is reusing), always clear any stale
                // actor tag before checking `parent_pid`. If `pid` had no real record yet (never
                // seen, or only a synthetic image stub from `remember_process_image`) and is an
                // explicit actor root for the checkpoint, preserve its actor membership.
                for cp in &mut self.checkpoints {
                    let is_unseen_root = !was_real_process
                        && cp.actors.iter().any(|a| a.pids.contains(&pid));
                    if !is_unseen_root {
                        cp.actor_pids.remove(&pid);
                    }
                    if let Some(parent_actors) = cp.actor_pids.get(&parent_pid).cloned() {
                        cp.actor_pids.entry(pid).or_default().extend(parent_actors);
                    }
                }
                self.upgrade_placeholder_images(pid, &image_name);
                self.dirty = true;
            }
            EtwEvent::ProcessStop { pid, image, timestamp_ms } => {
                let stop_image = image
                    .as_deref()
                    .map(basename)
                    .filter(|s| !s.is_empty() && !s.starts_with("pid:"));
                match self.processes.get_mut(&pid) {
                    Some(proc) => {
                        proc.alive = false;
                        proc.exited_ms = Some(timestamp_ms);
                        proc.synthetic = false;
                        if let Some(ref img) = stop_image {
                            if proc.image.is_empty() || proc.image.starts_with("pid:") {
                                proc.image = img.clone();
                            }
                        }
                    }
                    None => {
                        if let Some(ref img) = stop_image {
                            self.processes.insert(
                                pid,
                                ProcessRecord {
                                    pid,
                                    parent_pid: 0,
                                    image: img.clone(),
                                    alive: false,
                                    started_ms: timestamp_ms,
                                    exited_ms: Some(timestamp_ms),
                                    synthetic: false,
                                },
                            );
                        }
                    }
                }
                if let Some(ref img) = stop_image {
                    self.upgrade_placeholder_images(pid, img);
                }
                self.prune_dead_processes();
                self.dirty = true;
            }
            EtwEvent::FileWrite { pid, path, timestamp_ms }
            | EtwEvent::FileDelete { pid, path, timestamp_ms } => {
                self.record_file_touch(pid, &path, timestamp_ms);
            }
            EtwEvent::FileRename { pid, from, to, timestamp_ms } => {
                self.record_file_touch(pid, &from, timestamp_ms);
                self.record_file_touch(pid, &to, timestamp_ms);
            }
            EtwEvent::RegKeyCreate { pid, hive, key, user_sid, timestamp_ms } => {
                self.record_reg_touch(
                    pid,
                    hive,
                    key,
                    None,
                    user_sid,
                    ChangeKind::Created,
                    timestamp_ms,
                );
            }
            EtwEvent::RegKeyDelete { pid, hive, key, user_sid, timestamp_ms } => {
                self.record_reg_touch(
                    pid,
                    hive,
                    key,
                    None,
                    user_sid,
                    ChangeKind::Deleted,
                    timestamp_ms,
                );
            }
            EtwEvent::RegValueSet { pid, hive, key, value_name, user_sid, timestamp_ms } => {
                self.record_reg_touch(
                    pid,
                    hive,
                    key,
                    Some(value_name),
                    user_sid,
                    ChangeKind::Modified,
                    timestamp_ms,
                );
            }
            EtwEvent::RegValueDelete { pid, hive, key, value_name, user_sid, timestamp_ms } => {
                self.record_reg_touch(
                    pid,
                    hive,
                    key,
                    Some(value_name),
                    user_sid,
                    ChangeKind::Deleted,
                    timestamp_ms,
                );
            }
        }
    }

    /// Look up attribution for a file path relative to a checkpoint.
    pub fn attribute_file(&self, checkpoint_id: &str, path: &Path) -> Attribution {
        self.file_touch(checkpoint_id, path)
            .map(|t| t.attribution())
            .unwrap_or(Attribution::Unattributed)
    }

    /// Look up the full coalesced [`TouchRecord`] for a file path in a checkpoint.
    pub fn file_touch(&self, checkpoint_id: &str, path: &Path) -> Option<&TouchRecord> {
        let cp = self.checkpoints.iter().find(|c| c.id == checkpoint_id)?;
        let key = normalize_file_key(path);
        cp.file_touches.get(&key)
    }

    /// Return attributed registry [`Change`]s observed since `checkpoint_id`.
    ///
    /// For `Hkcu` and `HkcuClasses`, when `caller_sid` is `Some(sid)`, only changes belonging to
    /// that user's SID are returned so one user never sees another user's HKCU activity.
    pub fn reg_changes(
        &self,
        checkpoint_id: &str,
        caller_sid: Option<&str>,
    ) -> Result<Vec<Change>, String> {
        let cp = self
            .checkpoints
            .iter()
            .find(|c| c.id == checkpoint_id)
            .ok_or_else(|| format!("unknown checkpoint: {checkpoint_id}"))?;

        let caller_sid_upper = caller_sid.map(|s| s.to_uppercase());
        let mut out = Vec::new();
        for rec in cp.reg_touches.values() {
            if matches!(rec.hive, Hive::Hkcu | Hive::HkcuClasses) {
                // Fail closed: HKCU/HkcuClasses changes require a verified matching caller SID.
                match &caller_sid_upper {
                    Some(wanted) if rec.user_sid.as_deref() == Some(wanted.as_str()) => {}
                    _ => continue,
                }
            }
            let clean_key = collapse_reg_key(&rec.key);
            if sysundo_core::denylist::reg_denied(rec.hive, &clean_key).is_some() {
                continue;
            }
            let target = match &rec.value_name {
                Some(name) => {
                    Target::RegValue { hive: rec.hive, key: rec.key.clone(), name: name.clone() }
                }
                None => Target::RegKey { hive: rec.hive, key: rec.key.clone() },
            };
            out.push(Change {
                target,
                kind: rec.kind.clone(),
                attribution: rec.touch.attribution(),
                first_ms: rec.touch.first_ms,
                last_ms: rec.touch.last_ms,
                drift_before_checkpoint: false,
            });
        }
        Ok(out)
    }

    /// Return the dropped-event counter for a checkpoint (for diagnostics/tests).
    pub fn dropped_events(&self, checkpoint_id: &str) -> u64 {
        self.checkpoints
            .iter()
            .find(|c| c.id == checkpoint_id)
            .map(|c| c.dropped_events)
            .unwrap_or(0)
    }

    /// Return active checkpoint count.
    pub fn checkpoint_count(&self) -> usize {
        self.checkpoints.len()
    }

    fn is_volume_watched(&self, path: &Path) -> bool {
        if self.config.watched_volumes.is_empty() {
            return true;
        }
        drive_prefix_lower(path).is_some_and(|d| self.config.watched_volumes.contains(&d))
    }

    fn process_image(&self, pid: u32) -> String {
        self.processes
            .get(&pid)
            .map(|p| p.image.clone())
            .unwrap_or_else(|| format!("pid:{pid}"))
    }

    fn collect_descendants(&self, roots: &[u32]) -> HashSet<u32> {
        let mut result = HashSet::new();
        let mut queue = VecDeque::new();
        for &pid in roots {
            if result.insert(pid) {
                queue.push_back(pid);
            }
        }
        while let Some(parent) = queue.pop_front() {
            for proc in self.processes.values() {
                if proc.alive && proc.parent_pid == parent && result.insert(proc.pid) {
                    queue.push_back(proc.pid);
                }
            }
        }
        result
    }

    fn record_file_touch(&mut self, pid: u32, path: &Path, timestamp_ms: u128) {
        // Ignore Windows Idle (0) and System / Cache Manager (4) lazy flushes so kernel paging
        // writes never taint Agent or Other file attribution.
        if crate::parser::is_kernel_system_pid(pid) {
            return;
        }
        if self.checkpoints.is_empty() || !self.is_volume_watched(path) {
            return;
        }
        let key = normalize_file_key(path);
        if key.is_empty() {
            return;
        }
        let image = self.process_image(pid);
        let is_placeholder = image.starts_with("pid:");
        let limit = self.config.max_file_targets_per_checkpoint;
        let mut mutated = false;
        let mut recorded_placeholder = false;

        for cp in &mut self.checkpoints {
            if timestamp_ms < cp.started_ms {
                continue;
            }
            let actor_names = cp.actor_pids.get(&pid);
            let is_actor = actor_names.is_some_and(|s| !s.is_empty());

            if let Some(existing) = cp.file_touches.get_mut(&key) {
                existing.record_touch(pid, actor_names, &image, timestamp_ms);
                if is_placeholder && !is_actor {
                    recorded_placeholder = true;
                }
                mutated = true;
                continue;
            }

            if cp.file_touches.len() >= limit {
                if is_actor {
                    // Prefer evicting a non-actor entry so noisy background I/O never crowds out
                    // agent attribution.
                    if let Some(victim) = cp
                        .file_touches
                        .iter()
                        .find(|(_, t)| !t.has_actor())
                        .map(|(k, _)| k.clone())
                    {
                        cp.file_touches.remove(&victim);
                    } else {
                        cp.dropped_events = cp.dropped_events.saturating_add(1);
                        continue;
                    }
                } else {
                    cp.dropped_events = cp.dropped_events.saturating_add(1);
                    continue;
                }
            }

            let mut touch = TouchRecord::new(timestamp_ms);
            touch.record_touch(pid, actor_names, &image, timestamp_ms);
            cp.file_touches.insert(key.clone(), touch);
            if is_placeholder && !is_actor {
                recorded_placeholder = true;
            }
            mutated = true;
        }

        if recorded_placeholder {
            self.placeholder_pids.insert(pid);
        }
        if mutated {
            self.dirty = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_reg_touch(
        &mut self,
        pid: u32,
        hive: Hive,
        key: String,
        value_name: Option<String>,
        user_sid: Option<String>,
        kind: ChangeKind,
        timestamp_ms: u128,
    ) {
        if self.checkpoints.is_empty() {
            return;
        }
        let image = self.process_image(pid);
        let is_placeholder = image.starts_with("pid:");
        let limit = self.config.max_reg_targets_per_checkpoint;
        let touch_key = RegTouchKey {
            hive,
            norm_key: normalize_reg_key(&key),
            norm_value: value_name.as_deref().map(|v| v.to_lowercase()),
            user_sid: user_sid.as_deref().map(|s| s.to_uppercase()),
        };
        let mut mutated = false;
        let mut recorded_placeholder = false;

        for cp in &mut self.checkpoints {
            if timestamp_ms < cp.started_ms {
                continue;
            }
            let actor_names = cp.actor_pids.get(&pid);
            let is_actor = actor_names.is_some_and(|s| !s.is_empty());

            if let Some(existing) = cp.reg_touches.get_mut(&touch_key) {
                existing.touch.record_touch(pid, actor_names, &image, timestamp_ms);
                match coalesce_reg_kind(&existing.kind, &kind) {
                    Some(merged) => {
                        existing.kind = merged;
                        if is_placeholder && !is_actor {
                            recorded_placeholder = true;
                        }
                    }
                    None => {
                        // Transient key/value created and later deleted within the same window.
                        cp.reg_touches.remove(&touch_key);
                    }
                }
                mutated = true;
                continue;
            }

            if cp.reg_touches.len() >= limit {
                if is_actor {
                    if let Some(victim) = cp
                        .reg_touches
                        .iter()
                        .find(|(_, r)| !r.touch.has_actor())
                        .map(|(k, _)| k.clone())
                    {
                        cp.reg_touches.remove(&victim);
                    } else {
                        cp.dropped_events = cp.dropped_events.saturating_add(1);
                        continue;
                    }
                } else {
                    cp.dropped_events = cp.dropped_events.saturating_add(1);
                    continue;
                }
            }

            let mut touch = TouchRecord::new(timestamp_ms);
            touch.record_touch(pid, actor_names, &image, timestamp_ms);
            cp.reg_touches.insert(
                touch_key.clone(),
                RegTouchRecord {
                    hive,
                    key: key.clone(),
                    value_name: value_name.clone(),
                    user_sid: touch_key.user_sid.clone(),
                    kind: kind.clone(),
                    touch,
                },
            );
            if is_placeholder && !is_actor {
                recorded_placeholder = true;
            }
            mutated = true;
        }

        if recorded_placeholder {
            self.placeholder_pids.insert(pid);
        }
        if mutated {
            self.dirty = true;
        }
    }

    fn prune_dead_processes(&mut self) {
        let dead_count = self.processes.values().filter(|p| !p.alive).count();
        if dead_count <= self.config.max_dead_processes {
            return;
        }
        let excess = dead_count - self.config.max_dead_processes;
        let mut dead: Vec<(u128, u32)> = self
            .processes
            .values()
            .filter(|p| !p.alive)
            .map(|p| (p.exited_ms.unwrap_or(0), p.pid))
            .collect();
        dead.sort_unstable();
        for (_, pid) in dead.into_iter().take(excess) {
            self.processes.remove(&pid);
        }
    }
}

fn collect_placeholder_pids(touch: &TouchRecord, out: &mut HashSet<u32>) {
    for img in &touch.other_images {
        if let Some(pid_str) = img.strip_prefix("pid:") {
            if let Ok(pid) = pid_str.parse::<u32>() {
                out.insert(pid);
            }
        }
    }
}

fn coalesce_reg_kind(prev: &ChangeKind, next: &ChangeKind) -> Option<ChangeKind> {
    match (prev, next) {
        // Created after the checkpoint and deleted before undo -> transient no-op.
        (ChangeKind::Created, ChangeKind::Deleted) => None,
        // Created then modified is still a newly created target relative to the checkpoint.
        (ChangeKind::Created, ChangeKind::Modified) => Some(ChangeKind::Created),
        // Otherwise the latest state transition wins.
        _ => Some(next.clone()),
    }
}

fn collapse_reg_key(key: &str) -> String {
    key.replace('/', "\\")
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("\\")
}

fn basename(image: &str) -> String {
    let norm = image.replace('/', "\\");
    norm.rsplit('\\').next().unwrap_or(image).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn actor(name: &str, pids: &[u32]) -> Actor {
        Actor { name: name.to_string(), pids: pids.to_vec(), session: None }
    }

    #[test]
    fn agent_other_and_mixed_attribution_across_process_tree() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 100,
            parent_pid: 4,
            image: r"C:\Tools\claude.exe".to_string(),
            timestamp_ms: 10,
        });
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 200,
            parent_pid: 4,
            image: r"C:\Windows\notepad.exe".to_string(),
            timestamp_ms: 11,
        });

        tracker.start_checkpoint("cp-1".to_string(), 100, vec![actor("claude", &[100])]);

        // Agent spawns shell -> child tool (grandchild of registered PID 100).
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 101,
            parent_pid: 100,
            image: "pwsh.exe".to_string(),
            timestamp_ms: 110,
        });
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 102,
            parent_pid: 101,
            image: "python.exe".to_string(),
            timestamp_ms: 120,
        });

        // Grandchild writes file A -> Agent.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 102,
            path: PathBuf::from(r"C:\work\a.txt"),
            timestamp_ms: 130,
        });
        // Notepad writes file B -> Other.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 200,
            path: PathBuf::from(r"C:\work\b.txt"),
            timestamp_ms: 140,
        });
        // Both touch file C -> Mixed.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 102,
            path: PathBuf::from(r"C:\work\c.txt"),
            timestamp_ms: 150,
        });
        tracker.on_event(EtwEvent::FileWrite {
            pid: 200,
            path: PathBuf::from(r"c:/work/C.TXT"),
            timestamp_ms: 160,
        });

        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\a.txt")),
            Attribution::Agent { actors: vec!["claude".to_string()] }
        );
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\b.txt")),
            Attribution::Other { images: vec!["notepad.exe".to_string()] }
        );
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\c.txt")),
            Attribution::Mixed {
                actors: vec!["claude".to_string()],
                images: vec!["notepad.exe".to_string()],
            }
        );
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\untouched.txt")),
            Attribution::Unattributed
        );
    }

    #[test]
    fn pid_reuse_does_not_leak_agent_attribution() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 500,
            parent_pid: 1,
            image: "agent.exe".to_string(),
            timestamp_ms: 10,
        });
        tracker.start_checkpoint("cp-1".to_string(), 50, vec![actor("claude", &[500])]);
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 501,
            parent_pid: 500,
            image: "child.exe".to_string(),
            timestamp_ms: 60,
        });
        tracker.on_event(EtwEvent::ProcessStop { pid: 501, image: None, timestamp_ms: 70 });

        // Windows reuses PID 501 for a user-launched Notepad.
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 501,
            parent_pid: 999, // explorer.exe
            image: "notepad.exe".to_string(),
            timestamp_ms: 80,
        });
        tracker.on_event(EtwEvent::FileWrite {
            pid: 501,
            path: PathBuf::from(r"C:\work\reused.txt"),
            timestamp_ms: 90,
        });

        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\reused.txt")),
            Attribution::Other { images: vec!["notepad.exe".to_string()] }
        );
    }

    #[test]
    fn late_register_actor_expands_existing_descendants_and_reclassifies() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 700,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 10,
        });
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 701,
            parent_pid: 700,
            image: "cargo.exe".to_string(),
            timestamp_ms: 20,
        });
        tracker.start_checkpoint("cp-1".to_string(), 100, vec![]);

        // Touch happens before RegisterActor arrives.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 701,
            path: PathBuf::from(r"C:\work\early.rs"),
            timestamp_ms: 110,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\early.rs")),
            Attribution::Other { images: vec!["cargo.exe".to_string()] }
        );

        tracker.register_actor("cp-1", actor("claude", &[700])).unwrap();
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\early.rs")),
            Attribution::Agent { actors: vec!["claude".to_string()] }
        );
    }

    #[test]
    fn watched_volumes_and_memory_bounds_are_enforced() {
        let config = TrackerConfig {
            watched_volumes: HashSet::from(["c:".to_string()]),
            max_file_targets_per_checkpoint: 2,
            ..Default::default()
        };
        let mut tracker = AttributionTracker::new(config);
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 10,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 1,
        });
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 20,
            parent_pid: 1,
            image: "indexer.exe".to_string(),
            timestamp_ms: 1,
        });
        tracker.start_checkpoint("cp-1".to_string(), 10, vec![actor("claude", &[10])]);

        // Unwatched volume E: is dropped immediately.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 10,
            path: PathBuf::from(r"E:\usb\ignored.txt"),
            timestamp_ms: 20,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"E:\usb\ignored.txt")),
            Attribution::Unattributed
        );

        // Fill cap with Other events.
        for i in 0..3 {
            tracker.on_event(EtwEvent::FileWrite {
                pid: 20,
                path: PathBuf::from(format!(r"C:\noise\{i}.txt")),
                timestamp_ms: 30 + i,
            });
        }
        assert_eq!(tracker.dropped_events("cp-1"), 1);

        // Agent touch evicts an Other entry rather than being dropped.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 10,
            path: PathBuf::from(r"C:\work\important.rs"),
            timestamp_ms: 40,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\important.rs")),
            Attribution::Agent { actors: vec!["claude".to_string()] }
        );
    }

    #[test]
    fn registry_changes_coalesce_and_isolate_per_user_sid() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 300,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 1,
        });
        tracker.start_checkpoint("cp-1".to_string(), 10, vec![actor("claude", &[300])]);

        tracker.on_event(EtwEvent::RegValueSet {
            pid: 300,
            hive: Hive::Hkcu,
            key: r"Software\MyApp".to_string(),
            value_name: "Theme".to_string(),
            user_sid: Some("S-1-5-21-AAA".to_string()),
            timestamp_ms: 20,
        });
        tracker.on_event(EtwEvent::RegValueSet {
            pid: 300,
            hive: Hive::Hkcu,
            key: r"Software\MyApp".to_string(),
            value_name: "Secret".to_string(),
            user_sid: Some("S-1-5-21-BBB".to_string()),
            timestamp_ms: 25,
        });
        tracker.on_event(EtwEvent::RegKeyCreate {
            pid: 300,
            hive: Hive::HklmSoftware,
            key: r"Vendor\Tool".to_string(),
            user_sid: None,
            timestamp_ms: 30,
        });

        let user_a = tracker.reg_changes("cp-1", Some("S-1-5-21-AAA")).unwrap();
        assert_eq!(user_a.len(), 2);
        assert!(user_a.iter().any(|c| matches!(
            &c.target,
            Target::RegValue { hive: Hive::Hkcu, name, .. } if name == "Theme"
        )));
        assert!(user_a.iter().any(|c| matches!(
            &c.target,
            Target::RegKey { hive: Hive::HklmSoftware, .. }
        )));
        // User B's HKCU change must never leak to user A.
        assert!(!user_a.iter().any(|c| matches!(
            &c.target,
            Target::RegValue { name, .. } if name == "Secret"
        )));

        // Without a verified caller SID (`None`), HKCU entries must never be returned (fail-closed).
        let unauth = tracker.reg_changes("cp-1", None).unwrap();
        assert_eq!(unauth.len(), 1);
        assert!(matches!(
            &unauth[0].target,
            Target::RegKey { hive: Hive::HklmSoftware, .. }
        ));
    }

    #[test]
    fn transient_reg_create_then_delete_is_dropped_and_denylist_is_filtered() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 310,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 1,
        });
        tracker.start_checkpoint("cp-1".to_string(), 10, vec![actor("claude", &[310])]);

        // Transient key created then deleted within the same checkpoint window -> dropped.
        tracker.on_event(EtwEvent::RegKeyCreate {
            pid: 310,
            hive: Hive::Hkcu,
            key: r"Software\TransientKey".to_string(),
            user_sid: Some("S-1-5-21-AAA".to_string()),
            timestamp_ms: 20,
        });
        tracker.on_event(EtwEvent::RegKeyDelete {
            pid: 310,
            hive: Hive::Hkcu,
            key: r"Software\TransientKey".to_string(),
            user_sid: Some("S-1-5-21-AAA".to_string()),
            timestamp_ms: 30,
        });

        // Denied ADR-006 key (even with leading/double backslash) -> filtered out.
        tracker.on_event(EtwEvent::RegValueSet {
            pid: 310,
            hive: Hive::Hkcu,
            key: r"\Software\Microsoft\\Windows\CurrentVersion\Internet Settings".to_string(),
            value_name: "ProxyEnable".to_string(),
            user_sid: Some("S-1-5-21-AAA".to_string()),
            timestamp_ms: 40,
        });

        // Legitimate change -> retained.
        tracker.on_event(EtwEvent::RegValueSet {
            pid: 310,
            hive: Hive::Hkcu,
            key: r"Software\AllowedApp".to_string(),
            value_name: "Setting".to_string(),
            user_sid: Some("S-1-5-21-AAA".to_string()),
            timestamp_ms: 50,
        });

        let changes = tracker.reg_changes("cp-1", Some("S-1-5-21-AAA")).unwrap();
        assert_eq!(changes.len(), 1);
        assert!(matches!(
            &changes[0].target,
            Target::RegValue { hive: Hive::Hkcu, key, name }
                if key == r"Software\AllowedApp" && name == "Setting"
        ));
    }

    #[test]
    fn kernel_system_pids_do_not_taint_agent_or_other_file_attribution() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.on_event(EtwEvent::ProcessStart {
            pid: 400,
            parent_pid: 1,
            image: "claude.exe".to_string(),
            timestamp_ms: 10,
        });
        tracker.start_checkpoint("cp-1".to_string(), 50, vec![actor("claude", &[400])]);

        // Agent creates/writes file, then Windows Cache Manager (PID 4) and Idle (PID 0) flush it.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 400,
            path: PathBuf::from(r"C:\work\agent.txt"),
            timestamp_ms: 60,
        });
        tracker.on_event(EtwEvent::FileWrite {
            pid: 4,
            path: PathBuf::from(r"C:\work\agent.txt"),
            timestamp_ms: 70,
        });
        tracker.on_event(EtwEvent::FileWrite {
            pid: 0,
            path: PathBuf::from(r"C:\work\agent.txt"),
            timestamp_ms: 75,
        });

        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\agent.txt")),
            Attribution::Agent { actors: vec!["claude".to_string()] }
        );
    }

    #[test]
    fn short_lived_unregistered_process_keeps_image_basename_across_stop_and_reordering() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        tracker.start_checkpoint("cp-1".to_string(), 100, vec![]);

        // Case 1: FileWrite arrives BEFORE ProcessStart/ProcessStop (out-of-order ETW buffers),
        // then ProcessStop arrives carrying `powershell.exe` -> placeholder upgrades cleanly.
        tracker.on_event(EtwEvent::FileWrite {
            pid: 64664,
            path: PathBuf::from(r"C:\work\other.txt"),
            timestamp_ms: 110,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\other.txt")),
            Attribution::Other { images: vec!["pid:64664".to_string()] }
        );
        tracker.on_event(EtwEvent::ProcessStop {
            pid: 64664,
            image: Some("powershell.exe".to_string()),
            timestamp_ms: 115,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\other.txt")),
            Attribution::Other { images: vec!["powershell.exe".to_string()] }
        );

        // Case 2: Live fallback `remember_process_image` resolves unseen PID immediately.
        tracker.remember_process_image(64665, r"C:\Program Files\PowerShell\7\pwsh.exe", 120);
        tracker.on_event(EtwEvent::FileWrite {
            pid: 64665,
            path: PathBuf::from(r"C:\work\other2.txt"),
            timestamp_ms: 121,
        });
        tracker.on_event(EtwEvent::ProcessStop {
            pid: 64665,
            image: None,
            timestamp_ms: 125,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\other2.txt")),
            Attribution::Other { images: vec!["pwsh.exe".to_string()] }
        );
        assert!(tracker.placeholder_pids.is_empty());
    }

    #[test]
    fn synthetic_remember_process_image_does_not_evict_actor_root_on_delayed_process_start() {
        let mut tracker = AttributionTracker::new(TrackerConfig::default());
        let actor_pid = 8800;

        // 1. Checkpoint registers actor_pid before its ProcessStart ETW event has arrived.
        tracker.start_checkpoint("cp-1".to_string(), 100, vec![actor("qa-agent", &[actor_pid])]);

        // 2. Live QueryFullProcessImageNameW fallback inserts a synthetic image stub.
        tracker.remember_process_image(actor_pid, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 105);
        assert!(tracker.processes[&actor_pid].synthetic);

        // 3. Delayed real ProcessStart arrives for actor_pid -> must NOT treat stub as PID reuse!
        tracker.on_event(EtwEvent::ProcessStart {
            pid: actor_pid,
            parent_pid: 4,
            image: r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                .to_string(),
            timestamp_ms: 106,
        });
        assert!(!tracker.processes[&actor_pid].synthetic);

        // 4. Subsequent FileWrite by actor_pid MUST remain Attribution::Agent!
        tracker.on_event(EtwEvent::FileWrite {
            pid: actor_pid,
            path: PathBuf::from(r"C:\work\agent_after_stub.txt"),
            timestamp_ms: 110,
        });
        assert_eq!(
            tracker.attribute_file("cp-1", Path::new(r"C:\work\agent_after_stub.txt")),
            Attribution::Agent { actors: vec!["qa-agent".to_string()] }
        );
    }
}
