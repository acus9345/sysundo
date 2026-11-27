//! Data model shared by the CLI, the broker and every capture/restore crate.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Sortable id: `<millis>-<pid>-<counter>`.
pub type Id = String;

/// Lowercase hex SHA-256 of a blob in the content-addressed store.
pub type BlobHash = String;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    /// Unelevated: protected scopes (manifest baselines) + full HKCU export + app state.
    A,
    /// Broker installed: VSS snapshot + USN journal + ETW attribution, all fixed NTFS volumes.
    B,
}

/// Where a checkpoint is on one volume's USN journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMark {
    /// `\\?\Volume{GUID}\`
    pub volume: String,
    pub journal_id: u64,
    pub next_usn: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRef {
    /// VSS snapshot id (GUID string).
    pub id: String,
    /// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`
    pub device: String,
    pub volume: String,
    pub created_ms: u128,
}

/// Who a checkpoint protects against: the agent process trees registered with it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// `claude`, `antigravity`, `deskcrew:Haiku`, `multica:<task>` ...
    pub name: String,
    /// Root PIDs; every descendant counts as this actor (ETW process tracking, Tier B).
    pub pids: Vec<u32>,
    /// `DESKCREW_SESSION`, Claude session id, Multica task id, if known.
    pub session: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub id: Id,
    pub name: Option<String>,
    pub at_ms: u128,
    pub tier: Tier,
    pub actors: Vec<Actor>,
    /// Tier B: one mark per fixed NTFS volume.
    pub marks: Vec<VolumeMark>,
    /// Tier B: snapshots whose content is the pre-image source. May predate `at_ms` by up to
    /// `MIN_SNAPSHOT_INTERVAL_SECS`; files changed in that gap are flagged `drift_before_checkpoint`.
    pub snapshots: Vec<SnapshotRef>,
    /// Tier A: manifest of each protected scope (stored as a blob).
    pub manifests: Vec<(PathBuf, BlobHash)>,
    /// HKCU export (Tier A) or snapshot hive reference (Tier B) for registry diffs.
    pub registry: Option<BlobHash>,
    /// Window layout + clipboard capture (sysundo-app).
    pub app_state: Option<BlobHash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Hive {
    Hkcu,
    HkcuClasses,
    HklmSoftware,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Target {
    File { path: PathBuf },
    Dir { path: PathBuf },
    RegKey { hive: Hive, key: String },
    RegValue { hive: Hive, key: String, name: String },
    /// Top-level window identified by process image + class + title at checkpoint time.
    Window { image: String, class: String, title: String },
    Clipboard,
    /// A process started since the checkpoint (listed; closed only with `--close-new`, never killed).
    Process { pid: u32, image: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeKind {
    Created,
    Modified,
    Deleted,
    Renamed { from: PathBuf },
    /// Window moved/resized/min/max; clipboard replaced; process started.
    StateChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Attribution {
    /// Only registered agent trees touched it.
    Agent { actors: Vec<String> },
    /// Only other processes (the person, Windows, apps) touched it.
    Other { images: Vec<String> },
    /// Both. Undo refuses unless `--force`.
    Mixed { actors: Vec<String>, images: Vec<String> },
    /// No ETW (Tier A): who changed it is unknown.
    Unattributed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub target: Target,
    pub kind: ChangeKind,
    pub attribution: Attribution,
    pub first_ms: u128,
    pub last_ms: u128,
    /// Tier B: the file changed between the snapshot and the checkpoint, so the snapshot copy is
    /// older than the checkpoint state.
    pub drift_before_checkpoint: bool,
}

/// What the target looks like now; re-checked between preview and `--apply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fingerprint {
    Absent,
    /// size, mtime (100 ns ticks), NTFS file id, optional SHA-256.
    File { size: u64, mtime: i64, file_id: u128, hash: Option<BlobHash> },
    Value(String),
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Class {
    /// Pre-image held and the restore can be verified.
    Exact,
    /// Inverse exists but cannot be verified (window placement, clipboard formats).
    BestEffort,
    /// Recorded only, with the reason ("no pre-image", "over 50 MB", "denied: ADR-006", ...).
    None(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegData {
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    /// Any other type, raw.
    Other { kind: u32, bytes: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreImage {
    /// Tier B: read the file at this path inside the snapshot (via the broker).
    Snapshot { snapshot: String, path: PathBuf },
    /// Content-addressed blob in the store.
    Blob(BlobHash),
    /// Content-addressed JSON-serialized `RegData` blob in the store (no plaintext registry values
    /// in plans or journals).
    RegBlob(BlobHash),
    /// The target did not exist at the checkpoint.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreAction {
    /// Write the pre-image back (file content + attributes + timestamps).
    WriteFile { from: PreImage },
    /// Created since the checkpoint: send to the Recycle Bin (never deleted outright).
    Recycle,
    MakeDir,
    /// Write a registry value whose JSON-serialized `RegData` lives in the blob store.
    SetRegValue { from: BlobHash },
    DeleteRegValue,
    /// Key created since the checkpoint: export to a redo blob, then delete.
    DeleteRegKey,
    /// Recreate a registry key subtree from a content-addressed `RegSubtreeExport` blob.
    RestoreRegKey { from: BlobHash },
    /// `SetWindowPlacement` + `SetWindowPos(SWP_NOACTIVATE | SWP_NOZORDER)`; never activates (ADR-008).
    PlaceWindow { rect: (i32, i32, i32, i32), show_cmd: u32 },
    SetClipboard { from: BlobHash },
    /// `WM_CLOSE` to the process's top-level windows; only with `--close-new`. Never terminates.
    CloseWindows,
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub change: Change,
    pub action: RestoreAction,
    pub class: Class,
    /// Fingerprint at preview time; `--apply` refuses the step if it no longer matches.
    pub now: Fingerprint,
    /// Why this step won't run without a flag (`mixed`, `drift`, `denied`, `in use`, ...).
    pub blocked: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub id: Id,
    pub checkpoint: Id,
    pub created_ms: u128,
    pub steps: Vec<PlanStep>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// Include `Other` and `Unattributed` changes (default: agent changes only).
    pub all: bool,
    /// Override `Mixed`/drift/in-use blocks.
    pub force: bool,
    pub actor: Option<String>,
    /// Glob filters on paths / registry keys.
    pub only: Vec<String>,
    pub kinds: Vec<Kind>,
    pub close_new: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Fs,
    Reg,
    Windows,
    Clipboard,
    Processes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
    Done,
    /// Refused at apply time, with the reason (fingerprint changed, file in use, ...).
    Refused(String),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReport {
    pub target: Target,
    pub outcome: StepOutcome,
    /// What `redo` needs to put the replaced state back.
    pub redo: Option<PreImage>,
}
