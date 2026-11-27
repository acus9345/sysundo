//! Seams between crates. Each capture crate implements `ChangeSource` (what changed since a
//! checkpoint) and `Restorer` (how to put one target back). The planner in this crate only talks
//! to these traits, so tests use fakes.
use crate::model::*;

pub type Result<T> = std::result::Result<T, String>;

/// Records whatever this layer needs at checkpoint time (USN marks, manifests, HKCU export,
/// window layout) and later lists the changes since then.
pub trait ChangeSource {
    fn kind(&self) -> Kind;
    /// Fill this layer's part of the checkpoint.
    fn capture(&self, checkpoint: &mut Checkpoint) -> Result<()>;
    /// Changes since `checkpoint`, already filtered through `denylist`.
    fn changes(&self, checkpoint: &Checkpoint) -> Result<Vec<Change>>;
}

pub trait Restorer {
    fn kind(&self) -> Kind;
    /// Turn a change into a step: pre-image, action, class, current fingerprint, block reason.
    fn plan_step(&self, checkpoint: &Checkpoint, change: &Change) -> Result<PlanStep>;
    fn fingerprint(&self, target: &Target) -> Result<Fingerprint>;
    /// Optional non-overridable pre-apply block check (e.g., Restart Manager open-file check)
    /// invoked by `apply_plan` before fingerprint drift comparison so locked files report their
    /// holder instead of misleading drift.
    fn check_apply_block(&self, _step: &PlanStep) -> Option<String> {
        None
    }
    /// Save the current state as a redo blob, then apply. Runs with the caller's own token.
    fn apply(&self, step: &PlanStep) -> StepReport;
}

/// Content-addressed blob store + journal (implemented in core by S1).
pub trait Store {
    fn put(&self, bytes: &[u8]) -> Result<BlobHash>;
    fn put_file(&self, path: &std::path::Path) -> Result<BlobHash>;
    fn get(&self, hash: &str) -> Result<Vec<u8>>;
    fn save_checkpoint(&self, checkpoint: &Checkpoint) -> Result<()>;
    fn checkpoints(&self) -> Result<Vec<Checkpoint>>;
    fn save_plan(&self, plan: &Plan) -> Result<()>;
    fn load_plan(&self, id: &str) -> Result<Plan>;
    fn record(&self, plan: &Plan, reports: &[StepReport]) -> Result<()>;
    /// Enforce `retention` limits; returns bytes freed.
    fn gc(&self) -> Result<u64>;
}
