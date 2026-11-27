//! Named-pipe protocol between the unelevated CLI and the elevated broker (`\\.\pipe\sysundo-broker`).
//! One JSON object per message, length-prefixed (u32 LE), max 16 MiB per message; file content is
//! streamed as `Chunk`s. The broker NEVER writes user files or registry: it only snapshots, reads
//! the USN journal / ETW attribution, and reads snapshot content the caller is allowed to read.
use crate::model::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const PIPE_NAME: &str = r"\\.\pipe\sysundo-broker";
pub const MAX_MESSAGE_BYTES: u32 = 16 * 1024 * 1024;
pub const CHUNK_BYTES: usize = 1024 * 1024;
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Hello { version: u32 },
    /// Mark USN positions on all fixed NTFS volumes, register actors for ETW, and take a VSS
    /// snapshot unless one younger than `MIN_SNAPSHOT_INTERVAL_SECS` exists.
    Checkpoint { name: Option<String>, actors: Vec<Actor>, force_snapshot: bool },
    /// Add PIDs to an actor after the fact (e.g. a hook that runs once the agent has started).
    RegisterActor { checkpoint: Id, actor: Actor },
    /// Changed files/dirs since the checkpoint, from USN + ETW, attributed.
    FileChanges { checkpoint: Id },
    /// Registry keys/values changed since the checkpoint (ETW Kernel-Registry), attributed.
    RegChanges { checkpoint: Id },
    /// Stream a file from a snapshot. Refused unless the caller's token can read the original.
    ReadSnapshotFile { snapshot: String, path: PathBuf },
    /// Read values under a key from the snapshot copy of a hive the caller may read
    /// (own NTUSER.DAT / UsrClass.dat; HKLM\SOFTWARE subject to key ACL).
    ReadSnapshotKey { snapshot: String, hive: Hive, key: String },
    ListSnapshots,
    /// Own snapshots only (tagged by sysundo).
    DeleteSnapshot { id: String },
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Hello { version: u32, broker_version: String },
    Checkpoint(Checkpoint),
    Changes(Vec<Change>),
    /// File content follows as `Chunk`s, ending with `Chunk { last: true }`.
    FileMeta { size: u64, attributes: u32, created: i64, modified: i64 },
    Chunk { bytes: Vec<u8>, last: bool },
    Values(Vec<(String, RegData)>),
    Snapshots(Vec<SnapshotRef>),
    Status(BrokerStatus),
    Ok,
    Error(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStatus {
    pub etw_running: bool,
    pub volumes: Vec<String>,
    pub own_snapshots: usize,
    /// Used / allocated / max shadow storage per volume, as reported by VSS.
    pub diff_area: Vec<(String, u64, u64, u64)>,
}
