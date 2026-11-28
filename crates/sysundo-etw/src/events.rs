//! Normalized ETW events consumed by [`crate::tracker::AttributionTracker`].
//!
//! Keeping this event enum decoupled from raw `EVENT_RECORD` pointers lets unit tests exercise
//! process trees, PID reuse, attribution (`Agent` / `Other` / `Mixed`), and registry coalescing
//! deterministically without needing an elevated ETW session.
use std::path::PathBuf;
use sysundo_core::model::Hive;

/// High-level kernel event extracted from ETW providers:
/// - `Microsoft-Windows-Kernel-Process`
/// - `Microsoft-Windows-Kernel-File`
/// - `Microsoft-Windows-Kernel-Registry`
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EtwEvent {
    ProcessStart {
        pid: u32,
        parent_pid: u32,
        image: String,
        timestamp_ms: u128,
    },
    ProcessStop {
        pid: u32,
        /// Optional `ImageName` (`AnsiString`) carried by `Kernel-Process` Event 2.
        image: Option<String>,
        timestamp_ms: u128,
    },
    FileWrite {
        pid: u32,
        path: PathBuf,
        timestamp_ms: u128,
    },
    FileDelete {
        pid: u32,
        path: PathBuf,
        timestamp_ms: u128,
    },
    FileRename {
        pid: u32,
        from: PathBuf,
        to: PathBuf,
        timestamp_ms: u128,
    },
    RegKeyCreate {
        pid: u32,
        hive: Hive,
        key: String,
        user_sid: Option<String>,
        timestamp_ms: u128,
    },
    RegKeyDelete {
        pid: u32,
        hive: Hive,
        key: String,
        user_sid: Option<String>,
        timestamp_ms: u128,
    },
    RegValueSet {
        pid: u32,
        hive: Hive,
        key: String,
        value_name: String,
        user_sid: Option<String>,
        timestamp_ms: u128,
    },
    RegValueDelete {
        pid: u32,
        hive: Hive,
        key: String,
        value_name: String,
        user_sid: Option<String>,
        timestamp_ms: u128,
    },
}

impl EtwEvent {
    /// Return `(pid, timestamp_ms)` for file and registry mutation events (where live
    /// `QueryFullProcessImageNameW` fallback can resolve an unseen PID's image basename).
    pub fn mutation_pid_and_ts(&self) -> Option<(u32, u128)> {
        match *self {
            EtwEvent::FileWrite { pid, timestamp_ms, .. }
            | EtwEvent::FileDelete { pid, timestamp_ms, .. }
            | EtwEvent::FileRename { pid, timestamp_ms, .. }
            | EtwEvent::RegKeyCreate { pid, timestamp_ms, .. }
            | EtwEvent::RegKeyDelete { pid, timestamp_ms, .. }
            | EtwEvent::RegValueSet { pid, timestamp_ms, .. }
            | EtwEvent::RegValueDelete { pid, timestamp_ms, .. } => Some((pid, timestamp_ms)),
            EtwEvent::ProcessStart { .. } | EtwEvent::ProcessStop { .. } => None,
        }
    }
}
