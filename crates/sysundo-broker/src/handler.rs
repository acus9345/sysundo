//! Broker request dispatcher for every variant of `sysundo_core::protocol::Request`.
use crate::backend::SnapshotBackend;
use crate::framing::write_message;
use crate::hive::DEFAULT_HIVE_STAGING_DIR;
use crate::security::resolve_snapshot_file_path;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use sysundo_core::denylist;
use sysundo_core::model::{
    Actor, Attribution, Checkpoint, Hive, Id, SnapshotRef, Target, Tier,
};
use sysundo_core::protocol::{
    BrokerStatus, Request, Response, CHUNK_BYTES, PROTOCOL_VERSION,
};
use sysundo_core::retention::{
    MAX_OWN_SNAPSHOTS, MAX_PRE_IMAGE_BYTES, MIN_SNAPSHOT_INTERVAL_SECS,
};
use sysundo_etw::EtwController;

/// Shared state owned by the broker process across all pipe client connections.
pub struct BrokerState {
    backend: Arc<dyn SnapshotBackend>,
    etw: Arc<Mutex<EtwController>>,
    checkpoints: Mutex<HashMap<Id, Checkpoint>>,
    staging_dir: PathBuf,
    restrict_staging_acl: bool,
    max_pre_image_bytes: u64,
    next_seq: AtomicU64,
}

impl BrokerState {
    pub fn new(backend: Arc<dyn SnapshotBackend>, etw: Arc<Mutex<EtwController>>) -> Self {
        Self {
            backend,
            etw,
            checkpoints: Mutex::new(HashMap::new()),
            staging_dir: PathBuf::from(DEFAULT_HIVE_STAGING_DIR),
            restrict_staging_acl: true,
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Override hive staging directory (used in tests so they never write to `C:\ProgramData`).
    pub fn with_staging_dir(mut self, dir: PathBuf, restrict_acl: bool) -> Self {
        self.staging_dir = dir;
        self.restrict_staging_acl = restrict_acl;
        self
    }

    pub fn with_max_pre_image_bytes(mut self, max_bytes: u64) -> Self {
        self.max_pre_image_bytes = max_bytes;
        self
    }

    pub fn etw(&self) -> Arc<Mutex<EtwController>> {
        Arc::clone(&self.etw)
    }

    pub fn backend(&self) -> &Arc<dyn SnapshotBackend> {
        &self.backend
    }

    fn next_checkpoint_id(&self, now_ms: u128) -> Id {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        format!("{now_ms}-{}-{seq}", std::process::id())
    }
}

/// Authenticated identity of the connected pipe client.
#[derive(Default)]
pub struct CallerContext {
    #[cfg(windows)]
    pub pipe_handle: Option<windows_sys::Win32::Foundation::HANDLE>,
    #[cfg(windows)]
    pub client_token: Option<windows_sys::Win32::Foundation::HANDLE>,
    pub client_sid: Option<String>,
    pub client_profile_dir: Option<PathBuf>,
    pub client_session_id: u32,
}

/// Dispatch one protocol [`Request`] and write one (or, for `ReadSnapshotFile`, streaming
/// `FileMeta` + `Chunk`s) [`Response`] frame(s) to `writer`.
pub fn handle_request<W: Write>(
    state: &BrokerState,
    caller: &CallerContext,
    req: Request,
    writer: &mut W,
) -> Result<(), String> {
    match req {
        Request::Hello { version } => {
            if version != PROTOCOL_VERSION {
                write_resp(
                    writer,
                    &Response::Error(format!(
                        "protocol version mismatch: client={version}, broker={PROTOCOL_VERSION}"
                    )),
                )?;
            } else {
                write_resp(
                    writer,
                    &Response::Hello {
                        version: PROTOCOL_VERSION,
                        broker_version: env!("CARGO_PKG_VERSION").to_string(),
                    },
                )?;
            }
            Ok(())
        }
        Request::Checkpoint { name, actors, force_snapshot } => {
            let resp = match handle_checkpoint(state, name, actors, force_snapshot) {
                Ok(cp) => Response::Checkpoint(cp),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::RegisterActor { checkpoint, actor } => {
            let resp = match handle_register_actor(state, &checkpoint, actor) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::FileChanges { checkpoint } => {
            let resp = match handle_file_changes(state, &checkpoint) {
                Ok(changes) => Response::Changes(changes),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::RegChanges { checkpoint } => {
            let resp = match handle_reg_changes(state, &checkpoint, caller.client_sid.as_deref()) {
                Ok(changes) => Response::Changes(changes),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::ReadSnapshotFile { snapshot, path } => {
            handle_read_snapshot_file(state, caller, &snapshot, &path, writer)
        }
        Request::ReadSnapshotKey { snapshot, hive, key } => {
            let resp = match handle_read_snapshot_key(state, caller, &snapshot, hive, &key) {
                Ok(values) => Response::Values(values),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::ListSnapshots => {
            let resp = match state.backend.list_own_snapshots() {
                Ok(snaps) => Response::Snapshots(snaps),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::DeleteSnapshot { id } => {
            let resp = match state.backend.delete_own_snapshot(&id) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
        Request::Status => {
            let resp = match handle_status(state) {
                Ok(st) => Response::Status(st),
                Err(e) => Response::Error(e),
            };
            write_resp(writer, &resp)
        }
    }
}

fn write_resp<W: Write>(writer: &mut W, resp: &Response) -> Result<(), String> {
    write_message(writer, resp).map_err(|e| format!("write response frame: {e}"))
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn handle_checkpoint(
    state: &BrokerState,
    name: Option<String>,
    actors: Vec<Actor>,
    force_snapshot: bool,
) -> Result<Checkpoint, String> {
    let at_ms = now_unix_ms();
    let marks = state.backend.query_volume_marks()?;

    // Reuse the latest own snapshot set if younger than `MIN_SNAPSHOT_INTERVAL_SECS` (unless forced).
    let existing = state.backend.list_own_snapshots()?;
    let min_interval_ms = u128::from(MIN_SNAPSHOT_INTERVAL_SECS) * 1_000;
    let newest_ms = existing.iter().map(|s| s.created_ms).max();
    let snapshots = if !force_snapshot
        && newest_ms.is_some_and(|ts| at_ms.saturating_sub(ts) < min_interval_ms)
    {
        let newest = newest_ms.unwrap_or(0);
        // Group snapshots belonging to the newest snapshot set (created within 30 s of each other).
        existing
            .into_iter()
            .filter(|s| newest.saturating_sub(s.created_ms) <= 30_000)
            .collect()
    } else {
        let created = state.backend.create_snapshot_set()?;
        enforce_snapshot_cap(&*state.backend);
        created
    };

    let id = state.next_checkpoint_id(at_ms);
    {
        let etw = state.etw.lock().map_err(|_| "ETW controller lock poisoned".to_string())?;
        etw.start_checkpoint(id.clone(), at_ms, actors.clone());
    }

    let cp = Checkpoint {
        id: id.clone(),
        name,
        at_ms,
        tier: Tier::B,
        actors,
        marks,
        snapshots,
        manifests: Vec::new(),
        registry: None,
        app_state: None,
    };

    {
        let mut cps = state
            .checkpoints
            .lock()
            .map_err(|_| "checkpoint map lock poisoned".to_string())?;
        cps.insert(id, cp.clone());
    }
    Ok(cp)
}

fn enforce_snapshot_cap(backend: &dyn SnapshotBackend) {
    let Ok(mut snaps) = backend.list_own_snapshots() else {
        return;
    };
    if snaps.len() <= MAX_OWN_SNAPSHOTS {
        return;
    }
    snaps.sort_by_key(|s| s.created_ms);
    let to_delete = snaps.len() - MAX_OWN_SNAPSHOTS;
    for old in snaps.into_iter().take(to_delete) {
        let _ = backend.delete_own_snapshot(&old.id);
    }
}

fn handle_register_actor(
    state: &BrokerState,
    checkpoint_id: &str,
    actor: Actor,
) -> Result<(), String> {
    {
        let etw = state.etw.lock().map_err(|_| "ETW controller lock poisoned".to_string())?;
        etw.register_actor(checkpoint_id, actor.clone())?;
    }
    if let Ok(mut cps) = state.checkpoints.lock() {
        if let Some(cp) = cps.get_mut(checkpoint_id) {
            cp.actors.push(actor);
        }
    }
    Ok(())
}

fn handle_file_changes(
    state: &BrokerState,
    checkpoint_id: &str,
) -> Result<Vec<sysundo_core::model::Change>, String> {
    let cp = {
        let cps = state
            .checkpoints
            .lock()
            .map_err(|_| "checkpoint map lock poisoned".to_string())?;
        cps.get(checkpoint_id)
            .cloned()
            .ok_or_else(|| format!("unknown checkpoint: {checkpoint_id}"))?
    };

    let mut changes = state.backend.read_usn_changes(&cp.marks, &cp.snapshots)?;
    let etw = state.etw.lock().map_err(|_| "ETW controller lock poisoned".to_string())?;

    for ch in &mut changes {
        let path_opt = match &ch.target {
            Target::File { path } | Target::Dir { path } => Some(path.as_path()),
            _ => None,
        };
        if let Some(path) = path_opt {
            if ch.attribution == Attribution::Unattributed {
                ch.attribution = etw.attribute_file(&cp.id, path);
            }
        }
    }
    Ok(changes)
}

fn handle_reg_changes(
    state: &BrokerState,
    checkpoint_id: &str,
    caller_sid: Option<&str>,
) -> Result<Vec<sysundo_core::model::Change>, String> {
    let etw = state.etw.lock().map_err(|_| "ETW controller lock poisoned".to_string())?;
    etw.reg_changes(checkpoint_id, caller_sid)
}

fn find_own_snapshot(state: &BrokerState, snapshot_id: &str) -> Result<SnapshotRef, String> {
    let snaps = state.backend.list_own_snapshots()?;
    snaps
        .into_iter()
        .find(|s| s.id == snapshot_id)
        .ok_or_else(|| format!("unknown or non-owned snapshot id: {snapshot_id}"))
}

#[cfg(windows)]
fn handle_read_snapshot_file<W: Write>(
    state: &BrokerState,
    caller: &CallerContext,
    snapshot_id: &str,
    requested_path: &Path,
    writer: &mut W,
) -> Result<(), String> {
    let pipe_handle = match caller.pipe_handle {
        Some(h) => h,
        None => {
            return write_resp(
                writer,
                &Response::Error("refused: snapshot file read requires a named-pipe client context".to_string()),
            );
        }
    };

    let snap = match find_own_snapshot(state, snapshot_id) {
        Ok(s) => s,
        Err(e) => return write_resp(writer, &Response::Error(e)),
    };

    let snapshot_path = match resolve_snapshot_file_path(&snap, requested_path) {
        Ok(p) => p,
        Err(e) => return write_resp(writer, &Response::Error(e)),
    };

    let (mut file, meta) = match crate::security::open_snapshot_file_for_client(
        pipe_handle,
        &snap.device,
        &snapshot_path,
    ) {
        Ok(pair) => pair,
        Err(e) => return write_resp(writer, &Response::Error(e)),
    };

    if meta.size > state.max_pre_image_bytes {
        return write_resp(
            writer,
            &Response::Error(format!(
                "refused: pre-image size {} exceeds limit {} bytes",
                meta.size, state.max_pre_image_bytes
            )),
        );
    }

    write_resp(
        writer,
        &Response::FileMeta {
            size: meta.size,
            attributes: meta.attributes,
            created: meta.created,
            modified: meta.modified,
        },
    )?;

    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut remaining = meta.size;
    loop {
        let to_read = (remaining as usize).min(buf.len());
        if to_read == 0 {
            write_resp(writer, &Response::Chunk { bytes: Vec::new(), last: true })?;
            break;
        }
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|e| format!("read snapshot file {}: {e}", snapshot_path.display()))?;
        if n == 0 {
            write_resp(writer, &Response::Chunk { bytes: Vec::new(), last: true })?;
            break;
        }
        remaining = remaining.saturating_sub(n as u64);
        let last = remaining == 0;
        write_resp(writer, &Response::Chunk { bytes: buf[..n].to_vec(), last })?;
        if last {
            break;
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn handle_read_snapshot_file<W: Write>(
    _state: &BrokerState,
    _caller: &CallerContext,
    _snapshot_id: &str,
    _requested_path: &Path,
    writer: &mut W,
) -> Result<(), String> {
    write_resp(writer, &Response::Error("snapshot reads require Windows".to_string()))
}

#[cfg(windows)]
fn handle_read_snapshot_key(
    state: &BrokerState,
    caller: &CallerContext,
    snapshot_id: &str,
    hive: Hive,
    key: &str,
) -> Result<Vec<(String, sysundo_core::model::RegData)>, String> {
    if let Some(reason) = denylist::reg_denied(hive, key) {
        return Err(format!("denied: {reason}"));
    }
    let client_token = caller
        .client_token
        .ok_or_else(|| "refused: snapshot hive read requires caller token".to_string())?;
    let snap = find_own_snapshot(state, snapshot_id)?;

    let hive_logical_path = resolve_hive_logical_path(hive, caller.client_profile_dir.as_deref())?;
    let snapshot_hive_path = resolve_snapshot_hive_path(&snap, &hive_logical_path)?;

    crate::hive::read_snapshot_hive_key(
        &snapshot_hive_path,
        key,
        client_token,
        &state.staging_dir,
        state.restrict_staging_acl,
    )
}

#[cfg(not(windows))]
fn handle_read_snapshot_key(
    _state: &BrokerState,
    _caller: &CallerContext,
    _snapshot_id: &str,
    _hive: Hive,
    _key: &str,
) -> Result<Vec<(String, sysundo_core::model::RegData)>, String> {
    Err("snapshot hive reads require Windows".to_string())
}

#[cfg(windows)]
fn resolve_hive_logical_path(hive: Hive, profile_dir: Option<&Path>) -> Result<PathBuf, String> {
    match hive {
        Hive::Hkcu => {
            let dir = profile_dir.ok_or_else(|| {
                "refused: could not resolve caller user profile directory for HKCU hive".to_string()
            })?;
            Ok(dir.join("NTUSER.DAT"))
        }
        Hive::HkcuClasses => {
            let dir = profile_dir.ok_or_else(|| {
                "refused: could not resolve caller user profile directory for UsrClass.dat".to_string()
            })?;
            Ok(dir.join(r"AppData\Local\Microsoft\Windows\UsrClass.dat"))
        }
        Hive::HklmSoftware => {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            Ok(PathBuf::from(sys_root).join(r"System32\config\SOFTWARE"))
        }
    }
}

/// Map a trusted broker-resolved hive path (note: live hive filenames like `NTUSER.DAT` are
/// deliberately on the file denylist because they must ONLY be read through the registry layer)
/// into the snapshot device.
#[cfg(windows)]
fn resolve_snapshot_hive_path(snapshot: &SnapshotRef, hive_path: &Path) -> Result<PathBuf, String> {
    let raw = hive_path.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let bytes = stripped.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(format!("invalid hive path: {}", hive_path.display()));
    }
    let drive_letter = (bytes[0] as char).to_ascii_uppercase();
    if !crate::security::snapshot_matches_drive(&snapshot.volume, drive_letter) {
        return Err(format!(
            "hive drive {drive_letter}: does not match snapshot volume {}",
            snapshot.volume
        ));
    }
    let rel = &stripped[3..];
    let device = snapshot.device.trim_end_matches('\\');
    Ok(PathBuf::from(format!("{device}\\{rel}")))
}

fn handle_status(state: &BrokerState) -> Result<BrokerStatus, String> {
    let etw_running = state
        .etw
        .lock()
        .map(|e| e.is_etw_running())
        .unwrap_or(false);
    let backend_status = state.backend.status()?;
    let own_snapshots = state.backend.list_own_snapshots()?.len();
    Ok(BrokerStatus {
        etw_running,
        volumes: backend_status.volumes,
        own_snapshots,
        diff_area: backend_status.diff_area,
    })
}
