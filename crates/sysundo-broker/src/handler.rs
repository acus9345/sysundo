//! Broker request dispatcher for every variant of `sysundo_core::protocol::Request`.
use crate::backend::SnapshotBackend;
use crate::framing::write_message;
use crate::hive::DEFAULT_HIVE_STAGING_DIR;
use crate::security::{normalize_reg_key_strict, resolve_snapshot_file_path};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use sysundo_core::denylist;
use sysundo_core::model::{Actor, Attribution, Checkpoint, Hive, Id, SnapshotRef, Target, Tier};
use sysundo_core::protocol::{BrokerStatus, Request, Response, CHUNK_BYTES, PROTOCOL_VERSION};
use sysundo_core::retention::{
    MAX_AGE_DAYS, MAX_OWN_SNAPSHOTS, MAX_PRE_IMAGE_BYTES, MIN_SNAPSHOT_INTERVAL_SECS,
};
use sysundo_etw::EtwController;

/// Default admin-only checkpoint metadata store path (survives broker restarts/reboots).
pub const DEFAULT_CHECKPOINTS_FILE: &str = r"C:\ProgramData\sysundo\checkpoints.json";

/// Maximum broker checkpoints retained in memory and on disk.
pub const MAX_PERSISTED_CHECKPOINTS: usize = 64;

const CHECKPOINT_STORE_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedCheckpoints {
    version: u32,
    checkpoints: Vec<Checkpoint>,
}

/// Shared state owned by the broker process across all pipe client connections.
pub struct BrokerState {
    backend: Arc<dyn SnapshotBackend>,
    etw: Arc<Mutex<EtwController>>,
    checkpoints: Mutex<HashMap<Id, Checkpoint>>,
    checkpoints_file: Option<(PathBuf, bool)>,
    max_checkpoints: usize,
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
            checkpoints_file: None,
            max_checkpoints: MAX_PERSISTED_CHECKPOINTS,
            staging_dir: PathBuf::from(DEFAULT_HIVE_STAGING_DIR),
            restrict_staging_acl: true,
            max_pre_image_bytes: MAX_PRE_IMAGE_BYTES,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Enable crash-safe persisted checkpoint metadata at `path` (loading any existing valid
    /// checkpoints immediately and applying retention pruning).
    pub fn with_checkpoints_file(mut self, path: PathBuf, restrict_acl: bool) -> Result<Self, String> {
        let now_ms = now_unix_ms();
        if let Some(loaded) = load_checkpoints_file(&path, restrict_acl)? {
            let mut map = self
                .checkpoints
                .lock()
                .map_err(|_| "checkpoint map lock poisoned".to_string())?;
            for cp in loaded {
                map.insert(cp.id.clone(), cp);
            }
            prune_checkpoints_map(&mut map, now_ms, self.max_checkpoints);
        }
        self.checkpoints_file = Some((path, restrict_acl));
        Ok(self)
    }

    /// Override maximum persisted checkpoints retained (used by retention tests).
    pub fn with_max_checkpoints(mut self, max_checkpoints: usize) -> Self {
        self.max_checkpoints = max_checkpoints.max(1);
        self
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

    fn persist_checkpoints_locked(&self, map: &HashMap<Id, Checkpoint>) -> Result<(), String> {
        let Some((path, restrict_acl)) = &self.checkpoints_file else {
            return Ok(());
        };
        let mut list: Vec<Checkpoint> = map.values().cloned().collect();
        list.sort_by_key(|c| c.at_ms);
        save_checkpoints_file(path, &list, *restrict_acl)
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

fn prune_checkpoints_map(
    map: &mut HashMap<Id, Checkpoint>,
    now_ms: u128,
    max_checkpoints: usize,
) {
    let max_age_ms = u128::from(MAX_AGE_DAYS) * 24 * 60 * 60 * 1_000;
    map.retain(|_, cp| now_ms.saturating_sub(cp.at_ms) <= max_age_ms);
    if map.len() > max_checkpoints {
        let mut by_age: Vec<(u128, Id)> =
            map.values().map(|cp| (cp.at_ms, cp.id.clone())).collect();
        by_age.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let drop_count = map.len() - max_checkpoints;
        for (_, id) in by_age.into_iter().take(drop_count) {
            map.remove(&id);
        }
    }
}

#[cfg(windows)]
fn load_checkpoints_file(path: &Path, restrict_acl: bool) -> Result<Option<Vec<Checkpoint>>, String> {
    use crate::security::{verify_handle_owner_is_admin, OwnedHandle};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, OPEN_EXISTING, READ_CONTROL,
        SYNCHRONIZE,
    };

    let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: `path_w` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error().unwrap_or(0) as u32;
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        return Err(format!("open checkpoints file {}: {err}", path.display()));
    }
    let owned = OwnedHandle::new(handle)?;
    // SAFETY: Plain Win32 struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: Valid handle.
    if unsafe { GetFileInformationByHandle(owned.raw(), &mut info) } == 0 {
        return Err(format!(
            "GetFileInformationByHandle({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!("refused: checkpoints file {} is a reparse point", path.display()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!("refused: checkpoints file {} is a directory", path.display()));
    }
    if restrict_acl {
        verify_handle_owner_is_admin(owned.raw(), path)?;
    }

    let raw = owned.raw();
    std::mem::forget(owned);
    // SAFETY: `raw` is an exclusively owned valid handle.
    let mut file = unsafe { std::fs::File::from_raw_handle(raw) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("read checkpoints file {}: {e}", path.display()))?;

    let parsed: PersistedCheckpoints = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse checkpoints file {}: {e}", path.display()))?;
    if parsed.version != CHECKPOINT_STORE_VERSION {
        return Err(format!(
            "unsupported checkpoints file version {} (expected {CHECKPOINT_STORE_VERSION})",
            parsed.version
        ));
    }
    Ok(Some(parsed.checkpoints))
}

#[cfg(not(windows))]
fn load_checkpoints_file(path: &Path, _restrict_acl: bool) -> Result<Option<Vec<Checkpoint>>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read checkpoints file {}: {e}", path.display())),
    };
    let parsed: PersistedCheckpoints = serde_json::from_slice(&bytes)
        .map_err(|e| format!("parse checkpoints file {}: {e}", path.display()))?;
    Ok(Some(parsed.checkpoints))
}

#[cfg(windows)]
fn save_checkpoints_file(
    path: &Path,
    checkpoints: &[Checkpoint],
    restrict_acl: bool,
) -> Result<(), String> {
    use crate::security::{
        build_admin_only_dir_sddl, create_secure_dir, OwnedHandle, SecurityDescriptorGuard,
    };
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_secure_dir(parent, restrict_acl)?;
        }
    }

    let payload = serde_json::to_vec(&PersistedCheckpoints {
        version: CHECKPOINT_STORE_VERSION,
        checkpoints: checkpoints.to_vec(),
    })
    .map_err(|e| format!("serialize checkpoints: {e}"))?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("checkpoints.json");
    let tmp_path = path.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let sd = if restrict_acl {
        Some(SecurityDescriptorGuard::from_sddl(build_admin_only_dir_sddl())?)
    } else {
        None
    };
    let sa = sd.as_ref().map(|g| g.security_attributes());
    let tmp_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: `tmp_w` is NUL-terminated; `sa` points to live `sd` if present.
    let handle = unsafe {
        CreateFileW(
            tmp_w.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            sa.as_ref().map_or(null(), |s| s as *const _),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(format!(
            "create temp checkpoints file {}: {}",
            tmp_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let owned = OwnedHandle::new(handle)?;
    let raw = owned.raw();
    std::mem::forget(owned);
    {
        // SAFETY: `raw` is an exclusively owned valid handle.
        let mut f = unsafe { std::fs::File::from_raw_handle(raw) };
        if let Err(e) = f.write_all(&payload).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("write temp checkpoints file {}: {e}", tmp_path.display()));
        }
    }

    let dst_w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: Both pointers are NUL-terminated UTF-16 paths.
    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("replace checkpoints file {}: {err}", path.display()));
    }
    Ok(())
}

#[cfg(not(windows))]
fn save_checkpoints_file(
    path: &Path,
    checkpoints: &[Checkpoint],
    _restrict_acl: bool,
) -> Result<(), String> {
    let payload = serde_json::to_vec(&PersistedCheckpoints {
        version: CHECKPOINT_STORE_VERSION,
        checkpoints: checkpoints.to_vec(),
    })
    .map_err(|e| format!("serialize checkpoints: {e}"))?;
    std::fs::write(path, payload).map_err(|e| format!("write checkpoints file: {e}"))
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
        prune_checkpoints_map(&mut cps, at_ms, state.max_checkpoints);
        state.persist_checkpoints_locked(&cps)?;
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
            let _ = state.persist_checkpoints_locked(&cps);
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
                &Response::Error(
                    "refused: snapshot file read requires a named-pipe client context".to_string(),
                ),
            );
        }
    };

    let snap = match find_own_snapshot(state, snapshot_id) {
        Ok(s) => s,
        Err(e) => return write_resp(writer, &Response::Error(e)),
    };

    let (volume_drive, snapshot_path) = match resolve_snapshot_file_path(&snap, requested_path) {
        Ok(pair) => pair,
        Err(e) => return write_resp(writer, &Response::Error(e)),
    };

    let (mut file, meta) = match crate::security::open_snapshot_file_for_client(
        pipe_handle,
        &snap.device,
        volume_drive,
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
    // CR #3: Normalize BEFORE denylist check so leading `\` or `\\` can never bypass ADR-006.
    let norm_key = normalize_reg_key_strict(key);
    if let Some(reason) = denylist::reg_denied(hive, &norm_key) {
        return Err(format!("denied: {reason}"));
    }
    let client_token = caller
        .client_token
        .ok_or_else(|| "refused: snapshot hive read requires caller token".to_string())?;
    let snap = find_own_snapshot(state, snapshot_id)?;

    let hive_logical_path = resolve_hive_logical_path(hive, caller.client_profile_dir.as_deref())?;
    let snapshot_hive_path = resolve_snapshot_hive_path(&snap, &hive_logical_path)?;

    crate::hive::read_snapshot_hive_key(
        &snap.device,
        &snapshot_hive_path,
        &norm_key,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendStatus;
    use crate::framing::read_message;
    use std::io::Cursor;
    use sysundo_core::model::{Change, ChangeKind, VolumeMark};
    use sysundo_etw::TrackerConfig;

    struct SimpleBackend {
        snap: SnapshotRef,
    }

    impl SnapshotBackend for SimpleBackend {
        fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String> {
            Ok(vec![VolumeMark { volume: r"C:\".into(), journal_id: 1, next_usn: 42 }])
        }
        fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String> {
            Ok(vec![self.snap.clone()])
        }
        fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String> {
            Ok(vec![self.snap.clone()])
        }
        fn delete_own_snapshot(&self, _id: &str) -> Result<(), String> {
            Ok(())
        }
        fn read_usn_changes(
            &self,
            _marks: &[VolumeMark],
            _snapshots: &[SnapshotRef],
        ) -> Result<Vec<Change>, String> {
            Ok(vec![Change {
                target: Target::File { path: PathBuf::from(r"C:\work\persisted.txt") },
                kind: ChangeKind::Modified,
                attribution: Attribution::Unattributed,
                first_ms: 1,
                last_ms: 2,
                drift_before_checkpoint: false,
            }])
        }
        fn status(&self) -> Result<BackendStatus, String> {
            Ok(BackendStatus::default())
        }
    }

    #[test]
    fn checkpoints_persist_across_broker_restart_with_bounded_retention() {
        let dir = std::env::temp_dir().join(format!(
            "sysundo-broker-cp-persist-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cp_file = dir.join("checkpoints.json");

        let snap = SnapshotRef {
            id: "snap-1".into(),
            device: r"C:\fake-snap".into(),
            volume: r"C:\".into(),
            created_ms: now_unix_ms(),
        };
        let backend = Arc::new(SimpleBackend { snap });
        let etw = Arc::new(Mutex::new(EtwController::new_offline(TrackerConfig::default())));

        let state1 = BrokerState::new(backend.clone(), etw.clone())
            .with_max_checkpoints(2)
            .with_checkpoints_file(cp_file.clone(), false)
            .unwrap();

        let caller = CallerContext::default();
        let mut ids = Vec::new();
        for name in ["cp-a", "cp-b", "cp-c"] {
            let mut wire = Vec::new();
            handle_request(
                &state1,
                &caller,
                Request::Checkpoint {
                    name: Some(name.into()),
                    actors: vec![],
                    force_snapshot: false,
                },
                &mut wire,
            )
            .unwrap();
            let resp: Response = read_message(&mut Cursor::new(wire)).unwrap().unwrap();
            match resp {
                Response::Checkpoint(cp) => ids.push(cp.id),
                other => panic!("expected Checkpoint, got {other:?}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        // Simulate broker restart: brand new BrokerState loads `checkpoints.json`.
        let state2 = BrokerState::new(backend, etw)
            .with_max_checkpoints(2)
            .with_checkpoints_file(cp_file.clone(), false)
            .unwrap();

        // Oldest checkpoint (`cp-a`) was evicted by `max_checkpoints = 2`.
        let mut wire = Vec::new();
        handle_request(
            &state2,
            &caller,
            Request::FileChanges { checkpoint: ids[0].clone() },
            &mut wire,
        )
        .unwrap();
        assert!(matches!(
            read_message::<_, Response>(&mut Cursor::new(wire)).unwrap().unwrap(),
            Response::Error(msg) if msg.contains("unknown checkpoint")
        ));

        // Newest checkpoint (`cp-c`) survived restart and serves `FileChanges` cleanly!
        let mut wire = Vec::new();
        handle_request(
            &state2,
            &caller,
            Request::FileChanges { checkpoint: ids[2].clone() },
            &mut wire,
        )
        .unwrap();
        match read_message::<_, Response>(&mut Cursor::new(wire)).unwrap().unwrap() {
            Response::Changes(list) => assert_eq!(list.len(), 1),
            other => panic!("expected Changes after restart, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_checkpoints_evicts_entries_older_than_max_age() {
        let now = 1_000_000_000_000u128;
        let old_ms = now - (u128::from(MAX_AGE_DAYS) + 1) * 24 * 60 * 60 * 1_000;
        let mut map = HashMap::new();
        map.insert(
            "old".to_string(),
            Checkpoint {
                id: "old".into(),
                name: None,
                at_ms: old_ms,
                tier: Tier::B,
                actors: vec![],
                marks: vec![],
                snapshots: vec![],
                manifests: vec![],
                registry: None,
                app_state: None,
            },
        );
        map.insert(
            "fresh".to_string(),
            Checkpoint {
                id: "fresh".into(),
                name: None,
                at_ms: now - 1000,
                tier: Tier::B,
                actors: vec![],
                marks: vec![],
                snapshots: vec![],
                manifests: vec![],
                registry: None,
                app_state: None,
            },
        );
        prune_checkpoints_map(&mut map, now, 64);
        assert!(!map.contains_key("old"));
        assert!(map.contains_key("fresh"));
    }
}
