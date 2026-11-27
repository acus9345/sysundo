//! VSS client-accessible snapshot management (`VSS_CTX_CLIENT_ACCESSIBLE`), own-snapshot tagging
//! (`C:\ProgramData\sysundo\snapshots.json` with SYSTEM+Admins DACL), retention pruning, and
//! read-only diff-area usage reporting.
//!
//! Safety invariants:
//! - Only snapshots created and recorded by sysundo are ever deleted (System Restore points and
//!   third-party snapshots are never touched).
//! - Shadow storage / diff-area limits are **never** modified (machine config is read-only).
use crate::volumes::canonical_volume_key;
use crate::{
    SnapError, filetime_to_unix_ms, guid_to_string, normalize_guid_str, parse_guid, to_wide_null,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use sysundo_core::retention::{MAX_OWN_SNAPSHOTS, MIN_SNAPSHOT_INTERVAL_SECS};
use sysundo_core::{SnapshotRef, VolumeMark};
use windows::Win32::Foundation::{
    ERROR_SUCCESS, HLOCAL, LocalFree, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::Vss::{
    IVssAsync, IVssDifferentialSoftwareSnapshotMgmt, IVssEnumObject, IVssSnapshotMgmt,
    VSS_BACKUP_TYPE, VSS_CTX_ALL, VSS_CTX_CLIENT_ACCESSIBLE, VSS_MGMT_OBJECT_DIFF_AREA,
    VSS_MGMT_OBJECT_PROP, VSS_OBJECT_NONE, VSS_OBJECT_PROP, VSS_OBJECT_SNAPSHOT, VSS_OBJECT_TYPE,
    VSS_S_ASYNC_FINISHED, VSS_SNAPSHOT_PROP, VssSnapshotMgmt,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{BOOL, GUID, HRESULT, IUnknown_Vtbl, Interface, PCSTR, PCWSTR};

/// Default broker state file recording sysundo-owned VSS snapshot IDs.
pub const DEFAULT_REGISTRY_PATH: &str = r"C:\ProgramData\sysundo\snapshots.json";

/// SDDL granting Full Access exclusively to LocalSystem (`SY`) and Builtin Administrators (`BA`).
pub const ADMIN_ONLY_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Microsoft Software Shadow Copy Provider 1.0 GUID (`{b5946137-7b9f-4925-af80-51abd60b20d5}`).
const MSFT_VSS_PROVIDER_ID: GUID = GUID::from_u128(0xb5946137_7b9f_4925_af80_51abd60b20d5);

/// `VSS_E_OBJECT_NOT_FOUND` (`0x80042308`): snapshot was already removed externally by Windows.
const VSS_E_OBJECT_NOT_FOUND: HRESULT = HRESULT(0x8004_2308u32 as i32);

/// `INFINITE` timeout constant for `IVssAsync::Wait`.
const INFINITE_MS: u32 = u32::MAX;

/// A single snapshot returned by `VssBackend::create_snapshot_set`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedSnapshot {
    pub id: String,
    pub set_id: String,
    pub device: String,
    pub volume: String,
    pub created_ms: u128,
}

/// Live snapshot metadata returned by `VssBackend::list_all_snapshots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VssSnapshotInfo {
    pub id: String,
    pub set_id: String,
    pub device: String,
    pub volume: String,
    pub created_ms: u128,
}

/// Record persisted in `snapshots.json` to tag sysundo-owned snapshots and remember the USN
/// position at snapshot creation time (for `drift_before_checkpoint` detection).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedSnapshot {
    pub id: String,
    pub set_id: String,
    pub device: String,
    pub volume: String,
    pub created_ms: u128,
    /// USN mark recorded right before/with the snapshot for drift detection.
    #[serde(default)]
    pub usn_mark: Option<VolumeMark>,
}

impl OwnedSnapshot {
    pub fn to_snapshot_ref(&self) -> SnapshotRef {
        SnapshotRef {
            id: self.id.clone(),
            device: self.device.clone(),
            volume: self.volume.clone(),
            created_ms: self.created_ms,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    version: u32,
    snapshots: Vec<OwnedSnapshot>,
}

/// Persistent registry of sysundo-owned VSS snapshots (`C:\ProgramData\sysundo\snapshots.json`).
#[derive(Clone, Debug)]
pub struct SnapshotRegistry {
    path: PathBuf,
    apply_admin_acl: bool,
    entries: Vec<OwnedSnapshot>,
}

impl SnapshotRegistry {
    /// Load (or initialize empty) a snapshot registry at `path`.
    /// When `apply_admin_acl` is `true`, the parent directory and file receive a protected
    /// `SYSTEM + Administrators` DACL on save.
    pub fn load(path: impl Into<PathBuf>, apply_admin_acl: bool) -> Result<Self, SnapError> {
        let path = path.into();
        let entries = if path.exists() {
            let bytes = std::fs::read(&path)?;
            if bytes.is_empty() {
                Vec::new()
            } else {
                let parsed: RegistryFile = serde_json::from_slice(&bytes)
                    .map_err(|e| SnapError::Other(format!("invalid snapshot registry JSON: {e}")))?;
                parsed.snapshots
            }
        } else {
            Vec::new()
        };
        Ok(Self {
            path,
            apply_admin_acl,
            entries,
        })
    }

    /// Load the default broker snapshot registry at `C:\ProgramData\sysundo\snapshots.json` with
    /// SYSTEM+Admins DACL enforcement enabled.
    pub fn load_default() -> Result<Self, SnapError> {
        Self::load(DEFAULT_REGISTRY_PATH, true)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[OwnedSnapshot] {
        &self.entries
    }

    pub fn contains(&self, snapshot_id: &str) -> bool {
        let target = normalize_guid_str(snapshot_id);
        self.entries
            .iter()
            .any(|e| normalize_guid_str(&e.id) == target)
    }

    pub fn get(&self, snapshot_id: &str) -> Option<&OwnedSnapshot> {
        let target = normalize_guid_str(snapshot_id);
        self.entries
            .iter()
            .find(|e| normalize_guid_str(&e.id) == target)
    }

    pub fn insert(&mut self, entry: OwnedSnapshot) {
        let target = normalize_guid_str(&entry.id);
        self.entries
            .retain(|e| normalize_guid_str(&e.id) != target);
        self.entries.push(entry);
    }

    pub fn remove(&mut self, snapshot_id: &str) -> bool {
        let target = normalize_guid_str(snapshot_id);
        let before = self.entries.len();
        self.entries
            .retain(|e| normalize_guid_str(&e.id) != target);
        self.entries.len() != before
    }

    /// Atomically persist the snapshot registry to disk (temp file in same directory + rename).
    pub fn save(&self) -> Result<(), SnapError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
            if self.apply_admin_acl {
                apply_admin_only_dacl(parent)?;
            }
        }

        let payload = RegistryFile {
            version: 1,
            snapshots: self.entries.clone(),
        };
        let json = serde_json::to_vec_pretty(&payload)
            .map_err(|e| SnapError::Other(format!("failed to serialize snapshot registry: {e}")))?;

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.path.with_extension(format!(
            "json.tmp.{}.{seq}",
            std::process::id()
        ));
        std::fs::write(&tmp, &json)?;
        if self.apply_admin_acl
            && let Err(e) = apply_admin_only_dacl(&tmp)
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, &self.path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(SnapError::Io(e));
        }
        Ok(())
    }
}

/// Apply the protected `SYSTEM + Administrators` DACL (`ADMIN_ONLY_SDDL`) to a file or directory.
pub fn apply_admin_only_dacl(path: &Path) -> Result<(), SnapError> {
    let sddl_wide = to_wide_null(ADMIN_ONLY_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is null-terminated; `sd` receives an allocated security descriptor.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| SnapError::Win32 {
        op: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let mut dacl_present = BOOL(0);
    let mut dacl_defaulted = BOOL(0);
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`.
    unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    }
    .map_err(|e| SnapError::Win32 {
        op: "GetSecurityDescriptorDacl",
        code: e.code().0 as u32,
        message: e.message(),
    })?;

    let path_wide = to_wide_null(&path.to_string_lossy());
    // SAFETY: `path_wide` is null-terminated; `dacl` points inside `_sd_guard`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl as *const ACL),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(SnapError::Win32 {
            op: "SetNamedSecurityInfoW",
            code: status.0,
            message: format!("failed to set SYSTEM+Admins DACL on {}", path.display()),
        });
    }
    Ok(())
}

/// Abstraction over VSS operations so `SnapshotManager` and `SnapChangeSource` can be tested
/// deterministically without creating live Windows shadow copies.
pub trait VssBackend {
    /// Create a single client-accessible snapshot set across all supported volumes in `volumes`.
    fn create_snapshot_set(&self, volumes: &[String]) -> Result<Vec<CreatedSnapshot>, SnapError>;

    /// Query all snapshots currently present in VSS (including foreign ones; filtering to own
    /// snapshots is performed by `SnapshotManager`).
    fn list_all_snapshots(&self) -> Result<Vec<VssSnapshotInfo>, SnapError>;

    /// Delete a single snapshot by GUID string. Callers MUST verify ownership first.
    fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SnapError>;

    /// Query shadow-storage diff area usage `(volume, used_bytes, allocated_bytes, max_bytes)`
    /// for the given volumes. Strictly read-only.
    fn query_diff_area(&self, volumes: &[String]) -> Result<Vec<(String, u64, u64, u64)>, SnapError>;
}

/// High-level manager combining a `VssBackend` with `SnapshotRegistry` to enforce:
/// - 10-minute snapshot reuse (`MIN_SNAPSHOT_INTERVAL_SECS`)
/// - Own-only snapshot listing and deletion
/// - Retention caps (`MAX_OWN_SNAPSHOTS`, `MAX_AGE_DAYS`)
/// - Read-only diff-area reporting
pub struct SnapshotManager<B: VssBackend> {
    backend: B,
    registry: SnapshotRegistry,
}

impl<B: VssBackend> SnapshotManager<B> {
    pub fn new(backend: B, registry: SnapshotRegistry) -> Self {
        Self { backend, registry }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn registry(&self) -> &SnapshotRegistry {
        &self.registry
    }

    /// Return the USN mark captured alongside `snapshot_id`, if recorded.
    pub fn snapshot_usn_mark(&self, snapshot_id: &str) -> Option<&VolumeMark> {
        self.registry
            .get(snapshot_id)
            .and_then(|e| e.usn_mark.as_ref())
    }

    /// List live sysundo-owned snapshots (reconciling the registry against VSS so snapshots
    /// removed externally by Windows are pruned from `snapshots.json`).
    pub fn list_own_snapshots(&mut self) -> Result<Vec<SnapshotRef>, SnapError> {
        let live = self.backend.list_all_snapshots()?;
        let live_by_id: HashMap<String, VssSnapshotInfo> = live
            .into_iter()
            .map(|s| (normalize_guid_str(&s.id), s))
            .collect();

        let mut pruned = false;
        let mut live_own = Vec::new();
        let mut kept_entries = Vec::new();

        for mut entry in self.registry.entries.drain(..) {
            let key = normalize_guid_str(&entry.id);
            if let Some(info) = live_by_id.get(&key) {
                if entry.device != info.device {
                    entry.device = info.device.clone();
                    pruned = true;
                }
                live_own.push(entry.to_snapshot_ref());
                kept_entries.push(entry);
            } else {
                pruned = true;
            }
        }
        self.registry.entries = kept_entries;
        if pruned {
            self.registry.save()?;
        }

        live_own.sort_by_key(|s| s.created_ms);
        Ok(live_own)
    }

    /// Reuse recent own snapshots covering `volumes` if they are younger than
    /// `MIN_SNAPSHOT_INTERVAL_SECS` and `force_snapshot` is `false`; otherwise take a new
    /// client-accessible VSS snapshot set across `volumes`, tag them in `snapshots.json`, and
    /// prune oldest own snapshots beyond `MAX_OWN_SNAPSHOTS`.
    pub fn ensure_snapshots(
        &mut self,
        volumes: &[String],
        current_marks: &[VolumeMark],
        force_snapshot: bool,
        now_ms: u128,
    ) -> Result<Vec<SnapshotRef>, SnapError> {
        if volumes.is_empty() {
            return Ok(Vec::new());
        }

        let live_own = self.list_own_snapshots()?;
        let min_interval_ms = u128::from(MIN_SNAPSHOT_INTERVAL_SECS) * 1000;

        if !force_snapshot {
            let mut reusable = Vec::new();
            let mut all_covered = true;
            for vol in volumes {
                let vol_key = canonical_volume_key(vol);
                let newest = live_own
                    .iter()
                    .filter(|s| {
                        canonical_volume_key(&s.volume) == vol_key
                            && now_ms.saturating_sub(s.created_ms) < min_interval_ms
                    })
                    .max_by_key(|s| s.created_ms);
                match newest {
                    Some(s) => reusable.push(s.clone()),
                    None => {
                        all_covered = false;
                        break;
                    }
                }
            }
            if all_covered {
                return Ok(reusable);
            }
        }

        let marks_by_vol: HashMap<String, VolumeMark> = current_marks
            .iter()
            .map(|m| (canonical_volume_key(&m.volume), m.clone()))
            .collect();

        let created = self.backend.create_snapshot_set(volumes)?;
        let mut refs = Vec::with_capacity(created.len());
        for snap in created {
            let usn_mark = marks_by_vol.get(&canonical_volume_key(&snap.volume)).cloned();
            let owned = OwnedSnapshot {
                id: snap.id.clone(),
                set_id: snap.set_id,
                device: snap.device.clone(),
                volume: snap.volume.clone(),
                created_ms: if snap.created_ms == 0 {
                    now_ms
                } else {
                    snap.created_ms
                },
                usn_mark,
            };
            refs.push(owned.to_snapshot_ref());
            self.registry.insert(owned);
        }
        self.registry.save()?;

        // Enforce MAX_OWN_SNAPSHOTS cap (oldest own snapshots deleted first).
        let _ = self.enforce_max_snapshots(MAX_OWN_SNAPSHOTS)?;

        Ok(refs)
    }

    /// Delete a single sysundo-owned snapshot. Refuses with `SnapError::ForeignSnapshot` if `id`
    /// is not recorded in `snapshots.json`.
    pub fn delete_own_snapshot(&mut self, id: &str) -> Result<(), SnapError> {
        if !self.registry.contains(id) {
            return Err(SnapError::ForeignSnapshot(id.to_string()));
        }
        self.backend.delete_snapshot(id)?;
        self.registry.remove(id);
        self.registry.save()?;
        Ok(())
    }

    /// Prune own snapshots older than `max_age_days` or exceeding `max_count` (oldest deleted first).
    /// Returns the IDs of deleted snapshots.
    pub fn gc_own_snapshots(
        &mut self,
        max_age_days: u64,
        max_count: usize,
        now_ms: u128,
    ) -> Result<Vec<String>, SnapError> {
        let _ = self.list_own_snapshots()?;
        let max_age_ms = u128::from(max_age_days) * 24 * 60 * 60 * 1000;

        let mut deleted = Vec::new();
        let expired_ids: Vec<String> = self
            .registry
            .entries
            .iter()
            .filter(|e| now_ms.saturating_sub(e.created_ms) > max_age_ms)
            .map(|e| e.id.clone())
            .collect();
        for id in expired_ids {
            self.delete_own_snapshot(&id)?;
            deleted.push(id);
        }

        let extra = self.enforce_max_snapshots(max_count)?;
        deleted.extend(extra);
        Ok(deleted)
    }

    fn enforce_max_snapshots(&mut self, max_count: usize) -> Result<Vec<String>, SnapError> {
        let mut deleted = Vec::new();
        if self.registry.entries.len() <= max_count {
            return Ok(deleted);
        }
        let mut by_age: Vec<(u128, String)> = self
            .registry
            .entries
            .iter()
            .map(|e| (e.created_ms, e.id.clone()))
            .collect();
        by_age.sort_by_key(|(ts, _)| *ts);
        let to_remove = by_age.len().saturating_sub(max_count);
        for (_, id) in by_age.into_iter().take(to_remove) {
            self.delete_own_snapshot(&id)?;
            deleted.push(id);
        }
        Ok(deleted)
    }

    /// Query read-only VSS diff-area usage per volume.
    pub fn diff_area(&self, volumes: &[String]) -> Result<Vec<(String, u64, u64, u64)>, SnapError> {
        self.backend.query_diff_area(volumes)
    }
}

// ---------------------------------------------------------------------------
// Live Windows VSS backend (IVssBackupComponents + IVssSnapshotMgmt)
// ---------------------------------------------------------------------------

/// RAII guard for COM initialization on the current thread.
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self, SnapError> {
        // SAFETY: standard COM initialization for the current thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized COM in STA; do not uninitialize on drop.
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(SnapError::Hresult {
                op: "CoInitializeEx",
                hr: hr.0,
                message: windows::core::Error::from_hresult(hr).message(),
            })
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: balances CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

type CreateVssBackupComponentsFn =
    unsafe extern "system" fn(pp_backup: *mut *mut c_void) -> HRESULT;
type VssFreeSnapshotPropertiesFn = unsafe extern "system" fn(p_prop: *mut VSS_SNAPSHOT_PROP);

struct VssApiFns {
    create_backup_components: CreateVssBackupComponentsFn,
    free_snapshot_properties: VssFreeSnapshotPropertiesFn,
}

fn load_vssapi() -> Result<&'static VssApiFns, SnapError> {
    static API: OnceLock<Result<VssApiFns, String>> = OnceLock::new();
    let res = API.get_or_init(|| {
        let dll = to_wide_null("vssapi.dll");
        // SAFETY: loading system DLL vssapi.dll once for process lifetime.
        let hmod = unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }
            .map_err(|e| format!("LoadLibraryW(vssapi.dll) failed: {}", e.message()))?;

        // SAFETY: resolving documented C-linkage exports from vssapi.dll (vsbackup.h).
        let create_ptr = unsafe {
            GetProcAddress(hmod, PCSTR(c"CreateVssBackupComponentsInternal".as_ptr().cast()))
        }
        .ok_or_else(|| "vssapi.dll missing CreateVssBackupComponentsInternal".to_string())?;
        let free_ptr = unsafe {
            GetProcAddress(
                hmod,
                PCSTR(c"VssFreeSnapshotPropertiesInternal".as_ptr().cast()),
            )
        }
        .ok_or_else(|| "vssapi.dll missing VssFreeSnapshotPropertiesInternal".to_string())?;

        // SAFETY: function signatures match vsbackup.h (Windows SDK 10.0.26100.0).
        let create_backup_components: CreateVssBackupComponentsFn =
            unsafe { std::mem::transmute(create_ptr) };
        let free_snapshot_properties: VssFreeSnapshotPropertiesFn =
            unsafe { std::mem::transmute(free_ptr) };
        Ok(VssApiFns {
            create_backup_components,
            free_snapshot_properties,
        })
    });
    res.as_ref().map_err(|m| SnapError::Other(m.clone()))
}

/// Exact COM vtable layout for `IVssBackupComponents` (IID `665c1d5f-c218-414d-a05d-7fef5f9d5c86`),
/// verified slot-by-slot (slots 0..50) against Windows SDK `10.0.26100.0\um\vsbackup.h`.
#[repr(C)]
struct IVssBackupComponentsVtbl {
    // Slots 0..2: IUnknown
    base: IUnknown_Vtbl,
    // Slot 3
    get_writer_components_count: *const c_void,
    // Slot 4
    get_writer_components: *const c_void,
    // Slot 5
    initialize_for_backup: unsafe extern "system" fn(*mut c_void, *mut u16) -> HRESULT,
    // Slot 6
    set_backup_state:
        unsafe extern "system" fn(*mut c_void, bool, bool, VSS_BACKUP_TYPE, bool) -> HRESULT,
    // Slots 7..34 (not called for VSS_CTX_CLIENT_ACCESSIBLE no-writer snapshots)
    _slots_7_to_34: [*const c_void; 28],
    // Slot 35
    set_context: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    // Slot 36
    start_snapshot_set: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
    // Slot 37
    add_to_snapshot_set:
        unsafe extern "system" fn(*mut c_void, *const u16, GUID, *mut GUID) -> HRESULT,
    // Slot 38
    do_snapshot_set: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    // Slot 39
    delete_snapshots: unsafe extern "system" fn(
        *mut c_void,
        GUID,
        VSS_OBJECT_TYPE,
        BOOL,
        *mut i32,
        *mut GUID,
    ) -> HRESULT,
    // Slot 40
    import_snapshots: *const c_void,
    // Slot 41
    break_snapshot_set: *const c_void,
    // Slot 42
    get_snapshot_properties:
        unsafe extern "system" fn(*mut c_void, GUID, *mut VSS_SNAPSHOT_PROP) -> HRESULT,
    // Slot 43
    query: unsafe extern "system" fn(
        *mut c_void,
        GUID,
        VSS_OBJECT_TYPE,
        VSS_OBJECT_TYPE,
        *mut *mut c_void,
    ) -> HRESULT,
    // Slot 44
    is_volume_supported:
        unsafe extern "system" fn(*mut c_void, GUID, *const u16, *mut BOOL) -> HRESULT,
    // Slots 45..50
    _slots_45_to_50: [*const c_void; 6],
}

/// Safe RAII handle to a COM `IVssBackupComponents` instance.
struct VssBackupComponents {
    raw: NonNull<c_void>,
}

impl VssBackupComponents {
    fn create() -> Result<Self, SnapError> {
        let api = load_vssapi()?;
        let mut raw: *mut c_void = ptr::null_mut();
        // SAFETY: `CreateVssBackupComponentsInternal` writes an owned COM pointer into `raw`.
        let hr = unsafe { (api.create_backup_components)(&mut raw) };
        if hr.is_err() {
            return Err(hr_err("CreateVssBackupComponentsInternal", hr));
        }
        let raw = NonNull::new(raw).ok_or_else(|| {
            SnapError::Other("CreateVssBackupComponentsInternal returned null pointer".into())
        })?;
        Ok(Self { raw })
    }

    fn vtbl(&self) -> &IVssBackupComponentsVtbl {
        // SAFETY: `self.raw` points to a valid COM object whose first field is its vtable pointer.
        unsafe { &*(*(self.raw.as_ptr() as *const *const IVssBackupComponentsVtbl)) }
    }

    fn initialize_for_backup(&self) -> Result<(), SnapError> {
        // SAFETY: null BSTR creates a fresh backup components document.
        let hr = unsafe { (self.vtbl().initialize_for_backup)(self.raw.as_ptr(), ptr::null_mut()) };
        check_hr("IVssBackupComponents::InitializeForBackup", hr)
    }

    fn set_context(&self, ctx: i32) -> Result<(), SnapError> {
        // SAFETY: `self.raw` is a valid IVssBackupComponents COM pointer.
        let hr = unsafe { (self.vtbl().set_context)(self.raw.as_ptr(), ctx) };
        check_hr("IVssBackupComponents::SetContext", hr)
    }

    fn is_volume_supported(&self, volume: &str) -> Result<bool, SnapError> {
        let wide = to_wide_null(volume);
        let mut supported = BOOL(0);
        // SAFETY: `wide` is null-terminated; `GUID::zeroed()` selects the default provider.
        let hr = unsafe {
            (self.vtbl().is_volume_supported)(
                self.raw.as_ptr(),
                GUID::zeroed(),
                wide.as_ptr(),
                &mut supported,
            )
        };
        check_hr("IVssBackupComponents::IsVolumeSupported", hr)?;
        Ok(supported.as_bool())
    }

    fn start_snapshot_set(&self) -> Result<GUID, SnapError> {
        let mut set_id = GUID::zeroed();
        // SAFETY: `set_id` receives the newly created snapshot set GUID.
        let hr = unsafe { (self.vtbl().start_snapshot_set)(self.raw.as_ptr(), &mut set_id) };
        check_hr("IVssBackupComponents::StartSnapshotSet", hr)?;
        Ok(set_id)
    }

    fn add_to_snapshot_set(&self, volume: &str) -> Result<GUID, SnapError> {
        let wide = to_wide_null(volume);
        let mut snap_id = GUID::zeroed();
        // SAFETY: `wide` is null-terminated; `GUID::zeroed()` selects the default provider.
        let hr = unsafe {
            (self.vtbl().add_to_snapshot_set)(
                self.raw.as_ptr(),
                wide.as_ptr(),
                GUID::zeroed(),
                &mut snap_id,
            )
        };
        check_hr("IVssBackupComponents::AddToSnapshotSet", hr)?;
        Ok(snap_id)
    }

    fn do_snapshot_set(&self) -> Result<IVssAsync, SnapError> {
        let mut async_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `async_raw` receives an owned `IVssAsync` COM pointer.
        let hr = unsafe { (self.vtbl().do_snapshot_set)(self.raw.as_ptr(), &mut async_raw) };
        check_hr("IVssBackupComponents::DoSnapshotSet", hr)?;
        if async_raw.is_null() {
            return Err(SnapError::Other(
                "DoSnapshotSet succeeded but returned null IVssAsync".into(),
            ));
        }
        // SAFETY: `async_raw` is an owned `IVssAsync` COM interface pointer.
        Ok(unsafe { IVssAsync::from_raw(async_raw) })
    }

    fn get_snapshot_properties(&self, snapshot_id: GUID) -> Result<SnapshotPropGuard, SnapError> {
        let mut prop = VSS_SNAPSHOT_PROP::default();
        // SAFETY: `prop` is filled by VSS and freed by `SnapshotPropGuard::drop`.
        let hr = unsafe {
            (self.vtbl().get_snapshot_properties)(self.raw.as_ptr(), snapshot_id, &mut prop)
        };
        check_hr("IVssBackupComponents::GetSnapshotProperties", hr)?;
        Ok(SnapshotPropGuard { prop })
    }

    fn query_snapshots(&self) -> Result<Option<IVssEnumObject>, SnapError> {
        let mut enum_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `enum_raw` receives an owned `IVssEnumObject` (or null when S_FALSE / empty).
        let hr = unsafe {
            (self.vtbl().query)(
                self.raw.as_ptr(),
                GUID::zeroed(),
                VSS_OBJECT_NONE,
                VSS_OBJECT_SNAPSHOT,
                &mut enum_raw,
            )
        };
        if hr == S_FALSE || (hr.is_ok() && enum_raw.is_null()) {
            return Ok(None);
        }
        check_hr("IVssBackupComponents::Query", hr)?;
        // SAFETY: `enum_raw` is a non-null owned `IVssEnumObject` interface pointer.
        Ok(Some(unsafe { IVssEnumObject::from_raw(enum_raw) }))
    }

    fn delete_snapshot(&self, snapshot_id: GUID) -> Result<i32, SnapError> {
        let mut deleted_count = 0i32;
        let mut non_deleted = GUID::zeroed();
        // SAFETY: deletes only the single specified snapshot ID.
        let hr = unsafe {
            (self.vtbl().delete_snapshots)(
                self.raw.as_ptr(),
                snapshot_id,
                VSS_OBJECT_SNAPSHOT,
                BOOL(1),
                &mut deleted_count,
                &mut non_deleted,
            )
        };
        if hr == VSS_E_OBJECT_NOT_FOUND {
            return Ok(0);
        }
        check_hr("IVssBackupComponents::DeleteSnapshots", hr)?;
        Ok(deleted_count)
    }
}

impl Drop for VssBackupComponents {
    fn drop(&mut self) {
        // SAFETY: balances the reference acquired from `CreateVssBackupComponentsInternal`.
        unsafe {
            (self.vtbl().base.Release)(self.raw.as_ptr());
        }
    }
}

/// RAII guard that calls `VssFreeSnapshotPropertiesInternal` when dropped.
struct SnapshotPropGuard {
    prop: VSS_SNAPSHOT_PROP,
}

impl Drop for SnapshotPropGuard {
    fn drop(&mut self) {
        if let Ok(api) = load_vssapi() {
            // SAFETY: frees VSS-allocated string fields inside `self.prop`.
            unsafe { (api.free_snapshot_properties)(&mut self.prop) };
        }
    }
}

fn check_hr(op: &'static str, hr: HRESULT) -> Result<(), SnapError> {
    if hr.is_ok() {
        Ok(())
    } else {
        Err(hr_err(op, hr))
    }
}

fn hr_err(op: &'static str, hr: HRESULT) -> SnapError {
    SnapError::Hresult {
        op,
        hr: hr.0,
        message: windows::core::Error::from_hresult(hr).message(),
    }
}

fn wait_vss_async(op: &'static str, async_op: &IVssAsync) -> Result<(), SnapError> {
    // SAFETY: `async_op` is a valid `IVssAsync` COM interface.
    unsafe { async_op.Wait(INFINITE_MS) }.map_err(|e| hr_err(op, e.code()))?;
    let mut status = HRESULT(0);
    // SAFETY: `status` receives the async operation's completion HRESULT.
    unsafe { async_op.QueryStatus(&mut status, ptr::null_mut()) }
        .map_err(|e| hr_err(op, e.code()))?;
    if status == VSS_S_ASYNC_FINISHED || status.is_ok() {
        Ok(())
    } else {
        Err(hr_err(op, status))
    }
}

unsafe fn read_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: caller guarantees `ptr` is a valid null-terminated UTF-16 string.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `ptr..ptr+len` is valid UTF-16 memory.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

/// Real Windows VSS implementation backed by `vssapi.dll` and `IVssSnapshotMgmt`.
/// Requires elevated (LocalSystem / Administrator) privileges at runtime.
#[derive(Clone, Copy, Debug, Default)]
pub struct WinVssBackend;

impl VssBackend for WinVssBackend {
    fn create_snapshot_set(&self, volumes: &[String]) -> Result<Vec<CreatedSnapshot>, SnapError> {
        let _com = ComGuard::init()?;
        let bc = VssBackupComponents::create()?;
        bc.initialize_for_backup()?;
        bc.set_context(VSS_CTX_CLIENT_ACCESSIBLE.0)?;

        let mut supported_volumes = Vec::new();
        for vol in volumes {
            // VSS requires a trailing backslash on volume names (`\\?\Volume{...}\` or `C:\`).
            let vol_norm = if vol.ends_with('\\') {
                vol.clone()
            } else {
                format!(r"{vol}\")
            };
            if bc.is_volume_supported(&vol_norm)? {
                supported_volumes.push(vol_norm);
            }
        }
        if supported_volumes.is_empty() {
            return Ok(Vec::new());
        }

        let set_id = bc.start_snapshot_set()?;
        let mut snap_ids = Vec::with_capacity(supported_volumes.len());
        for vol in &supported_volumes {
            let sid = bc.add_to_snapshot_set(vol)?;
            snap_ids.push(sid);
        }

        let async_op = bc.do_snapshot_set()?;
        wait_vss_async("IVssBackupComponents::DoSnapshotSet", &async_op)?;

        let set_id_str = guid_to_string(&set_id);
        let mut results = Vec::with_capacity(snap_ids.len());
        for sid in snap_ids {
            let guard = bc.get_snapshot_properties(sid)?;
            let p = &guard.prop;
            // SAFETY: VSS populated null-terminated wide string fields inside `p`.
            let device = unsafe { read_wide_ptr(p.m_pwszSnapshotDeviceObject) };
            let volume = unsafe { read_wide_ptr(p.m_pwszOriginalVolumeName) };
            results.push(CreatedSnapshot {
                id: guid_to_string(&p.m_SnapshotId),
                set_id: set_id_str.clone(),
                device,
                volume,
                created_ms: filetime_to_unix_ms(p.m_tsCreationTimestamp),
            });
        }
        Ok(results)
    }

    fn list_all_snapshots(&self) -> Result<Vec<VssSnapshotInfo>, SnapError> {
        let _com = ComGuard::init()?;
        let bc = VssBackupComponents::create()?;
        bc.initialize_for_backup()?;
        bc.set_context(VSS_CTX_ALL.0)?;

        let Some(enumerator) = bc.query_snapshots()? else {
            return Ok(Vec::new());
        };

        let mut out = Vec::new();
        let mut batch = [VSS_OBJECT_PROP::default(); 1];
        loop {
            let mut fetched = 0u32;
            // SAFETY: `batch` holds 1 `VSS_OBJECT_PROP` slot; `fetched` receives count.
            unsafe { enumerator.Next(&mut batch, &mut fetched) }
                .map_err(|e| hr_err("IVssEnumObject::Next", e.code()))?;
            if fetched == 0 {
                break;
            }
            if batch[0].Type == VSS_OBJECT_SNAPSHOT {
                // SAFETY: `Type == VSS_OBJECT_SNAPSHOT` selects the `Snap` union variant.
                let prop = unsafe { batch[0].Obj.Snap };
                let guard = SnapshotPropGuard { prop };
                let p = &guard.prop;
                // SAFETY: VSS populated null-terminated UTF-16 pointers in `p`.
                let device = unsafe { read_wide_ptr(p.m_pwszSnapshotDeviceObject) };
                let volume = unsafe { read_wide_ptr(p.m_pwszOriginalVolumeName) };
                out.push(VssSnapshotInfo {
                    id: guid_to_string(&p.m_SnapshotId),
                    set_id: guid_to_string(&p.m_SnapshotSetId),
                    device,
                    volume,
                    created_ms: filetime_to_unix_ms(p.m_tsCreationTimestamp),
                });
            }
        }
        Ok(out)
    }

    fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SnapError> {
        let guid = parse_guid(snapshot_id)?;
        let _com = ComGuard::init()?;
        let bc = VssBackupComponents::create()?;
        bc.initialize_for_backup()?;
        bc.set_context(VSS_CTX_ALL.0)?;
        let _ = bc.delete_snapshot(guid)?;
        Ok(())
    }

    fn query_diff_area(&self, volumes: &[String]) -> Result<Vec<(String, u64, u64, u64)>, SnapError> {
        let _com = ComGuard::init()?;
        // SAFETY: instantiating the system VSS management COM object.
        let mgmt: IVssSnapshotMgmt = unsafe { CoCreateInstance(&VssSnapshotMgmt, None, CLSCTX_ALL) }
            .map_err(|e| hr_err("CoCreateInstance(VssSnapshotMgmt)", e.code()))?;

        // SAFETY: requesting the read-only differential snapshot management interface.
        let diff_mgmt: IVssDifferentialSoftwareSnapshotMgmt = unsafe {
            mgmt.GetProviderMgmtInterface(
                MSFT_VSS_PROVIDER_ID,
                &IVssDifferentialSoftwareSnapshotMgmt::IID,
            )
        }
        .map_err(|e| hr_err("IVssSnapshotMgmt::GetProviderMgmtInterface", e.code()))?
        .cast()
        .map_err(|e| hr_err("QueryInterface(IVssDifferentialSoftwareSnapshotMgmt)", e.code()))?;

        let mut seen = HashSet::new();
        let mut results = Vec::new();
        for vol in volumes {
            let vol_norm = if vol.ends_with('\\') {
                vol.clone()
            } else {
                format!(r"{vol}\")
            };
            if !seen.insert(canonical_volume_key(&vol_norm)) {
                continue;
            }
            let wide = to_wide_null(&vol_norm);
            // SAFETY: `wide` is null-terminated; query is read-only.
            let Ok(enumerator) = (unsafe { diff_mgmt.QueryDiffAreasForVolume(wide.as_ptr()) })
            else {
                continue;
            };
            let mut item = [VSS_MGMT_OBJECT_PROP::default(); 1];
            loop {
                let mut fetched = 0u32;
                // SAFETY: `item` has length 1; `fetched` receives 0 or 1.
                if unsafe { enumerator.Next(&mut item, &mut fetched) }.is_err() || fetched == 0 {
                    break;
                }
                if item[0].Type == VSS_MGMT_OBJECT_DIFF_AREA {
                    // SAFETY: `Type == VSS_MGMT_OBJECT_DIFF_AREA` selects `DiffArea`.
                    let da = unsafe { item[0].Obj.DiffArea };
                    // SAFETY: VSS allocates these wide strings with CoTaskMemAlloc.
                    let orig_vol = unsafe { read_wide_ptr(da.m_pwszVolumeName) };
                    unsafe {
                        if !da.m_pwszVolumeName.is_null() {
                            CoTaskMemFree(Some(da.m_pwszVolumeName as *const c_void));
                        }
                        if !da.m_pwszDiffAreaVolumeName.is_null() {
                            CoTaskMemFree(Some(da.m_pwszDiffAreaVolumeName as *const c_void));
                        }
                    }
                    let used = da.m_llUsedDiffSpace.max(0) as u64;
                    let alloc = da.m_llAllocatedDiffSpace.max(0) as u64;
                    let max = if da.m_llMaximumDiffSpace < 0 {
                        u64::MAX
                    } else {
                        da.m_llMaximumDiffSpace as u64
                    };
                    results.push((
                        if orig_vol.is_empty() {
                            vol_norm.clone()
                        } else {
                            orig_vol
                        },
                        used,
                        alloc,
                        max,
                    ));
                }
            }
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FakeVssBackend {
        live: RefCell<Vec<VssSnapshotInfo>>,
        deleted: RefCell<Vec<String>>,
        next_num: RefCell<u32>,
    }

    impl FakeVssBackend {
        fn add_foreign(&self, id: &str, vol: &str, created_ms: u128) {
            self.live.borrow_mut().push(VssSnapshotInfo {
                id: id.into(),
                set_id: "{00000000-0000-0000-0000-000000000099}".into(),
                device: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy99".into(),
                volume: vol.into(),
                created_ms,
            });
        }
    }

    impl VssBackend for FakeVssBackend {
        fn create_snapshot_set(&self, volumes: &[String]) -> Result<Vec<CreatedSnapshot>, SnapError> {
            let mut n = self.next_num.borrow_mut();
            *n += 1;
            let set_id = format!("{{00000000-0000-0000-0000-{:012x}}}", *n);
            let mut out = Vec::new();
            for (idx, vol) in volumes.iter().enumerate() {
                let id = format!(
                    "{{11111111-0000-0000-{:04x}-{:012x}}}",
                    idx as u16 + 1,
                    *n
                );
                let device = format!(
                    r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{}",
                    *n * 10 + idx as u32
                );
                let snap = CreatedSnapshot {
                    id: id.clone(),
                    set_id: set_id.clone(),
                    device: device.clone(),
                    volume: vol.clone(),
                    created_ms: 0, // caller stamps `now_ms`
                };
                self.live.borrow_mut().push(VssSnapshotInfo {
                    id,
                    set_id: set_id.clone(),
                    device,
                    volume: vol.clone(),
                    created_ms: 0,
                });
                out.push(snap);
            }
            Ok(out)
        }

        fn list_all_snapshots(&self) -> Result<Vec<VssSnapshotInfo>, SnapError> {
            Ok(self.live.borrow().clone())
        }

        fn delete_snapshot(&self, snapshot_id: &str) -> Result<(), SnapError> {
            let key = normalize_guid_str(snapshot_id);
            self.live
                .borrow_mut()
                .retain(|s| normalize_guid_str(&s.id) != key);
            self.deleted.borrow_mut().push(snapshot_id.to_string());
            Ok(())
        }

        fn query_diff_area(
            &self,
            volumes: &[String],
        ) -> Result<Vec<(String, u64, u64, u64)>, SnapError> {
            Ok(volumes
                .iter()
                .map(|v| (v.clone(), 1024, 4096, 1024 * 1024))
                .collect())
        }
    }

    fn temp_registry_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sysundo-snap-test-{}-{}-{}.json",
            tag,
            std::process::id(),
            crate::now_unix_ms()
        ));
        p
    }

    #[test]
    fn reuses_snapshot_within_interval_and_refuses_foreign_delete() {
        let reg_path = temp_registry_path("reuse");
        let vol_c = r"\\?\Volume{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\".to_string();
        let backend = FakeVssBackend::default();
        let foreign_id = "{ffffffff-ffff-ffff-ffff-ffffffffffff}";
        backend.add_foreign(foreign_id, &vol_c, 1_000_000);

        let reg = SnapshotRegistry::load(&reg_path, false).unwrap();
        let mut mgr = SnapshotManager::new(backend, reg);

        let mark1 = VolumeMark {
            volume: vol_c.clone(),
            journal_id: 77,
            next_usn: 500,
        };
        let t0 = 10_000_000u128;
        let first = mgr
            .ensure_snapshots(std::slice::from_ref(&vol_c), std::slice::from_ref(&mark1), false, t0)
            .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(mgr.snapshot_usn_mark(&first[0].id), Some(&mark1));

        // 5 minutes later (< 10 min) -> must reuse the same snapshot!
        let reused = mgr
            .ensure_snapshots(
                std::slice::from_ref(&vol_c),
                &[],
                false,
                t0 + 5 * 60 * 1000,
            )
            .unwrap();
        assert_eq!(reused, first);

        // Listing own snapshots must NOT include the foreign snapshot.
        let own = mgr.list_own_snapshots().unwrap();
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].id, first[0].id);

        // Attempting to delete the foreign snapshot must be refused!
        let err = mgr.delete_own_snapshot(foreign_id).unwrap_err();
        assert!(matches!(err, SnapError::ForeignSnapshot(_)));
        assert!(mgr.backend().deleted.borrow().is_empty());

        // 11 minutes later -> creates a new snapshot.
        let second = mgr
            .ensure_snapshots(
                std::slice::from_ref(&vol_c),
                &[],
                false,
                t0 + 11 * 60 * 1000,
            )
            .unwrap();
        assert_ne!(second[0].id, first[0].id);

        let _ = std::fs::remove_file(&reg_path);
    }

    #[test]
    fn enforces_max_own_snapshots_and_age_gc() {
        let reg_path = temp_registry_path("gc");
        let vol_c = r"\\?\Volume{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}\".to_string();
        let backend = FakeVssBackend::default();
        let reg = SnapshotRegistry::load(&reg_path, false).unwrap();
        let mut mgr = SnapshotManager::new(backend, reg);

        let day_ms = 24 * 60 * 60 * 1000u128;
        let mut t = 100 * day_ms;
        // Create 10 forced snapshots -> MAX_OWN_SNAPSHOTS (8) automatically prunes the 2 oldest.
        for _ in 0..10 {
            mgr.ensure_snapshots(std::slice::from_ref(&vol_c), &[], true, t)
                .unwrap();
            t += day_ms;
        }
        assert_eq!(mgr.list_own_snapshots().unwrap().len(), MAX_OWN_SNAPSHOTS);
        assert_eq!(mgr.backend().deleted.borrow().len(), 2);

        // Advance 10 days past the newest snapshot -> age GC deletes all remaining own snapshots.
        let removed = mgr.gc_own_snapshots(7, MAX_OWN_SNAPSHOTS, t + 10 * day_ms).unwrap();
        assert_eq!(removed.len(), MAX_OWN_SNAPSHOTS);
        assert!(mgr.list_own_snapshots().unwrap().is_empty());

        let _ = std::fs::remove_file(&reg_path);
    }

    /// Elevated integration test: creates a real VSS client-accessible snapshot, lists it, and
    /// deletes it. Ignored by default; run only in an elevated admin shell with `-- --ignored`.
    #[test]
    #[ignore = "requires elevation and creates/deletes a live VSS snapshot on C:"]
    fn live_vss_create_list_delete_round_trip() {
        let vols = crate::volumes::enumerate_fixed_ntfs_volumes().unwrap();
        assert!(!vols.is_empty(), "expected at least one fixed NTFS volume");
        let first_vol = vec![vols[0].volume_guid.clone()];
        let reg_path = temp_registry_path("live-vss");
        let reg = SnapshotRegistry::load(&reg_path, false).unwrap();
        let mut mgr = SnapshotManager::new(WinVssBackend, reg);

        let created = mgr
            .ensure_snapshots(&first_vol, &[], true, crate::now_unix_ms())
            .unwrap();
        assert_eq!(created.len(), 1);

        let own = mgr.list_own_snapshots().unwrap();
        assert!(own.iter().any(|s| s.id == created[0].id));

        mgr.delete_own_snapshot(&created[0].id).unwrap();
        let _ = std::fs::remove_file(&reg_path);
    }
}
