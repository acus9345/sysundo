//! S3b. Windows service (`sysundo broker install|uninstall|run`), named pipe server with a DACL
//! for LocalSystem + Administrators + interactive user, same-session verification, request
//! dispatch to `sysundo-snap` / `sysundo-etw`, snapshot hive reads (`RegLoadAppKeyW`), and
//! caller-access checks (`ImpersonateNamedPipeClient` + `AccessCheck`) on every snapshot read.
//!
//! Golden rule: the broker NEVER writes user files or registry. See `docs/SPEC.md` §S3.

pub mod backend;
pub mod framing;
pub mod handler;
pub mod hive;
#[cfg(windows)]
pub mod pipe;
pub mod security;
#[cfg(windows)]
pub mod snap_backend;
#[cfg(windows)]
pub mod service;

pub use backend::{BackendStatus, DiffArea, SnapshotBackend, StubSnapshotBackend};
pub use framing::{read_message, write_message, FrameError};
pub use handler::{handle_request, BrokerState, CallerContext, DEFAULT_CHECKPOINTS_FILE};
pub use hive::{decode_reg_value, DEFAULT_HIVE_STAGING_DIR};
#[cfg(windows)]
pub use pipe::{BrokerClient, PipeServer, PipeServerConfig, SnapshotFileMeta};
#[cfg(windows)]
pub use snap_backend::{SnapBackend, UnavailableBackend, default_backend};
pub use security::{
    build_admin_only_dir_sddl, build_pipe_dacl_sddl, is_admin_or_system_sid, is_valid_sid_string,
    normalize_reg_key_strict, resolve_snapshot_file_path, verify_final_path_and_denylist,
    SessionPolicy, BROKER_BIN_SDDL,
};
#[cfg(windows)]
pub use service::{
    install, run, set_service_backend_factory, start_foreground, uninstall, DEFAULT_BIN_DIR,
    INSTALLED_BROKER_EXE, SERVICE_DISPLAY_NAME, SERVICE_NAME,
};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use sysundo_core::model::{
        Actor, Attribution, Change, ChangeKind, Hive, SnapshotRef, Target, VolumeMark,
    };
    use sysundo_core::protocol::{Request, Response, CHUNK_BYTES, PROTOCOL_VERSION};
    use sysundo_etw::{EtwController, EtwEvent, TrackerConfig};

    static TEST_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    struct MockBackend {
        snapshots: Mutex<Vec<SnapshotRef>>,
        usn_changes: Mutex<Vec<Change>>,
    }

    impl MockBackend {
        fn new(snapshots: Vec<SnapshotRef>, usn_changes: Vec<Change>) -> Self {
            Self { snapshots: Mutex::new(snapshots), usn_changes: Mutex::new(usn_changes) }
        }
    }

    impl SnapshotBackend for MockBackend {
        fn query_volume_marks(&self) -> Result<Vec<VolumeMark>, String> {
            Ok(vec![VolumeMark {
                volume: r"C:\".to_string(),
                journal_id: 77,
                next_usn: 1024,
            }])
        }

        fn create_snapshot_set(&self) -> Result<Vec<SnapshotRef>, String> {
            Ok(self.snapshots.lock().unwrap().clone())
        }

        fn list_own_snapshots(&self) -> Result<Vec<SnapshotRef>, String> {
            Ok(self.snapshots.lock().unwrap().clone())
        }

        fn delete_own_snapshot(&self, id: &str) -> Result<(), String> {
            let mut snaps = self.snapshots.lock().unwrap();
            let before = snaps.len();
            snaps.retain(|s| s.id != id);
            if snaps.len() == before {
                return Err(format!("snapshot {id} not owned"));
            }
            Ok(())
        }

        fn read_usn_changes(
            &self,
            _marks: &[VolumeMark],
            _snapshots: &[SnapshotRef],
        ) -> Result<Vec<Change>, String> {
            Ok(self.usn_changes.lock().unwrap().clone())
        }

        fn status(&self) -> Result<BackendStatus, String> {
            Ok(BackendStatus {
                volumes: vec![r"C:\".to_string()],
                diff_area: vec![(r"C:\".to_string(), 100, 200, 1000)],
            })
        }
    }

    fn unique_pipe_name() -> String {
        let seq = TEST_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\sysundo-broker-test-{}-{seq}", std::process::id())
    }

    #[test]
    fn named_pipe_end_to_end_protocol_attribution_streaming_and_denylist() {
        let temp_snap_root = std::env::temp_dir().join(format!(
            "sysundo-broker-snap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_snap_root);
        let rel_dir = temp_snap_root.join(r"Users\TestUser");
        fs::create_dir_all(&rel_dir).unwrap();

        // Write a multi-chunk file (> 1 MiB) to exercise chunked streaming.
        let payload: Vec<u8> = (0..(CHUNK_BYTES + 4096)).map(|i| (i % 251) as u8).collect();
        fs::write(rel_dir.join("big.bin"), &payload).unwrap();

        let snap = SnapshotRef {
            id: "snap-owned-1".to_string(),
            device: temp_snap_root.to_string_lossy().to_string(),
            volume: r"C:\".to_string(),
            created_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        };

        let usn_changes = vec![
            Change {
                target: Target::File { path: PathBuf::from(r"C:\Users\TestUser\big.bin") },
                kind: ChangeKind::Modified,
                attribution: Attribution::Unattributed,
                first_ms: 10,
                last_ms: 20,
                drift_before_checkpoint: false,
            },
            Change {
                target: Target::File { path: PathBuf::from(r"C:\Users\TestUser\human.txt") },
                kind: ChangeKind::Modified,
                attribution: Attribution::Unattributed,
                first_ms: 15,
                last_ms: 25,
                drift_before_checkpoint: false,
            },
        ];

        let backend = Arc::new(MockBackend::new(vec![snap], usn_changes));
        let etw = Arc::new(Mutex::new(EtwController::new_offline(TrackerConfig::default())));
        let state = Arc::new(BrokerState::new(backend, Arc::clone(&etw)));

        let my_sid = security::current_user_sid().unwrap();
        let pipe_name = unique_pipe_name();
        let server = start_foreground(
            PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_user_sid: Some(my_sid.clone()),
                session_policy: SessionPolicy::SameAsServer,
                max_concurrent_clients: 8,
            },
            Arc::clone(&state),
        )
        .unwrap();

        let mut client = BrokerClient::connect(&pipe_name).unwrap();

        // 1. Hello handshake
        match client.request(&Request::Hello { version: PROTOCOL_VERSION }).unwrap() {
            Response::Hello { version, .. } => assert_eq!(version, PROTOCOL_VERSION),
            other => panic!("unexpected Hello response: {other:?}"),
        }

        // 2. Checkpoint + synthetic ETW attribution
        let cp = match client
            .request(&Request::Checkpoint {
                name: Some("test-cp".to_string()),
                actors: vec![Actor { name: "claude".to_string(), pids: vec![4242], session: None }],
                force_snapshot: false,
            })
            .unwrap()
        {
            Response::Checkpoint(cp) => cp,
            other => panic!("unexpected Checkpoint response: {other:?}"),
        };

        {
            let e = etw.lock().unwrap();
            e.on_event(EtwEvent::ProcessStart {
                pid: 4242,
                parent_pid: 1,
                image: "claude.exe".to_string(),
                timestamp_ms: cp.at_ms,
            });
            e.on_event(EtwEvent::ProcessStart {
                pid: 5151,
                parent_pid: 1,
                image: "notepad.exe".to_string(),
                timestamp_ms: cp.at_ms,
            });
            e.on_event(EtwEvent::FileWrite {
                pid: 4242,
                path: PathBuf::from(r"C:\Users\TestUser\big.bin"),
                timestamp_ms: cp.at_ms + 1,
            });
            e.on_event(EtwEvent::FileWrite {
                pid: 5151,
                path: PathBuf::from(r"C:\Users\TestUser\human.txt"),
                timestamp_ms: cp.at_ms + 2,
            });
            e.on_event(EtwEvent::RegValueSet {
                pid: 4242,
                hive: Hive::Hkcu,
                key: r"Software\SysundoDemo".to_string(),
                value_name: "Flag".to_string(),
                user_sid: Some(my_sid.clone()),
                timestamp_ms: cp.at_ms + 3,
            });
        }

        // 3. FileChanges returns USN changes enriched with ETW attribution
        match client.request(&Request::FileChanges { checkpoint: cp.id.clone() }).unwrap() {
            Response::Changes(changes) => {
                assert_eq!(changes.len(), 2);
                assert_eq!(
                    changes[0].attribution,
                    Attribution::Agent { actors: vec!["claude".to_string()] }
                );
                assert_eq!(
                    changes[1].attribution,
                    Attribution::Other { images: vec!["notepad.exe".to_string()] }
                );
            }
            other => panic!("unexpected FileChanges response: {other:?}"),
        }

        // 4. RegChanges returns HKCU changes for caller's SID
        match client.request(&Request::RegChanges { checkpoint: cp.id.clone() }).unwrap() {
            Response::Changes(changes) => {
                assert_eq!(changes.len(), 1);
                assert_eq!(
                    changes[0].attribution,
                    Attribution::Agent { actors: vec!["claude".to_string()] }
                );
            }
            other => panic!("unexpected RegChanges response: {other:?}"),
        }

        // 5. ReadSnapshotFile streams multi-chunk content byte-identical
        let (meta, streamed) = client
            .read_snapshot_file("snap-owned-1", PathBuf::from(r"C:\Users\TestUser\big.bin"))
            .unwrap();
        assert_eq!(meta.size, payload.len() as u64);
        assert_eq!(streamed, payload);

        // 6. Denylist and path traversal are refused
        let denied = client
            .read_snapshot_file(
                "snap-owned-1",
                PathBuf::from(r"C:\Users\User\Tools\sing-box\config.json"),
            )
            .unwrap_err();
        assert!(denied.contains("ADR-006"), "expected ADR-006 refusal, got: {denied}");

        let sam = client
            .read_snapshot_file("snap-owned-1", PathBuf::from(r"C:\Windows\System32\config\SAM"))
            .unwrap_err();
        assert!(sam.contains("denied"), "expected SAM refusal, got: {sam}");

        let trav = client
            .read_snapshot_file("snap-owned-1", PathBuf::from(r"C:\Users\TestUser\..\secret.txt"))
            .unwrap_err();
        assert!(trav.contains("invalid path"), "expected traversal refusal, got: {trav}");

        // 6b. Directory open on ReadSnapshotFile is refused (CR #3)
        let dir_err = client
            .read_snapshot_file("snap-owned-1", PathBuf::from(r"C:\Users\TestUser"))
            .unwrap_err();
        assert!(dir_err.contains("directory"), "expected directory refusal, got: {dir_err}");

        // 7. Denied registry key refused on ReadSnapshotKey (including leading/double backslash)
        for bad_key in [
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            r"\Software\Microsoft\\Windows\CurrentVersion\Internet Settings",
        ] {
            match client
                .request(&Request::ReadSnapshotKey {
                    snapshot: "snap-owned-1".to_string(),
                    hive: Hive::Hkcu,
                    key: bad_key.to_string(),
                })
                .unwrap()
            {
                Response::Error(msg) => assert!(msg.contains("ADR-006"), "key={bad_key} got: {msg}"),
                other => panic!("expected denied error for {bad_key}, got: {other:?}"),
            }
        }

        // 8. Status & DeleteSnapshot
        match client.request(&Request::Status).unwrap() {
            Response::Status(st) => {
                assert!(!st.etw_running);
                assert_eq!(st.own_snapshots, 1);
                assert_eq!(st.volumes, vec![r"C:\".to_string()]);
            }
            other => panic!("unexpected Status: {other:?}"),
        }
        assert_eq!(
            client.request(&Request::DeleteSnapshot { id: "snap-owned-1".to_string() }).unwrap(),
            Response::Ok
        );
        match client.request(&Request::ListSnapshots).unwrap() {
            Response::Snapshots(list) => assert!(list.is_empty()),
            other => panic!("unexpected ListSnapshots: {other:?}"),
        }

        drop(client);
        server.shutdown();
        let _ = fs::remove_dir_all(&temp_snap_root);
    }

    #[test]
    fn rejects_wrong_session_client() {
        let backend = Arc::new(StubSnapshotBackend);
        let etw = Arc::new(Mutex::new(EtwController::new_offline(TrackerConfig::default())));
        let state = Arc::new(BrokerState::new(backend, etw));

        let my_session = security::current_session_id().unwrap();
        let wrong_session = my_session.wrapping_add(1);
        let pipe_name = unique_pipe_name();
        let server = start_foreground(
            PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_user_sid: None,
                session_policy: SessionPolicy::Pinned(wrong_session),
                max_concurrent_clients: 4,
            },
            state,
        )
        .unwrap();

        let mut client = BrokerClient::connect(&pipe_name).unwrap();
        // Server disconnects immediately upon failing `GetNamedPipeClientSessionId`.
        let err = client.request(&Request::Hello { version: PROTOCOL_VERSION });
        assert!(err.is_err(), "client from mismatched session must be disconnected");

        drop(client);
        server.shutdown();
    }
}
