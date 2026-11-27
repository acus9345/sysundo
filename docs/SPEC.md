---
title: Sysundo
type: project
status: active
category: desktop-tool
version: "0.1.0 (unreleased)"
stack: "Rust workspace, Win32 (VSS, USN, ETW, Registry, UIA-free window APIs), named pipes, Windows service"
repo: "(local only — no remote yet)"
local_path: "C:\\Users\\User\\github repo\\sysundo"
issue: "GITH-2"
updated: 2026-11-28
tags:
  - project
  - rust
  - undo
  - windows
  - spec
---

# Sysundo — whole-system undo for AI agents (spec v2)

> [!abstract] Goal
> One `sysundo undo` that rolls back what agents changed anywhere on a Windows PC since a checkpoint: files on every fixed NTFS volume, registry (HKCU and HKLM\SOFTWARE), window layout, clipboard, and processes they started. Standalone tool; works with [[Deskcrew]], Claude Code, Antigravity and Multica agents but needs none of them. Decision: [[ADR-010 - Sysundo Is a Standalone Whole-System Undo With an Elevated Snapshot Broker]] (supersedes [[ADR-009 - Undo Lives in Deskcrew as a Write-Ahead Action Journal]]).

## Confirmed by the user (GITH-2, 2026-11-27)
Standalone tool · new repo · "system-wide means the whole system" · preview by default, `--apply` executes · 7 days / 1 GB / 50 MB · `v0.1.0`, no release now.

## Repo
- Local: `C:\Users\User\github repo\sysundo` (top-level, like `cronphase`, `padzero`, `loopstop`). Git `main`, scaffold commit by master. **No remote, no push, no publish** until the user approves.
- Name `sysundo`: free on crates.io and `acus9345/sysundo` on GitHub (checked 2026-11-28).
- Workspace (one crate per slice → no merge collisions):

| Crate | Side | Owner slice |
| :--- | :--- | :--- |
| `crates/sysundo-core` | shared | S1 |
| `crates/sysundo-snap` | broker (elevated) | S2 |
| `crates/sysundo-etw` | broker (elevated) | S3 |
| `crates/sysundo-broker` | broker (elevated) | S3 |
| `crates/sysundo-fs` | client (user token) | S4 |
| `crates/sysundo-reg` | client (user token) | S4 |
| `crates/sysundo-app` | client (user token) | S5 |
| `crates/sysundo` (bin) | client | S5 |

Scaffold already contains the shared contract: `sysundo-core/src/model.rs` (Checkpoint, Change, Attribution, PreImage, RestoreAction, PlanStep, Plan, Scope…), `traits.rs` (`ChangeSource`, `Restorer`, `Store`), `protocol.rs` (broker pipe messages), `retention.rs` (7d/1GB/50MB, 8 snapshots, 10-min snapshot interval), and a **finished, tested `denylist.rs`** (ADR-006/ADR-002/OS safety). Builds, `clippy -D warnings` clean, 6 tests pass.

## Why whole-system needs an elevated helper
A pre-image must exist *before* an arbitrary process overwrites a file. In user mode that's impossible for paths you didn't copy in advance. The options:

| Option | Coverage | Cost | Verdict |
| :--- | :--- | :--- | :--- |
| Kernel minifilter (copy-on-write) | perfect | EV cert + Microsoft attestation signing, BSOD risk | **No** for v0.1 |
| **VSS client-accessible snapshot + USN journal + ETW**, in a LocalSystem service | every fixed NTFS volume, all processes, HKLM+HKCU via snapshot hives | one UAC prompt at install; Windows-managed diff area | **Yes: Tier B** |
| User-mode baselines of chosen folders + HKCU export | only those folders + HKCU | disk inside 1 GB | **Yes: Tier A** fallback (no broker) |
| DLL injection / API hooking into agent processes | agent's own process tree only, misses COM/shell/deskcrew | AV flags, fragile | No |

Not a blocker for coding: elevation is only needed to *install and run* the broker. Installing it on this PC (a LocalSystem service) needs the user's approval at QA time.

## Architecture
```mermaid
flowchart LR
  subgraph User token
    CLI[sysundo CLI / MCP] --> FS[sysundo-fs restore + Tier A]
    CLI --> REG[sysundo-reg]
    CLI --> APP[sysundo-app windows/clipboard/processes]
    CLI --> STORE[(~/.sysundo store)]
  end
  subgraph LocalSystem service
    BRK[sysundo-broker pipe] --> SNAP[sysundo-snap VSS + USN]
    BRK --> ETW[sysundo-etw attribution]
  end
  CLI <-- named pipe, DACL user+Admins --> BRK
  HOOKS[Claude/Gemini SessionStart hooks, deskcrew, Multica] --> CLI
```

### Golden rule: the broker reads, the client writes
- The broker (SYSTEM) only: creates/deletes **its own** snapshots, reads USN journals, runs ETW, and streams snapshot content **the caller could read** (impersonate the pipe client with `ImpersonateNamedPipeClient` and open the snapshot path while impersonating; if the shadow device rejects impersonated opens, open as SYSTEM with backup semantics and `AccessCheck` the file's security descriptor against the client token). It **never writes** user files or registry.
- All restores run in the CLI under the caller's token. Restoring `Program Files`/HKLM therefore needs an elevated CLI; an unelevated agent can only undo what it could have changed. No privilege escalation by construction.

### Checkpoint (`sysundo checkpoint`)
1. Tier B: broker records `VolumeMark{journal_id, next_usn}` per fixed NTFS volume (`FSCTL_QUERY_USN_JOURNAL`), registers actors (PID roots) with ETW, and takes a VSS snapshot (`VSS_CTX_CLIENT_ACCESSIBLE`, all fixed volumes in one set) unless one younger than 10 min exists → `drift_before_checkpoint` flag for files whose USN shows a change between snapshot and mark.
2. Tier A (always, also as a complement to B): manifests of protected scopes (default: registered agents' cwd, `~\.claude`, `~\.gemini`, `~\.config`, `~\Documents\PowerShell`, `%APPDATA%\Code\User`; config adds more) → content-addressed baselines within the 1 GB cap; full HKCU export (per-key hash dedup).
3. App state: window layout + clipboard (text, unicode, HTML, PNG/DIB formats ≤ 50 MB) + process list.
4. Journal line + `Checkpoint` JSON in the store.

### Changes since a checkpoint
- **Files (B):** `FSCTL_READ_USN_JOURNAL` from the mark → per-file reasons (create, data overwrite/extend/truncate, rename old/new, delete, security, basic-info); resolve paths via `OpenFileById` + `GetFinalPathNameByHandleW` (or parent FRN walk for deleted files using the snapshot's MFT via path in snapshot). Journal wrapped/deleted → checkpoint marked unusable for fs, report clearly.
- **Files (A):** manifest diff (path, size, mtime, file id; hash only when ambiguous). Outside protected scopes: optional probe of `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`; listed as `Class::None("no pre-image: install the broker")`.
- **Registry (B):** ETW Microsoft-Windows-Kernel-Registry (SetValueKey, DeleteValueKey, CreateKey, DeleteKey) gives key paths + PIDs → diff those keys against the snapshot hive (broker `RegLoadAppKeyW` on the snapshot copy of the user's `NTUSER.DAT`/`UsrClass.dat` and `Windows\System32\config\SOFTWARE`). **HKLM\SYSTEM is never restored.**
- **Registry (A):** HKCU export diff.
- **Attribution (B):** ETW Kernel-Process builds process trees from registered PIDs; Kernel-File (Create w/ write access, Write, SetInformation rename/delete) and Kernel-Registry events tag each target as `Agent`, `Other` or `Mixed`. Tier A: `Unattributed`.

### Undo (`sysundo undo` → preview; `--apply` runs)
- Default scope: **agent-attributed changes since the latest checkpoint**. `--all` adds `Other`/`Unattributed` (Tier A needs `--all` to do anything outside agent cwd scopes — preview says so).
- Preview writes a `Plan` (with each target's current `Fingerprint`) to the store and prints its id; `--apply --plan ID` re-checks every fingerprint and refuses changed steps. `sysundo undo --apply` without `--plan` = preview + apply in one go, same checks.
- Blocks (need `--force`): `Mixed`, `drift_before_checkpoint`, fingerprint changed since preview. Never overridable: denylist, file in use (report the process holding it via Restart Manager `RmGetList`, never kill), pre-image > 50 MB.
- Order: recreate dirs → write files (`WriteFile` from snapshot/blob: content, attributes, timestamps; ACL left as is / inherited; ADS skipped in v0.1) → renames (restore old path, recycle new) → recycle files created since → registry values/keys → window placement → clipboard → (`--close-new`) `WM_CLOSE` to new processes' windows.
- **Nothing destroyed:** every replaced file/value is first saved as a redo blob (within caps; over cap → step refused unless `--no-redo`); created files go to the Recycle Bin (`IFileOperation` with `FOFX_RECYCLEONDELETE`), created reg keys exported first.
- `sysundo redo [PLAN] --apply` reapplies redo blobs, same checks.

### Safety boundaries (compiled in, `sysundo-core::denylist`)
1. **ADR-006:** `C:\Users\User\Tools\sing-box`, `...\Tools\singbox-watch`, any `sing-box.exe` / `singbox-watch.exe` / `proxy-tray.exe`, tasks `sing-box-tun` / `singbox-apps-keepalive` (task files + TaskCache keys), HKCU `Internet Settings` (system proxy). Never captured, restored, closed or killed.
2. **ADR-002 / OS safety:** HKLM\SYSTEM (Tcpip, NSI, services, drivers), SAM, SECURITY, BCD, `C:\Windows`, `System Volume Information`, `$Recycle.Bin`, `WindowsApps`, Defender, policies, scheduled tasks, page/hiber/swap files, live hive files (restored through the registry layer instead), `.git` internals (use git).
3. **ADR-008 / background-only UI:** window restores use `SetWindowPlacement` + `SetWindowPos(SWP_NOACTIVATE|SWP_NOZORDER|SWP_ASYNCWINDOWPOS)`; never `SetForegroundWindow`, never input injection, never the real mouse. Skip the window the person is in (foreground + input in the last 5 s via `GetLastInputInfo`).
4. **Processes:** sysundo never terminates a process. `--close-new` only posts `WM_CLOSE`; denylist + `multica.exe` + `deskcrew.exe` excluded.
5. Broker pipe DACL: interactive user SID + Administrators; reject remote clients (`PIPE_REJECT_REMOTE_CLIENTS`); client must be in the same session; length-prefixed messages ≤ 16 MiB; snapshot reads access-checked against the caller.
6. Snapshots: only **own** snapshots (tagged) are deleted; System Restore points and others are never touched; shadow storage size is **not** changed (machine config) — `status` reports diff-area usage.
7. Privacy: store at `%USERPROFILE%\.sysundo` (user-only ACL); contents never logged; MCP returns paths/kinds/classes, not file contents.

### Agent / deskcrew integration
- `sysundo checkpoint --agent NAME --pid PID` registers an actor; `--pid` defaults to the parent process.
- `sysundo hooks install claude|gemini [--dry-run]`: adds a SessionStart hook (`sysundo checkpoint --agent claude --pid <agent pid>`) and the MCP server entry. Prints the diff; writing the user's agent config needs approval, so workers implement + test against temp config files only.
- MCP (`sysundo mcp`, stdio): `checkpoint`, `history`, `undo_preview`, `undo_apply` (requires the `plan` id from a preview; tool description tells agents to ask the person first and never undo `Other` changes without being told).
- **deskcrew:** read-only. `sysundo-app` parses `~\.deskcrew\log.txt` and `~\.deskcrew\sessions\` to label changes made by the deskcrew service with the agent that asked (`deskcrew:<agent>`), and registers the deskcrew service PID as an actor when a deskcrew session is active (`DESKCREW_SESSION` recorded on the checkpoint). No deskcrew code changes in v0.1. sysundo never sends deskcrew UI actions.
- **Multica:** the daemon spawns agents as child processes; a hook run inside the task registers the agent PID. The multica daemon process itself is never an actor root (it would sweep every task).

### Storage & retention (`%USERPROFILE%\.sysundo`)
`journal/*.jsonl` (append-only, one file per writer process, `LockFileEx` for gc/apply) · `blobs/<sha256>` · `checkpoints/<id>.json` · `plans/<id>.json` · `config.toml`. GC: 7 days, 1 GB total, 50 MB per blob, max 8 own snapshots (oldest deleted), on every CLI start (cheap check) and `sysundo gc`.

## Slices (start now, in parallel)
Workflow: each worker creates branch `sN-<name>` in `C:\Users\User\github repo\sysundo` via `git worktree add ..\sysundo-sN -b sN-<name> main`, edits **only its crates**, runs `cargo clippy --all-targets -- -D warnings` + `cargo test` for the workspace, commits locally, reports the commit. No push. Need a change to `sysundo-core` types? Ask S1 in the issue; don't edit core.

### S1 — core (worker) · `crates/sysundo-core`
- `store.rs`: implement `Store` (fs layout above, SHA-256 via `sha2`, atomic temp-file+rename writes, journal append, `LockFileEx`/`std::fs::File::lock` (stable since 1.89)).
- `plan.rs`: `fn build_plan(checkpoint, sources: &[&dyn ChangeSource], restorers: &[&dyn Restorer], scope) -> Plan` (scope filtering, denylist, Mixed/drift blocks, step ordering above) and `fn apply_plan(plan, restorers, store, scope) -> Vec<StepReport>` (fingerprint re-check, redo recording).
- `gc` with retention constants; `ids.rs` sortable ids.
- Tests with fake sources/restorers: scope filters, block rules, order, fingerprint refusal, gc limits (inject a clock; no env-var dependence).

### S2 — snapshots + USN (worker 2) · `crates/sysundo-snap`
- VSS via `windows` crate `Win32_Storage_Vss` (`CreateVssBackupComponentsInternal`, `SetContext(VSS_CTX_CLIENT_ACCESSIBLE)`, `StartSnapshotSet`/`AddToSnapshotSet`/`DoSnapshotSet`, `Query`, `DeleteSnapshots`); tag own snapshots (keep ids in the broker state file `C:\ProgramData\sysundo\snapshots.json`, ACL SYSTEM+Admins).
- USN: `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_READ_USN_JOURNAL` (V2/V3 records), FRN→path resolution, collapse to one `Change` per target, rename pairing.
- Snapshot file reader streaming `Chunk`s with metadata.
- Unit tests: USN record parsing from byte fixtures, reason→`ChangeKind` collapse, rename pairing. Elevated integration tests `#[ignore]` (`cargo test -- --ignored` in an admin shell only).

### S3 — broker + ETW (worker 3) · `crates/sysundo-broker`, `crates/sysundo-etw`
- Service with `windows-service` crate: `sysundo broker install|uninstall|run` (install relaunches itself with `runas` → UAC; service runs `sysundo.exe broker run`).
- Pipe server: DACL, `PIPE_REJECT_REMOTE_CLIENTS`, same-session check (`GetNamedPipeClientSessionId`), framing per `protocol.rs`, impersonation/AccessCheck on every `ReadSnapshotFile`/`ReadSnapshotKey`.
- Hive reads: copy hive from snapshot to `C:\ProgramData\sysundo\hives\`, `RegLoadAppKeyW`, enumerate, unload, delete copy.
- ETW (`ferrisetw` or raw `Win32_System_Diagnostics_Etw`): Kernel-Process / Kernel-File / Kernel-Registry, actor trees, attribution map persisted every 5 s (crash-safe), bounded memory (drop events from non-watched volumes, coalesce per target).
- Tests: framing, DACL string, attribution logic (Agent/Other/Mixed) from synthetic events. **Must test:** unelevated client can't read `Windows\System32\config\SAM` from a snapshot (ignored test, admin QA).

### S4 — client filesystem + registry (worker 4) · `crates/sysundo-fs`, `crates/sysundo-reg`
- fs: Tier A manifests/baselines (skip `node_modules`, `target`, `dist`, `.venv`, > 50 MB, denylist), diff → `Change`; `Restorer` for fs: write from blob or broker stream (temp file in same dir + `ReplaceFileW`/`MoveFileExW`), restore attributes/timestamps, Recycle via `IFileOperation`, in-use detection via Restart Manager, redo blobs.
- reg: HKCU export (all value types, per-key hash), diff, `Restorer` (set/delete values, export+delete created keys), denylist; HKLM writes only when the process is elevated (else `Refused("needs an elevated sysundo")`).
- Tests on temp dirs and `HKCU\Software\sysundo-test` (created/removed by the test): round trips for create/modify/delete/rename, every reg value type, in-use refusal, Recycle Bin path, denylist refusal.

### S5 — app state + CLI (worker 5) · `crates/sysundo-app`, `crates/sysundo`
- app: window layout capture/restore (ADR-008 rules above), clipboard capture/restore (formats listed; restore through the normal clipboard API, retry if busy), process list diff, deskcrew log bridge (read-only parser + tests on sample lines).
- bin: CLI per the help text in `main.rs` (use `clap` derive), `status`/`doctor` (broker reachable? VSS service? USN active per volume? diff-area usage, store size), `hooks install --dry-run` (writes only to a given config path in tests), `mcp` stdio server (tools above), human-readable preview table + `--json`.
- Wire Tier A end to end first (works without the broker), then the broker client behind `--tier auto|a|b`.
- Tests: CLI parsing, preview rendering, hooks edit on temp files, MCP `tools/list` + `undo_apply` refusing without a plan id.

### After the slices
1. master merges `s1…s5` into `main` locally (S1 first).
2. code reviewer: dev-habits gate, `clippy -D warnings`, tests, `/security-review` on broker (pipe DACL, impersonation, AccessCheck, path handling).
3. qa-tester, Tier A (no approval needed, temp dirs + `HKCU\Software\sysundo-test` + Notepad window): checkpoint → agent-style changes via a child process → preview → apply → redo.
4. qa-tester, Tier B: **needs the user's approval** to install the broker service (one UAC prompt) and create VSS snapshots on C:. Uninstall after.

## Acceptance criteria (v0.1.0)
- `cargo clippy --all-targets -- -D warnings` and `cargo test` green on Windows; non-Windows targets not required for v0.1 (crates may be `#![cfg(windows)]`).
- Tier A round trip: file create/modify/delete/rename in a protected scope + HKCU value set/delete + window move + clipboard → preview lists them with classes → `--apply` restores byte/value-identical → `redo --apply` reproduces the post state.
- Tier B round trip: same, plus a file outside any protected scope on C: and a second volume if present, plus an HKLM\SOFTWARE value from an elevated client; unelevated client is refused HKLM writes and SAM reads.
- Attribution: change by the registered agent tree = `Agent`, by Notepad launched by the person = `Other` (not undone by default), both = `Mixed` (blocked without `--force`).
- Denylist: changes under `C:\Users\User\Tools\sing-box` or to `Internet Settings` appear as `None("denied: ADR-006 …")`, are never touched; `--close-new` never closes `proxy-tray.exe`.
- In-use file: refused with the holding process named; no process killed.
- Preview → file edited → `--apply` refuses that step.
- Retention: blobs > 50 MB not stored; store capped at 1 GB; > 7 days gc'd; own snapshots ≤ 8.
- No file contents in journal/plan files or MCP replies.

## Related
- [[Deskcrew]] · [[ADR-010 - Sysundo Is a Standalone Whole-System Undo With an Elevated Snapshot Broker]] · [[ADR-009 - Undo Lives in Deskcrew as a Write-Ahead Action Journal]] (superseded) · [[Deskcrew Undo]] (superseded spec) · [[ADR-006 - Never Touch Sing-box Proxy Setup]] · [[ADR-002 - Windows TCP CUBIC over BBR2]] · [[ADR-008 - The Person's Window Switch Wins]]
