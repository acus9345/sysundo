# sysundo

Whole-system undo for AI agents on Windows: files across fixed NTFS volumes, registry (`HKCU` and `HKLM\SOFTWARE`), window placement, clipboard, and processes started since a checkpoint.

Version `0.1.0` (Windows only). Architecture and design spec: [`docs/SPEC.md`](docs/SPEC.md).

## Quick start

```powershell
# Build and install locally
cargo install --path crates/sysundo --locked

# Mark a checkpoint for an agent session
sysundo checkpoint before-refactor --agent claude

# Preview what changed (makes no modifications, saves a plan ID)
sysundo undo

# Execute a previewed plan (re-checks every target fingerprint)
sysundo undo --plan <PLAN_ID> --apply

# Or preview + apply in one step (use --all in Tier A to include unattributed changes)
sysundo undo --all --apply

# Reapply what an undo replaced
sysundo redo --apply
```

## Tier A vs. Tier B

| Capability | Tier A (no broker, default fallback) | Tier B (`sysundo broker install`, one UAC prompt) |
| :--- | :--- | :--- |
| Files | Content-addressed manifests of protected folders (agent cwd, `~/.claude`, `~/.gemini`, `~/.config`, `~/Documents/PowerShell`, `%APPDATA%\Code\User`) | Every fixed NTFS volume via VSS client-accessible snapshots + USN journal |
| Registry | Full `HKCU` export with per-key SHA-256 deduplication | `HKCU`, `HKCU\Software\Classes`, and `HKLM\SOFTWARE` via ETW + snapshot hives |
| Attribution | `Unattributed` (pass `--all` to undo) | Kernel ETW process-tree tracking (`Agent`, `Other`, `Mixed`) |
| App state | Window placement, clipboard (≤ 50 MB), newly started processes | Same |

## Commands

| Command | Description |
| :--- | :--- |
| `sysundo checkpoint [NAME] [--agent NAME] [--pid PID]...` | Capture a checkpoint and register agent root PIDs |
| `sysundo history [N]` | List recent checkpoints and applied undo/redo records |
| `sysundo undo [--to CP] [--all] [--actor NAME] [--only GLOB]... [--kind fs\|reg\|windows\|clipboard\|processes]` | Preview changes and save a plan ID (default, read-only) |
| `sysundo undo [--plan ID] --apply [--force] [--close-new] [--no-redo]` | Execute undo after re-checking every target fingerprint |
| `sysundo redo [PLAN] [--apply] [--force]` | Preview or reapply redo blobs from an applied undo |
| `sysundo status` / `sysundo doctor` / `sysundo gc` | Inspect broker/VSS/USN/store health or run retention GC |
| `sysundo broker install \| uninstall \| run` | Manage the elevated `SysundoBroker` Windows service (Tier B) |
| `sysundo hooks install claude\|gemini [--dry-run]` | Add a `SessionStart` checkpoint hook and MCP entry |
| `sysundo mcp` | Run the stdio JSON-RPC 2.0 MCP server (`checkpoint`, `history`, `undo_preview`, `undo_apply`) |

Pass `--json` for machine-readable output and `--tier auto|a|b` to select a tier explicitly.

## Safety boundaries

- **Preview by default & drift checks:** `sysundo undo` only previews; `--apply` re-checks target fingerprints and refuses targets modified after preview (unless `--force`).
- **Broker reads, client writes:** The LocalSystem broker only manages its own tagged VSS snapshots, reads USN/ETW, and streams snapshot content after verifying caller access (`ImpersonateNamedPipeClient` / `AccessCheck`). All restores run under the caller's own token (`HKLM` / `Program Files` requires an elevated CLI) — no privilege escalation by construction.
- **Nothing destroyed:** Replaced files and registry values/keys are saved as redo blobs before overwriting; newly created files go to the Recycle Bin (`IFileOperation` with `FOFX_RECYCLEONDELETE`).
- **Compiled-in denylist (`sysundo-core::denylist`):** OS/boot paths (`C:\Windows`, `HKLM\SYSTEM`, `SAM`, `SECURITY`, `BCD`, `System Volume Information`, `$Recycle.Bin`, live hive files), `.git` internals, proxy/network safety rules (sing-box and `Internet Settings`), and protected processes (`sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`, `multica.exe`, `deskcrew.exe`) are never captured, restored, or closed — even with `--force`.
- **Background-only UI & no process killing:** Window restores use `SetWindowPlacement` + `SetWindowPos(SWP_NOACTIVATE | SWP_NOZORDER | SWP_ASYNCWINDOWPOS)` and skip windows the user is actively using. `--close-new` sends `WM_CLOSE` only and never calls `TerminateProcess`. Open files are refused via Restart Manager with the holding process named.
- **Retention & privacy:** Store at `%USERPROFILE%\.sysundo`; defaults are 7 days, 1 GB total, 50 MB per pre-image/redo blob, and max 8 own VSS snapshots. Raw file, registry value, and clipboard contents are stored only in content-addressed blobs and never written into plans, journals, or MCP replies.

## Workspace

| Crate | Role |
| :--- | :--- |
| `crates/sysundo-core` | Shared data model, traits, pipe protocol, denylist, content-addressed store, GC, planner |
| `crates/sysundo-snap` | VSS client-accessible snapshots, USN journal reader/coalescer, snapshot file streaming |
| `crates/sysundo-etw` | Kernel-Process / Kernel-File / Kernel-Registry ETW attribution engine |
| `crates/sysundo-broker` | `SysundoBroker` Windows service, DACL-protected named-pipe server, snapshot hive reader |
| `crates/sysundo-fs` | Tier A filesystem manifests/diff and client file restorer (Restart Manager + Recycle Bin) |
| `crates/sysundo-reg` | Tier A `HKCU` export/diff and client registry restorer (`HKCU` + elevated `HKLM\SOFTWARE`) |
| `crates/sysundo-app` | Background window layout, clipboard, process list, and read-only deskcrew log attribution |
| `crates/sysundo` | CLI binary, MCP stdio server, hook installer, `status`/`doctor` |

## License

MIT
