//! Agent SessionStart hook & MCP configuration installer (`sysundo hooks install`).
//!
//! Safety:
//! - `--dry-run` computes the updated JSON and prints a clear diff WITHOUT writing anything.
//! - Supports `--config <PATH>` so tests always operate on temporary config files and NEVER touch
//!   real `~/.claude` or `~/.gemini` settings.
//! - Idempotent: running install twice produces no duplicate hook or MCP entries.
//! - Preserves all unrelated keys in the user's JSON settings file.

use crate::cli::HookTarget;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize)]
pub struct HookInstallResult {
    pub target: String,
    pub config_path: String,
    pub dry_run: bool,
    pub changed: bool,
    pub diff: String,
}

/// Default config path for the target agent CLI (`~/.claude/settings.json` or `~/.gemini/settings.json`).
pub fn default_config_path(target: HookTarget) -> Result<PathBuf, String> {
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .ok_or_else(|| "USERPROFILE environment variable is not set".to_string())?;
    Ok(match target {
        HookTarget::Claude => home.join(".claude").join("settings.json"),
        HookTarget::Gemini => home.join(".gemini").join("settings.json"),
    })
}

/// Compute (and optionally apply, when `!dry_run`) the SessionStart hook + MCP server entry.
pub fn install_hooks(
    target: HookTarget,
    config_path: &Path,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    let before_text = if config_path.exists() {
        fs::read_to_string(config_path)
            .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?
    } else {
        "{}\n".to_string()
    };

    let mut root: Value = if before_text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str(&before_text)
            .map_err(|e| format!("invalid JSON in {}: {e}", config_path.display()))?
    };

    let Some(obj) = root.as_object_mut() else {
        return Err(format!(
            "{} must contain a top-level JSON object",
            config_path.display()
        ));
    };

    let agent_name = match target {
        HookTarget::Claude => "claude",
        HookTarget::Gemini => "gemini",
    };

    let hook_cmd = format!("sysundo checkpoint --agent {agent_name}");

    // 1. Add SessionStart hook (idempotently).
    let hooks_obj = obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`hooks` field in settings is not a JSON object".to_string())?;

    let session_start = hooks_obj
        .entry("SessionStart")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| "`hooks.SessionStart` field is not a JSON array".to_string())?;

    let already_has_hook = session_start.iter().any(|entry| {
        entry
            .get("hooks")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.starts_with("sysundo checkpoint"))
                })
            })
            .unwrap_or(false)
    });

    if !already_has_hook {
        session_start.push(json!({
            "matcher": "",
            "hooks": [
                {
                    "type": "command",
                    "command": hook_cmd
                }
            ]
        }));
    }

    // 2. Add `mcpServers.sysundo` entry (idempotently).
    let mcp_obj = obj
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`mcpServers` field in settings is not a JSON object".to_string())?;

    mcp_obj.entry("sysundo").or_insert_with(|| {
        json!({
            "command": "sysundo",
            "args": ["mcp"]
        })
    });

    let mut after_text = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed to serialize updated settings: {e}"))?;
    after_text.push('\n');

    let changed = normalize_newlines(&before_text) != normalize_newlines(&after_text);
    let diff = unified_line_diff(
        &config_path.to_string_lossy(),
        &before_text,
        &after_text,
    );

    if changed && !dry_run {
        if let Some(parent) = config_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let tmp_name = format!(
            ".{}.sysundo-tmp-{}",
            config_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("settings.json"),
            std::process::id()
        );
        let tmp = config_path.with_file_name(tmp_name);
        fs::write(&tmp, after_text.as_bytes())
            .map_err(|e| format!("failed to write temp config {}: {e}", tmp.display()))?;
        if let Err(err) = replace_file_atomic(&tmp, config_path) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }

    Ok(HookInstallResult {
        target: agent_name.to_string(),
        config_path: config_path.to_string_lossy().into_owned(),
        dry_run,
        changed,
        diff,
    })
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Simple readable line diff (`--- before` / `+++ after`) with no external diff crate.
fn unified_line_diff(label: &str, before: &str, after: &str) -> String {
    let b_lines: Vec<&str> = before.lines().collect();
    let a_lines: Vec<&str> = after.lines().collect();
    if b_lines == a_lines {
        return "(no changes; sysundo hook and MCP entry already installed)\n".into();
    }

    let mut out = String::new();
    use std::fmt::Write;
    let _ = writeln!(out, "--- {label} (before)");
    let _ = writeln!(out, "+++ {label} (after)");

    // Compute LCS table for clean minimal diffs on settings files.
    let n = b_lines.len();
    let m = a_lines.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if b_lines[i] == a_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if b_lines[i] == a_lines[j] {
            let _ = writeln!(out, " {}", b_lines[i]);
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            let _ = writeln!(out, "-{}", b_lines[i]);
            i += 1;
        } else {
            let _ = writeln!(out, "+{}", a_lines[j]);
            j += 1;
        }
    }
    while i < n {
        let _ = writeln!(out, "-{}", b_lines[i]);
        i += 1;
    }
    while j < m {
        let _ = writeln!(out, "+{}", a_lines[j]);
        j += 1;
    }
    out
}

/// `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`: a failed write never deletes the old config.
fn replace_file_atomic(src: &Path, dst: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();

    // SAFETY: both pointers are null-terminated UTF-16 paths valid for the call duration.
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(format!(
            "failed to atomically replace {}: {}",
            dst.display(),
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hooks_install_dry_run_does_not_write_and_preserves_existing_keys() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("settings.json");
        fs::write(&cfg, "{\n  \"theme\": \"dark\",\n  \"existingKey\": true\n}\n").unwrap();

        // Dry run shows diff and leaves file untouched.
        let dry = install_hooks(HookTarget::Claude, &cfg, true).unwrap();
        assert!(dry.changed);
        assert!(dry.dry_run);
        assert!(dry.diff.contains("sysundo checkpoint --agent claude"));
        assert!(dry.diff.contains("\"mcpServers\""));
        let still_before = fs::read_to_string(&cfg).unwrap();
        assert!(!still_before.contains("sysundo"));

        // Actual write to temp file updates cleanly and preserves unrelated keys.
        let applied = install_hooks(HookTarget::Claude, &cfg, false).unwrap();
        assert!(applied.changed);
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["existingKey"], true);
        assert_eq!(parsed["mcpServers"]["sysundo"]["command"], "sysundo");
        assert_eq!(parsed["mcpServers"]["sysundo"]["args"], json!(["mcp"]));

        // Second run is idempotent.
        let second = install_hooks(HookTarget::Claude, &cfg, false).unwrap();
        assert!(!second.changed);
    }

    #[test]
    fn hooks_install_gemini_creates_missing_temp_file() {
        let dir = tempdir().unwrap();
        let cfg = dir.path().join("gemini").join("settings.json");

        let res = install_hooks(HookTarget::Gemini, &cfg, false).unwrap();
        assert!(res.changed);
        assert!(cfg.exists());
        let text = fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("sysundo checkpoint --agent gemini"));
        assert!(text.contains("\"mcpServers\""));
    }
}
