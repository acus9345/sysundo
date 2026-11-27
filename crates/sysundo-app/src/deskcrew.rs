//! Read-only bridge to `~/.deskcrew/log.txt` and `~/.deskcrew/sessions/`.
//!
//! Sysundo never modifies deskcrew files or sends deskcrew UI actions. It only reads logs and
//! session metadata to attribute changes triggered via deskcrew to `deskcrew:<agent>` and to
//! register the deskcrew service PID as an actor when a deskcrew session is active.

use crate::processes::ProcessRecord;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use sysundo_core::model::{Actor, Attribution, Change, Target};

/// One parsed line from `~/.deskcrew/log.txt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeskcrewLogEntry {
    pub at_ms: u128,
    pub agent: String,
    pub ok: bool,
    pub window: Option<String>,
    pub command: String,
    pub result: String,
}

/// Read-only view of a session descriptor under `~/.deskcrew/sessions/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeskcrewSession {
    pub id: String,
    pub agent: Option<String>,
    pub pid: Option<u32>,
}

/// Default `~/.deskcrew` directory path, if `USERPROFILE` is set.
pub fn default_deskcrew_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".deskcrew"))
}

/// Parse an ISO-8601 UTC timestamp like `2026-11-26 15:04:46Z` or `2026-11-26T15:04:46Z`
/// (with optional fractional seconds) into Unix epoch milliseconds.
pub fn parse_iso_utc_ms(s: &str) -> Option<u128> {
    let s = s.trim().strip_suffix('Z')?;
    let (date_part, time_part) = s.split_once(' ').or_else(|| s.split_once('T'))?;
    let mut d = date_part.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hms, frac_ms) = match time_part.split_once('.') {
        Some((hms, frac)) => {
            let mut padded = frac.chars().take(3).collect::<String>();
            while padded.len() < 3 {
                padded.push('0');
            }
            (hms, padded.parse::<u128>().ok()?)
        }
        None => (time_part, 0),
    };

    let mut t = hms.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let minute: u64 = t.next()?.parse().ok()?;
    let second: u64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let total_secs = (days as u128) * 86_400 + (hour as u128) * 3_600 + (minute as u128) * 60 + (second as u128);
    Some(total_secs * 1_000 + frac_ms)
}

/// Howard Hinnant's civil-date to days-since-1970-01-01 algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

/// Parse one line of `~/.deskcrew/log.txt`.
///
/// Format examples:
/// - `2026-11-14 22:32:22Z e2e_tier2_runner ok -w TC_T2_09 shot  ->  C:\...\w4.png`
/// - `2026-11-26 15:04:46Z "your agent" ok click e134  ->  ok message`
/// - `2026-11-14 22:32:23Z e2e_tier2_runner failed -w "Minimized CAD App" shot  ->  error: ...`
pub fn parse_log_line(line: &str) -> Option<DeskcrewLogEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // First two whitespace tokens form `YYYY-MM-DD HH:MM:SSZ` (or single token `YYYY-MM-DDTHH:MM:SSZ`).
    let first_space = trimmed.find(' ')?;
    let first = &trimmed[..first_space];
    let (at_ms, rest) = if first.contains('T') && first.ends_with('Z') {
        (parse_iso_utc_ms(first)?, trimmed[first_space..].trim_start())
    } else {
        let after_date = trimmed[first_space..].trim_start();
        let second_space = after_date.find(' ')?;
        let ts_end = trimmed.len() - after_date.len() + second_space;
        let ts = &trimmed[..ts_end];
        (parse_iso_utc_ms(ts)?, after_date[second_space..].trim_start())
    };

    // Agent name may be quoted `"your agent"` or a single unquoted token.
    let (agent, rest) = parse_token_or_quoted(rest)?;
    if agent.is_empty() {
        return None;
    }

    // Next token is status (`ok` / `failed`).
    let (status_tok, rest) = parse_token_or_quoted(rest)?;
    let ok = status_tok.eq_ignore_ascii_case("ok");

    // Split command and result on `  ->  ` (or fallback ` -> `).
    let (command_raw, result_raw) = rest
        .split_once("  ->  ")
        .or_else(|| rest.split_once(" -> "))
        .unwrap_or((rest, ""));

    let command = command_raw.trim().to_string();
    let result = result_raw.trim().to_string();
    let window = extract_window_flag(&command);

    Some(DeskcrewLogEntry {
        at_ms,
        agent,
        ok,
        window,
        command,
        result,
    })
}

fn parse_token_or_quoted(input: &str) -> Option<(String, &str)> {
    let s = input.trim_start();
    if let Some(after_quote) = s.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let token = after_quote[..end].to_string();
        let rest = after_quote[end + 1..].trim_start();
        Some((token, rest))
    } else {
        let end = s.find(char::is_whitespace).unwrap_or(s.len());
        if end == 0 {
            return None;
        }
        let token = s[..end].to_string();
        let rest = s[end..].trim_start();
        Some((token, rest))
    }
}

fn extract_window_flag(command: &str) -> Option<String> {
    let mut cursor = command;
    while !cursor.is_empty() {
        let (tok, rest) = parse_token_or_quoted(cursor)?;
        if tok == "-w" || tok == "--window" {
            let (win, _) = parse_token_or_quoted(rest)?;
            if !win.is_empty() {
                return Some(win);
            }
            return None;
        }
        cursor = rest;
    }
    None
}

/// Parse all log lines in `content` whose timestamp is `>= since_ms`.
pub fn parse_log_since(content: &str, since_ms: u128) -> Vec<DeskcrewLogEntry> {
    content
        .lines()
        .filter_map(parse_log_line)
        .filter(|entry| entry.at_ms >= since_ms)
        .collect()
}

/// Read `~/.deskcrew/log.txt` (read-only) and return entries since `since_ms`.
/// Returns an empty list if the file does not exist.
pub fn read_deskcrew_entries_since(deskcrew_dir: &Path, since_ms: u128) -> Vec<DeskcrewLogEntry> {
    let log_path = deskcrew_dir.join("log.txt");
    match fs::read_to_string(&log_path) {
        Ok(content) => parse_log_since(&content, since_ms),
        Err(_) => Vec::new(),
    }
}

/// Read session descriptors from `~/.deskcrew/sessions/` (read-only).
/// Supports JSON files (`{ "agent": "...", "pid": 1234 }` or `{ "id": "..." }`) as well as
/// plain-text files containing an agent name. Missing directory yields an empty vec.
pub fn read_deskcrew_sessions(deskcrew_dir: &Path) -> Vec<DeskcrewSession> {
    let sessions_dir = deskcrew_dir.join("sessions");
    let Ok(entries) = fs::read_dir(&sessions_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if stem.is_empty() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            let id = val
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or(stem);
            let agent = val
                .get("agent")
                .or_else(|| val.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let pid = val
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|p| u32::try_from(p).ok());
            out.push(DeskcrewSession { id, agent, pid });
        } else {
            let line = raw.lines().next().map(str::trim).filter(|s| !s.is_empty());
            out.push(DeskcrewSession {
                id: stem,
                agent: line.map(str::to_string),
                pid: None,
            });
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Build an `Actor` for the deskcrew service when a deskcrew session is active
/// (either via `DESKCREW_SESSION` env var or active files in `~/.deskcrew/sessions/`).
pub fn detect_deskcrew_actor(
    env_session: Option<&str>,
    sessions: &[DeskcrewSession],
    running_processes: &[ProcessRecord],
) -> Option<Actor> {
    let session = env_session
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| sessions.first().map(|s| s.id.clone()));

    let session_id = session?;
    let deskcrew_pids: Vec<u32> = running_processes
        .iter()
        .filter(|p| p.image.eq_ignore_ascii_case("deskcrew.exe"))
        .map(|p| p.pid)
        .collect();

    let agent_label = sessions
        .iter()
        .find(|s| s.id == session_id)
        .and_then(|s| s.agent.clone())
        .unwrap_or_else(|| session_id.clone());

    Some(Actor {
        name: format!("deskcrew:{agent_label}"),
        pids: deskcrew_pids,
        session: Some(session_id),
    })
}

/// Enrich `Change` attributions using parsed deskcrew log entries.
///
/// If a `Target::Window` change matches a deskcrew log entry's `-w` window selector (substring
/// match against window title or image stem, case-insensitive) and the command succeeded, we tag
/// the change with `deskcrew:<agent>`.
pub fn enrich_attribution(changes: &mut [Change], entries: &[DeskcrewLogEntry]) {
    if entries.is_empty() {
        return;
    }

    for change in changes.iter_mut() {
        if let Target::Window { image, title, .. } = &change.target {
            let title_lower = title.to_lowercase();
            let image_stem = image
                .strip_suffix(".exe")
                .or_else(|| image.strip_suffix(".EXE"))
                .unwrap_or(image)
                .to_lowercase();

            let mut matched_actors = BTreeSet::new();
            for entry in entries {
                if !entry.ok {
                    continue;
                }
                let Some(win) = &entry.window else {
                    continue;
                };
                let win_lower = win.to_lowercase();
                if (!title_lower.is_empty() && title_lower.contains(&win_lower))
                    || (!image_stem.is_empty() && image_stem == win_lower)
                {
                    matched_actors.insert(format!("deskcrew:{}", entry.agent));
                }
            }

            if !matched_actors.is_empty() {
                let actors: Vec<String> = matched_actors.into_iter().collect();
                change.attribution = match &change.attribution {
                    Attribution::Unattributed => Attribution::Agent { actors },
                    Attribution::Agent { actors: existing } => {
                        let mut merged: BTreeSet<String> = existing.iter().cloned().collect();
                        merged.extend(actors);
                        Attribution::Agent {
                            actors: merged.into_iter().collect(),
                        }
                    }
                    Attribution::Other { images } => Attribution::Mixed {
                        actors,
                        images: images.clone(),
                    },
                    Attribution::Mixed {
                        actors: existing,
                        images,
                    } => {
                        let mut merged: BTreeSet<String> = existing.iter().cloned().collect();
                        merged.extend(actors);
                        Attribution::Mixed {
                            actors: merged.into_iter().collect(),
                            images: images.clone(),
                        }
                    }
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysundo_core::model::ChangeKind;

    #[test]
    fn parses_real_deskcrew_log_formats() {
        let l1 = r"2026-11-14 22:32:22Z e2e_tier2_runner ok -w TC_T2_09_TypingIso_8068_4 shot  ->  C:\Users\User\.deskcrew\shots\e2e-tier2-runner-w4.png 801x632 scale 1.00";
        let e1 = parse_log_line(l1).expect("parse l1");
        assert_eq!(e1.agent, "e2e_tier2_runner");
        assert!(e1.ok);
        assert_eq!(e1.window.as_deref(), Some("TC_T2_09_TypingIso_8068_4"));
        assert!(e1.command.contains("shot"));
        assert!(e1.result.contains("801x632"));

        let l2 = r#"2026-11-26 15:04:46Z "your agent" ok click e134  ->  ok message"#;
        let e2 = parse_log_line(l2).expect("parse l2");
        assert_eq!(e2.agent, "your agent");
        assert!(e2.ok);
        assert_eq!(e2.window, None);
        assert_eq!(e2.command, "click e134");
        assert_eq!(e2.result, "ok message");

        let l3 = r#"2026-11-14 22:32:23Z e2e_tier2_runner failed -w "Minimized CAD App" shot  ->  error: no window matches"#;
        let e3 = parse_log_line(l3).expect("parse l3");
        assert_eq!(e3.agent, "e2e_tier2_runner");
        assert!(!e3.ok);
        assert_eq!(e3.window.as_deref(), Some("Minimized CAD App"));

        let l4 = "2026-11-27 09:06:24Z Antigravity ok windows  ->  no windows";
        let e4 = parse_log_line(l4).expect("parse l4");
        assert_eq!(e4.agent, "Antigravity");
        assert!(e4.ok);
        assert_eq!(e4.command, "windows");
        assert!(e4.at_ms > e2.at_ms);
        assert!(e2.at_ms > e1.at_ms);
    }

    #[test]
    fn parse_iso_utc_ms_known_epoch() {
        assert_eq!(parse_iso_utc_ms("1970-01-01 00:00:00Z"), Some(0));
        assert_eq!(parse_iso_utc_ms("1970-01-02 00:00:00Z"), Some(86_400_000));
        assert_eq!(
            parse_iso_utc_ms("2026-11-27T09:06:24.250Z"),
            parse_iso_utc_ms("2026-11-27 09:06:24Z").map(|ms| ms + 250)
        );
        assert_eq!(parse_iso_utc_ms("invalid"), None);
    }

    #[test]
    fn filters_entries_since_timestamp() {
        let log = "\
2026-11-26 15:00:00Z Haiku ok -w Notepad place 0 0 800 600  ->  ok
2026-11-26 15:05:00Z Sonnet ok -w Calculator click e1  ->  ok
";
        let cutoff = parse_iso_utc_ms("2026-11-26 15:02:00Z").unwrap();
        let entries = parse_log_since(log, cutoff);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].agent, "Sonnet");
    }

    #[test]
    fn enriches_window_change_attribution() {
        let entries = vec![DeskcrewLogEntry {
            at_ms: 1000,
            agent: "Haiku".into(),
            ok: true,
            window: Some("Notepad".into()),
            command: "-w Notepad place 10 10 500 400".into(),
            result: "ok".into(),
        }];
        let mut changes = vec![Change {
            target: Target::Window {
                image: "notepad.exe".into(),
                class: "Notepad".into(),
                title: "Untitled - Notepad".into(),
            },
            kind: ChangeKind::StateChanged,
            attribution: Attribution::Unattributed,
            first_ms: 1000,
            last_ms: 1000,
            drift_before_checkpoint: false,
        }];

        enrich_attribution(&mut changes, &entries);
        assert_eq!(
            changes[0].attribution,
            Attribution::Agent {
                actors: vec!["deskcrew:Haiku".into()]
            }
        );
    }

    #[test]
    fn detects_deskcrew_actor_when_session_active() {
        let procs = vec![
            ProcessRecord {
                pid: 4242,
                parent_pid: 100,
                image: "deskcrew.exe".into(),
                creation_time: None,
            },
            ProcessRecord {
                pid: 9999,
                parent_pid: 100,
                image: "notepad.exe".into(),
                creation_time: None,
            },
        ];
        let actor = detect_deskcrew_actor(Some("sess-42"), &[], &procs).expect("actor");
        assert_eq!(actor.name, "deskcrew:sess-42");
        assert_eq!(actor.pids, vec![4242]);
        assert_eq!(actor.session.as_deref(), Some("sess-42"));

        assert_eq!(detect_deskcrew_actor(None, &[], &procs), None);
    }

    #[test]
    fn reads_deskcrew_log_and_sessions_from_directory() {
        let base = std::env::temp_dir().join(format!("sysundo-dc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sessions")).unwrap();

        fs::write(
            base.join("log.txt"),
            "2026-11-26 15:00:00Z Haiku ok -w Notepad place 0 0 800 600  ->  ok\n",
        )
        .unwrap();
        fs::write(
            base.join("sessions").join("s1.json"),
            r#"{"id":"s1","agent":"Haiku","pid":4242}"#,
        )
        .unwrap();
        fs::write(base.join("sessions").join("s2.txt"), "Antigravity\n").unwrap();

        let entries = read_deskcrew_entries_since(&base, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].agent, "Haiku");

        let sessions = read_deskcrew_sessions(&base);
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].id, "s1");
        assert_eq!(sessions[0].agent.as_deref(), Some("Haiku"));
        assert_eq!(sessions[0].pid, Some(4242));
        assert_eq!(sessions[1].id, "s2");
        assert_eq!(sessions[1].agent.as_deref(), Some("Antigravity"));

        let _ = fs::remove_dir_all(&base);
    }
}
