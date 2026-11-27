//! Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server (`sysundo mcp`).
//!
//! Exposed tools (per spec §Agent / deskcrew integration):
//! - `checkpoint`
//! - `history`
//! - `undo_preview`
//! - `undo_apply` (MUST provide a `plan` ID from `undo_preview`; refuses without one)
//!
//! Hardening & privacy guarantees:
//! - Bounded stdin line reads (`MAX_MCP_LINE_BYTES` = 4 MiB) returning a JSON-RPC error on
//!   overflow without unbounded memory allocation.
//! - Strict argument validation: unknown `kinds`/`tier` or wrong-typed `only`/`pids`/scalars are
//!   rejected instead of silently dropped.
//! - Replies contain only paths/targets, kinds, classes, attribution, actions, and outcomes —
//!   NEVER raw file contents, registry value data, or clipboard bytes.

use crate::cli::TierArg;
use crate::render::{SafeHistoryView, SafePlanView, SafeStepReportView};
use crate::wiring::{AppContext, CheckpointOpts};
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, Write};
use sysundo_core::model::{Kind, Scope};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Hard upper bound for one JSON-RPC request line on stdin (4 MiB).
pub const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Run the stdio JSON-RPC MCP server loop over arbitrary reader/writer streams (testable in-memory).
pub fn run_mcp_io<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    ctx: &AppContext,
) -> Result<(), String> {
    run_mcp_io_with_limit(reader, writer, ctx, MAX_MCP_LINE_BYTES)
}

/// Run the MCP loop with an explicit maximum line size in bytes.
pub fn run_mcp_io_with_limit<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    ctx: &AppContext,
    max_line_bytes: usize,
) -> Result<(), String> {
    loop {
        match read_bounded_line(&mut reader, max_line_bytes)
            .map_err(|e| format!("MCP stdin read error: {e}"))?
        {
            BoundedLine::Eof => break,
            BoundedLine::TooLong => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": format!("request line exceeds {max_line_bytes} byte limit")
                    }
                });
                write_json_line(&mut writer, &err)?;
            }
            BoundedLine::Line(raw) => {
                let line = match String::from_utf8(raw) {
                    Ok(s) => s,
                    Err(e) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("invalid UTF-8: {e}") }
                        });
                        write_json_line(&mut writer, &err)?;
                        continue;
                    }
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("parse error: {e}") }
                        });
                        write_json_line(&mut writer, &err)?;
                        continue;
                    }
                };

                if let Some(resp) = handle_rpc_message(&msg, ctx) {
                    write_json_line(&mut writer, &resp)?;
                }
            }
        }
    }
    Ok(())
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Read one `\n`-delimited line while capping buffered bytes at `max_bytes`.
/// When a line exceeds `max_bytes`, drains the remainder of the line up to `\n`/EOF without
/// allocating so subsequent requests remain cleanly framed.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut overflow = false;
    let mut saw_any = false;

    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if !saw_any {
                return Ok(BoundedLine::Eof);
            }
            return Ok(if overflow {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(buf)
            });
        }
        saw_any = true;

        let (slice, found_nl, consume_len) = match chunk.iter().position(|&b| b == b'\n') {
            Some(pos) => (&chunk[..pos], true, pos + 1),
            None => (chunk, false, chunk.len()),
        };

        if !overflow {
            let trimmed = if found_nl && slice.ends_with(b"\r") {
                &slice[..slice.len() - 1]
            } else {
                slice
            };
            if buf.len().saturating_add(trimmed.len()) > max_bytes {
                overflow = true;
                buf.clear();
            } else {
                buf.extend_from_slice(trimmed);
            }
        }

        reader.consume(consume_len);
        if found_nl {
            return Ok(if overflow {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(buf)
            });
        }
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), String> {
    let encoded = serde_json::to_string(value)
        .map_err(|e| format!("MCP response serialize error: {e}"))?;
    writeln!(writer, "{encoded}").map_err(|e| format!("MCP stdout write error: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("MCP stdout flush error: {e}"))
}

/// Handle a single JSON-RPC 2.0 request/notification. Returns `None` for notifications.
pub fn handle_rpc_message(msg: &Value, ctx: &AppContext) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    // Notifications (no `id`) receive no response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "sysundo",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => handle_tool_call(&params, ctx),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res
        }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    })
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "checkpoint",
            "description": "Create a sysundo checkpoint capturing current state so later agent changes can be previewed and undone.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Optional checkpoint label." },
                    "agent": { "type": "string", "description": "Actor/agent name (e.g. claude, antigravity)." },
                    "pids": {
                        "type": "array",
                        "items": { "type": "integer" },
                        "description": "Optional root PIDs for attribution."
                    },
                    "tier": {
                        "type": "string",
                        "enum": ["auto", "a", "b"],
                        "description": "Optional tier override."
                    }
                }
            }
        },
        {
            "name": "history",
            "description": "List recent checkpoints and applied undo/redo records (metadata only; no file contents).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 }
                }
            }
        },
        {
            "name": "undo_preview",
            "description": "Preview what would be restored since a checkpoint and save a plan ID. Makes NO changes. Returns paths/kinds/classes/blocked reasons only (never file or clipboard contents).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint": { "type": "string", "description": "Checkpoint ID or name (defaults to latest)." },
                    "all": { "type": "boolean", "default": false, "description": "Include Other and Unattributed changes." },
                    "actor": { "type": "string", "description": "Filter to one actor name." },
                    "only": { "type": "array", "items": { "type": "string" }, "description": "Glob filters." },
                    "kinds": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["fs", "reg", "windows", "clipboard", "processes"] }
                    },
                    "close_new": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "undo_apply",
            "description": "Apply a previously previewed undo plan by its required `plan` ID. IMPORTANT: Always ask the person for confirmation before calling undo_apply, and NEVER undo Other (non-agent) changes unless the person explicitly asked you to.",
            "inputSchema": {
                "type": "object",
                "required": ["plan"],
                "properties": {
                    "plan": { "type": "string", "description": "Required plan ID returned by undo_preview." },
                    "force": { "type": "boolean", "default": false, "description": "Override Mixed/drift/fingerprint blocks." },
                    "close_new": { "type": "boolean", "default": false, "description": "Allow WM_CLOSE on newly started processes." }
                }
            }
        }
    ])
}

fn handle_tool_call(params: &Value, ctx: &AppContext) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing tool `name`".to_string()))?;
    let args = match params.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => return Err((-32602, "`arguments` must be a JSON object".to_string())),
    };
    let map = args.as_object().expect("validated object");

    let outcome = match name {
        "checkpoint" => call_checkpoint(map, ctx),
        "history" => call_history(map, ctx),
        "undo_preview" => call_undo_preview(map, ctx),
        "undo_apply" => call_undo_apply(map, ctx),
        other => return Err((-32602, format!("unknown tool: {other}"))),
    };

    match outcome {
        Ok(payload) => Ok(tool_ok(&payload)),
        Err(msg) => Ok(tool_err(&msg)),
    }
}

fn tool_ok(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_err(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}

fn opt_str(args: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("invalid argument `{key}`: expected a string")),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("invalid argument `{key}`: expected a boolean")),
    }
}

fn opt_u32_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<u32>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let Some(n) = item.as_u64().and_then(|p| u32::try_from(p).ok()) else {
                    return Err(format!(
                        "invalid argument `{key}[{idx}]`: expected a non-negative 32-bit integer PID"
                    ));
                };
                out.push(n);
            }
            Ok(out)
        }
        Some(_) => Err(format!("invalid argument `{key}`: expected an array of integers")),
    }
}

fn opt_string_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let Some(s) = item.as_str() else {
                    return Err(format!(
                        "invalid argument `{key}[{idx}]`: expected a string"
                    ));
                };
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("invalid argument `{key}`: expected an array of strings")),
    }
}

fn opt_tier(args: &Map<String, Value>, key: &str) -> Result<Option<TierArg>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Some(TierArg::Auto)),
            "a" => Ok(Some(TierArg::A)),
            "b" => Ok(Some(TierArg::B)),
            _ => Err(format!(
                "invalid argument `{key}`: unknown tier `{s}` (expected `auto`, `a`, or `b`)"
            )),
        },
        Some(_) => Err(format!(
            "invalid argument `{key}`: expected a string (`auto`, `a`, or `b`)"
        )),
    }
}

fn opt_kinds(args: &Map<String, Value>, key: &str) -> Result<Vec<Kind>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let Some(s) = item.as_str() else {
                    return Err(format!(
                        "invalid argument `{key}[{idx}]`: expected a kind string"
                    ));
                };
                let kind = parse_kind(s).ok_or_else(|| {
                    format!(
                        "invalid argument `{key}[{idx}]`: unknown kind `{s}` (expected fs, reg, windows, clipboard, or processes)"
                    )
                })?;
                out.push(kind);
            }
            Ok(out)
        }
        Some(_) => Err(format!(
            "invalid argument `{key}`: expected an array of kind strings"
        )),
    }
}

fn opt_limit(args: &Map<String, Value>, key: &str) -> Result<usize, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(20),
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(format!("invalid argument `{key}`: expected an integer in 1..=200"));
            };
            if !(1..=200).contains(&n) {
                return Err(format!("invalid argument `{key}`: {n} out of range 1..=200"));
            }
            Ok(n as usize)
        }
    }
}

fn call_checkpoint(args: &Map<String, Value>, ctx: &AppContext) -> Result<Value, String> {
    let name = opt_str(args, "name")?;
    let agent = opt_str(args, "agent")?;
    let pids = opt_u32_vec(args, "pids")?;
    let tier = opt_tier(args, "tier")?;

    let cp = ctx.create_checkpoint(CheckpointOpts {
        name,
        agent,
        pids,
        force_snapshot: false,
        tier,
    })?;

    Ok(json!({
        "id": cp.id,
        "name": cp.name,
        "tier": cp.tier,
        "at_ms": cp.at_ms,
        "actors": cp.actors.iter().map(|a| &a.name).collect::<Vec<_>>()
    }))
}

fn call_history(args: &Map<String, Value>, ctx: &AppContext) -> Result<Value, String> {
    let limit = opt_limit(args, "limit")?;
    let checkpoints = ctx.store.checkpoints()?;
    let records = ctx.journal_records()?;
    let view = SafeHistoryView::from_history(&checkpoints, &records, limit);
    serde_json::to_value(view).map_err(|e| format!("serialize history view failed: {e}"))
}

fn call_undo_preview(args: &Map<String, Value>, ctx: &AppContext) -> Result<Value, String> {
    let cp_sel = opt_str(args, "checkpoint")?;
    let all = opt_bool(args, "all")?;
    let actor = opt_str(args, "actor")?;
    let only = opt_string_vec(args, "only")?;
    let kinds = opt_kinds(args, "kinds")?;
    let close_new = opt_bool(args, "close_new")?;

    let scope = Scope {
        all,
        force: false,
        actor,
        only,
        kinds,
        close_new,
    };

    let output = ctx.preview_undo(cp_sel.as_deref(), &scope)?;
    let safe_view = SafePlanView::from_output(&output);
    serde_json::to_value(safe_view).map_err(|e| format!("serialize plan view failed: {e}"))
}

fn call_undo_apply(args: &Map<String, Value>, ctx: &AppContext) -> Result<Value, String> {
    let plan_raw = opt_str(args, "plan")?;
    let plan_id = plan_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "refused: `plan` ID is required for undo_apply; call `undo_preview` first and confirm with the user".to_string()
        })?;

    let force = opt_bool(args, "force")?;
    let close_new = opt_bool(args, "close_new")?;

    let scope = Scope {
        all: true,
        force,
        actor: None,
        only: Vec::new(),
        kinds: Vec::new(),
        close_new,
    };

    let (plan, reports) = ctx.apply_saved_plan(plan_id, &scope)?;
    let safe_reports: Vec<SafeStepReportView> = reports
        .iter()
        .map(SafeStepReportView::from_report)
        .collect();

    Ok(json!({
        "plan_id": plan.id,
        "checkpoint": plan.checkpoint,
        "reports": safe_reports
    }))
}

fn parse_kind(s: &str) -> Option<Kind> {
    match s.to_ascii_lowercase().as_str() {
        "fs" => Some(Kind::Fs),
        "reg" => Some(Kind::Reg),
        "windows" => Some(Kind::Windows),
        "clipboard" => Some(Kind::Clipboard),
        "processes" => Some(Kind::Processes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_client::BrokerClient;
    use crate::wiring::test_context;
    use std::io::Cursor;
    use sysundo_core::protocol::{Request, Response};
    use tempfile::tempdir;

    struct OfflineBroker;
    impl BrokerClient for OfflineBroker {
        fn request(&self, _req: &Request) -> Result<Response, String> {
            Err("offline".into())
        }
    }

    #[test]
    fn mcp_tools_list_and_undo_apply_refuses_without_plan_id() {
        let dir = tempdir().unwrap();
        let ctx = test_context(dir.path(), vec![], vec![], Box::new(OfflineBroker));

        let requests = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "undo_apply",
                    "arguments": {}
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "undo_apply",
                    "arguments": { "plan": "   " }
                }
            }),
        ];

        let mut input = String::new();
        for r in &requests {
            input.push_str(&serde_json::to_string(r).unwrap());
            input.push('\n');
        }

        let mut output = Vec::new();
        run_mcp_io(Cursor::new(input), &mut output, &ctx).unwrap();

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // Notification produces no response, so 4 responses total.
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "sysundo");

        // tools/list contains all 4 spec tools.
        let tools = lines[1]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["checkpoint", "history", "undo_preview", "undo_apply"]);
        let apply_desc = tools[3]["description"].as_str().unwrap();
        assert!(apply_desc.contains("ask the person"));
        assert!(apply_desc.contains("Other"));

        // Both missing and blank `plan` IDs are refused with isError: true.
        assert_eq!(lines[2]["id"], 3);
        assert_eq!(lines[2]["result"]["isError"], true);
        assert!(
            lines[2]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("plan")
        );

        assert_eq!(lines[3]["id"], 4);
        assert_eq!(lines[3]["result"]["isError"], true);
    }

    #[test]
    fn mcp_rejects_oversized_stdin_line_and_continues() {
        let dir = tempdir().unwrap();
        let ctx = test_context(dir.path(), vec![], vec![], Box::new(OfflineBroker));

        let huge = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n", "x".repeat(512));
        let ok = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n";
        let input = format!("{huge}{ok}");

        let mut output = Vec::new();
        run_mcp_io_with_limit(Cursor::new(input), &mut output, &ctx, 128).unwrap();

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], -32600);
        assert!(lines[0]["error"]["message"].as_str().unwrap().contains("128"));
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"], json!({}));
    }

    #[test]
    fn mcp_rejects_unknown_kinds_tier_and_wrong_typed_items() {
        let dir = tempdir().unwrap();
        let ctx = test_context(dir.path(), vec![], vec![], Box::new(OfflineBroker));

        let bad_cases = [
            // Unknown tier
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "checkpoint", "arguments": { "tier": "z" } }
            }),
            // Wrong-typed PID item
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "checkpoint", "arguments": { "pids": [123, "not-a-pid"] } }
            }),
            // Negative PID item
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "checkpoint", "arguments": { "pids": [-5] } }
            }),
            // Unknown kind
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "undo_preview", "arguments": { "kinds": ["fs", "bogus"] } }
            }),
            // Wrong-typed `only` item
            json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "undo_preview", "arguments": { "only": ["*.rs", 42] } }
            }),
            // Wrong-typed `only` (not array)
            json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "undo_preview", "arguments": { "only": "*.rs" } }
            }),
        ];

        for req in &bad_cases {
            let resp = handle_rpc_message(req, &ctx).unwrap();
            assert_eq!(
                resp["result"]["isError"], true,
                "expected rejection for request {req}, got {resp}"
            );
        }
    }

    #[test]
    fn mcp_full_round_trip_never_leaks_clipboard_contents() {
        use std::sync::{Arc, Mutex};
        use sysundo_app::{
            ClipboardBackend, ClipboardEntry, ClipboardLayer, ClipboardPayload,
            clipboard::{ClipboardFormat, ClipboardRead},
        };

        struct FakeCb(Arc<Mutex<ClipboardRead>>);
        impl ClipboardBackend for FakeCb {
            fn read(&self) -> sysundo_core::traits::Result<ClipboardRead> {
                Ok(self.0.lock().unwrap().clone())
            }
            fn write(&self, payload: &ClipboardPayload) -> sysundo_core::traits::Result<()> {
                *self.0.lock().unwrap() = ClipboardRead::Ok(payload.clone());
                Ok(())
            }
        }

        let secret = "TOP_SECRET_API_KEY_99999";
        let cb_state = Arc::new(Mutex::new(ClipboardRead::Ok(ClipboardPayload {
            entries: vec![ClipboardEntry {
                format: ClipboardFormat::Text,
                bytes: secret.as_bytes().to_vec(),
            }],
        })));

        let dir = tempdir().unwrap();
        let store =
            Arc::new(sysundo_core::store::FsStore::open(dir.path().to_path_buf()).unwrap());
        let mut ctx = test_context(
            dir.path(),
            vec![Box::new(ClipboardLayer::with_backend(
                store.clone(),
                Box::new(FakeCb(cb_state.clone())),
            ))],
            vec![Box::new(ClipboardLayer::with_backend(
                store.clone(),
                Box::new(FakeCb(cb_state.clone())),
            ))],
            Box::new(OfflineBroker),
        );
        ctx.store = store.clone();
        ctx.fs_store = store;

        // 1. Checkpoint via MCP.
        let cp_resp = handle_rpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "checkpoint", "arguments": { "name": "mcp-cp", "agent": "claude" } }
            }),
            &ctx,
        )
        .unwrap();
        assert_eq!(cp_resp["result"]["isError"], false);

        // 2. Mutate clipboard.
        *cb_state.lock().unwrap() = ClipboardRead::Ok(ClipboardPayload {
            entries: vec![ClipboardEntry {
                format: ClipboardFormat::Text,
                bytes: b"overwritten-by-agent".to_vec(),
            }],
        });

        // 3. Preview via MCP (with all=true for Tier A).
        let prev_resp = handle_rpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "undo_preview", "arguments": { "checkpoint": "mcp-cp", "all": true } }
            }),
            &ctx,
        )
        .unwrap();
        let prev_str = serde_json::to_string(&prev_resp).unwrap();
        assert!(!prev_str.contains(secret));
        assert!(!prev_str.contains("overwritten-by-agent"));
        let plan_id = prev_resp["result"]["structuredContent"]["plan_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. Apply via MCP using the previewed plan_id.
        let apply_resp = handle_rpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "undo_apply", "arguments": { "plan": plan_id } }
            }),
            &ctx,
        )
        .unwrap();
        let apply_str = serde_json::to_string(&apply_resp).unwrap();
        assert!(!apply_str.contains(secret));
        assert_eq!(apply_resp["result"]["isError"], false);
        assert_eq!(
            apply_resp["result"]["structuredContent"]["reports"][0]["outcome"],
            "done"
        );

        // Verify clipboard actually restored to the original secret.
        match &*cb_state.lock().unwrap() {
            ClipboardRead::Ok(p) => assert_eq!(p.entries[0].bytes, secret.as_bytes()),
            _ => panic!("expected Ok clipboard"),
        }

        // 5. History via MCP lists both checkpoint and applied undo.
        let hist_resp = handle_rpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": { "name": "history", "arguments": { "limit": 5 } }
            }),
            &ctx,
        )
        .unwrap();
        assert_eq!(
            hist_resp["result"]["structuredContent"]["checkpoints"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            hist_resp["result"]["structuredContent"]["applied"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}
