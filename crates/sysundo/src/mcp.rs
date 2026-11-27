//! Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server (`sysundo mcp`).
//!
//! Exposed tools (per spec §Agent / deskcrew integration):
//! - `checkpoint`
//! - `history`
//! - `undo_preview`
//! - `undo_apply` (MUST provide a `plan` ID from `undo_preview`; refuses without one)
//!
//! Privacy guarantee: MCP replies contain only paths/targets, kinds, classes, attribution,
//! actions, and outcomes — NEVER raw file contents or clipboard bytes.

use crate::cli::TierArg;
use crate::render::{SafePlanView, SafeStepReportView};
use crate::wiring::{AppContext, CheckpointOpts};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use sysundo_core::model::{Kind, Scope, StepOutcome};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the stdio JSON-RPC MCP server loop over arbitrary reader/writer streams (testable in-memory).
pub fn run_mcp_io<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    ctx: &AppContext,
) -> Result<(), String> {
    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("MCP stdin read error: {e}"))?;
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
    Ok(())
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
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));

    let outcome = match name {
        "checkpoint" => call_checkpoint(&args, ctx),
        "history" => call_history(&args, ctx),
        "undo_preview" => call_undo_preview(&args, ctx),
        "undo_apply" => call_undo_apply(&args, ctx),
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

fn call_checkpoint(args: &Value, ctx: &AppContext) -> Result<Value, String> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string);
    let agent = args
        .get("agent")
        .and_then(Value::as_str)
        .map(str::to_string);
    let pids = args
        .get("pids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|p| u32::try_from(p).ok()))
                .collect()
        })
        .unwrap_or_default();
    let tier = args.get("tier").and_then(Value::as_str).and_then(|s| {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Some(TierArg::Auto),
            "a" => Some(TierArg::A),
            "b" => Some(TierArg::B),
            _ => None,
        }
    });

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

fn call_history(args: &Value, ctx: &AppContext) -> Result<Value, String> {
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n.clamp(1, 200) as usize)
        .unwrap_or(20);

    let checkpoints = ctx.store.checkpoints()?;
    let records = ctx.journal_records()?;

    let cp_views: Vec<Value> = checkpoints
        .iter()
        .rev()
        .take(limit)
        .map(|cp| {
            json!({
                "id": cp.id,
                "name": cp.name,
                "tier": cp.tier,
                "at_ms": cp.at_ms,
                "actors": cp.actors.iter().map(|a| &a.name).collect::<Vec<_>>()
            })
        })
        .collect();

    let rec_views: Vec<Value> = records
        .iter()
        .rev()
        .take(limit)
        .map(|r| {
            let done = r
                .reports
                .iter()
                .filter(|s| s.outcome == StepOutcome::Done)
                .count();
            json!({
                "plan_id": r.plan_id,
                "checkpoint_id": r.checkpoint_id,
                "at_ms": r.at_ms,
                "done": done,
                "total": r.reports.len()
            })
        })
        .collect();

    Ok(json!({
        "checkpoints": cp_views,
        "applied": rec_views
    }))
}

fn call_undo_preview(args: &Value, ctx: &AppContext) -> Result<Value, String> {
    let cp_sel = args.get("checkpoint").and_then(Value::as_str);
    let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
    let actor = args
        .get("actor")
        .and_then(Value::as_str)
        .map(str::to_string);
    let only = args
        .get("only")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let kinds = args
        .get("kinds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(parse_kind))
                .collect()
        })
        .unwrap_or_default();
    let close_new = args
        .get("close_new")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let scope = Scope {
        all,
        force: false,
        actor,
        only,
        kinds,
        close_new,
    };

    let output = ctx.preview_undo(cp_sel, &scope)?;
    let safe_view = SafePlanView::from_output(&output);
    serde_json::to_value(safe_view).map_err(|e| format!("serialize plan view failed: {e}"))
}

fn call_undo_apply(args: &Value, ctx: &AppContext) -> Result<Value, String> {
    let plan_id = args
        .get("plan")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "refused: `plan` ID is required for undo_apply; call `undo_preview` first and confirm with the user".to_string()
        })?;

    let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
    let close_new = args
        .get("close_new")
        .and_then(Value::as_bool)
        .unwrap_or(false);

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
            Arc::new(crate::local_store::LocalFsStore::open(dir.path().to_path_buf()).unwrap());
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
        ctx.local_store = Some(store);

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
