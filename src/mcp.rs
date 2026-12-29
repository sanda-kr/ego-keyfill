use crate::audit::read_recent_audit;
use crate::cdp_driver::{CdpFillRequest, execute_cdp_blind_fill};
use crate::ego_driver::{BlindFillRequest, InputMode, execute_blind_fill};
use crate::keychain::SecretStore;
use crate::registry::Registry;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Minimal, zero-exposure stdio JSON-RPC 2.0 MCP server.
/// Structurally exposes NO tool to read or reveal plaintext secrets.
pub fn run_mcp_stdio(
    registry_path: &Path,
    audit_path: &Path,
    socket_dir: &Path,
    store: &dyn SecretStore,
) -> Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };

        // Notifications have no `id` and expect no reply.
        let Some(id) = req.id else {
            continue;
        };

        let response = handle_rpc_request(
            id,
            &req.method,
            &req.params,
            registry_path,
            audit_path,
            socket_dir,
            store,
        );
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }

    Ok(())
}

fn handle_rpc_request(
    id: Value,
    method: &str,
    params: &Value,
    registry_path: &Path,
    audit_path: &Path,
    socket_dir: &Path,
    store: &dyn SecretStore,
) -> Value {
    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "ego-keyfill",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "keyfill_list_aliases",
                        "description": "List all registered local Keychain login aliases with their purpose description, tags, username_hint, and allowed origins so you can choose the exact right account for multi-account sites. NEVER returns passwords or TOTP secrets.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "keyfill_find_for_url",
                        "description": "Find registered login aliases whose allowed_origins match a given browser page URL (plus optional purpose/tag filter). Use this first on multi-account sites to choose the right alias by reading each entry's description, tags, and username_hint.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "url": { "type": "string", "description": "Current browser page URL (e.g. https://nid.naver.com/nidlogin.login)" },
                                "query": { "type": "string", "description": "Optional keyword matching alias, description, or tags (e.g. '법인', '개인', 'brandconnect')" }
                            },
                            "required": ["url"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "keyfill_blind_fill",
                        "description": "Blindly inject credentials from local OS Keychain directly into an ego-browser page (via space+page) OR any local Chrome/Playwright tab (via loopback cdp_url). Verifies exact origin allowlist, <input type='password'> DOM guard, cross-origin form guard, and optional user confirmation. Plaintext secrets are NEVER returned to the model.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "space": { "type": "string", "description": "Active ego-browser task space name (omit when using cdp_url)" },
                                "page": { "type": "string", "description": "Page label inside the ego-browser task space (e.g. 'p1')", "default": "p1" },
                                "cdp_url": { "type": "string", "description": "Local loopback CDP endpoint (e.g. 'http://127.0.0.1:9222' or 'ws://127.0.0.1:9222/devtools/page/...')" },
                                "tab_url_contains": { "type": "string", "description": "Optional URL substring filter when using cdp_url" },
                                "alias": { "type": "string", "description": "Registered alias name from keyfill_find_for_url / keyfill_list_aliases" },
                                "user_selector": { "type": "string", "description": "Optional CSS selector for username input (overrides alias default)" },
                                "pass_selector": { "type": "string", "description": "Optional CSS selector for <input type='password'> (overrides alias default)" },
                                "totp_selector": { "type": "string", "description": "Optional CSS selector for TOTP 6-digit input" },
                                "submit_selector": { "type": "string", "description": "Optional CSS selector for login submit button to click after fill" },
                                "input_mode": { "type": "string", "enum": ["auto", "fill", "insert-text"], "default": "auto" },
                                "skip_username": { "type": "boolean", "default": false },
                                "skip_password": { "type": "boolean", "default": false },
                                "with_totp": { "type": "boolean", "default": false },
                                "ego_server_name": { "type": "string", "description": "Optional --ego-server-name value for ego-browser" }
                            },
                            "required": ["alias"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "keyfill_audit_recent",
                        "description": "Read recent blind-fill audit log entries (timestamps, alias, origin, outcome; zero secrets).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }
                            },
                            "additionalProperties": false
                        }
                    }
                ]
            }
        }),
        "tools/call" => handle_tool_call(id, params, registry_path, audit_path, socket_dir, store),
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    }
}

fn handle_tool_call(
    id: Value,
    params: &Value,
    registry_path: &Path,
    audit_path: &Path,
    socket_dir: &Path,
    store: &dyn SecretStore,
) -> Value {
    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let result = match tool_name {
        "keyfill_list_aliases" => Registry::load(registry_path).map(|reg| {
            let list: Vec<_> = reg.entries.values().cloned().collect();
            json!({ "aliases": list })
        }),
        "keyfill_find_for_url" => (|| -> Result<Value> {
            let reg = Registry::load(registry_path)?;
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing required argument: url"))?;
            let query = args.get("query").and_then(Value::as_str);
            let matches: Vec<_> = reg.find_for_url(url, query).into_iter().cloned().collect();
            Ok(json!({ "url": url, "count": matches.len(), "matches": matches }))
        })(),
        "keyfill_audit_recent" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 100) as usize;
            read_recent_audit(audit_path, limit).map(|events| json!({ "events": events }))
        }
        "keyfill_blind_fill" => (|| -> Result<Value> {
            let reg = Registry::load(registry_path)?;
            let alias = args
                .get("alias")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing required argument: alias"))?
                .to_string();
            let mode = match args
                .get("input_mode")
                .and_then(Value::as_str)
                .unwrap_or("auto")
            {
                "fill" => InputMode::Fill,
                "insert-text" => InputMode::InsertText,
                _ => InputMode::Auto,
            };
            let user_selector = args
                .get("user_selector")
                .and_then(Value::as_str)
                .map(str::to_string);
            let pass_selector = args
                .get("pass_selector")
                .and_then(Value::as_str)
                .map(str::to_string);
            let totp_selector = args
                .get("totp_selector")
                .and_then(Value::as_str)
                .map(str::to_string);
            let submit_selector = args
                .get("submit_selector")
                .and_then(Value::as_str)
                .map(str::to_string);
            let fill_username = !args
                .get("skip_username")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let fill_password = !args
                .get("skip_password")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let fill_totp = args
                .get("with_totp")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let receipt = if let Some(cdp_url) = args.get("cdp_url").and_then(Value::as_str) {
                let req = CdpFillRequest {
                    cdp_url: cdp_url.to_string(),
                    tab_url_contains: args
                        .get("tab_url_contains")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    alias,
                    user_selector,
                    pass_selector,
                    totp_selector,
                    submit_selector,
                    input_mode: mode,
                    fill_username,
                    fill_password,
                    fill_totp,
                    bypass_confirm_for_test: false,
                };
                execute_cdp_blind_fill(&req, &reg, store, audit_path)?
            } else {
                let space = args
                    .get("space")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "missing required argument: provide either 'space' or 'cdp_url'"
                        )
                    })?
                    .to_string();
                let page = args
                    .get("page")
                    .and_then(Value::as_str)
                    .unwrap_or("p1")
                    .to_string();
                let req = BlindFillRequest {
                    space,
                    page,
                    alias,
                    user_selector,
                    pass_selector,
                    totp_selector,
                    submit_selector,
                    input_mode: mode,
                    fill_username,
                    fill_password,
                    fill_totp,
                    ego_server_name: args
                        .get("ego_server_name")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    bypass_confirm_for_test: false,
                };
                execute_blind_fill(&req, &reg, store, audit_path, socket_dir)?
            };
            Ok(serde_json::to_value(receipt)?)
        })(),
        other => Err(anyhow::anyhow!("unknown MCP tool: {other}")),
    };

    match result {
        Ok(payload) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }],
                "isError": false
            }
        }),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": json!({ "ok": false, "error": e.to_string() }).to_string() }],
                "isError": true
            }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryStore;
    use tempfile::tempdir;

    #[test]
    fn mcp_exposes_only_safe_tools_and_never_get_password() {
        let dir = tempdir().unwrap();
        let reg = dir.path().join("registry.json");
        let audit = dir.path().join("audit.jsonl");
        let store = InMemoryStore::default();

        let resp = handle_rpc_request(
            json!(1),
            "tools/list",
            &json!({}),
            &reg,
            &audit,
            dir.path(),
            &store,
        );
        let tools = resp["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "keyfill_list_aliases",
                "keyfill_find_for_url",
                "keyfill_blind_fill",
                "keyfill_audit_recent"
            ]
        );
        assert!(
            !names
                .iter()
                .any(|n| n.contains("get") || n.contains("read") || n.contains("export"))
        );
    }
}
