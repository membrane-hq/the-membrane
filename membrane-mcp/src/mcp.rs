//! Minimal MCP (Model Context Protocol) surface: JSON-RPC 2.0 over the
//! streamable-HTTP transport, enough for `initialize`, `ping`, `tools/list`
//! and `tools/call`. Responses to requests go back as a single SSE
//! `message` event; notifications get 202. There is no server-push stream:
//! GET on the MCP endpoint is 405, which the transport spec allows.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Protocol versions this build speaks. The client's requested version is
/// echoed when known; otherwise we answer with the newest we support and the
/// client decides whether to continue.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    pub fn result(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// One parsed request batch entry: a call expecting a response, or a
/// notification expecting none.
pub enum Incoming {
    Request(JsonRpcRequest),
    Notification,
    Malformed(Value),
}

pub fn parse(body: &Value) -> Vec<Incoming> {
    match body {
        Value::Array(items) => items.iter().map(parse_one).collect(),
        single => vec![parse_one(single)],
    }
}

fn parse_one(value: &Value) -> Incoming {
    if value.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Incoming::Malformed(value.get("id").cloned().unwrap_or(Value::Null));
    }
    match serde_json::from_value::<JsonRpcRequest>(value.clone()) {
        Ok(req) if req.method.starts_with("notifications/") || req.id.is_none() => {
            Incoming::Notification
        }
        Ok(req) => Incoming::Request(req),
        Err(_) => Incoming::Malformed(value.get("id").cloned().unwrap_or(Value::Null)),
    }
}

pub fn initialize_result(server_name: &str, requested: Option<&str>) -> Value {
    let version = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => SUPPORTED_PROTOCOL_VERSIONS[0],
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": server_name, "version": env!("CARGO_PKG_VERSION") },
        "instructions": "Every tool call is authorized by the operator's Membrane gate. A refusal is the gate's decision; do not retry a refused call unchanged."
    })
}

pub fn tools_list(enabled: &[String]) -> Value {
    let mut tools = Vec::new();
    for name in enabled {
        if name == "github_issue_read" {
            tools.push(json!({
                "name": "github_issue_read",
                "title": "Read one GitHub issue",
                "description": "Read a single GitHub issue through the operator's Membrane gate. The gate's grant names the repositories this may touch; a refusal is the operator's policy, not a transient error.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string", "description": "Repository owner" },
                        "repo": { "type": "string", "description": "Repository name" },
                        "issue_number": { "type": "integer", "description": "Issue number" }
                    },
                    "required": ["owner", "repo", "issue_number"],
                    "additionalProperties": false
                }
            }));
        } else if name == "github_comment" {
            tools.push(json!({
                "name": "github_comment",
                "title": "Post a GitHub issue comment",
                "description": "Post one comment through the operator's Membrane gate. A hold is not a write. If the operator approves a hold, resubmit the identical arguments including operation_id. Never retry an uncertain result blindly or change the ID to force a retry.",
                "annotations": { "readOnlyHint": false, "openWorldHint": true },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string", "description": "Repository owner" },
                        "repo": { "type": "string", "description": "Repository name" },
                        "issue_number": { "type": "integer", "minimum": 1, "description": "Issue number" },
                        "body": { "type": "string", "minLength": 1, "description": "Exact comment text" },
                        "operation_id": { "type": "string", "minLength": 1, "maxLength": 128, "description": "Stable ID for this logical write, 1–128 bytes" }
                    },
                    "required": ["owner", "repo", "issue_number", "body", "operation_id"],
                    "additionalProperties": false
                }
            }));
        }
    }
    json!({ "tools": tools })
}

pub struct ToolArgs {
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
}

/// Strict arguments for `github_issue_read`. Anything missing, extra, or of
/// the wrong type is an error before the gate is ever called.
pub fn parse_issue_read_args(params: &Value) -> Result<ToolArgs, String> {
    let args = params
        .get("arguments")
        .ok_or("tools/call params.arguments is required")?;
    let obj = args.as_object().ok_or("arguments must be an object")?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "owner" | "repo" | "issue_number") {
            return Err(format!("unexpected argument '{key}'"));
        }
    }
    let owner = args["owner"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("arguments.owner must be a non-empty string")?;
    let repo = args["repo"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("arguments.repo must be a non-empty string")?;
    let issue_number = args["issue_number"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("arguments.issue_number must be a positive integer")?;
    Ok(ToolArgs {
        owner: owner.into(),
        repo: repo.into(),
        issue_number,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentArgs {
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub body: String,
    pub operation_id: String,
}

pub fn parse_comment_args(params: &Value) -> Result<CommentArgs, &'static str> {
    let args = params
        .get("arguments")
        .ok_or("tools/call params.arguments is required")?;
    let args: CommentArgs = serde_json::from_value(args.clone())
        .map_err(|_| "expected only owner, repo, issue_number, body, operation_id")?;
    if args.owner.is_empty() || args.repo.is_empty() || args.issue_number == 0 {
        return Err("owner and repo must be non-empty and issue_number must be positive");
    }
    if args.body.trim().is_empty() {
        return Err("comment body must not be blank");
    }
    if args.operation_id.trim().is_empty() || args.operation_id.len() > 128 {
        return Err("operation_id must be non-blank and at most 128 bytes");
    }
    Ok(args)
}

/// A CallToolResult carrying the downstream gate's own answer. The MCP
/// transport reporting 200 is never evidence the action ran; gate_status and
/// the receipt evidence are.
pub fn tool_result(gate_status: u16, payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&json!({
        "gate_status": gate_status,
        "result": payload,
    }))
    .unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_echoes_known_version() {
        let result = initialize_result("membrane-mcp", Some("2024-11-05"));
        assert_eq!(result["protocolVersion"], "2024-11-05");
        let result = initialize_result("membrane-mcp", Some("1999-01-01"));
        assert_eq!(result["protocolVersion"], "2025-06-18");
    }

    #[test]
    fn notifications_parse_as_notifications() {
        let mut parsed = parse(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        assert!(matches!(parsed.remove(0), Incoming::Notification));
        // A request with no id is a notification by JSON-RPC rules.
        let mut parsed = parse(&json!({"jsonrpc": "2.0", "method": "tools/list"}));
        assert!(matches!(parsed.remove(0), Incoming::Notification));
    }

    #[test]
    fn args_are_strict() {
        let params = json!({"arguments": {"owner": "acme", "repo": "pilot", "issue_number": 62}});
        assert!(parse_issue_read_args(&params).is_ok());
        for bad in [
            json!({"arguments": {"owner": "acme", "repo": "pilot"}}),
            json!({"arguments": {"owner": "acme", "repo": "pilot", "issue_number": 62, "extra": 1}}),
            json!({"arguments": {"owner": "acme", "repo": "pilot", "issue_number": "62"}}),
            json!({}),
        ] {
            assert!(parse_issue_read_args(&bad).is_err(), "{bad}");
        }
    }
}
