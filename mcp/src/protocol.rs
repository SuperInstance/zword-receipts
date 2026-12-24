//! The transport: stdio, newline-delimited JSON-RPC 2.0, no SDK.
//!
//! The protocol is the contract, and the protocol is small: `initialize`,
//! `ping`, `tools/list` and `tools/call`, with the error codes the upstream
//! uses.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};

use crate::server::Server;
use crate::tools;

/// The protocol version this server speaks.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Read requests from stdin, answer on stdout. One JSON object per line.
pub fn serve(server: &Server) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle(server, trimmed) {
            writeln!(writer, "{reply}").map_err(|e| format!("cannot write stdout: {e}"))?;
            writer
                .flush()
                .map_err(|e| format!("cannot flush stdout: {e}"))?;
        }
    }
    Ok(())
}

/// Answer one line. `None` means: no reply, ever (a notification).
fn handle(server: &Server, line: &str) -> Option<String> {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        Err(_) => return Some(error_reply(Value::Null, ERR_PARSE, "Parse error")),
    };
    let Some(object) = message.as_object() else {
        return Some(error_reply(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request",
        ));
    };
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(error_reply(id, ERR_INVALID_REQUEST, "Invalid Request"));
    }
    let Some(method) = object.get("method").and_then(|v| v.as_str()) else {
        return Some(error_reply(id, ERR_INVALID_REQUEST, "Invalid Request"));
    };
    if id.is_null() {
        // A notification: accepted, never answered.
        return None;
    }
    let params = object.get("params").cloned().unwrap_or(json!({}));
    Some(match method {
        "initialize" => result_reply(id, initialize(server, &params)),
        "ping" => result_reply(id, json!({})),
        "tools/list" => result_reply(
            id,
            json!({"tools": tools::definitions(server), "receipts": tools::registry()}),
        ),
        "tools/call" => call_tool(server, id, &params),
        other => error_reply(
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("method not found: {other}"),
        ),
    })
}

fn initialize(server: &Server, params: &Value) -> Value {
    let requested = params.get("protocolVersion").and_then(|v| v.as_str());
    let version = match requested {
        Some(version) if acceptable(version) => version.to_string(),
        _ => PROTOCOL_VERSION.to_string(),
    };
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": server.name, "version": server.version},
    })
}

/// A protocol version this server can speak: 20dd-, as the upstream reads it.
fn acceptable(version: &str) -> bool {
    let bytes = version.as_bytes();
    bytes.len() >= 5
        && bytes[0] == b'2'
        && bytes[1] == b'0'
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit()
        && bytes[4] == b'-'
}

fn call_tool(server: &Server, id: Value, params: &Value) -> String {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return error_reply(id, ERR_INVALID_PARAMS, "params.name must be a string");
    };
    if !tools::is_known(name, server) {
        return error_reply(id, ERR_INVALID_PARAMS, &format!("unknown tool: {name}"));
    }
    let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
    let arguments = if arguments.is_object() {
        arguments
    } else {
        json!({})
    };
    let outcome = tools::call(server, name, &arguments);
    result_reply(
        id,
        json!({
            "content": [{"type": "text", "text": outcome.payload.to_string()}],
            "isError": outcome.is_error,
        }),
    )
}

fn result_reply(id: Value, payload: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": payload}).to_string()
}

fn error_reply(id: Value, code: i64, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}
