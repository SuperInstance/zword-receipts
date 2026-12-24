//! The three tools, over the layer.
//!
//! The names, the shapes and the error codes are the upstream
//! (`quilt-mcp-receipts`): this server is an implementation of that surface,
//! not a reinterpretation of it. What it adds is the addressability (by kind
//! and by address), the two verdicts, and the rule that a verification row
//! lands in this server own chain.

use serde_json::{json, Value};

use zword_receipts::append::append_row;
use zword_receipts::verify;

use crate::server::{ChainRef, Server};

/// What a tool call produced: the payload, and whether the call failed.
pub struct Outcome {
    pub is_error: bool,
    pub payload: Value,
}

impl Outcome {
    fn ok(payload: Value) -> Self {
        Outcome {
            is_error: false,
            payload,
        }
    }

    fn failed(payload: Value) -> Self {
        Outcome {
            is_error: true,
            payload,
        }
    }
}

/// The tools this server advertises. Exactly three, like the upstream.
pub fn definitions() -> Value {
    json!([
        {
            "name": "read_receipts",
            "description": "Recall from the receipt chain: return hash-chained receipts with seq > since_seq, up to limit. Reads the store from disk on every call and flags unparseable lines as corrupted_lines (never silently skipped). The rows are addressable three ways: by seq (a cursor for catch-up reads), by kind, and by address.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "since_seq": {"type": "integer", "minimum": 0, "default": 0, "description": "exclusive lower bound on seq (a cursor for catch-up reads)"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
                    "kind": {"type": "string", "description": "only the rows whose body carries this kind"},
                    "address": {"type": "string", "description": "only the rows whose body carries this address"},
                    "chain": {"type": "string", "default": "run", "description": "run, own, or the path to a chain file"}
                }
            }
        },
        {
            "name": "verify_chain",
            "description": "Self-audit: re-derive the full chain from genesis (structure, seq, prev linkage, id recomputation, signature). Two verdicts, never one: the chain can be intact and the signature bad. The verdict is recorded as a row in this servers own chain, never in the chain it audited.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain": {"type": "string", "default": "run", "description": "run, own, or the path to a chain file"},
                    "keyring": {"type": "string", "description": "the path to the keyring holding the public key of the chain being audited"},
                    "record": {"type": "boolean", "default": true, "description": "record the verdict in this servers own chain"}
                }
            }
        },
        {
            "name": "append_receipt",
            "description": "Commit one receipt to the chain. The client builds and signs the whole receipt {seq, prev, body, id, sig}: id = sha256(\"qmr1:\" + seq + \":\" + prev + \":\" + canonicalJSON(body)); sig = ed25519(\"qmr1:sig:\" + id) or hmac-sha256(secret, \"qmr1:sig:\" + id). The row may name its signer in sigKeyFp. Validation is fail-closed with named errors; nothing invalid is ever written.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receipt": {"type": "object", "description": "the whole receipt: seq, prev, body, id, sig, and optionally sigKeyFp"},
                    "chain": {"type": "string", "default": "run", "description": "run, own, or the path to a chain file"}
                },
                "required": ["receipt"]
            }
        }
    ])
}

/// The additive field on `tools/list`: what this server can read, write and
/// refuse.
pub fn registry() -> Value {
    json!({
        "dialects": ["stone-v1", "qmr1", "cellledger", "cleanroom-v1"],
        "writable": "qmr1",
        "append": {
            "id": "sha256(\"qmr1:\" + seq + \":\" + prev + \":\" + canonicalJSON(body))",
            "sig": "ed25519(\"qmr1:sig:\" + id) | hmac-sha256(secret, \"qmr1:sig:\" + id)",
            "optional_fields": ["sigKeyFp"],
            "codes": [
                "E_BAD_ARGS", "E_BAD_KEYRING", "E_STORE_CORRUPT", "E_MISSING_FIELD",
                "E_UNKNOWN_FIELD", "E_BODY_INVALID", "E_SEQ_MISMATCH", "E_PREV_MISMATCH",
                "E_HASH_MISMATCH", "E_BAD_SIGNATURE", "E_UNKNOWN_SIGNER", "E_SIGNER_MALFORMED"
            ],
            "spec": "spec/append.md"
        },
        "law": "a verification row is written to this servers own chain, never to the chain being verified",
        "chains": ["run", "own"]
    })
}

/// Is this one of the three tools?
pub fn is_known(name: &str) -> bool {
    matches!(name, "read_receipts" | "verify_chain" | "append_receipt")
}

/// Run a tool.
pub fn call(server: &Server, name: &str, args: &Value) -> Outcome {
    match name {
        "read_receipts" => read_receipts(server, args),
        "verify_chain" => verify_chain(server, args),
        "append_receipt" => append_receipt(server, args),
        other => Outcome::failed(json!({
            "ok": false,
            "error": "E_BAD_ARGS",
            "detail": format!("unknown tool: {other}"),
        })),
    }
}

fn body_field<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    row.get("body")
        .and_then(|body| body.get(field))
        .and_then(|value| value.as_str())
}

fn read_receipts(server: &Server, args: &Value) -> Outcome {
    let since = args.get("since_seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Outcome::failed(json!({
            "ok": false,
            "error": "E_BAD_ARGS",
            "detail": "limit must be an integer in [1,1000]",
        }));
    }
    let chain = server.resolve(args.get("chain").and_then(|v| v.as_str()));
    let loaded = match server.load(&chain) {
        Ok(loaded) => loaded,
        Err(why) => {
            return Outcome::failed(json!({
                "ok": false,
                "error": "E_STORE_UNREADABLE",
                "detail": why,
            }))
        }
    };
    let kind = args.get("kind").and_then(|v| v.as_str());
    let address = args.get("address").and_then(|v| v.as_str());
    let selected: Vec<Value> = loaded
        .rows
        .iter()
        .filter(|row| {
            let seq = row.get("seq").and_then(|s| s.as_u64()).unwrap_or(0);
            if seq <= since {
                return false;
            }
            if let Some(kind) = kind {
                if body_field(row, "kind") != Some(kind) {
                    return false;
                }
            }
            if let Some(address) = address {
                if body_field(row, "address") != Some(address) {
                    return false;
                }
            }
            true
        })
        .take(limit as usize)
        .cloned()
        .collect();
    let mut payload = json!({
        "ok": true,
        "chain": chain.label(),
        "dialect": verify::detect(&loaded.rows).unwrap_or("unknown"),
        "count": selected.len(),
        "tip": loaded.tip(),
        "receipts": selected,
    });
    if !loaded.corrupted_lines.is_empty() {
        payload["corrupted_lines"] = json!(loaded.corrupted_lines);
    }
    Outcome::ok(payload)
}

fn verify_chain(server: &Server, args: &Value) -> Outcome {
    let chain = server.resolve(args.get("chain").and_then(|v| v.as_str()));
    let record = args.get("record").and_then(|v| v.as_bool()).unwrap_or(true);
    let loaded = match server.load(&chain) {
        Ok(loaded) => loaded,
        Err(why) => {
            return Outcome::failed(json!({
                "ok": false,
                "error": "E_STORE_UNREADABLE",
                "detail": why,
            }))
        }
    };
    if !loaded.corrupted_lines.is_empty() {
        return Outcome::failed(json!({
            "ok": false,
            "error": "E_STORE_CORRUPT",
            "detail": format!(
                "the store holds lines that do not parse: {:?}",
                loaded.corrupted_lines
            ),
            "corrupted_lines": loaded.corrupted_lines,
            "count": loaded.rows.len(),
            "tip": Value::Null,
        }));
    }
    let verdict = server.audit(
        &chain,
        &loaded.rows,
        args.get("keyring").and_then(|v| v.as_str()),
    );
    let ok = verdict.chain_ok && verdict.signature_ok && verdict.covers_tip;
    let mut payload = json!({
        "ok": ok,
        "chain": chain.label(),
        "dialect": verdict.dialect,
        "chain_ok": verdict.chain_ok,
        "signature_ok": verdict.signature_ok,
        "covers_tip": verdict.covers_tip,
        "count": loaded.rows.len(),
        "tip": verdict.tip,
        "why": verdict.why,
        "signature_why": verdict.signature_why,
        "recorded": Value::Null,
    });
    // The law: a verification row goes into this servers own chain, never
    // into the chain that was audited.
    if record && chain != ChainRef::Own {
        match server.record_verification(&chain, &verdict) {
            Ok((seq, id)) => {
                payload["recorded"] = json!({"seq": seq, "id": id, "chain": "own"});
            }
            Err(why) => {
                payload["recorded_error"] = json!(why);
            }
        }
    }
    Outcome {
        is_error: !ok,
        payload,
    }
}

fn append_receipt(server: &Server, args: &Value) -> Outcome {
    let Some(receipt) = args.get("receipt").cloned() else {
        return Outcome::failed(json!({
            "ok": false,
            "error": "E_MISSING_FIELD",
            "detail": "arguments.receipt is required",
        }));
    };
    let chain = server.resolve(args.get("chain").and_then(|v| v.as_str()));
    let loaded = match server.load(&chain) {
        Ok(loaded) => loaded,
        Err(why) => {
            return Outcome::failed(json!({
                "ok": false,
                "error": "E_STORE_UNREADABLE",
                "detail": why,
            }))
        }
    };
    if !loaded.corrupted_lines.is_empty() {
        return Outcome::failed(json!({
            "ok": false,
            "error": "E_STORE_CORRUPT",
            "detail": format!(
                "refusing to append onto a store that holds lines that do not parse: {:?}",
                loaded.corrupted_lines
            ),
            "corrupted_lines": loaded.corrupted_lines,
        }));
    }
    let policy = server.policy_for(&chain);
    let mut rows = loaded.rows.clone();
    match append_row(&mut rows, receipt.clone(), &policy) {
        Ok(outcome) => {
            // The row that is written is the row that was validated.
            if let Err(why) = zword_receipts::store::append_row(&server.path_of(&chain), &receipt) {
                return Outcome::failed(json!({
                    "ok": false,
                    "error": "E_STORE_UNWRITABLE",
                    "detail": why,
                }));
            }
            Outcome::ok(json!({
                "ok": true,
                "chain": chain.label(),
                "seq": outcome.seq,
                "id": outcome.id,
                "tip": outcome.tip,
                "count": outcome.count,
            }))
        }
        Err(why) => Outcome::failed(json!({
            "ok": false,
            "error": why.code,
            "detail": why.detail,
            "at_seq": why.at_seq,
        })),
    }
}
