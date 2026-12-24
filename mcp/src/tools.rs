//! The three tools, over the layer.
//!
//! The names, the shapes and the error codes are the upstream
//! (`quilt-mcp-receipts`): this server is an implementation of that surface,
//! not a reinterpretation of it. What it adds is the addressability (by kind
//! and by address), the two verdicts, and the rule that a verification row
//! lands in this server own chain.

use serde_json::{json, Value};

use zword_receipts::append::append_row;
use zword_receipts::graph::{Edge, Graph, Node};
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

/// The tools this server advertises: the upstream's three, and the graph.
///
/// The graph is additive. A server that has to present the upstream's exact
/// surface says so with `--no-graph`, and the interoperability check runs
/// that way, so the upstream's own client never meets a tool it does not know.
pub fn definitions(server: &Server) -> Value {
    let mut tools = vec![
        json!({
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
        }),
        json!({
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
        }),
        json!({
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
        }),
    ];
    if server.graph {
        tools.push(json!({
            "name": "read_graph",
            "description": "The chain graph: an index over the receipts, one edge per asserted fact, and every edge naming the receipt behind it. Ask it about a node (fn:<binary_id>@0x1bc), an address (0x1bc), a relation (calls, asserts, blind_spot) or a receipt id. The answer says what it cost - a hop from the node, or a walk of the whole index - and it names the receipts that named no stable identifier. Reads the store from disk on every call and writes nothing: auditing a chain never changes it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "chain": {"type": "string", "default": "run", "description": "run, own, or the path to a chain file"},
                    "node": {"type": "string", "description": "the node to ask about, e.g. fn:<binary_id>@0x1bc"},
                    "address": {"type": "string", "description": "the address to ask about, e.g. 0x1bc; resolves to the function node"},
                    "kind": {"type": "string", "description": "only the edges of this relation: declares, scans, asserts, calls, produced_graph, produced_decompilation, blind_spot, covers, verifies"},
                    "receipt": {"type": "string", "description": "only the edges this receipt backs"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
                    "index": {"type": "boolean", "default": false, "description": "also return the whole index document, the portable form"},
                    "keyring": {"type": "string", "description": "the path to the keyring holding the public key of the chain being indexed"}
                }
            }
        }));
    }
    Value::Array(tools)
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
        "chains": ["run", "own"],
        "graph": {
            "tool": "read_graph",
            "version": "graph-1",
            "law": "one edge is one asserted fact, and every edge names the receipt behind it",
            "spec": "spec/graph.md"
        }
    })
}

/// Is this one of the tools this server offers?
pub fn is_known(name: &str, server: &Server) -> bool {
    match name {
        "read_graph" => server.graph,
        other => matches!(other, "read_receipts" | "verify_chain" | "append_receipt"),
    }
}

/// Run a tool.
pub fn call(server: &Server, name: &str, args: &Value) -> Outcome {
    match name {
        "read_receipts" => read_receipts(server, args),
        "verify_chain" => verify_chain(server, args),
        "append_receipt" => append_receipt(server, args),
        "read_graph" if server.graph => read_graph(server, args),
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

/// The graph over a chain, served.
///
/// The layer builds the index; this hands it out and says what the answer
/// cost. A question about one node is answered from the edges touching it: a
/// hop. A question about a relation is answered by walking the index: a
/// scan. The tool says which one it was, because the cost is what the reader
/// is buying, and it names the receipts that named no stable identifier.
fn read_graph(server: &Server, args: &Value) -> Outcome {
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
    if !loaded.corrupted_lines.is_empty() {
        return Outcome::failed(json!({
            "ok": false,
            "error": "E_STORE_CORRUPT",
            "detail": format!(
                "refusing to index a store that holds lines that do not parse: {:?}",
                loaded.corrupted_lines
            ),
            "corrupted_lines": loaded.corrupted_lines,
        }));
    }
    let graph = match Graph::index(&loaded.rows) {
        Ok(graph) => graph,
        Err(why) => {
            let detail = why.to_string();
            return Outcome::failed(json!({
                "ok": false,
                "error": error_code(&detail),
                "detail": detail,
            }));
        }
    };

    let node = args.get("node").and_then(|v| v.as_str());
    let address = args.get("address").and_then(|v| v.as_str());
    let kind = args.get("kind").and_then(|v| v.as_str());
    let receipt = args.get("receipt").and_then(|v| v.as_str());

    // The nodes the question names. A node that is not there is a caller
    // mistake, and it is refused rather than answered with nothing.
    let mut asked: Vec<&Node> = Vec::new();
    if let Some(node) = node {
        match graph.node(node) {
            Some(found) => asked.push(found),
            None => {
                return Outcome::failed(json!({
                    "ok": false,
                    "error": "E_NODE_NOT_FOUND",
                    "detail": format!("the graph has no node '{node}'"),
                }))
            }
        }
    }
    if let Some(address) = address {
        let suffix = format!("@{address}");
        let found: Vec<&Node> = graph
            .nodes
            .iter()
            .filter(|n| n.id.ends_with(&suffix))
            .collect();
        if found.is_empty() {
            return Outcome::failed(json!({
                "ok": false,
                "error": "E_NODE_NOT_FOUND",
                "detail": format!("the graph has no function at '{address}'"),
            }));
        }
        asked.extend(found);
    }

    // The edges the answer is drawn from, and what reading them cost.
    let candidates: Vec<&Edge> = if asked.is_empty() {
        graph.edges.iter().collect()
    } else {
        graph
            .edges
            .iter()
            .filter(|e| asked.iter().any(|n| n.id == e.source || n.id == e.target))
            .collect()
    };
    let visited = candidates.len();
    let selected: Vec<&Edge> = candidates
        .iter()
        .copied()
        .filter(|e| kind.map(|k| e.kind == k).unwrap_or(true))
        .filter(|e| receipt.map(|r| e.receipt == r).unwrap_or(true))
        .take(limit as usize)
        .collect();

    let mut touched: Vec<&Node> = Vec::new();
    for edge in &selected {
        for id in [&edge.source, &edge.target] {
            if let Some(found) = graph.node(id) {
                if !touched.iter().any(|n| n.id == found.id) {
                    touched.push(found);
                }
            }
        }
    }

    let mut receipts: Vec<&str> = graph.edges.iter().map(|e| e.receipt.as_str()).collect();
    receipts.sort();
    receipts.dedup();
    let unaddressed = graph.unaddressed();

    // The two verdicts, never one: the graph says what it is an index of.
    let verdict = server.audit(
        &chain,
        &loaded.rows,
        args.get("keyring").and_then(|v| v.as_str()),
    );

    let mut payload = json!({
        "ok": true,
        "chain": chain.label(),
        "dialect": verify::detect(&loaded.rows).unwrap_or("unknown"),
        "graph": {
            "chain": graph.chain,
            "nodes": graph.nodes.len(),
            "edges": graph.edges.len(),
            "receipts": receipts.len(),
        },
        "query": {
            "node": node,
            "address": address,
            "kind": kind,
            "receipt": receipt,
            "limit": limit,
        },
        "count": selected.len(),
        "edges_visited": visited,
        "visited": if !asked.is_empty() && visited < graph.edges.len() {
            "hop"
        } else {
            "scan"
        },
        "edges": selected
            .iter()
            .map(|e| json!({
                "id": e.id,
                "kind": e.kind,
                "source": e.source,
                "target": e.target,
                "receipt": e.receipt,
                "props": Value::Object(e.props.clone()),
            }))
            .collect::<Vec<Value>>(),
        "nodes": touched
            .iter()
            .map(|n| json!({"id": n.id, "kind": n.kind}))
            .collect::<Vec<Value>>(),
        "unaddressed": {
            "count": unaddressed.len(),
            "receipts": unaddressed,
        },
        "chain_ok": verdict.chain_ok,
        "signature_ok": verdict.signature_ok,
        "covers_tip": verdict.covers_tip,
        "why": verdict.why,
        "signature_why": verdict.signature_why,
    });
    // The index is a document: a client can take it away and query it itself.
    if args.get("index").and_then(|v| v.as_bool()).unwrap_or(false) {
        payload["index"] = graph.to_index();
    }
    Outcome::ok(payload)
}

/// The layer's error codes arrive as "format: E_EMPTY_CHAIN: ...". The code
/// is the name, so a caller can act on it.
fn error_code(why: &str) -> String {
    let mut from = 0;
    while let Some(found) = why[from..].find("E_") {
        let at = from + found;
        let tail = &why[at..];
        let end = tail.find(':').unwrap_or(tail.len());
        let token = &tail[..end];
        if token
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return token.to_string();
        }
        from = at + 2;
    }
    "E_GRAPH".to_string()
}
