//! The protocol, driven the way a client drives it.

mod common;

use common::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use zword_receipts::dialect::qmr::{IdAlg, Qmr, SigAlg, GENESIS_PREV};
use zword_receipts::dialect::{EmitContext, SigningKey};

struct Fixture {
    dir: PathBuf,
    client_key: SigningKey,
}

fn fixture(name: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("zword-mcp-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the workdir");
    let server_key = SigningKey::generate_ed25519().expect("a key");
    let client_key = SigningKey::generate_ed25519().expect("a key");
    std::fs::write(
        dir.join("server.key.pem"),
        server_key.private_pem().expect("a private key"),
    )
    .expect("the key is written");
    std::fs::write(
        dir.join("trust.json"),
        json!({client_key.key_id(): client_key.public_pem().expect("a public half")}).to_string(),
    )
    .expect("the trust store is written");
    Fixture { dir, client_key }
}

fn args(fixture: &Fixture) -> Vec<String> {
    vec![
        "--key".to_string(),
        fixture.dir.join("server.key.pem").display().to_string(),
        "--store".to_string(),
        fixture.dir.join("store.jsonl").display().to_string(),
        "--own".to_string(),
        fixture.dir.join("own.jsonl").display().to_string(),
        "--trust".to_string(),
        fixture.dir.join("trust.json").display().to_string(),
    ]
}

/// A row the client signs: the client signs the whole row, the server checks
/// it.
fn client_row(fixture: &Fixture, seq: u64, prev: &str, body: Value) -> Value {
    let qmr = Qmr {
        id_alg: IdAlg::Sha256,
        sig_alg: SigAlg::Ed25519,
    };
    let ctx = EmitContext {
        producer: "test-client".into(),
        key: fixture.client_key.clone(),
        ts: 0,
        bridge: None,
    };
    let (row, _) = qmr.row(seq, prev, &body, &ctx).expect("the row seals");
    row
}

fn store_bytes(fixture: &Fixture) -> Vec<u8> {
    std::fs::read(fixture.dir.join("store.jsonl")).unwrap_or_default()
}

#[test]
fn the_handshake_lists_the_upstream_tools_and_the_graph() {
    let fixture = fixture("handshake");
    let mut client = Client::start(&args(&fixture));

    let init = client.request(
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0.1.0"}}),
    );
    let result = init.get("result").expect("a result");
    assert_eq!(
        result.get("protocolVersion").and_then(|v| v.as_str()),
        Some("2024-11-05")
    );
    assert_eq!(
        result
            .get("serverInfo")
            .and_then(|i| i.get("name"))
            .and_then(|v| v.as_str()),
        Some("zword-receipts-mcp")
    );

    let listed = client.request("tools/list", json!({}));
    let names: Vec<String> = listed
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .expect("the tools")
        .iter()
        .filter_map(|t| {
            t.get("name")
                .and_then(|n| n.as_str())
                .map(|n| n.to_string())
        })
        .collect();
    assert_eq!(
        names,
        vec![
            "read_receipts",
            "verify_chain",
            "append_receipt",
            "read_graph"
        ],
        "the upstream's three, and the graph"
    );
}

#[test]
fn a_signed_row_is_appended_read_and_verified() {
    let fixture = fixture("append");
    let mut client = Client::start(&args(&fixture));

    let body = json!({"kind": "result.blindspot", "gap": "unexplored_ranges", "address": "0x1bc"});
    let row = client_row(&fixture, 1, GENESIS_PREV, body);
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": row}));
    assert!(!is_error, "the row is accepted: {payload}");
    assert_eq!(payload.get("seq").and_then(|v| v.as_u64()), Some(1));

    let (is_error, read) = client.call("read_receipts", json!({}));
    assert!(!is_error);
    assert_eq!(read.get("count").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(read.get("dialect").and_then(|v| v.as_str()), Some("qmr1"));

    // The rows are addressable by kind and by address.
    let (_, by_kind) = client.call("read_receipts", json!({"kind": "result.blindspot"}));
    assert_eq!(by_kind.get("count").and_then(|v| v.as_u64()), Some(1));
    let (_, by_address) = client.call("read_receipts", json!({"address": "0x1bc"}));
    assert_eq!(by_address.get("count").and_then(|v| v.as_u64()), Some(1));
    let (_, elsewhere) = client.call("read_receipts", json!({"address": "0x999"}));
    assert_eq!(elsewhere.get("count").and_then(|v| v.as_u64()), Some(0));

    let (_, verified) = client.call("verify_chain", json!({}));
    assert_eq!(verified.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        verified.get("chain_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        verified.get("signature_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        verified.get("covers_tip").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(verified.get("count").and_then(|v| v.as_u64()), Some(1));
}

#[test]
fn a_row_naming_its_signer_is_accepted() {
    let fixture = fixture("named");
    let mut client = Client::start(&args(&fixture));

    let body = json!({"kind": "result.function", "address": "0x1f4"});
    let mut row = client_row(&fixture, 1, GENESIS_PREV, body);
    row["sigKeyFp"] = json!(fixture.client_key.key_id());
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": row}));
    assert!(!is_error, "the named row is accepted: {payload}");

    let (_, verified) = client.call("verify_chain", json!({}));
    assert_eq!(
        verified.get("signature_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
}

#[test]
fn the_forged_rows_are_refused_and_the_chain_does_not_move() {
    let fixture = fixture("forged");
    let mut client = Client::start(&args(&fixture));

    // One honest row, so the chain has a tip.
    let body = json!({"kind": "result.function", "address": "0x1bc"});
    let row = client_row(&fixture, 1, GENESIS_PREV, body);
    let (_, accepted) = client.call("append_receipt", json!({"receipt": row}));
    let tip = accepted
        .get("tip")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let before = store_bytes(&fixture);

    // A body that was flipped.
    let mut flipped = client_row(
        &fixture,
        2,
        &tip,
        json!({"kind": "result.function", "address": "0x1f4"}),
    );
    flipped["body"]["address"] = json!("0x999");
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": flipped}));
    assert!(is_error);
    assert_eq!(
        payload.get("error").and_then(|v| v.as_str()),
        Some("E_HASH_MISMATCH")
    );

    // A link that does not hold.
    let broken = client_row(
        &fixture,
        2,
        &"f".repeat(64),
        json!({"kind": "result.function"}),
    );
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": broken}));
    assert!(is_error);
    assert_eq!(
        payload.get("error").and_then(|v| v.as_str()),
        Some("E_PREV_MISMATCH")
    );

    // A signature that was flipped.
    let mut forged = client_row(&fixture, 2, &tip, json!({"kind": "result.function"}));
    let sig = forged["sig"].as_str().unwrap().to_string();
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    forged["sig"] = json!(format!("{flipped}{}", &sig[1..]));
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": forged}));
    assert!(is_error);
    assert_eq!(
        payload.get("error").and_then(|v| v.as_str()),
        Some("E_BAD_SIGNATURE")
    );

    // A signer nobody trusts.
    let stranger = SigningKey::generate_ed25519().expect("a key");
    let mut named = client_row(&fixture, 2, &tip, json!({"kind": "result.function"}));
    named["sigKeyFp"] = json!(stranger.key_id());
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": named}));
    assert!(is_error);
    assert_eq!(
        payload.get("error").and_then(|v| v.as_str()),
        Some("E_UNKNOWN_SIGNER")
    );

    // A replay.
    let replay = client_row(&fixture, 1, &tip, json!({"kind": "result.function"}));
    let (is_error, payload) = client.call("append_receipt", json!({"receipt": replay}));
    assert!(is_error);
    assert_eq!(
        payload.get("error").and_then(|v| v.as_str()),
        Some("E_SEQ_MISMATCH")
    );

    // Nothing was written: the store is byte for byte what it was.
    assert_eq!(
        store_bytes(&fixture),
        before,
        "the refused rows left no trace"
    );

    let (_, read) = client.call("read_receipts", json!({}));
    assert_eq!(read.get("count").and_then(|v| v.as_u64()), Some(1));
}

#[test]
fn the_verification_row_lands_in_the_own_chain() {
    let fixture = fixture("own");
    let mut client = Client::start(&args(&fixture));

    let body = json!({"kind": "result.function", "address": "0x1bc"});
    let row = client_row(&fixture, 1, GENESIS_PREV, body);
    client.call("append_receipt", json!({"receipt": row}));
    let before = store_bytes(&fixture);

    let (_, verified) = client.call("verify_chain", json!({}));
    let recorded = verified.get("recorded").expect("the verdict was recorded");
    assert_eq!(recorded.get("chain").and_then(|v| v.as_str()), Some("own"));
    assert_eq!(recorded.get("seq").and_then(|v| v.as_u64()), Some(2));

    // The row is in the own chain, and it names the chain it audited.
    let own = std::fs::read_to_string(fixture.dir.join("own.jsonl")).expect("the own chain");
    let last: Value = own
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .and_then(|line| serde_json::from_str(line).ok())
        .expect("the last row");
    assert_eq!(last["body"]["kind"], json!("receipt.verification"));
    assert_eq!(last["body"]["subject"]["chain"], json!("run"));
    assert_eq!(last["body"]["verdicts"]["chain_ok"], json!(true));

    // The chain that was audited did not move.
    assert_eq!(
        store_bytes(&fixture),
        before,
        "auditing a chain does not change it"
    );

    // And the own chain is readable as a chain.
    let (_, own_read) = client.call("read_receipts", json!({"chain": "own"}));
    assert_eq!(own_read.get("count").and_then(|v| v.as_u64()), Some(2));
}

#[test]
fn the_protocol_refuses_what_it_should() {
    let fixture = fixture("protocol");
    let mut client = Client::start(&args(&fixture));

    let parse = client.raw("not json at all");
    assert_eq!(
        parse
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32700)
    );

    let unknown_method = client.request("no_such_method", json!({}));
    assert_eq!(
        unknown_method
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32601)
    );

    let unknown_tool = client.request(
        "tools/call",
        json!({"name": "no_such_tool", "arguments": {}}),
    );
    assert_eq!(
        unknown_tool
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32602)
    );

    // A notification is never answered, and the next request still is.
    client.send_notification();
    let ping = client.request("ping", json!({}));
    assert!(ping.get("result").is_some(), "the ping is answered: {ping}");
}
