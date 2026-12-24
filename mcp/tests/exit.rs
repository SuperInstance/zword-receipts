//! The exit test, in the shape the design set out.
//!
//! 1. The subject is a **published** chain in a different dialect: the
//!    stone-v1 export of the ARM32 sweep, from the published crate vectors.
//! 2. A second process (this one) drives the server over MCP and calls
//!    `verify_chain` on the subject.
//! 3. The server writes a verification row into **its own** chain, not the
//!    subject.
//! 4. The subjects digest is unchanged afterwards.
//! 5. And the same client, using the upstream own client code, completes a
//!    handshake, list, read, verify, append cycle against this server (the
//!    interoperability check lives in `interop/`).

mod common;

use common::Client;
use serde_json::{json, Value};
use std::path::PathBuf;
use zword_receipts::dialect::SigningKey;

/// The published vector: the stone-v1 export of the ARM32 sweep.
fn published_vector() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("vectors")
        .join("stone-v1.json");
    let text = std::fs::read_to_string(&path).expect("the published vector is in the crate");
    serde_json::from_str(&text).expect("the vector is json")
}

fn digest(bytes: &[u8]) -> String {
    zword_receipts::hash::sha256_hex(bytes)
}

#[test]
fn a_second_process_verifies_a_published_subject_and_leaves_it_untouched() {
    let dir = std::env::temp_dir().join(format!("zword-mcp-exit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the workdir");
    let subject_dir = dir.join("subject");
    std::fs::create_dir_all(&subject_dir).expect("the subject dir");

    // The subject: the published stone-v1 rows, written as a chain.
    let vector = published_vector();
    let rows = vector
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("the published rows");
    let mut chain_text = String::new();
    for row in rows {
        chain_text.push_str(&serde_json::to_string(row).expect("a row is json"));
        chain_text.push('\n');
    }
    let subject_path = subject_dir.join("chain.jsonl");
    std::fs::write(&subject_path, &chain_text).expect("the subject is written");
    let public_key_pem = vector
        .get("public_key_pem")
        .and_then(|p| p.as_str())
        .expect("the published key");
    std::fs::write(
        subject_dir.join("keyring.json"),
        json!({"public_key_pem": public_key_pem, "chain": "chain.jsonl"}).to_string(),
    )
    .expect("the keyring is written");

    let before = std::fs::read(&subject_path).expect("the subject is read");
    let before_digest = digest(&before);

    // The server: its own key, its own chain, and the published subject.
    let server_key = SigningKey::generate_ed25519().expect("a key");
    let key_path = dir.join("server.key.pem");
    std::fs::write(&key_path, server_key.private_pem().expect("a private key"))
        .expect("the key is written");
    let own_path = dir.join("own.jsonl");
    let args = vec![
        "--key".to_string(),
        key_path.display().to_string(),
        "--store".to_string(),
        dir.join("store.jsonl").display().to_string(),
        "--own".to_string(),
        own_path.display().to_string(),
        // The graph is additive: it is asked for, not assumed.
        "--graph".to_string(),
    ];
    let mut client = Client::start(&args);

    // 2. The second process audits the subject over MCP.
    let (is_error, verdict) = client.call(
        "verify_chain",
        json!({"chain": subject_path.display().to_string()}),
    );
    assert!(!is_error, "the subject verifies: {verdict}");
    assert_eq!(verdict.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        verdict.get("dialect").and_then(|v| v.as_str()),
        Some("stone-v1")
    );
    assert_eq!(
        verdict.get("chain_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        verdict.get("signature_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        verdict.get("covers_tip").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        verdict.get("count").and_then(|v| v.as_u64()),
        Some(rows.len() as u64),
        "every row of the subject was audited"
    );

    // 3. The verdict went into the servers own chain.
    let recorded = verdict.get("recorded").expect("the verdict was recorded");
    assert_eq!(recorded.get("chain").and_then(|v| v.as_str()), Some("own"));
    let own = std::fs::read_to_string(&own_path).expect("the own chain");
    let last: Value = own
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .and_then(|line| serde_json::from_str(line).ok())
        .expect("the last row");
    assert_eq!(last["body"]["kind"], json!("receipt.verification"));
    assert_eq!(
        last["body"]["subject"]["dialect"],
        json!("stone-v1"),
        "the row names the chain it audited"
    );
    assert_eq!(last["body"]["verdicts"]["chain_ok"], json!(true));
    assert_eq!(last["body"]["signer_role"], json!("verifier"));

    // And the graph over the same subject: the same code, the other
    // dialect. 45 nodes and 49 edges, and one receipt that names nothing -
    // the seal row, which is an annotation and not a claim.
    let (is_error, graph) = client.call(
        "read_graph",
        json!({"chain": subject_path.display().to_string()}),
    );
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["graph"]["nodes"], json!(45));
    assert_eq!(graph["graph"]["edges"], json!(49));
    assert_eq!(graph["unaddressed"]["count"], json!(1));
    assert_eq!(
        graph["unaddressed"]["receipts"],
        json!([rows[14]["row_hash"].as_str().expect("the seal row")])
    );

    // 4. The subject did not move.
    println!("the subject digest, before and after: {before_digest}");
    println!("the verdict: {verdict}");
    let after = std::fs::read(&subject_path).expect("the subject is read");
    assert_eq!(
        digest(&after),
        before_digest,
        "the subjects digest is unchanged"
    );
    assert_eq!(after, before, "the subject is byte for byte what it was");

    // And the own chain is a chain: it verifies under the servers own key.
    let own_rows: Vec<Value> = own
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("a row is json"))
        .collect();
    let policy = zword_receipts::append::ChainPolicy::new(
        zword_receipts::dialect::qmr::IdAlg::Sha256,
        zword_receipts::dialect::qmr::SigAlg::Ed25519,
    )
    .with_signer(zword_receipts::append::TrustedSigner {
        key_id: server_key.key_id(),
        public_key_pem: server_key.public_pem().expect("a public half"),
        signer_role: "server".to_string(),
    });
    let verdict = zword_receipts::verify::verify_with_policy(&own_rows, &policy);
    assert!(
        verdict.chain_ok,
        "the own chain is intact: {:?}",
        verdict.why
    );
    assert!(
        verdict.signature_ok,
        "the own chain is signed: {:?}",
        verdict.signature_why
    );
}
