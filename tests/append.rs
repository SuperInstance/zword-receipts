//! The append battery.
//!
//! A row is accepted only when every check passes. These are the refusals
//! that matter: the body that was flipped, the signature that was flipped,
//! the link that was broken, the row that was replayed, the field that was
//! invented, the signer nobody trusts.

use serde_json::{json, Value};
use zword_receipts::append::{append_row, validate_row, ChainPolicy, TrustedSigner};
use zword_receipts::dialect::qmr::{IdAlg, Qmr, SigAlg, GENESIS_PREV};
use zword_receipts::dialect::{EmitContext, SigningKey};
use zword_receipts::{store, verify};

fn qmr() -> Qmr {
    Qmr {
        id_alg: IdAlg::Sha256,
        sig_alg: SigAlg::Ed25519,
    }
}

fn ctx(key: &SigningKey) -> EmitContext {
    EmitContext {
        producer: "test".into(),
        key: key.clone(),
        ts: 0,
        bridge: None,
    }
}

fn signer(key: &SigningKey, role: &str) -> TrustedSigner {
    TrustedSigner {
        key_id: key.key_id(),
        public_key_pem: key.public_pem().expect("an ed25519 key has a public half"),
        signer_role: role.to_string(),
    }
}

/// A chain of `count` rows, signed by one key.
fn chain_of(count: u64, key: &SigningKey) -> Vec<Value> {
    let qmr = qmr();
    let ctx = ctx(key);
    let mut rows: Vec<Value> = Vec::new();
    let mut prev = GENESIS_PREV.to_string();
    for seq in 1..=count {
        let body = json!({"kind": "result.function", "n": seq});
        let (row, id) = qmr.row(seq, &prev, &body, &ctx).expect("the row seals");
        rows.push(row);
        prev = id;
    }
    rows
}

/// A row signed by a client, ready to be appended.
fn signed_row(seq: u64, prev: &str, body: Value, key: &SigningKey) -> Value {
    let qmr = qmr();
    let ctx = ctx(key);
    let (row, _) = qmr.row(seq, prev, &body, &ctx).expect("the row seals");
    row
}

fn tip_of(rows: &[Value]) -> String {
    rows.last()
        .and_then(|row| row.get("id"))
        .and_then(|id| id.as_str())
        .expect("a chain has a tip")
        .to_string()
}

struct Party {
    server: SigningKey,
    client: SigningKey,
    stranger: SigningKey,
    policy: ChainPolicy,
}

fn party() -> Party {
    let server = SigningKey::generate_ed25519().expect("a key");
    let client = SigningKey::generate_ed25519().expect("a key");
    let stranger = SigningKey::generate_ed25519().expect("a key");
    let policy = ChainPolicy::new(IdAlg::Sha256, SigAlg::Ed25519)
        .with_signer(signer(&server, "producer"))
        .with_signer(signer(&client, "model"));
    Party {
        server,
        client,
        stranger,
        policy,
    }
}

#[test]
fn a_signed_row_is_accepted_and_links() {
    let party = party();
    let mut rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.blindspot", "gap": "unexplored_ranges"});
    let row = signed_row(4, &prev, body, &party.client);

    let outcome = append_row(&mut rows, row, &party.policy).expect("the row is accepted");
    assert_eq!(outcome.seq, 4);
    assert_eq!(outcome.tip, tip_of(&rows));
    assert_eq!(outcome.count, 4);

    let verdict = verify::verify_with_policy(&rows, &party.policy);
    assert!(verdict.chain_ok, "the chain is intact: {:?}", verdict.why);
    assert!(
        verdict.signature_ok,
        "every signature verifies: {:?}",
        verdict.signature_why
    );
    assert!(verdict.covers_tip);
    assert_eq!(verdict.tip.as_deref(), Some(outcome.tip.as_str()));
}

#[test]
fn a_flipped_body_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let mut row = signed_row(4, &prev, body, &party.client);
    row["body"]["n"] = json!(40);

    let why = validate_row(&rows, &row, &party.policy).expect_err("the flipped body is refused");
    assert_eq!(why.code, "E_HASH_MISMATCH", "{}", why.detail);
    assert_eq!(why.at_seq, Some(4));
}

#[test]
fn a_flipped_signature_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let mut row = signed_row(4, &prev, body, &party.client);
    let sig = row["sig"].as_str().expect("a signature").to_string();
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    row["sig"] = json!(format!("{flipped}{}", &sig[1..]));

    let why =
        validate_row(&rows, &row, &party.policy).expect_err("the flipped signature is refused");
    assert_eq!(why.code, "E_BAD_SIGNATURE", "{}", why.detail);
}

#[test]
fn a_broken_link_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let body = json!({"kind": "result.function", "n": 4});
    let row = signed_row(4, &"f".repeat(64), body, &party.client);

    let why = validate_row(&rows, &row, &party.policy).expect_err("the broken link is refused");
    assert_eq!(why.code, "E_PREV_MISMATCH", "{}", why.detail);
}

#[test]
fn a_replayed_row_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let body = json!({"kind": "result.function", "n": 2});
    let row = signed_row(2, &tip_of(&rows), body, &party.client);

    let why = validate_row(&rows, &row, &party.policy).expect_err("the replay is refused");
    assert_eq!(why.code, "E_SEQ_MISMATCH", "{}", why.detail);
}

#[test]
fn an_invented_field_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let mut row = signed_row(4, &prev, body, &party.client);
    row["extra"] = json!("invented");

    let why = validate_row(&rows, &row, &party.policy).expect_err("the invented field is refused");
    assert_eq!(why.code, "E_UNKNOWN_FIELD", "{}", why.detail);
}

#[test]
fn a_missing_field_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let mut row = signed_row(4, &prev, body, &party.client);
    if let Some(object) = row.as_object_mut() {
        object.remove("sig");
    }

    let why = validate_row(&rows, &row, &party.policy).expect_err("the missing field is refused");
    assert_eq!(why.code, "E_MISSING_FIELD", "{}", why.detail);
}

#[test]
fn a_row_that_is_not_an_object_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let why =
        validate_row(&rows, &json!("not a row"), &party.policy).expect_err("the row is refused");
    assert_eq!(why.code, "E_BODY_INVALID", "{}", why.detail);
}

#[test]
fn a_body_that_is_not_an_object_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let mut row = signed_row(
        4,
        &prev,
        json!({"kind": "result.function", "n": 4}),
        &party.client,
    );
    row["body"] = json!("a string, not a body");

    let why = validate_row(&rows, &row, &party.policy).expect_err("the body is refused");
    assert_eq!(why.code, "E_BODY_INVALID", "{}", why.detail);
}

#[test]
fn a_body_without_a_kind_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let mut row = signed_row(
        4,
        &prev,
        json!({"kind": "result.function", "n": 4}),
        &party.client,
    );
    row["body"] = json!({"n": 4});

    let why = validate_row(&rows, &row, &party.policy).expect_err("the body is refused");
    assert_eq!(why.code, "E_BODY_INVALID", "{}", why.detail);
}

#[test]
fn a_signer_nobody_trusts_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let mut row = signed_row(4, &prev, body, &party.client);
    // The row names a signer the chain does not trust.
    row["sigKeyFp"] = json!(party.stranger.key_id());

    let why = validate_row(&rows, &row, &party.policy).expect_err("the unknown signer is refused");
    assert_eq!(why.code, "E_UNKNOWN_SIGNER", "{}", why.detail);
}

#[test]
fn a_row_signed_by_a_stranger_is_refused() {
    let party = party();
    let rows = chain_of(3, &party.server);
    let prev = tip_of(&rows);
    let body = json!({"kind": "result.function", "n": 4});
    let row = signed_row(4, &prev, body, &party.stranger);

    let why = validate_row(&rows, &row, &party.policy).expect_err("the stranger row is refused");
    assert_eq!(why.code, "E_BAD_SIGNATURE", "{}", why.detail);
}

#[test]
fn a_tampered_link_inside_the_chain_is_caught() {
    let party = party();
    let mut rows = chain_of(3, &party.server);
    // The second row is repointed at the genesis: a link that does not hold.
    rows[1]["prev"] = json!(GENESIS_PREV);

    let verdict = verify::verify_with_policy(&rows, &party.policy);
    assert!(!verdict.chain_ok, "the broken link is caught");
    let why = verdict.why.unwrap_or_default();
    assert!(
        why.contains("prev mismatch"),
        "the reason names the link: {why}"
    );
}

#[test]
fn a_sealed_chain_accepts_its_own_secret() {
    let secret = b"the shared secret".to_vec();
    let server = SigningKey::from_hmac_secret(secret.clone());
    let qmr = Qmr {
        id_alg: IdAlg::Sha256,
        sig_alg: SigAlg::Hmac,
    };
    let ctx = ctx(&server);
    let mut rows: Vec<Value> = Vec::new();
    let mut prev = GENESIS_PREV.to_string();
    for seq in 1..=2u64 {
        let body = json!({"kind": "result.function", "n": seq});
        let (row, id) = qmr.row(seq, &prev, &body, &ctx).expect("the row seals");
        rows.push(row);
        prev = id;
    }
    let policy = ChainPolicy::new(IdAlg::Sha256, SigAlg::Hmac).with_secret(secret.clone());
    let body = json!({"kind": "result.function", "n": 3});
    let (row, _) = qmr.row(3, &prev, &body, &ctx).expect("the row seals");
    append_row(&mut rows, row, &policy).expect("the sealed row is accepted");

    let wrong =
        ChainPolicy::new(IdAlg::Sha256, SigAlg::Hmac).with_secret(b"another secret".to_vec());
    let body = json!({"kind": "result.function", "n": 4});
    let (row, _) = qmr
        .row(4, &tip_of(&rows), &body, &ctx)
        .expect("the row seals");
    let why = validate_row(&rows, &row, &wrong).expect_err("the wrong secret is refused");
    assert_eq!(why.code, "E_BAD_SIGNATURE", "{}", why.detail);
}

#[test]
fn a_corrupt_store_is_reported_not_skipped() {
    let dir = std::env::temp_dir().join(format!("zword-receipts-store-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("chain.jsonl");
    std::fs::write(&path, "{\"a\":1}\nnot json at all\n{\"b\":2}\n").expect("the store is written");

    let loaded = store::load(&path).expect("the store loads");
    assert_eq!(loaded.rows.len(), 2, "the two good rows are read");
    assert_eq!(
        loaded.corrupted_lines,
        vec![2],
        "the bad line is named, not skipped"
    );
    assert!(loaded.is_corrupt());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mislabeled_trust_store_is_refused() {
    let key = SigningKey::generate_ed25519().expect("a key");
    let pem = key.public_pem().expect("a public half");
    let text = json!({"0000000000000000000000000000000000000000000000000000000000000000": pem})
        .to_string();
    let why = zword_receipts::append::TrustStore::from_json(&text)
        .expect_err("the mislabeled trust store is refused");
    assert_eq!(why.code, "E_BAD_KEYRING", "{}", why.detail);
}
