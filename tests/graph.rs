//! The graph battery: the exit test of doc 39.
//!
//! Seven steps, in the order the design gives them: the measured shape, the
//! rule properties, the eight questions, determinism, drift detection, the
//! other dialect, and the independent reader.

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use zword_receipts::canon::canonical_json;
use zword_receipts::dialect::qmr::{IdAlg, Qmr, SigAlg};
use zword_receipts::dialect::{EmitContext, SigningKey};
use zword_receipts::graph::{payload_of, receipt_id, Graph};

fn vector_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(name)
}

fn vector(name: &str) -> Value {
    let text = fs::read_to_string(vector_path(name)).expect("the vector ships");
    serde_json::from_str(&text).expect("the vector parses")
}

fn rows_of(name: &str) -> Vec<Value> {
    vector(name)["rows"]
        .as_array()
        .cloned()
        .expect("a vector carries rows")
}

/// The binary the chain is about.
fn binary_of(rows: &[Value]) -> String {
    let subject = payload_of(&rows[0]);
    subject["subject"]["binary_id"]
        .as_str()
        .expect("the header names a binary")
        .to_string()
}

/// Does the payload carry this fact: the same key, the same value, anywhere in
/// it?
fn carries(body: &Value, key: &str, value: &Value) -> bool {
    match body {
        Value::Object(map) => map
            .iter()
            .any(|(name, inner)| (name == key && inner == value) || carries(inner, key, value)),
        Value::Array(items) => items.iter().any(|item| carries(item, key, value)),
        _ => false,
    }
}

#[test]
fn the_index_of_the_published_chain_has_the_measured_shape() {
    // Doc 39, section 6 step 1: the measured shape, from the lab over the
    // same chain: 44 nodes, 48 edges, 3.43 edges per receipt.
    let rows = rows_of("qmr1.json");
    assert_eq!(
        rows.len(),
        14,
        "the published ARM32 chain has fourteen rows"
    );
    let graph = Graph::index(&rows).expect("the chain indexes");

    assert_eq!(graph.nodes.len(), 44, "the measured shape: 44 nodes");
    assert_eq!(graph.edges.len(), 48, "the measured shape: 48 edges");
    let per_receipt = graph.edges.len() as f64 / rows.len() as f64;
    assert!(
        (per_receipt - 3.43).abs() < 0.005,
        "3.43 edges per receipt, measured: {per_receipt}"
    );
}

#[test]
fn every_rule_property_holds() {
    // Doc 39, section 6 step 2: the five properties rule 2.2 asks for.
    let rows = rows_of("qmr1.json");
    let graph = Graph::index(&rows).expect("the chain indexes");

    let receipts: BTreeSet<String> = rows
        .iter()
        .filter_map(|row| receipt_id(row).map(|id| id.to_string()))
        .collect();

    for edge in &graph.edges {
        assert!(
            receipts.contains(&edge.receipt),
            "the edge {} cites a receipt that is not in the chain",
            edge.id
        );
    }

    let cited: BTreeSet<String> = graph.edges.iter().map(|e| e.receipt.clone()).collect();
    for receipt in &receipts {
        assert!(
            cited.contains(receipt),
            "the receipt {receipt} is in the chain, and no edge cites it"
        );
    }

    let mut ids: Vec<&str> = graph.edges.iter().map(|e| e.id.as_str()).collect();
    let count = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), count, "two edges share an id");

    let nodes: BTreeSet<&str> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
    for edge in &graph.edges {
        assert!(
            nodes.contains(edge.source.as_str()),
            "the edge {} starts at {}, which is not a node",
            edge.id,
            edge.source
        );
        assert!(
            nodes.contains(edge.target.as_str()),
            "the edge {} ends at {}, which is not a node",
            edge.id,
            edge.target
        );
    }

    for edge in &graph.edges {
        let row = rows
            .iter()
            .find(|row| receipt_id(row) == Some(edge.receipt.as_str()))
            .expect("the edge cites a row of the chain");
        let payload = payload_of(row);
        for (key, value) in &edge.props {
            assert!(
                carries(&payload, key, value),
                "the edge {} carries '{key}', and the chain does not carry it",
                edge.id
            );
        }
    }
}

#[test]
fn every_question_is_a_hop() {
    // Doc 39, section 6 step 3: the eight questions a reader asks, each
    // answered from the edges touching the node it names. The costs are the
    // ones the lab measured on this chain.
    let rows = rows_of("qmr1.json");
    let graph = Graph::index(&rows).expect("the chain indexes");
    let binary = binary_of(&rows);
    let function = format!("fn:{binary}@0x1bc");
    let gap = format!("gap:{binary}:unexplored_ranges");
    let whole = graph.edges.len();

    let at_function = graph.incident(&function);
    let at_chain = graph.incident(&graph.chain);
    let at_gap = graph.incident(&gap);

    let claims = at_function.iter().filter(|e| e.kind == "asserts").count();
    assert_eq!(claims, 1, "the run says one thing about 0x1bc");
    assert_eq!(at_function.len(), 4, "four edges touch 0x1bc");

    let calls = at_function.iter().filter(|e| e.kind == "calls").count();
    assert_eq!(calls, 1, "0x1bc calls one function");

    let artifacts = at_function
        .iter()
        .filter(|e| e.kind.starts_with("produced"))
        .count();
    assert_eq!(artifacts, 2, "0x1bc produced two artifacts");

    let blind_spots = at_chain.iter().filter(|e| e.kind == "blind_spot").count();
    assert_eq!(blind_spots, 2, "the run has two blind spots");
    assert_eq!(at_chain.len(), 14, "fourteen edges touch the chain");

    let covers = at_gap.iter().filter(|e| e.kind == "covers").count();
    assert_eq!(covers, 6, "six ranges were not covered");
    assert_eq!(at_gap.len(), 7, "seven edges touch the gap");

    let complete = at_chain
        .iter()
        .filter(|e| {
            e.kind == "asserts"
                && e.props
                    .get("claim")
                    .and_then(|c| c.get("status"))
                    .and_then(|s| s.as_str())
                    == Some("complete")
        })
        .count();
    assert_eq!(complete, 7, "seven functions came out complete");

    // No question costs a walk of the whole index.
    let costs = [
        at_function.len(),
        at_function.len(),
        at_function.len(),
        at_chain.len(),
        at_gap.len(),
        at_function.len(),
        at_chain.len(),
        at_function.len(),
    ];
    for (question, cost) in costs.iter().enumerate() {
        assert!(
            *cost < whole,
            "question {question} costs {cost} edges, and the whole index is {whole}"
        );
    }
    assert_eq!(
        costs.iter().sum::<usize>(),
        55,
        "the eight questions cost 55 edges between them, as the lab measured"
    );
}

#[test]
fn the_index_is_deterministic() {
    // Doc 39, section 6 step 4: building it twice gives the same bytes, and
    // the document survives the round trip.
    let rows = rows_of("qmr1.json");
    let first = Graph::index(&rows)
        .expect("the chain indexes")
        .to_index_bytes();
    let second = Graph::index(&rows)
        .expect("the chain indexes")
        .to_index_bytes();
    assert_eq!(first, second, "two builds differ");

    let document = Graph::index(&rows).expect("the chain indexes").to_index();
    let back = Graph::from_index(&document).expect("the document reads back");
    assert_eq!(back.to_index_bytes(), first, "the round trip changes bytes");
}

#[test]
fn a_drifted_index_is_detected() {
    // Doc 39, section 6 step 5: an index that has drifted from its chain is
    // detected, not trusted.
    let rows = rows_of("qmr1.json");
    let graph = Graph::index(&rows).expect("the chain indexes");
    assert!(
        graph.verify_against(&rows).matches,
        "the fresh index matches"
    );

    let mut document = graph.to_index();
    let edges = document["edges"]
        .as_array_mut()
        .expect("the index carries edges");
    edges[0]["target"] = json!("binary:0000000000000000");
    let drifted = Graph::from_index(&document).expect("the document reads back");
    let verdict = drifted.verify_against(&rows);
    assert!(!verdict.matches, "a drifted index must not verify");
    assert!(verdict.why.is_some(), "the drift must say why");

    // A dropped edge is drift too.
    let mut document = graph.to_index();
    document["edges"]
        .as_array_mut()
        .expect("the index carries edges")
        .remove(0);
    let short = Graph::from_index(&document).expect("the document reads back");
    assert!(!short.verify_against(&rows).matches);
}

#[test]
fn the_same_code_indexes_the_stone_chain() {
    // Doc 39, section 6 step 6: the same index, from the same code, over the
    // other dialect: the stone rows carry their payload flat and are
    // identified by row_hash.
    let rows = rows_of("stone-v1.json");
    assert_eq!(rows.len(), 15, "the stone chain has fifteen rows");
    assert!(rows[0].get("id").is_none(), "a stone row has no id");
    assert!(
        rows[0].get("row_hash").is_some(),
        "a stone row is identified by its hash"
    );
    assert!(
        rows[1].get("body").is_none(),
        "a stone row carries its payload flat"
    );

    let graph = Graph::index(&rows).expect("the chain indexes");
    assert_eq!(graph.nodes.len(), 45, "the measured shape: 45 nodes");
    assert_eq!(graph.edges.len(), 49, "the measured shape: 49 edges");

    // The seal row is an annotation: it names nothing, and the graph says so
    // rather than inventing an id for it.
    let seal = receipt_id(rows.last().expect("the chain has a seal row"))
        .expect("the seal row is identified")
        .to_string();
    assert_eq!(
        graph.unaddressed(),
        vec![seal],
        "only the seal row names nothing"
    );
}

#[test]
fn the_shipped_vector_is_the_index() {
    // The vector is the contract: the index of the published ARM32 chain.
    let rows = rows_of("qmr1.json");
    let graph = Graph::index(&rows).expect("the chain indexes");
    let shipped = vector("graph.json");
    assert_eq!(
        canonical_json(&graph.to_index()),
        canonical_json(&shipped),
        "the shipped vector is not the index this crate builds"
    );
}

#[test]
fn the_independent_reader_reproduces_the_vector() {
    // Doc 39, section 6 step 7: the lab, written independently in Python,
    // reproduces the vector. It is a conformance target, not a port.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(dir.join("conformance/verify_graph.py"))
        .arg(dir.join("vectors"))
        .output()
        .expect("python3 runs the independent reader");
    assert!(
        output.status.success(),
        "the independent reader failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!("{}", String::from_utf8_lossy(&output.stdout));
}

/// A chain of the given bodies, signed by one key.
fn chain_of(bodies: Vec<Value>, key: &SigningKey) -> Vec<Value> {
    let qmr = Qmr {
        id_alg: IdAlg::Sha256,
        sig_alg: SigAlg::Ed25519,
    };
    let ctx = EmitContext {
        producer: "test".into(),
        key: key.clone(),
        ts: 0,
        bridge: None,
    };
    let mut rows: Vec<Value> = Vec::new();
    let mut prev = zword_receipts::dialect::qmr::GENESIS_PREV.to_string();
    for (index, body) in bodies.into_iter().enumerate() {
        let (row, id) = qmr
            .row(index as u64 + 1, &prev, &body, &ctx)
            .expect("the row seals");
        rows.push(row);
        prev = id;
    }
    rows
}

fn header_body() -> Value {
    json!({
        "kind": "receipt.header",
        "tier": "open",
        "subject": {
            "binary_id": "binary-1",
            "sweep_id": "sweep-1",
            "tool": "zword",
            "tool_version": "0.2.3",
        },
    })
}

#[test]
fn a_row_that_names_nothing_is_listed() {
    // The honest report: a receipt that named no stable identifier is listed,
    // not papered over. A verification row that names its subject by a label
    // names nothing stable - and the graph does not invent an id for it.
    let key = SigningKey::generate_ed25519().expect("a key");
    let rows = chain_of(
        vec![
            header_body(),
            json!({
                "kind": "result.function",
                "binary_id": "binary-1",
                "address": "0x1bc",
                "claim": {"status": "complete"},
            }),
            json!({
                "kind": "receipt.verification",
                "subject": {"chain": "run", "dialect": "qmr1"},
                "verdicts": {"chain_ok": true},
            }),
        ],
        &key,
    );

    let graph = Graph::index(&rows).expect("the chain indexes");
    let last = receipt_id(&rows[2])
        .expect("the row is identified")
        .to_string();
    assert_eq!(
        graph.unaddressed(),
        vec![last.clone()],
        "the verification row names a label, not an id"
    );
    // The edge is still there: a receipt is never a silence.
    assert_eq!(graph.by_receipt(&last).len(), 1);
    assert_eq!(graph.by_receipt(&last)[0].target, format!("receipt:{last}"));
}

#[test]
fn a_verification_row_with_a_stable_id_is_addressed() {
    let key = SigningKey::generate_ed25519().expect("a key");
    let rows = chain_of(
        vec![
            header_body(),
            json!({
                "kind": "receipt.verification",
                "subject": {"chain_id": "chain-abc", "dialect": "qmr1"},
                "verdicts": {"chain_ok": true},
            }),
        ],
        &key,
    );
    let graph = Graph::index(&rows).expect("the chain indexes");
    assert!(
        graph.unaddressed().is_empty(),
        "the row named a stable id: {:?}",
        graph.unaddressed()
    );
    let verification = graph.by_kind("verifies");
    assert_eq!(verification.len(), 1);
    assert_eq!(verification[0].target, "chain:chain-abc");
}

#[test]
fn an_unknown_row_kind_still_gets_an_edge() {
    let key = SigningKey::generate_ed25519().expect("a key");
    let rows = chain_of(
        vec![header_body(), json!({"kind": "weird.kind", "something": 1})],
        &key,
    );
    let graph = Graph::index(&rows).expect("the chain indexes");
    let receipt = receipt_id(&rows[1])
        .expect("the row is identified")
        .to_string();
    assert_eq!(
        graph.by_receipt(&receipt).len(),
        1,
        "the row is not a silence"
    );
    assert_eq!(graph.by_receipt(&receipt)[0].kind, "weird.kind");
    assert_eq!(graph.unaddressed(), vec![receipt]);
}

#[test]
fn a_chain_without_rows_is_refused() {
    let err = Graph::index(&[]).expect_err("an empty chain has no graph");
    assert!(
        err.to_string().contains("E_EMPTY_CHAIN"),
        "the refusal says why: {err}"
    );
}

#[test]
fn an_index_of_another_version_is_refused() {
    let mut document = Graph::index(&rows_of("qmr1.json"))
        .expect("the chain indexes")
        .to_index();
    document["version"] = json!("graph-2");
    let err = Graph::from_index(&document).expect_err("the version is not known");
    assert!(
        err.to_string().contains("E_INDEX_VERSION"),
        "the refusal says why: {err}"
    );
}
