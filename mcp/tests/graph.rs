//! The graph over MCP: the chain graph, served.
//!
//! The layer builds the index; this server hands it out and says what each
//! answer cost. A question about one function is a hop; a question about the
//! whole run is a scan. The tool says which one it was, because the cost is
//! the thing a reader is buying.

mod common;

use common::Client;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use zword_receipts::dialect::SigningKey;

/// The published vector: an export of the ARM32 sweep, in the crate vectors.
fn published_vector(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("vectors")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("the published vector is in the crate");
    serde_json::from_str(&text).expect("the vector is json")
}

/// A server over a store that holds the published rows.
struct Fixture {
    dir: PathBuf,
    store: PathBuf,
}

fn fixture(name: &str, vector: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("zword-mcp-graph-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the workdir");

    let published = published_vector(vector);
    let rows = published
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("the published rows");
    let mut text = String::new();
    for row in rows {
        text.push_str(&serde_json::to_string(row).expect("a row is json"));
        text.push('\n');
    }
    let store = dir.join("store.jsonl");
    std::fs::write(&store, &text).expect("the store is written");
    // The keyring beside the store: the public half of the chain's own key.
    let public_key_pem = published
        .get("public_key_pem")
        .and_then(|p| p.as_str())
        .expect("the published key");
    std::fs::write(
        dir.join("keyring.json"),
        json!({"public_key_pem": public_key_pem, "chain": "store.jsonl"}).to_string(),
    )
    .expect("the keyring is written");

    let key = SigningKey::generate_ed25519().expect("a key");
    let key_path = dir.join("server.key.pem");
    std::fs::write(&key_path, key.private_pem().expect("a private key"))
        .expect("the key is written");

    Fixture { dir, store }
}

impl Fixture {
    fn args(&self) -> Vec<String> {
        vec![
            "--key".to_string(),
            self.dir.join("server.key.pem").display().to_string(),
            "--store".to_string(),
            self.store.display().to_string(),
            "--own".to_string(),
            self.dir.join("own.jsonl").display().to_string(),
            "--graph".to_string(),
        ]
    }

    fn client(&self) -> Client {
        Client::start(&self.args())
    }
}

/// The binary id of the ARM32 sweep: the graph names its functions with it.
const BINARY_ID: &str = "2001b37adf87911fcd82a915bea68f02640dcd01c3b3635a3e0c89c8427e0ec3";

#[test]
fn the_graph_of_the_published_chain_has_the_measured_shape() {
    // The layer measured this shape over this chain: 44 nodes, 48 edges.
    let fixture = fixture("shape", "qmr1.json");
    let mut client = fixture.client();

    let (is_error, graph) = client.call("read_graph", json!({}));
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["ok"], json!(true));
    assert_eq!(graph["chain"], json!("run"));
    assert_eq!(graph["dialect"], json!("qmr1"));
    assert_eq!(graph["graph"]["nodes"], json!(44));
    assert_eq!(graph["graph"]["edges"], json!(48));
    assert_eq!(graph["graph"]["receipts"], json!(14));
    assert_eq!(
        graph["graph"]["chain"],
        json!(format!(
            "chain:{}",
            published_vector("qmr1.json")["rows"][0]["id"]
                .as_str()
                .unwrap()
        )),
        "the chain is named by its first receipt"
    );
    assert_eq!(graph["count"], json!(48), "every edge is in the answer");
    assert_eq!(graph["edges_visited"], json!(48));
    assert_eq!(
        graph["visited"],
        json!("scan"),
        "the whole index was walked"
    );
}

#[test]
fn asking_about_a_function_is_a_hop() {
    // The whole point of the graph: a question about one function is answered
    // from the edges touching it, not by walking the index.
    let fixture = fixture("hop", "qmr1.json");
    let mut client = fixture.client();

    let (is_error, graph) = client.call("read_graph", json!({"address": "0x1bc"}));
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["count"], json!(4), "four edges touch 0x1bc");
    assert_eq!(graph["edges_visited"], json!(4));
    assert_eq!(graph["visited"], json!("hop"));
    let mut kinds: Vec<String> = graph["edges"]
        .as_array()
        .expect("the edges")
        .iter()
        .map(|e| e["kind"].as_str().unwrap_or_default().to_string())
        .collect();
    kinds.sort();
    assert_eq!(
        kinds,
        vec![
            "asserts",
            "calls",
            "produced_decompilation",
            "produced_graph"
        ]
    );
    // Every edge names the receipt behind it.
    for edge in graph["edges"].as_array().expect("the edges") {
        assert!(
            edge["receipt"].as_str().is_some(),
            "an edge names its receipt: {edge}"
        );
    }
}

#[test]
fn a_node_can_be_named_directly() {
    let fixture = fixture("node", "qmr1.json");
    let mut client = fixture.client();
    let node = format!("fn:{BINARY_ID}@0x1bc");
    let (is_error, graph) = client.call("read_graph", json!({"node": node}));
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["count"], json!(4));
    assert_eq!(graph["visited"], json!("hop"));
    assert_eq!(graph["query"]["node"], json!(node));
}

#[test]
fn a_relation_is_a_scan_and_says_so() {
    // Honesty about the cost: a relation cannot be reached by a hop, and the
    // tool says the answer cost the whole index.
    let fixture = fixture("relation", "qmr1.json");
    let mut client = fixture.client();
    let (is_error, graph) = client.call("read_graph", json!({"kind": "calls"}));
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["count"], json!(5), "five call edges");
    assert_eq!(
        graph["edges_visited"],
        json!(48),
        "the whole index was walked"
    );
    assert_eq!(graph["visited"], json!("scan"));
}

#[test]
fn the_graph_names_the_receipts_that_named_nothing() {
    // The honest report: a receipt that named no stable identifier is listed.
    let qmr1 = fixture("unaddressed-qmr1", "qmr1.json");
    let mut client = qmr1.client();
    let (_, graph) = client.call("read_graph", json!({}));
    assert_eq!(
        graph["unaddressed"]["count"],
        json!(0),
        "every receipt of this chain names something"
    );

    // The stone-v1 chain carries one receipt that names nothing: the seal
    // row, which is an annotation and not a claim.
    let stone = fixture("unaddressed-stone", "stone-v1.json");
    let mut client = stone.client();
    let (_, graph) = client.call("read_graph", json!({}));
    assert_eq!(graph["graph"]["nodes"], json!(45));
    assert_eq!(graph["graph"]["edges"], json!(49));
    assert_eq!(graph["unaddressed"]["count"], json!(1));
    let seal = published_vector("stone-v1.json")["rows"][14]["row_hash"]
        .as_str()
        .expect("the seal row is identified")
        .to_string();
    assert_eq!(graph["unaddressed"]["receipts"], json!([seal]));
}

#[test]
fn a_node_that_is_not_there_is_refused() {
    let fixture = fixture("missing", "qmr1.json");
    let mut client = fixture.client();
    let (is_error, graph) = client.call("read_graph", json!({"node": "fn:nope@0x0"}));
    assert!(is_error, "a node that is not there is refused: {graph}");
    assert_eq!(graph["error"], json!("E_NODE_NOT_FOUND"));

    let (is_error, graph) = client.call("read_graph", json!({"address": "0x999"}));
    assert!(is_error, "an address with no function is refused: {graph}");
    assert_eq!(graph["error"], json!("E_NODE_NOT_FOUND"));
}

#[test]
fn a_bad_limit_is_refused() {
    let fixture = fixture("limit", "qmr1.json");
    let mut client = fixture.client();
    let (is_error, graph) = client.call("read_graph", json!({"limit": 0}));
    assert!(is_error, "the limit is refused: {graph}");
    assert_eq!(graph["error"], json!("E_BAD_ARGS"));
}

#[test]
fn a_corrupt_store_is_refused() {
    // Fail-closed: a store that holds a line that does not parse is never
    // indexed.
    let fixture = fixture("corrupt", "qmr1.json");
    let mut text = std::fs::read_to_string(&fixture.store).expect("the store");
    text.push_str("{not json\n");
    std::fs::write(&fixture.store, text).expect("the store is written");
    let mut client = fixture.client();
    let (is_error, graph) = client.call("read_graph", json!({}));
    assert!(is_error, "a corrupt store is refused: {graph}");
    assert_eq!(graph["error"], json!("E_STORE_CORRUPT"));
}

#[test]
fn the_index_can_be_taken_away() {
    // The index is a document: a client can carry it and query it itself.
    let fixture = fixture("index", "qmr1.json");
    let mut client = fixture.client();
    let (is_error, graph) = client.call("read_graph", json!({"index": true}));
    assert!(!is_error, "the graph is served: {graph}");
    assert_eq!(graph["index"]["version"], json!("graph-1"));
    assert_eq!(
        graph["index"]["nodes"].as_array().expect("the nodes").len(),
        44
    );
    assert_eq!(
        graph["index"]["edges"].as_array().expect("the edges").len(),
        48
    );
    assert!(graph["index"]["chain"]
        .as_str()
        .expect("the chain")
        .starts_with("chain:"));
}

#[test]
fn reading_the_graph_writes_nothing() {
    // The law, for the graph: reading a chain never changes it.
    let fixture = fixture("readonly", "qmr1.json");
    let before = std::fs::read(&fixture.store).expect("the store");
    let mut client = fixture.client();
    let (_, graph) = client.call("read_graph", json!({"address": "0x1bc"}));
    assert_eq!(graph["count"], json!(4));
    let after = std::fs::read(&fixture.store).expect("the store");
    assert_eq!(after, before, "the store is byte for byte what it was");
}

#[test]
fn the_graph_comes_with_the_two_verdicts() {
    // Two verdicts, never one: the graph says what it is an index of.
    let fixture = fixture("verdicts", "qmr1.json");
    let mut client = fixture.client();
    let (_, graph) = client.call("read_graph", json!({}));
    assert_eq!(graph["chain_ok"], json!(true), "the chain is intact");
    assert_eq!(graph["signature_ok"], json!(true), "the signature is good");
    assert_eq!(graph["covers_tip"], json!(true));
}

#[test]
fn the_graph_tool_is_advertised_and_can_be_turned_off() {
    // Four tools by default; the upstream's exact three when the flag says
    // so, which is what the interoperability check runs against.
    let fixture = fixture("tools", "qmr1.json");
    let mut client = fixture.client();
    let listed = client.request("tools/list", json!({}));
    let names: Vec<String> = listed["result"]["tools"]
        .as_array()
        .expect("the tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        names,
        vec![
            "read_receipts",
            "verify_chain",
            "append_receipt",
            "read_graph"
        ],
        "the upstream three, and the graph"
    );

    // The default surface is the upstream's three: the graph is additive and
    // stays off until it is asked for, the way the upstream versions its own
    // extra tools.
    let mut args = fixture.args();
    args.retain(|a| a != "--graph");
    let mut client = Client::start(&args);
    let listed = client.request("tools/list", json!({}));
    let names: Vec<String> = listed["result"]["tools"]
        .as_array()
        .expect("the tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        names,
        vec!["read_receipts", "verify_chain", "append_receipt"],
        "the upstream surface, exactly"
    );
    // The tool is not there, so the call is refused at the protocol level,
    // the way any unknown tool is.
    let refused = client.request("tools/call", json!({"name": "read_graph", "arguments": {}}));
    assert_eq!(
        refused
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32602),
        "the tool is not there: {refused}"
    );
}
