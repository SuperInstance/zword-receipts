//! The chain graph: an index over the receipts.
//!
//! Rule 2.2 of doc 33 asks for a receipt to be an edge in a live graph, not a
//! row in a file. This module is that graph: it is derived from a chain, it is
//! queryable by pattern, and every edge names the receipt behind it - so the
//! chain stays the evidence trail and the index stays an index.
//!
//! One edge is one asserted fact, and the edge id is
//! `<receipt>#<relation>#<target>`: an edge is a receipt's claim, not a
//! free-floating fact. The shape was settled by measurement, not by argument
//! (doc 39).
//!
//! The index is derived, serialisable, and checkable against the chain it
//! came from: `verify_against` re-derives it and compares, so drift is
//! detected rather than trusted.

use crate::canon::canonical_json;
use crate::dialect::{Error, Result};
use serde_json::{json, Map, Value};

/// The version of the index format.
pub const INDEX_VERSION: &str = "graph-1";

/// The fields that are the envelope of a row rather than the claim it carries.
const ENVELOPE: &[&str] = &[
    "alg",
    "body",
    "format",
    "genesis",
    "id",
    "prev",
    "prev_hash",
    "producer",
    "row_hash",
    "seq",
    "sig",
];

/// A thing the chain talks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// The stable id: `chain:…`, `sweep:…`, `binary:…`, `fn:…@0x…`,
    /// `artifact:…`, `gap:…`, `range:…` or `receipt:…`.
    pub id: String,
    /// The kind of thing: the part of the id before the first colon.
    pub kind: String,
}

/// One asserted fact, and the receipt that backs it.
#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    /// `<receipt>#<relation>#<target>`.
    pub id: String,
    /// The relation: `declares`, `asserts`, `calls`, `produced_graph`, …
    pub kind: String,
    /// The node the fact is about.
    pub source: String,
    /// The node the fact reaches.
    pub target: String,
    /// The receipt that backs this edge. Every edge has one.
    pub receipt: String,
    /// The facts the edge asserts, minus the envelope. A null property is not
    /// written.
    pub props: Map<String, Value>,
}

/// The graph over a chain.
#[derive(Clone, Debug, PartialEq)]
pub struct Graph {
    /// The chain's own id: `chain:<the first receipt id>`.
    pub chain: String,
    /// The nodes, sorted by id.
    pub nodes: Vec<Node>,
    /// The edges, sorted by id.
    pub edges: Vec<Edge>,
}

/// The verdict on an index against the chain it claims to index.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphVerdict {
    /// Whether the index is the one the chain derives.
    pub matches: bool,
    /// Why it is not, when it is not.
    pub why: Option<String>,
    /// The nodes the chain derives.
    pub nodes: usize,
    /// The edges the chain derives.
    pub edges: usize,
}

impl Graph {
    /// Build the graph over a chain.
    ///
    /// A row with no identity cannot be cited by an edge, so it is refused
    /// rather than indexed as a silence: `E_ROW_NO_IDENTITY`.
    pub fn index(rows: &[Value]) -> Result<Graph> {
        if rows.is_empty() {
            return Err(Error::Format(
                "E_EMPTY_CHAIN: a graph needs at least one row".into(),
            ));
        }
        let Some(first) = receipt_id(&rows[0]) else {
            return Err(Error::Format(
                "E_ROW_NO_IDENTITY: the first row names no receipt".into(),
            ));
        };
        let mut builder = Builder::new(format!("chain:{first}"));
        for (index, row) in rows.iter().enumerate() {
            let Some(receipt) = receipt_id(row) else {
                return Err(Error::Format(format!(
                    "E_ROW_NO_IDENTITY: row {index} names no receipt"
                )));
            };
            builder.add(row, receipt);
        }
        Ok(builder.finish())
    }

    /// The node with this id.
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// The edges touching a node: what a hop from that node costs.
    pub fn incident(&self, node: &str) -> Vec<&Edge> {
        self.edges
            .iter()
            .filter(|e| e.source == node || e.target == node)
            .collect()
    }

    /// The edges of one relation.
    pub fn by_kind(&self, kind: &str) -> Vec<&Edge> {
        self.edges.iter().filter(|e| e.kind == kind).collect()
    }

    /// The edges one receipt backs.
    pub fn by_receipt(&self, receipt: &str) -> Vec<&Edge> {
        self.edges.iter().filter(|e| e.receipt == receipt).collect()
    }

    /// The edges carrying one property value.
    pub fn by_property(&self, key: &str, value: &Value) -> Vec<&Edge> {
        self.edges
            .iter()
            .filter(|e| e.props.get(key).map(|v| v == value).unwrap_or(false))
            .collect()
    }

    /// The index document.
    pub fn to_index(&self) -> Value {
        let nodes: Vec<Value> = self
            .nodes
            .iter()
            .map(|n| json!({ "id": n.id, "kind": n.kind }))
            .collect();
        let edges: Vec<Value> = self
            .edges
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "kind": e.kind,
                    "source": e.source,
                    "target": e.target,
                    "receipt": e.receipt,
                    "props": Value::Object(e.props.clone()),
                })
            })
            .collect();
        json!({
            "version": INDEX_VERSION,
            "chain": self.chain,
            "nodes": nodes,
            "edges": edges,
        })
    }

    /// The index document, in bytes: the canonical form.
    pub fn to_index_bytes(&self) -> String {
        canonical_json(&self.to_index())
    }

    /// Read an index document back.
    pub fn from_index(value: &Value) -> Result<Graph> {
        let version = value.get("version").and_then(|v| v.as_str()).unwrap_or("");
        if version != INDEX_VERSION {
            return Err(Error::Format(format!(
                "E_INDEX_VERSION: the index says '{version}', and this crate reads '{INDEX_VERSION}'"
            )));
        }
        let chain = value
            .get("chain")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Format("E_INDEX_SHAPE: the index names no chain".into()))?
            .to_string();
        let mut nodes = Vec::new();
        for node in value
            .get("nodes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| Error::Format("E_INDEX_SHAPE: the index has no nodes".into()))?
        {
            let id = node
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| Error::Format("E_INDEX_NODE: a node has no id".into()))?;
            let kind = node
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("node")
                .to_string();
            nodes.push(Node {
                id: id.to_string(),
                kind,
            });
        }
        let mut edges = Vec::new();
        for edge in value
            .get("edges")
            .and_then(|v| v.as_array())
            .ok_or_else(|| Error::Format("E_INDEX_SHAPE: the index has no edges".into()))?
        {
            let field = |name: &str| -> Result<String> {
                edge.get(name)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| Error::Format(format!("E_INDEX_EDGE: an edge has no '{name}'")))
            };
            edges.push(Edge {
                id: field("id")?,
                kind: field("kind")?,
                source: field("source")?,
                target: field("target")?,
                receipt: field("receipt")?,
                props: edge
                    .get("props")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default(),
            });
        }
        Ok(Graph {
            chain,
            nodes,
            edges,
        })
    }

    /// Check the index against the chain it claims to index.
    ///
    /// The index is re-derived from the rows and compared, so an index that has
    /// drifted from its chain is detected, not trusted.
    pub fn verify_against(&self, rows: &[Value]) -> GraphVerdict {
        let rebuilt = match Graph::index(rows) {
            Ok(graph) => graph,
            Err(why) => {
                return GraphVerdict {
                    matches: false,
                    why: Some(why.to_string()),
                    nodes: 0,
                    edges: 0,
                }
            }
        };
        let nodes = rebuilt.nodes.len();
        let edges = rebuilt.edges.len();
        if self.chain != rebuilt.chain {
            return GraphVerdict {
                matches: false,
                why: Some(format!(
                    "the index names the chain '{}', and the chain derives '{}'",
                    self.chain, rebuilt.chain
                )),
                nodes,
                edges,
            };
        }
        for (mine, theirs) in self.nodes.iter().zip(rebuilt.nodes.iter()) {
            if mine != theirs {
                return GraphVerdict {
                    matches: false,
                    why: Some(format!(
                        "the node '{}' is not the node the chain derives ('{}')",
                        mine.id, theirs.id
                    )),
                    nodes,
                    edges,
                };
            }
        }
        if self.nodes.len() != rebuilt.nodes.len() {
            return GraphVerdict {
                matches: false,
                why: Some(format!(
                    "the index has {} nodes, and the chain derives {}",
                    self.nodes.len(),
                    rebuilt.nodes.len()
                )),
                nodes,
                edges,
            };
        }
        for (mine, theirs) in self.edges.iter().zip(rebuilt.edges.iter()) {
            if mine != theirs {
                return GraphVerdict {
                    matches: false,
                    why: Some(format!(
                        "the edge '{}' is not the edge the chain derives ('{}')",
                        mine.id, theirs.id
                    )),
                    nodes,
                    edges,
                };
            }
        }
        if self.edges.len() != rebuilt.edges.len() {
            return GraphVerdict {
                matches: false,
                why: Some(format!(
                    "the index has {} edges, and the chain derives {}",
                    self.edges.len(),
                    rebuilt.edges.len()
                )),
                nodes,
                edges,
            };
        }
        GraphVerdict {
            matches: true,
            why: None,
            nodes,
            edges,
        }
    }

    /// The receipts that named no stable identifier.
    ///
    /// A receipt is addressed when at least one of its edges reaches a node
    /// that is not its own fallback node. The rows listed here are the rows
    /// that do not satisfy rule 2.2's first requirement, said out loud rather
    /// than papered over.
    pub fn unaddressed(&self) -> Vec<String> {
        let mut receipts: Vec<String> = Vec::new();
        for edge in &self.edges {
            if !receipts.contains(&edge.receipt) {
                receipts.push(edge.receipt.clone());
            }
        }
        receipts.sort();
        receipts
            .into_iter()
            .filter(|receipt| {
                let fallback = format!("receipt:{receipt}");
                !self
                    .edges
                    .iter()
                    .any(|e| &e.receipt == receipt && e.target != fallback)
            })
            .collect()
    }
}

/// The identity of a receipt: `id` for qmr1, `row_hash` for stone-v1.
pub fn receipt_id(row: &Value) -> Option<&str> {
    row.get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            row.get("row_hash")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
}

/// What the row claims, without the envelope.
pub fn payload_of(row: &Value) -> Value {
    let source = match row.get("body") {
        Some(Value::Object(map)) => Value::Object(map.clone()),
        _ => row.clone(),
    };
    let mut map = source.as_object().cloned().unwrap_or_default();
    for key in ENVELOPE {
        map.remove(*key);
    }
    Value::Object(map)
}

/// Collects the nodes and the edges while the rows are read.
struct Builder {
    chain: String,
    nodes: Vec<Node>,
    edges: Vec<Edge>,
}

impl Builder {
    fn new(chain: String) -> Self {
        let mut builder = Builder {
            chain: chain.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
        };
        builder.node(&chain);
        builder
    }

    fn node(&mut self, id: &str) {
        if self.nodes.iter().any(|n| n.id == id) {
            return;
        }
        let kind = id.split(':').next().unwrap_or("node").to_string();
        self.nodes.push(Node {
            id: id.to_string(),
            kind,
        });
    }

    fn edge(
        &mut self,
        source: &str,
        kind: &str,
        target: &str,
        receipt: &str,
        props: Map<String, Value>,
    ) {
        self.node(source);
        self.node(target);
        // The writer rule: a property that is null is not a property.
        let props: Map<String, Value> = props.into_iter().filter(|(_, v)| !v.is_null()).collect();
        self.edges.push(Edge {
            id: format!("{receipt}#{kind}#{target}"),
            kind: kind.to_string(),
            source: source.to_string(),
            target: target.to_string(),
            receipt: receipt.to_string(),
            props,
        });
    }

    /// One row, read into edges.
    fn add(&mut self, row: &Value, receipt: &str) {
        let body = payload_of(row);
        let kind = body
            .get("kind")
            .and_then(|k| k.as_str())
            .filter(|k| !k.is_empty())
            .unwrap_or("unknown")
            .to_string();
        match kind.as_str() {
            "receipt.header" | "stone.header" => self.header(&body, receipt),
            "result.function" => self.function(&body, receipt),
            "result.blindspot" => self.blindspot(&body, receipt),
            "receipt.verification" => self.verification(&body, receipt),
            other => self.fallback(other, &body, receipt),
        }
    }

    /// The header: the chain declares a sweep, and the sweep scans a binary.
    fn header(&mut self, body: &Value, receipt: &str) {
        let subject = body
            .get("subject")
            .cloned()
            .unwrap_or(Value::Object(Map::new()));
        let sweep_id = subject.get("sweep_id").and_then(|v| v.as_str());
        let binary_id = subject.get("binary_id").and_then(|v| v.as_str());
        let (Some(sweep_id), Some(binary_id)) = (sweep_id, binary_id) else {
            // The header names no sweep or no binary: it names nothing, and
            // the graph does not invent an id for it.
            self.fallback("receipt.header", body, receipt);
            return;
        };
        let mut props = Map::new();
        for key in ["tool", "tool_version"] {
            if let Some(value) = subject.get(key) {
                if !value.is_null() {
                    props.insert(key.to_string(), value.clone());
                }
            }
        }
        if let Some(value) = body.get("tier") {
            if !value.is_null() {
                props.insert("tier".into(), value.clone());
            }
        }
        let chain = self.chain.clone();
        let sweep = format!("sweep:{sweep_id}");
        let binary = format!("binary:{binary_id}");
        self.edge(&chain, "declares", &sweep, receipt, props);
        self.edge(&sweep, "scans", &binary, receipt, Map::new());
    }

    /// A function observation: the chain asserts it, the function calls, and
    /// the function produced.
    fn function(&mut self, body: &Value, receipt: &str) {
        let binary_id = body.get("binary_id").and_then(|v| v.as_str()).unwrap_or("");
        let address = body.get("address").and_then(|v| v.as_str()).unwrap_or("");
        let function = format!("fn:{binary_id}@{address}");
        let mut props = Map::new();
        // A claim that is missing is an empty claim; a claim that is null is
        // no claim at all.
        match body.get("claim") {
            Some(Value::Null) => {}
            Some(value) => {
                props.insert("claim".into(), value.clone());
            }
            None => {
                props.insert("claim".into(), Value::Object(Map::new()));
            }
        }
        match body.get("evidence") {
            Some(Value::Null) => {}
            Some(value) => {
                props.insert("evidence".into(), value.clone());
            }
            None => {
                props.insert("evidence".into(), Value::Array(Vec::new()));
            }
        }
        for key in ["claim_digest", "blocker", "extent"] {
            if let Some(value) = body.get(key) {
                if !value.is_null() {
                    props.insert(key.into(), value.clone());
                }
            }
        }
        let chain = self.chain.clone();
        self.edge(&chain, "asserts", &function, receipt, props);

        if let Some(targets) = body.get("call_targets").and_then(|v| v.as_array()) {
            for target in targets {
                let Some(target) = target.as_str() else {
                    continue;
                };
                if target.is_empty() {
                    continue;
                }
                let callee = format!("fn:{binary_id}@{target}");
                self.edge(&function, "calls", &callee, receipt, Map::new());
            }
        }
        for (field, relation) in [
            ("graph_artifact_id", "produced_graph"),
            ("decompilation_artifact_id", "produced_decompilation"),
        ] {
            if let Some(artifact) = body.get(field).and_then(|v| v.as_str()) {
                if artifact.is_empty() {
                    continue;
                }
                let target = format!("artifact:{artifact}");
                self.edge(&function, relation, &target, receipt, Map::new());
            }
        }
    }

    /// A blind spot: the chain says what it could not see.
    fn blindspot(&mut self, body: &Value, receipt: &str) {
        let binary_id = body.get("binary_id").and_then(|v| v.as_str());
        let gap = body.get("gap").and_then(|v| v.as_str());
        let (Some(binary_id), Some(gap)) = (binary_id, gap) else {
            self.fallback("result.blindspot", body, receipt);
            return;
        };
        let gap_node = format!("gap:{binary_id}:{gap}");
        let mut props = Map::new();
        for key in ["bytes", "range_count", "scope", "status"] {
            if let Some(value) = body.get(key) {
                if !value.is_null() {
                    props.insert(key.into(), value.clone());
                }
            }
        }
        let chain = self.chain.clone();
        self.edge(&chain, "blind_spot", &gap_node, receipt, props);
        if let Some(ranges) = body.get("ranges").and_then(|v| v.as_array()) {
            for entry in ranges {
                let start = entry.get("start").and_then(|v| v.as_str()).unwrap_or("");
                let end = entry.get("end").and_then(|v| v.as_str()).unwrap_or("");
                let range = format!("range:{binary_id}:{start}-{end}");
                let mut props = Map::new();
                if let Some(value) = entry.get("bytes") {
                    if !value.is_null() {
                        props.insert("bytes".into(), value.clone());
                    }
                }
                self.edge(&gap_node, "covers", &range, receipt, props);
            }
        }
    }

    /// A verification: the chain verifies another chain.
    ///
    /// A row that names its subject by a stable id gets a chain node. A row
    /// that names it by a label does not: the graph does not invent an id, the
    /// edge points at the fallback node, and the receipt is listed by
    /// `unaddressed()`.
    fn verification(&mut self, body: &Value, receipt: &str) {
        let subject = body
            .get("subject")
            .cloned()
            .unwrap_or(Value::Object(Map::new()));
        let mut props = Map::new();
        match body.get("verdicts") {
            Some(Value::Null) => {}
            Some(value) => {
                props.insert("verdicts".into(), value.clone());
            }
            None => {
                props.insert("verdicts".into(), Value::Object(Map::new()));
            }
        }
        for key in ["dialect", "tip"] {
            if let Some(value) = subject.get(key) {
                if !value.is_null() {
                    props.insert(key.into(), value.clone());
                }
            }
        }
        let stable = subject
            .get("chain_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let target = match stable {
            Some(id) => format!("chain:{id}"),
            None => format!("receipt:{receipt}"),
        };
        let chain = self.chain.clone();
        self.edge(&chain, "verifies", &target, receipt, props);
    }

    /// A row of an unknown kind: it still gets an edge, and it is listed by
    /// `unaddressed()`.
    fn fallback(&mut self, kind: &str, body: &Value, receipt: &str) {
        let chain = self.chain.clone();
        let target = format!("receipt:{receipt}");
        let props = body.as_object().cloned().unwrap_or_default();
        self.edge(&chain, kind, &target, receipt, props);
    }

    /// The graph, sorted: the nodes by id, the edges by id.
    fn finish(mut self) -> Graph {
        self.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        self.nodes.dedup_by(|a, b| a.id == b.id);
        self.edges.sort_by(|a, b| a.id.cmp(&b.id));
        Graph {
            chain: self.chain,
            nodes: self.nodes,
            edges: self.edges,
        }
    }
}
