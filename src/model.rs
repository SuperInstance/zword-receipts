//! The dialect-independent meaning of a receipt.
//!
//! The layer writes the *meaning* once and lets each dialect encode it. This
//! module is the meaning: what a sweep observed, and what it did not reach.

use crate::canon::{canonical_json, strip_nulls};
use crate::dialect::{Error, Result};
use crate::hash::sha256_hex;
use serde_json::{json, Map, Value};

/// The hex address form the fleet uses.
pub fn hex(n: u64) -> String {
    format!("0x{n:x}")
}

/// One function the sweep observed.
#[derive(Clone, Debug)]
pub struct FunctionObservation {
    pub binary_id: String,
    pub address: u64,
    pub name: Option<String>,
    pub status: String,
    pub decompilation_status: Option<String>,
    pub graph_status: Option<String>,
    pub assumptions: u64,
    pub blocker: Option<String>,
    pub call_targets: Vec<u64>,
    pub extent: Option<(u64, String, String)>,
    pub evidence: Vec<String>,
    pub graph_artifact_id: Option<String>,
    pub decompilation_artifact_id: Option<String>,
}

impl FunctionObservation {
    /// The claim this row makes, per axis. A receipt that carries one
    /// "complete" instead of one per axis is wrong half the time: on the
    /// ARM32 fixture, one function has a complete call graph and a partial
    /// sweep status.
    pub fn claim(&self) -> Value {
        let mut claim = Map::new();
        claim.insert("status".into(), json!(self.status));
        if let Some(v) = &self.decompilation_status {
            claim.insert("decompilation_status".into(), json!(v));
        }
        if let Some(v) = &self.graph_status {
            claim.insert("graph_status".into(), json!(v));
        }
        claim.insert("assumptions".into(), json!(self.assumptions));
        Value::Object(claim)
    }

    /// The payload of the row, dialect-independent.
    pub fn content(&self) -> Value {
        let claim = self.claim();
        let mut row = Map::new();
        row.insert("binary_id".into(), json!(self.binary_id));
        row.insert("address".into(), json!(hex(self.address)));
        if let Some(name) = &self.name {
            row.insert("name".into(), json!(name));
        }
        row.insert("claim".into(), claim.clone());
        // The digest covers the claim AS CARRIED. A digest taken before the
        // null-valued fields were dropped does not cover the claim in the row.
        row.insert(
            "claim_digest".into(),
            json!(sha256_hex(canonical_json(&claim).as_bytes())),
        );
        row.insert("claim_digest_alg".into(), json!("sha256"));
        row.insert(
            "claim_digest_form".into(),
            json!("sha256(canonicalJSON(claim))"),
        );
        if let Some(blocker) = &self.blocker {
            let mut b = Map::new();
            b.insert("reason".into(), json!(blocker));
            if let Some(at) = first_address(blocker) {
                b.insert("at".into(), json!(at));
            }
            row.insert("blocker".into(), Value::Object(b));
        }
        row.insert(
            "call_targets".into(),
            json!(self
                .call_targets
                .iter()
                .map(|t| hex(*t))
                .collect::<Vec<String>>()),
        );
        if let Some((end, confidence, source)) = &self.extent {
            row.insert(
                "extent".into(),
                json!({"end": hex(*end), "confidence": confidence, "source": source}),
            );
        }
        row.insert("evidence".into(), json!(self.evidence));
        if let Some(v) = &self.graph_artifact_id {
            row.insert("graph_artifact_id".into(), json!(v));
        }
        if let Some(v) = &self.decompilation_artifact_id {
            row.insert("decompilation_artifact_id".into(), json!(v));
        }
        let mut value = Value::Object(row);
        strip_nulls(&mut value);
        value
    }
}

/// The first `0x…` address in a string, if any.
fn first_address(text: &str) -> Option<String> {
    let at = text.find("0x")?;
    let digits = &text[at + 2..];
    let end = digits
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    Some(format!("0x{}", &digits[..end]))
}

/// A gap the run could not see. First-class: the layer derives these from the
/// sweep's own coverage and range reports, so a producer cannot drop them by
/// forgetting.
#[derive(Clone, Debug)]
pub struct BlindSpot {
    pub binary_id: String,
    pub sweep_id: String,
    pub gap: String,
    pub fields: Map<String, Value>,
}

impl BlindSpot {
    pub fn content(&self) -> Value {
        let mut row = Map::new();
        row.insert("binary_id".into(), json!(self.binary_id));
        row.insert("sweep_id".into(), json!(self.sweep_id));
        row.insert("gap".into(), json!(self.gap));
        for (k, v) in &self.fields {
            row.insert(k.clone(), v.clone());
        }
        let mut value = Value::Object(row);
        strip_nulls(&mut value);
        value
    }
}

/// One receipt, in the layer's own vocabulary.
#[derive(Clone, Debug)]
// The function observation is the larger of the two by a wide margin, and
// receipts are held in a list rather than boxed one at a time.
#[allow(clippy::large_enum_variant)]
pub enum Receipt {
    Function(FunctionObservation),
    BlindSpot(BlindSpot),
}

impl Receipt {
    pub fn kind(&self) -> &'static str {
        match self {
            Receipt::Function(_) => "result.function",
            Receipt::BlindSpot(_) => "result.blindspot",
        }
    }

    pub fn content(&self) -> Value {
        match self {
            Receipt::Function(f) => f.content(),
            Receipt::BlindSpot(b) => b.content(),
        }
    }
}

/// A sweep slice: what was observed, and what was not.
#[derive(Clone, Debug)]
pub struct SweepSlice {
    pub binary_id: String,
    pub sweep_id: String,
    pub tool: String,
    pub tool_version: String,
    pub loader_profile: Option<String>,
    pub analyzer_version: Option<String>,
    pub functions: Vec<FunctionObservation>,
    pub blind_spots: Vec<BlindSpot>,
}

impl SweepSlice {
    /// The receipts this slice produces, in chain order: the functions first,
    /// then the blind spots.
    pub fn receipts(&self) -> Vec<Receipt> {
        let mut out: Vec<Receipt> = self
            .functions
            .iter()
            .cloned()
            .map(Receipt::Function)
            .collect();
        out.extend(self.blind_spots.iter().cloned().map(Receipt::BlindSpot));
        out
    }

    /// Read a slice from zword's own artifacts: a sweep page, the coverage
    /// report, the range report, and the per-function graphs.
    pub fn from_zword(
        page: &Value,
        coverage: Option<&Value>,
        ranges: Option<&Value>,
        graphs: &Map<String, Value>,
    ) -> Result<Self> {
        let binary_id = str_field(page, "binary_id")?;
        let sweep_id = str_field(page, "sweep_id")?;
        let entries = page
            .get("entries")
            .and_then(|e| e.as_array())
            .ok_or_else(|| Error::Input("sweep page has no entries".into()))?;

        let mut functions = Vec::new();
        for entry in entries {
            let candidate = entry.get("candidate").cloned().unwrap_or(Value::Null);
            let result = entry.get("result").cloned().unwrap_or(Value::Null);
            let address = result
                .get("address")
                .and_then(|a| a.as_u64())
                .ok_or_else(|| Error::Input("sweep entry has no address".into()))?;
            let graph = graphs.get(&hex(address));
            let warnings = graph
                .and_then(|g| g.get("warnings"))
                .and_then(|w| w.as_array())
                .cloned()
                .unwrap_or_default();
            let call_targets = graph
                .and_then(|g| g.get("call_targets"))
                .and_then(|c| c.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_u64()).collect::<Vec<u64>>())
                .unwrap_or_default();
            let extent = candidate.get("extent").and_then(|e| {
                Some((
                    e.get("end")?.as_u64()?,
                    e.get("confidence")?.as_str()?.to_string(),
                    e.get("source")?.as_str()?.to_string(),
                ))
            });
            let evidence = candidate
                .get("evidence")
                .and_then(|e| e.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.get("kind").and_then(|k| k.as_str()))
                        .map(|k| k.to_string())
                        .collect::<Vec<String>>()
                })
                .unwrap_or_default();
            functions.push(FunctionObservation {
                binary_id: binary_id.clone(),
                address,
                name: candidate
                    .get("name")
                    .and_then(|n| n.as_str())
                    .map(|s| s.to_string()),
                status: result
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("partial")
                    .to_string(),
                decompilation_status: result
                    .get("decompilation_status")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string()),
                graph_status: result
                    .get("graph_status")
                    .and_then(|s| s.as_str())
                    .or_else(|| graph.and_then(|g| g.get("status")).and_then(|s| s.as_str()))
                    .map(|s| s.to_string()),
                assumptions: result
                    .get("assumptions")
                    .and_then(|a| a.as_u64())
                    .unwrap_or(0),
                blocker: warnings
                    .first()
                    .and_then(|w| w.as_str())
                    .map(|s| s.to_string()),
                call_targets,
                extent,
                evidence,
                graph_artifact_id: result
                    .get("graph_artifact_id")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string()),
                decompilation_artifact_id: result
                    .get("decompilation_artifact_id")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string()),
            });
        }

        let first_graph = graphs.values().next().cloned().unwrap_or(Value::Null);
        let loader_profile = first_graph
            .get("loader_profile")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let analyzer_version = first_graph
            .get("analyzer_version")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());

        let blind_spots = derive_blind_spots(coverage, ranges, &binary_id, &sweep_id)?;

        Ok(SweepSlice {
            binary_id,
            sweep_id,
            tool: "zword".into(),
            tool_version: "0.2.3".into(),
            loader_profile,
            analyzer_version,
            functions,
            blind_spots,
        })
    }
}

/// The blind-spot rows, derived from the sweep's own coverage and range
/// reports. This is step 5: the hole the run could not see is a row.
fn derive_blind_spots(
    coverage: Option<&Value>,
    ranges: Option<&Value>,
    binary_id: &str,
    sweep_id: &str,
) -> Result<Vec<BlindSpot>> {
    let mut out = Vec::new();
    if let Some(ranges) = ranges {
        if let Some(list) = ranges.get("ranges").and_then(|r| r.as_array()) {
            let mut fields = Map::new();
            let mut total = 0u64;
            let mut items = Vec::new();
            for r in list {
                let start = r.get("start").and_then(|v| v.as_u64()).unwrap_or(0);
                let end = r.get("end").and_then(|v| v.as_u64()).unwrap_or(0);
                total += end.saturating_sub(start);
                items.push(json!({"start": hex(start), "end": hex(end), "bytes": end - start}));
            }
            fields.insert("range_count".into(), json!(list.len()));
            fields.insert("bytes".into(), json!(total));
            fields.insert("ranges".into(), json!(items));
            out.push(BlindSpot {
                binary_id: binary_id.into(),
                sweep_id: sweep_id.into(),
                gap: "unexplored_ranges".into(),
                fields,
            });
        }
    }
    if let Some(coverage) = coverage {
        if let Some(c) = coverage.get("coverage") {
            let mut fields = Map::new();
            if let Some(v) = c.get("attributed_bytes") {
                fields.insert("attributed_bytes".into(), v.clone());
            }
            if let Some(v) = c.get("file_backed_executable_bytes") {
                fields.insert("file_backed_executable_bytes".into(), v.clone());
            }
            if let Some(v) = c.get("unattributed_bytes") {
                fields.insert("unattributed_bytes".into(), v.clone());
            }
            // A float in hashed content is forbidden (STONE-SPEC.md 4.6), and two
            // of the fleet's readers render a whole float differently. The
            // percentage travels as its exact decimal string.
            if let Some(v) = c.get("attributed_percent") {
                let text = match v {
                    Value::Number(n) => n.to_string(),
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                fields.insert("attributed_percent".into(), json!(text));
            }
            if let Some(v) = c.get("scope") {
                fields.insert("scope".into(), v.clone());
            }
            fields.insert("status".into(), json!("partial"));
            out.push(BlindSpot {
                binary_id: binary_id.into(),
                sweep_id: sweep_id.into(),
                gap: "coverage_attribution".into(),
                fields,
            });
        }
    }
    Ok(out)
}

fn str_field(value: &Value, key: &str) -> Result<String> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::Input(format!("missing {key}")))
}
