//! `stone-v1` - the forward format.
//!
//! A header in row 0, a sha256 over `canonicalJSON([prev, row minus row_hash])` for
//! every row, and an ed25519 signature over the body tip. The signature is
//! stapled as an annotation row: it is self-hashed against the tip, and the
//! tip never advances into it.

use super::{Chain, Dialect, EmitContext, Error, Keyring, Result, Tier};
use crate::canon::canonical_json;
use crate::hash::sha256_hex;
use crate::model::SweepSlice;
use serde_json::{json, Map, Value};

/// The genesis of every stone-v1 chain.
pub const GENESIS: &str = "STONE-GENESIS-1";

pub struct Stone;

impl Dialect for Stone {
    fn id(&self) -> &'static str {
        "stone-v1"
    }

    fn tier(&self) -> Tier {
        Tier::Open
    }

    fn emit(&self, slice: &SweepSlice, ctx: &mut EmitContext) -> Result<Chain> {
        let mut rows: Vec<Value> = Vec::new();
        rows.push(header(slice, ctx));

        for (seq, receipt) in (1..).zip(slice.receipts()) {
            let mut row = Map::new();
            row.insert("kind".into(), json!(receipt.kind()));
            row.insert("seq".into(), json!(seq));
            row.insert("producer".into(), json!(ctx.producer));
            if let Some(map) = receipt.content().as_object() {
                for (key, value) in map {
                    row.insert(key.clone(), value.clone());
                }
            }
            rows.push(Value::Object(row));
        }

        seal(&mut rows);
        let tip = body_tip(&rows);

        // The tip signature: ed25519 over "stone-v2" || tip.
        let mut message = b"stone-v2".to_vec();
        message.extend_from_slice(tip.as_bytes());
        let signature = ctx.key.sign_asymmetric(&message)?;
        let mut sign_row = Map::new();
        sign_row.insert("kind".into(), json!("stone.sign"));
        sign_row.insert("alg".into(), json!("ed25519"));
        sign_row.insert("key_id".into(), json!(ctx.key.key_id()));
        sign_row.insert("signer_role".into(), json!("producer"));
        sign_row.insert("tip".into(), json!(tip));
        sign_row.insert(
            "sig".into(),
            json!(signature
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()),
        );
        let mut sign_row = Value::Object(sign_row);
        let hash = hash_of(&sign_row, &tip);
        if let Some(map) = sign_row.as_object_mut() {
            map.insert("row_hash".into(), json!(hash));
        }
        rows.push(sign_row);

        Ok(Chain {
            dialect: self.id().to_string(),
            tier: self.tier(),
            tip,
            rows,
            keyring: Some(Keyring {
                alg: "ed25519".into(),
                key_id: ctx.key.key_id(),
                signer_role: "producer".into(),
                public_key_pem: ctx.key.public_pem(),
                dialect: self.id().into(),
                tier: self.tier(),
            }),
            exportable: true,
        })
    }
}

/// The header row. It declares the tier, the dialect, the genesis and the
/// subject the chain is about.
fn header(slice: &SweepSlice, ctx: &EmitContext) -> Value {
    let mut subject = Map::new();
    subject.insert("binary_id".into(), json!(slice.binary_id));
    subject.insert("sweep_id".into(), json!(slice.sweep_id));
    subject.insert("tool".into(), json!(slice.tool));
    subject.insert("tool_version".into(), json!(slice.tool_version));
    if let Some(v) = &slice.loader_profile {
        subject.insert("loader_profile".into(), json!(v));
    }
    if let Some(v) = &slice.analyzer_version {
        subject.insert("analyzer_version".into(), json!(v));
    }
    let mut header = Map::new();
    header.insert("kind".into(), json!("stone.header"));
    header.insert("tier".into(), json!(Tier::Open.as_str()));
    header.insert("alg".into(), json!("stone-v1"));
    header.insert("genesis".into(), json!(GENESIS));
    header.insert("seq".into(), json!(0));
    header.insert("producer".into(), json!(ctx.producer));
    header.insert("format".into(), json!("stone-v1"));
    header.insert("subject".into(), Value::Object(subject));
    Value::Object(header)
}

/// An annotation row: a `stone.*` row that is not the header. It is hashed
/// against the current tip, and the tip does not advance into it.
pub fn is_annotation(row: &Value) -> bool {
    row.get("kind")
        .and_then(|k| k.as_str())
        .map(|k| k.starts_with("stone.") && k != "stone.header")
        .unwrap_or(false)
}

/// The seal of one row.
pub fn hash_of(row: &Value, prev: &str) -> String {
    let mut rest = row.clone();
    if let Some(map) = rest.as_object_mut() {
        map.remove("row_hash");
    }
    sha256_hex(canonical_json(&json!([prev, rest])).as_bytes())
}

/// Seal every row in order.
pub fn seal(rows: &mut [Value]) {
    let mut prev = GENESIS.to_string();
    for row in rows.iter_mut() {
        let hash = hash_of(row, &prev);
        if let Some(map) = row.as_object_mut() {
            map.insert("row_hash".into(), json!(hash.clone()));
        }
        if !is_annotation(row) {
            prev = hash;
        }
    }
}

/// The tip of the body: the hash of the last row that is not an annotation,
/// re-derived rather than trusted.
pub fn body_tip(rows: &[Value]) -> String {
    let mut prev = GENESIS.to_string();
    for row in rows {
        if is_annotation(row) {
            continue;
        }
        prev = hash_of(row, &prev);
    }
    prev
}

/// The rows a chain carries, for a caller that wants them one at a time.
pub fn receipts_of(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|r| r.get("kind").and_then(|k| k.as_str()) == Some("result.function"))
        .collect()
}

/// Errors the layer raises when a chain does not match its own rules.
pub fn check(rows: &[Value]) -> std::result::Result<(), Error> {
    if rows.is_empty() {
        return Err(Error::Format("an empty chain has no tip".into()));
    }
    let header_kind = rows[0].get("kind").and_then(|k| k.as_str()).unwrap_or("");
    if header_kind != "stone.header" {
        return Err(Error::Format("row 0 is not a stone.header".into()));
    }
    match rows[0].get("tier").and_then(|t| t.as_str()) {
        Some("open") | Some("sealed") => {}
        other => {
            return Err(Error::Format(format!(
                "row 0 declares tier {:?}; a verifier that meets an unknown tier refuses",
                other.unwrap_or("none")
            )))
        }
    }
    Ok(())
}

/// The receipts a chain carries, for callers that want the blind spots.
pub fn blind_spots_of(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|r| r.get("kind").and_then(|k| k.as_str()) == Some("result.blindspot"))
        .collect()
}

/// The receipts a chain carries, kept for symmetry with `receipts_of`.
pub fn kinds(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .filter_map(|r| {
            r.get("kind")
                .and_then(|k| k.as_str())
                .map(|s| s.to_string())
        })
        .collect()
}
