//! `cleanroom-v1` - always sealed, and with no canonicalisation rule at all.
//!
//! The row's body is a **string**: the exact bytes the row carries. The id is
//! computed over those bytes, not over a canonical re-serialisation, so this
//! dialect has no canonicalisation step that a second implementation could get
//! wrong. The null-handling and float-marker ambiguities that split the
//! fleet's readers are canonicalisation problems, and this dialect does not
//! have one.
//!
//! The tier is sealed in row 0, the signature is symmetric, and the layer
//! refuses to export the chain.

use super::{Chain, Dialect, DialectConfig, EmitContext, Error, Keyring, Result, Tier};
use crate::canon::canonical_json;
use crate::hash::sha256_hex;
use crate::model::SweepSlice;
use serde_json::{json, Map, Value};

pub const GENESIS_PREV: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub struct Cleanroom;

impl Cleanroom {
    pub fn new(_config: &DialectConfig) -> Result<Self> {
        Ok(Cleanroom)
    }
}

impl Dialect for Cleanroom {
    fn id(&self) -> &'static str {
        "cleanroom-v1"
    }

    fn tier(&self) -> Tier {
        Tier::Sealed
    }

    fn emit(&self, slice: &SweepSlice, ctx: &mut EmitContext) -> Result<Chain> {
        if matches!(ctx.key, super::SigningKey::Ed25519(_)) {
            return Err(Error::Key(
                "cleanroom-v1 is sealed: it needs a symmetric key".into(),
            ));
        }
        let mut rows: Vec<Value> = Vec::new();
        let mut prev = GENESIS_PREV.to_string();

        let mut subject = Map::new();
        subject.insert("binary_id".into(), json!(slice.binary_id));
        subject.insert("sweep_id".into(), json!(slice.sweep_id));
        subject.insert("tool".into(), json!(slice.tool));
        subject.insert("tool_version".into(), json!(slice.tool_version));
        let mut header = Map::new();
        header.insert("kind".into(), json!("cleanroom.header"));
        header.insert("tier".into(), json!("sealed"));
        header.insert("alg".into(), json!("cleanroom-v1"));
        header.insert("subject".into(), Value::Object(subject));

        let mut seq = 1;
        let (row, id) = self.row(seq, &prev, &Value::Object(header), ctx)?;
        rows.push(row);
        prev = id;
        seq += 1;

        for receipt in slice.receipts() {
            let mut body = Map::new();
            body.insert("kind".into(), json!(receipt.kind()));
            if let Some(map) = receipt.content().as_object() {
                for (key, value) in map {
                    body.insert(key.clone(), value.clone());
                }
            }
            let (row, id) = self.row(seq, &prev, &Value::Object(body), ctx)?;
            rows.push(row);
            prev = id;
            seq += 1;
        }

        Ok(Chain {
            dialect: self.id().to_string(),
            tier: Tier::Sealed,
            tip: prev,
            rows,
            keyring: Some(Keyring {
                alg: "hmac-sha256".into(),
                key_id: ctx.key.key_id(),
                signer_role: "producer".into(),
                public_key_pem: None,
                dialect: self.id().into(),
                tier: Tier::Sealed,
            }),
            // A sealed chain is not exported (doc 28, R7).
            exportable: false,
        })
    }
}

impl Cleanroom {
    /// One row. The body travels as a string: these are the bytes the id
    /// covers, and the verifier re-derives from the same bytes.
    fn row(
        &self,
        seq: u64,
        prev: &str,
        body: &Value,
        ctx: &EmitContext,
    ) -> Result<(Value, String)> {
        let bytes = canonical_json(body);
        let preimage = format!("cleanroom-v1:{seq}:{prev}:{bytes}");
        let id = sha256_hex(preimage.as_bytes());
        let message = format!("cleanroom-v1:sig:{id}");
        let signature = ctx.key.sign(message.as_bytes())?;
        let mut row = Map::new();
        row.insert("seq".into(), json!(seq));
        row.insert("prev".into(), json!(prev));
        row.insert("body".into(), json!(bytes));
        row.insert("id".into(), json!(id.clone()));
        row.insert(
            "sig".into(),
            json!(signature.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        );
        Ok((Value::Object(row), id))
    }
}
