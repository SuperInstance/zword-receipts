//! `qmr1` - the five-field receipt.
//!
//! A row is exactly `{seq, prev, body, id, sig}`: no more and no fewer. The id
//! chains the body to its position, and the signature covers the id. The
//! signature may be symmetric (hmac-sha256, which can never carry an open
//! chain) or asymmetric (ed25519), and the id may be sha256 or the fleet's
//! fnv1a64 canary.

use super::{Chain, Dialect, DialectConfig, EmitContext, Error, Keyring, Result, Tier};
use crate::canon::canonical_json;
use crate::hash::{fnv1a64_hex, sha256_hex};
use crate::model::SweepSlice;
use serde_json::{json, Map, Value};

/// The prev of the first receipt: 64 zeros.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// How the id is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdAlg {
    Sha256,
    Canary,
}

/// The id of one receipt, under a given id algorithm.
///
/// The preimage is the portable one: the same string shape whatever the id
/// algorithm is, so a chain can be re-hashed row by row.
pub fn id_of(id_alg: IdAlg, seq: u64, prev: &str, body: &Value) -> String {
    let preimage = format!("qmr1:{seq}:{prev}:{}", canonical_json(body));
    match id_alg {
        IdAlg::Sha256 => sha256_hex(preimage.as_bytes()),
        IdAlg::Canary => fnv1a64_hex(&preimage),
    }
}

/// How the signature is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigAlg {
    Ed25519,
    Hmac,
}

pub struct Qmr {
    pub id_alg: IdAlg,
    pub sig_alg: SigAlg,
}

impl Qmr {
    pub fn new(config: &DialectConfig) -> Result<Self> {
        let id_alg = match config
            .option("id_alg")
            .and_then(|v| v.as_str())
            .unwrap_or("sha256")
        {
            "sha256" => IdAlg::Sha256,
            "fnv1a64-canary" => IdAlg::Canary,
            other => return Err(Error::Config(format!("unknown id algorithm '{other}'"))),
        };
        let sig_alg = match config
            .option("sig_alg")
            .and_then(|v| v.as_str())
            .unwrap_or("ed25519")
        {
            "ed25519" => SigAlg::Ed25519,
            "hmac-sha256" => SigAlg::Hmac,
            other => {
                return Err(Error::Config(format!(
                    "unknown signature algorithm '{other}'"
                )))
            }
        };
        Ok(Qmr { id_alg, sig_alg })
    }

    /// The tier this configuration produces. A symmetric signature cannot
    /// carry an open chain, so it is sealed by construction.
    pub fn tier_of(&self) -> Tier {
        match self.sig_alg {
            SigAlg::Hmac => Tier::Sealed,
            SigAlg::Ed25519 => Tier::Open,
        }
    }

    /// The id of one receipt.
    pub fn id_of(&self, seq: u64, prev: &str, body: &Value) -> String {
        id_of(self.id_alg, seq, prev, body)
    }

    /// The signature over one id.
    pub fn sig_of(&self, ctx: &EmitContext, id: &str) -> Result<String> {
        let message = format!("qmr1:sig:{id}");
        let bytes = match self.sig_alg {
            SigAlg::Ed25519 => ctx.key.sign_asymmetric(message.as_bytes())?,
            SigAlg::Hmac => {
                if matches!(ctx.key, super::SigningKey::Ed25519(_)) {
                    return Err(Error::Key(
                        "the hmac-sha256 signature needs a symmetric key".into(),
                    ));
                }
                ctx.key.sign(message.as_bytes())?
            }
        };
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// One receipt.
    pub fn row(
        &self,
        seq: u64,
        prev: &str,
        body: &Value,
        ctx: &EmitContext,
    ) -> Result<(Value, String)> {
        let id = self.id_of(seq, prev, body);
        let sig = self.sig_of(ctx, &id)?;
        let mut row = Map::new();
        row.insert("seq".into(), json!(seq));
        row.insert("prev".into(), json!(prev));
        row.insert("body".into(), body.clone());
        row.insert("id".into(), json!(id.clone()));
        row.insert("sig".into(), json!(sig));
        Ok((Value::Object(row), id))
    }
}

impl Dialect for Qmr {
    fn id(&self) -> &'static str {
        "qmr1"
    }

    fn tier(&self) -> Tier {
        self.tier_of()
    }

    fn emit(&self, slice: &SweepSlice, ctx: &mut EmitContext) -> Result<Chain> {
        let tier = self.tier_of();
        let mut rows: Vec<Value> = Vec::new();
        let mut prev = GENESIS_PREV.to_string();

        // Row 0 declares the tier and the subject.
        let mut subject = Map::new();
        subject.insert("binary_id".into(), json!(slice.binary_id));
        subject.insert("sweep_id".into(), json!(slice.sweep_id));
        subject.insert("tool".into(), json!(slice.tool));
        subject.insert("tool_version".into(), json!(slice.tool_version));
        let mut header = Map::new();
        header.insert("kind".into(), json!("receipt.header"));
        header.insert("tier".into(), json!(tier.as_str()));
        header.insert("alg".into(), json!("qmr1"));
        header.insert("subject".into(), Value::Object(subject));
        let (row, id) = self.row(1, &prev, &Value::Object(header), ctx)?;
        rows.push(row);
        prev = id;

        for (seq, receipt) in (2..).zip(slice.receipts()) {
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
        }

        Ok(Chain {
            dialect: self.id().to_string(),
            tier,
            tip: prev,
            rows,
            keyring: Some(Keyring {
                alg: ctx.key.alg().to_string(),
                key_id: ctx.key.key_id(),
                signer_role: "producer".into(),
                public_key_pem: ctx.key.public_pem(),
                dialect: self.id().into(),
                tier,
            }),
            exportable: tier == Tier::Open,
        })
    }
}
