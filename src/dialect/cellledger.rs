//! `cellledger` - delegated to quilt-rust's own ledger.
//!
//! The layer never reimplements CellLedger's seal. It asks a
//! **`CellLedgerBridge`** - supplied by the caller - to record the entries and
//! to report the chain hash, and it exports the entries the bridge produced.
//!
//! The bridge is a separate thing on purpose. quilt-rust's ledger lives inside
//! quilt-rust's workspace, and `quilt-core` on crates.io is a *different*
//! crate from the same family, so a published dependency on it would silently
//! be the wrong code. The bridge keeps the dependency where it belongs: in the
//! crate that binds quilt-rust, and nowhere else.
//!
//! One ledger per chain, its cell id is the subject's stable id, and each
//! receipt is one double entry: the input posting carries the previous row's
//! payload, the output posting carries this row's.

use super::{Chain, Dialect, EmitContext, Error, Result, Tier};
use crate::model::SweepSlice;
use serde_json::{json, Map, Value};

/// What the layer needs from a ledger it does not own.
pub trait CellLedgerBridge {
    /// Start a chain: the cell's id, the genesis state, and when.
    fn new_chain(&mut self, cell_id: &str, genesis: Value, ts: u64);
    /// Record one double entry: what came in, and what went out.
    fn record(&mut self, input: Value, output: Value, ts: u64);
    /// The entries, in chain order.
    fn entries(&self) -> Vec<Value>;
    /// The chain's root hash - the tip.
    fn chain_hash(&self) -> String;
}

pub struct CellLedger {
    pub ts: u64,
}

impl CellLedger {
    pub fn new(config: &super::DialectConfig) -> Result<Self> {
        Ok(CellLedger { ts: config.ts() })
    }
}

impl Dialect for CellLedger {
    fn id(&self) -> &'static str {
        "cellledger"
    }

    fn tier(&self) -> Tier {
        Tier::Open
    }

    fn emit(&self, slice: &SweepSlice, ctx: &mut EmitContext) -> Result<Chain> {
        let Some(bridge) = ctx.bridge.as_mut() else {
            return Err(Error::Unsupported(
                "the cellledger dialect needs a CellLedgerBridge: the ledger is quilt-rust's, and the layer delegates to it".into(),
            ));
        };

        let mut subject = Map::new();
        subject.insert("binary_id".into(), json!(slice.binary_id));
        subject.insert("sweep_id".into(), json!(slice.sweep_id));
        subject.insert("tool".into(), json!(slice.tool));
        subject.insert("tool_version".into(), json!(slice.tool_version));
        let mut header = Map::new();
        header.insert("kind".into(), json!("receipt.header"));
        header.insert("tier".into(), json!("open"));
        header.insert("alg".into(), json!("cellledger"));
        header.insert("subject".into(), Value::Object(subject));
        let header = Value::Object(header);

        // The genesis is the chain's declaration, and the chain root commits
        // to it.
        bridge.new_chain(&slice.binary_id, header.clone(), self.ts);

        let mut previous = header;
        for receipt in slice.receipts() {
            let mut body = Map::new();
            body.insert("kind".into(), json!(receipt.kind()));
            if let Some(map) = receipt.content().as_object() {
                for (key, value) in map {
                    body.insert(key.clone(), value.clone());
                }
            }
            let content = Value::Object(body);
            bridge.record(previous.clone(), content.clone(), self.ts);
            previous = content;
        }

        Ok(Chain {
            dialect: self.id().to_string(),
            tier: Tier::Open,
            rows: bridge.entries(),
            tip: bridge.chain_hash(),
            keyring: None,
            exportable: true,
        })
    }
}
