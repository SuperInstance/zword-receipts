//! `cellledger` - delegated to quilt-rust's own ledger.
//!
//! The layer never reimplements CellLedger's seal: it calls
//! `quilt_core::ledger::CellLedger` and exports the entries that ledger
//! produced. One ledger per chain, its cell id is the subject's stable id, and
//! each receipt is one double entry: the input posting carries the previous
//! row's payload, the output posting carries this row's.
//!
//! The build is behind the `cellledger` feature, because it pulls the
//! quilt-core package and its dependency tree. The conformance vectors for
//! this dialect ship either way, so a second implementation can be checked
//! against them without building quilt-core.

#[allow(unused_imports)]
use super::{Chain, Dialect, DialectConfig, EmitContext, Keyring, Result, Tier};
use crate::model::SweepSlice;
#[allow(unused_imports)]
use serde_json::{json, Map, Value};

pub struct CellLedger {
    pub ts: u64,
}

impl CellLedger {
    pub fn new(config: &DialectConfig) -> Result<Self> {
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

    fn emit(&self, slice: &SweepSlice, _ctx: &EmitContext) -> Result<Chain> {
        #[cfg(feature = "cellledger")]
        {
            use quilt_core::ledger::CellLedger as QuiltLedger;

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

            // The genesis is the chain's declaration, and the chain root
            // commits to it.
            let mut ledger = QuiltLedger::with_genesis(slice.binary_id.clone(), header.clone(), self.ts);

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
                ledger.record(previous.clone(), content.clone(), self.ts);
                previous = content;
            }

            let rows: Vec<Value> = ledger
                .entries()
                .iter()
                .map(|entry| serde_json::to_value(entry).unwrap_or(Value::Null))
                .collect();
            let tip = ledger.chain_hash();

            Ok(Chain {
                dialect: self.id().to_string(),
                tier: Tier::Open,
                rows,
                tip,
                keyring: None,
                exportable: true,
            })
        }
        #[cfg(not(feature = "cellledger"))]
        {
            let _ = (slice, ctx);
            Err(super::Error::Unsupported(
                "the cellledger dialect needs the 'cellledger' feature, which pulls quilt-core".into(),
            ))
        }
    }
}
