//! The bridge: quilt-rust's own ledger, behind the layer's interface.
//!
//! The layer delegates the `cellledger` dialect and never reimplements its
//! seal. This crate is the other half of that arrangement: it binds
//! `quilt_core::ledger::CellLedger` to `zword_receipts::CellLedgerBridge`,
//! so the rows the layer exports are the ledger's own entries.
//!
//! It is deliberately **not published**: `quilt-core` on crates.io is a
//! different crate from the same family, and quilt-rust's ledger package is
//! not on crates.io under a name of its own. A published dependency on
//! `quilt-core 0.1.0` would silently be the wrong code.

use quilt_core::ledger::CellLedger;
use serde_json::Value;
use zword_receipts::CellLedgerBridge;

/// A bridge over one quilt-rust ledger.
pub struct QuiltLedgerBridge {
    ledger: Option<CellLedger>,
}

impl Default for QuiltLedgerBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl QuiltLedgerBridge {
    pub fn new() -> Self {
        QuiltLedgerBridge { ledger: None }
    }

    /// The ledger itself, for a caller that wants to audit it with
    /// quilt-rust's own verifier.
    pub fn ledger(&self) -> Option<&CellLedger> {
        self.ledger.as_ref()
    }
}

impl CellLedgerBridge for QuiltLedgerBridge {
    fn new_chain(&mut self, cell_id: &str, genesis: Value, ts: u64) {
        self.ledger = Some(CellLedger::with_genesis(cell_id.to_string(), genesis, ts));
    }

    fn record(&mut self, input: Value, output: Value, ts: u64) {
        let ledger = self
            .ledger
            .as_mut()
            .expect("the bridge was given a chain before a row");
        ledger.record(input, output, ts);
    }

    fn entries(&self) -> Vec<Value> {
        let ledger = self.ledger.as_ref().expect("no chain");
        ledger
            .entries()
            .iter()
            .map(|entry| serde_json::to_value(entry).unwrap_or(Value::Null))
            .collect()
    }

    fn chain_hash(&self) -> String {
        self.ledger.as_ref().expect("no chain").chain_hash()
    }
}
