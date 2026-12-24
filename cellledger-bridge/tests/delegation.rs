//! The delegation, checked by the owner of the format.
//!
//! The layer exports quilt-rust's own ledger entries; this test rebuilds the
//! ledger from them and asks quilt-rust whether the chain is intact.

use quilt_core::ledger::{CellLedger, LedgerEntry};
use serde_json::Value;
use std::fs;
use std::path::Path;

use zword_receipts::dialect::DialectConfig;
use zword_receipts::model::SweepSlice;
use zword_receipts_cellledger::QuiltLedgerBridge;

fn load_slice(dir: &Path) -> SweepSlice {
    let page: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("page.json")).unwrap()).unwrap();
    let coverage: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("coverage.json")).unwrap()).unwrap();
    let ranges: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("ranges.json")).unwrap()).unwrap();
    let mut graphs = serde_json::Map::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_prefix("graph-") {
            if let Some(stem) = stem.strip_suffix(".json") {
                let address: u64 = stem.parse().unwrap();
                let value: Value =
                    serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap();
                graphs.insert(format!("0x{address:x}"), value);
            }
        }
    }
    SweepSlice::from_zword(&page, Some(&coverage), Some(&ranges), &graphs).unwrap()
}

#[test]
fn quilt_rust_verifies_what_the_layer_exported() {
    let dir = Path::new("../vectors/input");
    let slice = load_slice(dir);
    let config = DialectConfig::from_json(
        r#"{"dialect":"cellledger","options":{"producer":"zword-receipts","ts":1766600000000}}"#,
    )
    .unwrap();
    let key = zword_receipts::SigningKey::generate_ed25519().unwrap();
    let chain = zword_receipts::emit_with_bridge(
        &config,
        &slice,
        &key,
        Some(Box::new(QuiltLedgerBridge::new())),
    )
    .unwrap();

    let entries: Vec<LedgerEntry> = chain
        .rows
        .iter()
        .map(|row| serde_json::from_value(row.clone()).unwrap())
        .collect();
    assert_eq!(entries.len(), 13, "11 functions and 2 blind spots");

    let genesis = entries[0].input.value.clone();
    let mut ledger = CellLedger::with_genesis(slice.binary_id.clone(), genesis, entries[0].ts);
    for entry in &entries {
        ledger.restore_entry(entry.clone()).unwrap();
    }
    let audit = ledger.verify_chain();
    assert!(audit.intact, "quilt-rust says the chain is not intact");
    assert_eq!(audit.verified, entries.len());
    assert_eq!(ledger.chain_hash(), chain.tip, "the tip is the chain hash");
}
