//! The delegated dialect, checked against quilt-rust's own verifier.
//!
//! The layer does not reimplement CellLedger's seal, so the check that matters
//! is quilt-rust's: rebuild the ledger from the exported entries and ask it.

#![cfg(feature = "cellledger")]

use quilt_core::ledger::{CellLedger, LedgerEntry};
use serde_json::Value;
use std::fs;
use std::path::Path;

#[test]
fn quilt_rust_verifies_the_exported_entries() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let slice_dir = manifest.join("vectors/input");
    let page: Value =
        serde_json::from_str(&fs::read_to_string(slice_dir.join("page.json")).unwrap()).unwrap();
    let binary_id = page["binary_id"].as_str().unwrap().to_string();

    let config = zword_receipts::DialectConfig::from_json(
        r#"{"dialect":"cellledger","options":{"producer":"zword-receipts","ts":1766600000000}}"#,
    )
    .unwrap();
    let key = zword_receipts::SigningKey::generate_ed25519().unwrap();
    let mut graphs = serde_json::Map::new();
    let coverage: Value =
        serde_json::from_str(&fs::read_to_string(slice_dir.join("coverage.json")).unwrap()).unwrap();
    let ranges: Value =
        serde_json::from_str(&fs::read_to_string(slice_dir.join("ranges.json")).unwrap()).unwrap();
    for entry in fs::read_dir(&slice_dir).unwrap() {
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
    let slice =
        zword_receipts::SweepSlice::from_zword(&page, Some(&coverage), Some(&ranges), &graphs)
            .unwrap();
    let chain = zword_receipts::emit(&config, &slice, &key).unwrap();

    // Rebuild the ledger from the exported entries, the way a verifier would,
    // and ask quilt-rust whether the chain is intact.
    let entries: Vec<LedgerEntry> = chain
        .rows
        .iter()
        .map(|row| serde_json::from_value(row.clone()).unwrap())
        .collect();
    assert_eq!(entries.len(), 13, "11 functions and 2 blind spots");

    let genesis = entries[0].input.value.clone();
    let mut ledger = CellLedger::with_genesis(binary_id, genesis, entries[0].ts);
    for entry in &entries {
        ledger.restore_entry(entry.clone()).unwrap();
    }
    let audit = ledger.verify_chain();
    assert!(audit.intact, "quilt-rust says the chain is not intact");
    assert_eq!(audit.verified, entries.len());
    assert_eq!(ledger.chain_hash(), chain.tip, "the tip is the chain hash");
}
