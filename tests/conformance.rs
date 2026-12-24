//! The conformance vectors, checked.
//!
//! The vectors are the contract: for one measured input, the rows and the tip
//! a correct implementation must produce, per dialect. This test regenerates
//! them and compares, so a change that moves the bytes fails here rather than
//! in somebody else's verifier.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use zword_receipts::canon::canonical_json;
use zword_receipts::dialect::{DialectConfig, SigningKey};
use zword_receipts::hash::sha256_hex;
use zword_receipts::model::SweepSlice;

fn load_input() -> SweepSlice {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/input");
    let page: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("page.json")).unwrap()).unwrap();
    let coverage: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("coverage.json")).unwrap()).unwrap();
    let ranges: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("ranges.json")).unwrap()).unwrap();
    let mut graphs = serde_json::Map::new();
    for entry in fs::read_dir(&dir).unwrap() {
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

/// The published conformance key: a fixed seed, so the vectors are reproducible.
/// It is a conformance key, not a producer key.
fn asymmetric_key() -> SigningKey {
    let digest = sha256_hex(b"zword-receipts:conformance:ed25519");
    let mut seed = [0u8; 32];
    for (i, byte) in digest.as_bytes().iter().take(32).enumerate() {
        seed[i] = *byte;
    }
    SigningKey::from_ed25519_seed(&seed)
}

fn symmetric_key() -> SigningKey {
    SigningKey::from_hmac_secret(b"zword-receipts-conformance-secret".to_vec())
}

fn vectors() -> BTreeMap<String, Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().to_string();
        // The graph index ships beside the chain vectors, and it is not
        // itself a chain: it is checked by tests/graph.rs.
        if name.ends_with(".json") && name != "summary.json" && name != "graph.json" {
            let value: Value =
                serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap();
            out.insert(name.trim_end_matches(".json").to_string(), value);
        }
    }
    out
}

#[test]
fn every_vector_still_matches() {
    let slice = load_input();
    for (name, vector) in vectors() {
        let config_text = canonical_json(&vector["config"]);
        let config = DialectConfig::from_json(&config_text).unwrap();
        // The cellledger vector is produced through the bridge, which lives in
        // the crate that binds quilt-rust. It is checked there, by
        // quilt-rust's own verifier.
        if config.dialect == "cellledger" {
            continue;
        }
        let sealed = config
            .option("sig_alg")
            .and_then(|v| v.as_str())
            .map(|s| s == "hmac-sha256")
            .unwrap_or(false)
            || config.dialect == "cleanroom-v1";
        let key = if sealed {
            symmetric_key()
        } else {
            asymmetric_key()
        };
        let chain = zword_receipts::emit(&config, &slice, &key).unwrap();

        assert_eq!(
            chain.tip,
            vector["tip"].as_str().unwrap(),
            "{name}: the tip moved"
        );
        let expected: Vec<Value> = vector["rows"].as_array().unwrap().clone();
        assert_eq!(
            chain.rows.len(),
            expected.len(),
            "{name}: the row count moved"
        );
        for (index, (mine, theirs)) in chain.rows.iter().zip(expected.iter()).enumerate() {
            assert_eq!(
                canonical_json(mine),
                canonical_json(theirs),
                "{name}: row {index} moved"
            );
        }
    }
}

#[test]
fn the_blind_spots_are_rows() {
    // Step 5: a sweep over a target with a known coverage hole emits the hole
    // as a row. The hole here is measured: 6 ranges, 516 bytes, and the
    // exception vector table between 0x1bc and 0x1f4.
    let slice = load_input();
    assert_eq!(slice.functions.len(), 11);
    assert_eq!(slice.blind_spots.len(), 2);

    let ranges = &slice.blind_spots[0];
    assert_eq!(ranges.gap, "unexplored_ranges");
    assert_eq!(ranges.fields["range_count"], serde_json::json!(6));
    assert_eq!(ranges.fields["bytes"], serde_json::json!(516));

    let coverage = &slice.blind_spots[1];
    assert_eq!(coverage.gap, "coverage_attribution");
    assert_eq!(coverage.fields["attributed_bytes"], serde_json::json!(284));
    assert_eq!(
        coverage.fields["unattributed_bytes"],
        serde_json::json!(444)
    );
    assert_eq!(
        coverage.fields["file_backed_executable_bytes"],
        serde_json::json!(728)
    );
}

#[test]
fn a_sealed_chain_is_not_exported() {
    let slice = load_input();
    let config =
        DialectConfig::from_json(r#"{"dialect":"cleanroom-v1","options":{"producer":"test"}}"#)
            .unwrap();
    let chain = zword_receipts::emit(&config, &slice, &symmetric_key()).unwrap();
    assert_eq!(chain.tier, zword_receipts::Tier::Sealed);
    assert!(!chain.exportable, "a sealed chain must not be exportable");
}
