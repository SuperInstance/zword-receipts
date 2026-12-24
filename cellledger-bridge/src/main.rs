//! Emit a `cellledger` chain through the bridge, and check it with quilt-rust.
//!
//! Usage:
//!   zword-receipts-cellledger emit   --slice <dir> --config <file> --out <file>
//!   zword-receipts-cellledger vector --slice <dir> --config <file> --out <file>

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

use zword_receipts::dialect::DialectConfig;
use zword_receipts::model::SweepSlice;

use zword_receipts_cellledger::QuiltLedgerBridge;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first().map(|s| s.as_str()) else {
        eprintln!("usage: zword-receipts-cellledger <emit|vector> --slice <dir> --config <file> --out <file>");
        return Err("bad arguments".into());
    };
    if !matches!(mode, "emit" | "vector") || args.len() < 7 {
        eprintln!("usage: zword-receipts-cellledger <emit|vector> --slice <dir> --config <file> --out <file>");
        return Err("bad arguments".into());
    }
    let slice_dir = PathBuf::from(&args[2]);
    let config_path = PathBuf::from(&args[4]);
    let out_path = PathBuf::from(&args[6]);

    let slice = load_slice(&slice_dir)?;
    let config_text = fs::read_to_string(&config_path).map_err(|e| e.to_string())?;
    let config = DialectConfig::from_json(&config_text).map_err(|e| e.to_string())?;
    let key = zword_receipts::SigningKey::generate_ed25519().map_err(|e| e.to_string())?;
    let bridge = QuiltLedgerBridge::new();
    let chain = zword_receipts::emit_with_bridge(&config, &slice, &key, Some(Box::new(bridge)))
        .map_err(|e| e.to_string())?;

    if mode == "vector" {
        let value = json!({
            "dialect": chain.dialect,
            "tier": chain.tier.as_str(),
            "config": json!({
                "dialect": "cellledger",
                "options": {
                    "producer": config.producer(),
                    "ts": config.ts(),
                },
            }),
            "key": "the cellledger dialect carries no key material: the chain's seal is quilt-rust's",
            "rows": chain.rows,
            "tip": chain.tip,
            "row_count": chain.rows.len(),
            "note": "produced through the bridge; verified by quilt-rust's own verify_chain()",
        });
        fs::write(
            &out_path,
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        println!("wrote {}", out_path.display());
        return Ok(());
    }

    let mut text = String::new();
    for row in &chain.rows {
        text.push_str(&serde_json::to_string(row).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    fs::write(&out_path, text).map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "dialect": chain.dialect,
            "tier": chain.tier.as_str(),
            "rows": chain.rows.len(),
            "tip": chain.tip,
        })
    );
    Ok(())
}

fn load_slice(dir: &PathBuf) -> Result<SweepSlice, String> {
    let page: Value = serde_json::from_str(
        &fs::read_to_string(dir.join("page.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let coverage: Value = serde_json::from_str(
        &fs::read_to_string(dir.join("coverage.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let ranges: Value = serde_json::from_str(
        &fs::read_to_string(dir.join("ranges.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut graphs = serde_json::Map::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_prefix("graph-") {
            if let Some(stem) = stem.strip_suffix(".json") {
                let address: u64 = stem
                    .parse::<u64>()
                    .map_err(|e: std::num::ParseIntError| e.to_string())?;
                let value: Value = serde_json::from_str(
                    &fs::read_to_string(entry.path()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                graphs.insert(format!("0x{address:x}"), value);
            }
        }
    }
    SweepSlice::from_zword(&page, Some(&coverage), Some(&ranges), &graphs)
        .map_err(|e| e.to_string())
}
