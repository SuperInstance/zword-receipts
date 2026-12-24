//! The command line: mint a key, emit a chain, verify a chain, write the
//! conformance vectors.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zword_receipts::canon::canonical_json;
use zword_receipts::dialect::{DialectConfig, SigningKey, Tier};
use zword_receipts::model::SweepSlice;
use zword_receipts::verify;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        usage();
        return ExitCode::FAILURE;
    };
    let opts = match Options::parse(&args[1..]) {
        Ok(o) => o,
        Err(why) => {
            eprintln!("error: {why}");
            return ExitCode::FAILURE;
        }
    };
    let result = match command.as_str() {
        "mint-key" => mint_key(&opts),
        "emit" => emit(&opts),
        "verify" => verify_chain(&opts),
        "vectors" => vectors(&opts),
        "graph" => graph(&opts),
        other => Err(format!("unknown command '{other}'")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("error: {why}");
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    eprintln!(
        "usage:
  zword-receipts mint-key --out <private.pem>
  zword-receipts emit --slice <dir> --config <file> --key <file> --out <dir>
  zword-receipts verify --chain <file> [--keyring <file>]
  zword-receipts vectors --slice <dir> --out <dir>
  zword-receipts graph --vector <file> --out <file>"
    );
}

struct Options {
    values: BTreeMap<String, String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let key = args[i].clone();
            if !key.starts_with("--") {
                return Err(format!("unexpected argument '{key}'"));
            }
            let Some(value) = args.get(i + 1) else {
                return Err(format!("'{key}' needs a value"));
            };
            values.insert(key.trim_start_matches("--").to_string(), value.clone());
            i += 2;
        }
        Ok(Options { values })
    }

    fn get(&self, key: &str) -> Option<&String> {
        self.values.get(key)
    }

    fn need(&self, key: &str) -> Result<&String, String> {
        self.get(key).ok_or_else(|| format!("'--{key}' is needed"))
    }
}

fn mint_key(opts: &Options) -> Result<(), String> {
    let out = PathBuf::from(opts.need("out")?);
    let key = SigningKey::generate_ed25519().map_err(|e| e.to_string())?;
    let pem = key.private_pem().ok_or("no private key")?;
    fs::write(&out, pem.as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o600));
    }
    println!("{}", key.public_pem().unwrap_or_default());
    Ok(())
}

fn load_key(path: &str) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read the key: {e}"))?;
    let trimmed = text.trim();
    if trimmed.starts_with("-----BEGIN") {
        SigningKey::from_ed25519_pem(trimmed).map_err(|e| e.to_string())
    } else {
        // A raw secret: the sealed dialects.
        Ok(SigningKey::from_hmac_secret(trimmed.as_bytes().to_vec()))
    }
}

fn load_slice(dir: &str) -> Result<SweepSlice, String> {
    let dir = PathBuf::from(dir);
    let page = read_json(&dir.join("page.json"))?;
    let coverage = read_json(&dir.join("coverage.json")).ok();
    let ranges = read_json(&dir.join("ranges.json")).ok();
    let mut graphs = Map::new();
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_prefix("graph-") {
            if let Some(stem) = stem.strip_suffix(".json") {
                if let Ok(address) = stem.parse::<u64>() {
                    let value = read_json(&entry.path())?;
                    graphs.insert(format!("0x{address:x}"), value);
                }
            }
        }
    }
    SweepSlice::from_zword(&page, coverage.as_ref(), ranges.as_ref(), &graphs)
        .map_err(|e| e.to_string())
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))
}

fn emit(opts: &Options) -> Result<(), String> {
    let slice = load_slice(opts.need("slice")?)?;
    let config_text = fs::read_to_string(opts.need("config")?).map_err(|e| e.to_string())?;
    let config = DialectConfig::from_json(&config_text).map_err(|e| e.to_string())?;
    let key = load_key(opts.need("key")?)?;
    let chain = zword_receipts::emit(&config, &slice, &key).map_err(|e| e.to_string())?;
    let out = PathBuf::from(opts.need("out")?);
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    if !chain.exportable {
        return Err(format!(
            "{} is a sealed chain: it is not exported (doc 28, R7)",
            chain.dialect
        ));
    }
    let mut text = String::new();
    for row in &chain.rows {
        text.push_str(&serde_json::to_string(row).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    fs::write(out.join("chain.jsonl"), text).map_err(|e| e.to_string())?;
    if let Some(keyring) = &chain.keyring {
        let value = json!({
            "alg": keyring.alg,
            "key_id": keyring.key_id,
            "signer_role": keyring.signer_role,
            "public_key_pem": keyring.public_key_pem,
            "chain": "chain.jsonl",
            "dialect": keyring.dialect,
            "tier": keyring.tier.as_str(),
            "note": "The keyring is published; the private key is not.",
        });
        fs::write(
            out.join("keyring.json"),
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    }
    println!(
        "{}",
        json!({
            "dialect": chain.dialect,
            "tier": chain.tier.as_str(),
            "rows": chain.rows.len(),
            "tip": chain.tip,
            "exported": true,
        })
    );
    Ok(())
}

fn verify_chain(opts: &Options) -> Result<(), String> {
    let path = PathBuf::from(opts.need("chain")?);
    let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
        .collect::<Result<Vec<Value>, String>>()?;
    let public = match opts.get("keyring") {
        Some(keyring_path) => {
            let keyring = read_json(&PathBuf::from(keyring_path))?;
            keyring
                .get("public_key_pem")
                .and_then(|p| p.as_str())
                .map(|s| s.to_string())
        }
        None => None,
    };
    let verdict = verify::verify(&rows, public.as_deref());
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "dialect": verdict.dialect,
            "chain_ok": verdict.chain_ok,
            "signature_ok": verdict.signature_ok,
            "covers_tip": verdict.covers_tip,
            "tip": verdict.tip,
            "links": verdict.links,
            "why": verdict.why,
            "signature_why": verdict.signature_why,
        }))
        .map_err(|e| e.to_string())?
    );
    if verdict.chain_ok && verdict.signature_ok && verdict.covers_tip {
        Ok(())
    } else {
        Err("the chain did not verify".into())
    }
}

/// Write the conformance vectors: for every dialect, the rows and the tip a
/// correct implementation must produce from the same slice.
fn vectors(opts: &Options) -> Result<(), String> {
    let slice = load_slice(opts.need("slice")?)?;
    let out = PathBuf::from(opts.need("out")?);
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;

    let dialects = [
        (
            "stone-v1",
            json!({"dialect": "stone-v1", "options": {"producer": "zword-receipts"}}),
        ),
        (
            "qmr1",
            json!({"dialect": "qmr1", "options": {"producer": "zword-receipts", "id_alg": "sha256", "sig_alg": "ed25519"}}),
        ),
        (
            "qmr1-hmac",
            json!({"dialect": "qmr1", "options": {"producer": "zword-receipts", "id_alg": "sha256", "sig_alg": "hmac-sha256"}}),
        ),
        (
            "cleanroom-v1",
            json!({"dialect": "cleanroom-v1", "options": {"producer": "zword-receipts"}}),
        ),
    ];

    // A published, fixed key: the vectors must be reproducible, and a
    // conformance key is not a producer key.
    let seed = sha256_digest("zword-receipts:conformance:ed25519");
    let mut seed_bytes = [0u8; 32];
    for (i, byte) in seed.as_bytes().iter().take(32).enumerate() {
        seed_bytes[i] = *byte;
    }
    let asymmetric = SigningKey::from_ed25519_seed(&seed_bytes);
    let symmetric = SigningKey::from_hmac_secret(b"zword-receipts-conformance-secret".to_vec());

    let mut summary = Map::new();
    let mut graph_entry: Option<Value> = None;
    for (name, config_value) in dialects {
        let config = DialectConfig::from_json(&serde_json::to_string(&config_value).unwrap())
            .map_err(|e| e.to_string())?;
        let sealed = config_value
            .get("options")
            .and_then(|o| o.get("sig_alg"))
            .and_then(|s| s.as_str())
            == Some("hmac-sha256")
            || config_value.get("dialect").and_then(|d| d.as_str()) == Some("cleanroom-v1");
        let key = if sealed { &symmetric } else { &asymmetric };
        let chain = zword_receipts::emit(&config, &slice, key).map_err(|e| e.to_string())?;
        let value = json!({
            "dialect": chain.dialect,
            "tier": chain.tier.as_str(),
            "config": config_value,
            "key": if sealed {
                "hmac-sha256 over the fixed secret \"zword-receipts-conformance-secret\""
            } else {
                "ed25519, seed = sha256(\"zword-receipts:conformance:ed25519\")"
            },
            "public_key_pem": key.public_pem(),
            "rows": chain.rows,
            "tip": chain.tip,
            "row_count": chain.rows.len(),
        });
        fs::write(
            out.join(format!("{name}.json")),
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        summary.insert(
            name.to_string(),
            json!({
                "rows": chain.rows.len(),
                "tip": chain.tip,
                "tier": chain.tier.as_str(),
                "canonical_digest": sha256_digest(&canonical_json(&Value::Array(chain.rows.clone()))),
            }),
        );
        // The graph index is part of the contract, so it ships with the
        // vectors: the index of the qmr1 chain.
        if name == "qmr1" {
            let index = zword_receipts::graph::Graph::index(&chain.rows)
                .map_err(|e| e.to_string())?
                .to_index();
            fs::write(
                out.join("graph.json"),
                serde_json::to_string_pretty(&index).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            graph_entry = Some(json!({
                "nodes": index["nodes"].as_array().map(|n| n.len()).unwrap_or(0),
                "edges": index["edges"].as_array().map(|e| e.len()).unwrap_or(0),
                "chain": index["chain"],
                "version": index["version"],
                "file": "graph.json",
                "note": "the index of the qmr1 chain; checked by tests/graph.rs and by conformance/verify_graph.py",
            }));
        }
    }
    // The cellledger vector is produced through the bridge, in the crate
    // that binds quilt-rust. If it is already here, keep it in the summary.
    let cellledger = out.join("cellledger.json");
    if cellledger.exists() {
        let value: Value =
            serde_json::from_str(&fs::read_to_string(&cellledger).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        summary.insert(
            "cellledger".to_string(),
            json!({
                "rows": value["row_count"],
                "tip": value["tip"],
                "tier": value["tier"],
                "canonical_digest": sha256_digest(&canonical_json(&Value::Array(
                    value["rows"].as_array().cloned().unwrap_or_default(),
                ))),
                "note": "produced through the bridge; checked by quilt-rust's own verifier",
            }),
        );
    }

    if let Some(entry) = graph_entry {
        summary.insert("graph".to_string(), entry);
    }
    fs::write(
        out.join("summary.json"),
        serde_json::to_string_pretty(&json!({
            "input": {
                "binary_id": slice.binary_id,
                "sweep_id": slice.sweep_id,
                "functions": slice.functions.len(),
                "blind_spots": slice.blind_spots.len(),
            },
            "dialects": summary,
        }))
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("wrote the vectors to {}", out.display());
    Ok(())
}

/// Write the graph index of a chain: the index is derived from the chain,
/// and it is checkable against it.
fn graph(opts: &Options) -> Result<(), String> {
    let vector = read_json(Path::new(opts.need("vector")?))?;
    let rows: Vec<Value> = vector["rows"]
        .as_array()
        .cloned()
        .ok_or_else(|| "the vector carries no rows".to_string())?;
    let index = zword_receipts::graph::Graph::index(&rows)
        .map_err(|e| e.to_string())?
        .to_index();
    let out = PathBuf::from(opts.need("out")?);
    fs::write(
        &out,
        serde_json::to_string_pretty(&index).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        json!({
            "nodes": index["nodes"].as_array().map(|n| n.len()).unwrap_or(0),
            "edges": index["edges"].as_array().map(|e| e.len()).unwrap_or(0),
            "chain": index["chain"],
            "out": out.display().to_string(),
        })
    );
    Ok(())
}

fn sha256_digest(text: &str) -> String {
    zword_receipts::hash::sha256_hex(text.as_bytes())
}

/// Keep the tier in scope for the doc comment above.
#[allow(dead_code)]
fn tier_name(tier: Tier) -> &'static str {
    tier.as_str()
}
