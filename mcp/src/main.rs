//! The receipt chain over MCP.
//!
//! Stdio, newline-delimited JSON-RPC 2.0, no SDK: the protocol is the
//! contract, and the protocol is small.
//!
//! The server holds two chains and never mixes them. The `run` chain is the
//! chain of the run being exposed; the `own` chain is the organ own chain,
//! and it is where a verification row goes. A verification row is never
//! written into the chain it verifies.

mod protocol;
mod server;
mod tools;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;

use zword_receipts::append::TrustStore;
use zword_receipts::dialect::qmr::IdAlg;
use zword_receipts::dialect::SigningKey;

use crate::server::Server;

const SERVER_NAME: &str = "zword-receipts-mcp";
const SERVER_VERSION: &str = "0.2.0";

fn main() -> ExitCode {
    match run() {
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
  zword-receipts-mcp --key <pem|secret> [--store <path>] [--own <path>] [--trust <path>]
                      [--id-alg sha256|fnv1a64-canary] [--demo] [--no-graph] [--name <name>]

  --store   the run chain: the chain of the run being exposed (default store.jsonl)
  --own     the organ own chain: where the verification rows go (default own-chain.jsonl)
  --key     the servers own key: a PKCS8 PEM (open chains) or a raw secret (sealed chains)
  --secret  the shared secret, instead of a key file
  --trust   the trust store: a map of fingerprint to public key PEM, or a list of signers
  --demo    seed five sample receipts into an empty run chain
  --graph   offer the graph tool, on top of the upstream's three"
    );
}

struct Options {
    values: BTreeMap<String, String>,
    flags: BTreeSet<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        let mut flags: BTreeSet<String> = BTreeSet::new();
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if !arg.starts_with("--") {
                return Err(format!("unexpected argument '{arg}'"));
            }
            let name = arg.trim_start_matches("--").to_string();
            if matches!(name.as_str(), "demo" | "help" | "graph") {
                flags.insert(name);
                index += 1;
                continue;
            }
            let Some(value) = args.get(index + 1) else {
                return Err(format!("'{arg}' needs a value"));
            };
            values.insert(name, value.clone());
            index += 2;
        }
        Ok(Options { values, flags })
    }

    fn get(&self, key: &str) -> Option<&String> {
        self.values.get(key)
    }

    fn has(&self, key: &str) -> bool {
        self.flags.contains(key)
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = Options::parse(&args)?;
    if options.has("help") {
        usage();
        return Ok(());
    }

    let run_path = options
        .get("run")
        .or_else(|| options.get("store"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("store.jsonl"));
    let own_path = options
        .get("own")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("own-chain.jsonl"));

    let id_alg = match options.get("id-alg").map(|s| s.as_str()) {
        None | Some("sha256") => IdAlg::Sha256,
        Some("fnv1a64-canary") => IdAlg::Canary,
        Some(other) => return Err(format!("unknown id algorithm '{other}'")),
    };

    // The signing algorithm follows the key: an asymmetric key makes the
    // chain open, a shared secret makes it sealed. A chain is one mode or
    // the other, never both.
    let (key, secret) = match options.get("key") {
        Some(path) => {
            let key = load_key(path)?;
            let secret = match &key {
                SigningKey::Hmac(bytes) => Some(bytes.clone()),
                SigningKey::Ed25519(_) => None,
            };
            (key, secret)
        }
        None => {
            let text = options
                .get("secret")
                .cloned()
                .or_else(|| std::env::var("ZWORD_RECEIPTS_SECRET").ok())
                .or_else(|| std::env::var("MCP_RECEIPT_SECRET").ok());
            match text {
                Some(text) => {
                    let bytes = text.into_bytes();
                    (SigningKey::from_hmac_secret(bytes.clone()), Some(bytes))
                }
                None => {
                    return Err(
                        "the server needs a key: pass --key <pem>, or --secret <text> (or set ZWORD_RECEIPTS_SECRET)".into(),
                    )
                }
            }
        }
    };
    let sig_alg = match &key {
        SigningKey::Ed25519(_) => zword_receipts::dialect::qmr::SigAlg::Ed25519,
        SigningKey::Hmac(_) => zword_receipts::dialect::qmr::SigAlg::Hmac,
    };

    let trust = match options.get("trust") {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read the trust store: {e}"))?;
            TrustStore::from_json(&text)
                .map_err(|e| e.to_string())?
                .signers
        }
        None => Vec::new(),
    };

    let server = Server {
        name: options
            .get("name")
            .cloned()
            .unwrap_or_else(|| SERVER_NAME.to_string()),
        version: SERVER_VERSION.to_string(),
        run_path,
        own_path,
        key,
        trust,
        id_alg,
        sig_alg,
        secret,
        // The graph is additive, and it is versioned the way the upstream
        // versions its own extra tools: off by default, so the upstream's
        // surface is exactly what it says, and on with the flag (or GRAPH=1).
        graph: options.has("graph") || graph_env(),
    };

    server.open_own_chain()?;
    if options.has("demo") {
        server.seed_demo()?;
    }

    eprintln!(
        "[{}] store={} own={}",
        server.name,
        server.run_path.display(),
        server.own_path.display()
    );
    protocol::serve(&server)
}

/// Is the graph turned on in the environment? The upstream turns its own
/// extra tools on the same way (QMR2=1).
fn graph_env() -> bool {
    match std::env::var("GRAPH") {
        Ok(value) => !value.is_empty() && value != "0",
        Err(_) => false,
    }
}

fn load_key(path: &str) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read the key: {e}"))?;
    let trimmed = text.trim();
    if trimmed.starts_with("-----BEGIN") {
        SigningKey::from_ed25519_pem(trimmed).map_err(|e| e.to_string())
    } else {
        // A raw secret: a sealed chain.
        Ok(SigningKey::from_hmac_secret(trimmed.as_bytes().to_vec()))
    }
}
