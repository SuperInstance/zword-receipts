//! The server state: the two chains, the keys, and the policies.
//!
//! The server holds two chains and never mixes them:
//!
//! | chain | what it is | who writes it |
//! |---|---|---|
//! | `run` | the chain of the run being exposed | the server, and the signers the keyring trusts |
//! | `own` | the organ own chain: one row per verification performed | the server only |
//!
//! The rule that makes the exit test true: a verification row is written to
//! `own`, never to the chain being verified. Auditing a chain never changes
//! it.

use serde_json::{json, Value};
use std::path::PathBuf;

use zword_receipts::append::{self, ChainPolicy, TrustedSigner};
use zword_receipts::canon::strip_nulls;
use zword_receipts::dialect::qmr::{IdAlg, Qmr, SigAlg, GENESIS_PREV};
use zword_receipts::dialect::{EmitContext, SigningKey};
use zword_receipts::store::{self, Store};
use zword_receipts::verify::{self, Verdict};

/// Which chain a call is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainRef {
    Run,
    Own,
    Path(PathBuf),
}

impl ChainRef {
    /// The name the chain is addressed by.
    pub fn label(&self) -> String {
        match self {
            ChainRef::Run => "run".to_string(),
            ChainRef::Own => "own".to_string(),
            ChainRef::Path(path) => path.display().to_string(),
        }
    }
}

/// The server: its chains, its key, and the signers it trusts.
pub struct Server {
    pub name: String,
    pub version: String,
    pub run_path: PathBuf,
    pub own_path: PathBuf,
    /// The servers own signing key. It signs the verification rows it writes
    /// into its own chain.
    pub key: SigningKey,
    /// The signers the keyring trusts, beyond the server own key.
    pub trust: Vec<TrustedSigner>,
    pub id_alg: IdAlg,
    pub sig_alg: SigAlg,
    /// The shared secret, when the chain is sealed with hmac-sha256.
    pub secret: Option<Vec<u8>>,
    /// Whether the graph tool is offered. Off means the upstream's exact
    /// three-tool surface, which is what the interoperability check runs
    /// against.
    pub graph: bool,
}

impl Server {
    /// Which chain a call names. `run` and `own` are the two the server holds;
    /// anything else is a path to a chain file.
    pub fn resolve(&self, name: Option<&str>) -> ChainRef {
        match name {
            None | Some("run") => ChainRef::Run,
            Some("own") => ChainRef::Own,
            Some(path) => ChainRef::Path(PathBuf::from(path)),
        }
    }

    /// Where a chain lives on disk.
    pub fn path_of(&self, chain: &ChainRef) -> PathBuf {
        match chain {
            ChainRef::Run => self.run_path.clone(),
            ChainRef::Own => self.own_path.clone(),
            ChainRef::Path(path) => path.clone(),
        }
    }

    /// Read a chain from disk.
    pub fn load(&self, chain: &ChainRef) -> Result<Store, String> {
        store::load(&self.path_of(chain))
    }

    /// The signers a chain is verified under: the server own key, the key the
    /// chain itself publishes, and the signers the keyring trusts.
    pub fn signers_for(&self, chain: &ChainRef) -> Vec<TrustedSigner> {
        let mut out: Vec<TrustedSigner> = Vec::new();
        if let Some(pem) = self.key.public_pem() {
            out.push(TrustedSigner {
                key_id: self.key.key_id(),
                public_key_pem: pem,
                signer_role: "server".to_string(),
            });
        }
        if let Some(pem) = self.published_key(chain) {
            if let Ok(key_id) = append::key_id_of(&pem) {
                out.push(TrustedSigner {
                    key_id,
                    public_key_pem: pem,
                    signer_role: "producer".to_string(),
                });
            }
        }
        out.extend(self.trust.iter().cloned());
        out
    }

    /// The policy a chain is appended to and verified under.
    pub fn policy_for(&self, chain: &ChainRef) -> ChainPolicy {
        let mut policy = ChainPolicy::new(self.id_alg, self.sig_alg);
        if let Some(secret) = &self.secret {
            policy = policy.with_secret(secret.clone());
        }
        for signer in self.signers_for(chain) {
            policy = policy.with_signer(signer);
        }
        policy
    }

    /// The public key the chain itself publishes, in the keyring file that
    /// sits beside it.
    fn published_key(&self, chain: &ChainRef) -> Option<String> {
        let path = self.path_of(chain);
        let dir = path.parent()?;
        let keyring = dir.join("keyring.json");
        let text = std::fs::read_to_string(keyring).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        value
            .get("public_key_pem")
            .and_then(|pem| pem.as_str())
            .map(|pem| pem.to_string())
    }

    /// The public key to audit a chain under, when it is not a qmr1 chain:
    /// the keyring the caller names, or the one beside the chain.
    fn audit_key(&self, chain: &ChainRef, keyring: Option<&str>) -> Option<String> {
        if let Some(path) = keyring {
            let text = std::fs::read_to_string(path).ok()?;
            let value: Value = serde_json::from_str(&text).ok()?;
            if let Some(pem) = value.get("public_key_pem").and_then(|p| p.as_str()) {
                return Some(pem.to_string());
            }
            // A keyring may also be a map of fingerprints to public keys.
            if let Some(map) = value.as_object() {
                for pem in map.values() {
                    if let Some(pem) = pem.as_str() {
                        return Some(pem.to_string());
                    }
                }
            }
            return None;
        }
        self.published_key(chain)
    }

    /// Audit a chain: the two verdicts, never one.
    pub fn audit(&self, chain: &ChainRef, rows: &[Value], keyring: Option<&str>) -> Verdict {
        match verify::detect(rows) {
            Some("qmr1") => verify::verify_with_policy(rows, &self.policy_for(chain)),
            _ => verify::verify(rows, self.audit_key(chain, keyring).as_deref()),
        }
    }

    /// Sign one row with the servers own key.
    fn make_row(&self, seq: u64, prev: &str, body: Value) -> Result<(Value, String), String> {
        let qmr = Qmr {
            id_alg: self.id_alg,
            sig_alg: self.sig_alg,
        };
        let ctx = EmitContext {
            producer: self.name.clone(),
            key: self.key.clone(),
            ts: 0,
            bridge: None,
        };
        let (mut row, id) = qmr.row(seq, prev, &body, &ctx).map_err(|e| e.to_string())?;
        if self.sig_alg == SigAlg::Ed25519 {
            // The row names its signer. The id covers the body only, so this
            // does not change the id.
            if let Some(object) = row.as_object_mut() {
                object.insert("sigKeyFp".to_string(), json!(self.key.key_id()));
            }
        }
        Ok((row, id))
    }

    /// Open the servers own chain, with its header row, if it is not open
    /// yet. The chain is only ever added to.
    pub fn open_own_chain(&self) -> Result<(), String> {
        let loaded = store::load(&self.own_path)?;
        if !loaded.rows.is_empty() {
            return Ok(());
        }
        let body = json!({
            "kind": "receipt.header",
            "tier": "open",
            "alg": "qmr1",
            "subject": {
                "organ": self.name,
                "version": self.version,
                "role": "verifier",
            },
        });
        let (row, _) = self.make_row(1, GENESIS_PREV, body)?;
        store::append_row(&self.own_path, &row)
    }

    /// Record a verdict in the servers own chain. Never in the chain that was
    /// audited.
    pub fn record_verification(
        &self,
        subject: &ChainRef,
        verdict: &Verdict,
    ) -> Result<(u64, String), String> {
        let loaded = store::load(&self.own_path)?;
        if !loaded.corrupted_lines.is_empty() {
            return Err(format!(
                "the own chain holds a line that does not parse: {:?}",
                loaded.corrupted_lines
            ));
        }
        let seq = loaded.rows.len() as u64 + 1;
        let prev = loaded.tip().unwrap_or(GENESIS_PREV).to_string();
        let mut body = json!({
            "kind": "receipt.verification",
            "subject": {
                "chain": subject.label(),
                "dialect": verdict.dialect,
                "tip": verdict.tip,
                "count": verdict.links,
            },
            "verdicts": {
                "chain_ok": verdict.chain_ok,
                "signature_ok": verdict.signature_ok,
                "covers_tip": verdict.covers_tip,
            },
            "why": verdict.why,
            "signature_why": verdict.signature_why,
            "signer_role": "verifier",
        });
        // The writer rule: a row is defined by the fields it carries.
        strip_nulls(&mut body);
        let (row, id) = self.make_row(seq, &prev, body)?;
        store::append_row(&self.own_path, &row)?;
        Ok((seq, id))
    }

    /// Seed the demo receipts into an empty run chain. Only ever into an
    /// empty chain: the store is append-only and never truncated.
    pub fn seed_demo(&self) -> Result<(), String> {
        let loaded = store::load(&self.run_path)?;
        if !loaded.corrupted_lines.is_empty() {
            return Err(format!(
                "refusing to seed a store that holds a line that does not parse: {:?}",
                loaded.corrupted_lines
            ));
        }
        if !loaded.rows.is_empty() {
            return Ok(());
        }
        // The demo receipts name the binary and the sweep they came from, the
        // way the layer's own receipts do: a row that names nothing is a row
        // the graph cannot address, and the demo should not be one.
        let bodies = [
            json!({"kind": "receipt.chain.genesis", "ts": "2026-12-24T00:00:00Z", "note": "the receipt chain of this run was opened", "alg": "qmr1"}),
            json!({"kind": "result.function", "ts": "2026-12-24T00:00:00Z", "actor": "zword", "binary_id": "demo-binary", "sweep_id": "demo-sweep", "address": "0x1bc", "claim": "a function was swept", "refs": ["zword"]}),
            json!({"kind": "result.function", "ts": "2026-12-24T00:00:00Z", "actor": "zword", "binary_id": "demo-binary", "sweep_id": "demo-sweep", "address": "0x1f4", "claim": "a function was swept", "refs": ["zword"]}),
            json!({"kind": "result.blindspot", "ts": "2026-12-24T00:00:00Z", "actor": "zword", "binary_id": "demo-binary", "sweep_id": "demo-sweep", "gap": "unexplored_ranges", "claim": "the run could not see these bytes", "refs": ["zword"]}),
            json!({"kind": "receipt.chain.checkpoint", "ts": "2026-12-24T00:00:00Z", "actor": "zword-receipts-mcp", "claim": "the chain is open for append", "refs": ["zword-receipts"]}),
        ];
        let mut prev = GENESIS_PREV.to_string();
        for (index, body) in bodies.iter().enumerate() {
            let seq = index as u64 + 1;
            let (row, id) = self.make_row(seq, &prev, body.clone())?;
            store::append_row(&self.run_path, &row)?;
            prev = id;
        }
        Ok(())
    }
}
