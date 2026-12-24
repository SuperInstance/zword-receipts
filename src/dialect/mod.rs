//! The dialect layer: one trait, four implementations, chosen by configuration.
//!
//! The trait is the implementation; the contract is the byte spec in `spec/`
//! and the conformance vectors in `vectors/`.

use crate::hash::sha256_hex;
use crate::model::SweepSlice;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde_json::{Map, Value};
use std::fmt;

pub mod cellledger;
pub mod cleanroom;
pub mod qmr;
pub mod stone;

pub use cellledger::CellLedgerBridge;

/// Who may verify a chain. The two tiers of doc 28: an open chain is evidence
/// to anyone, a sealed chain is evidence inside the room that produced it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    Open,
    Sealed,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Open => "open",
            Tier::Sealed => "sealed",
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "open" => Ok(Tier::Open),
            "sealed" => Ok(Tier::Sealed),
            other => Err(Error::Config(format!("unknown tier '{other}'"))),
        }
    }
}

/// Everything that can go wrong, in the layer's own words.
#[derive(Debug)]
pub enum Error {
    Config(String),
    Input(String),
    Format(String),
    Key(String),
    Unsupported(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, text) = match self {
            Error::Config(t) => ("config", t),
            Error::Input(t) => ("input", t),
            Error::Format(t) => ("format", t),
            Error::Key(t) => ("key", t),
            Error::Unsupported(t) => ("unsupported", t),
        };
        write!(f, "{kind}: {text}")
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// The signing material a producer holds.
#[derive(Clone)]
pub enum SigningKey {
    /// An asymmetric key. The keyring publishes its SPKI PEM, so anyone with
    /// the chain file can verify.
    Ed25519(Box<ed25519_dalek::SigningKey>),
    /// A shared secret. Verifying needs the secret, and holding it also grants
    /// signing - so a chain sealed this way is sealed, never open.
    Hmac(Vec<u8>),
}

impl SigningKey {
    /// Load an ed25519 key from a PKCS8 PEM.
    pub fn from_ed25519_pem(pem: &str) -> Result<Self> {
        let key = ed25519_dalek::SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| Error::Key(format!("cannot read the private key: {e}")))?;
        Ok(SigningKey::Ed25519(Box::new(key)))
    }

    /// A key from a fixed seed. For conformance vectors only: a published
    /// seed makes the vectors reproducible, and a conformance key is not a
    /// producer key.
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Self {
        SigningKey::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(seed)))
    }

    /// A symmetric key.
    pub fn from_hmac_secret(secret: Vec<u8>) -> Self {
        SigningKey::Hmac(secret)
    }

    /// Mint a fresh ed25519 key.
    pub fn generate_ed25519() -> Result<Self> {
        use rand_core::OsRng;
        let key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        Ok(SigningKey::Ed25519(Box::new(key)))
    }

    /// The key's identifier. For an asymmetric key this is the sha256 of the
    /// SPKI PEM - the fingerprint a verifier can look up. For a symmetric key
    /// it is a non-reversible label; the secret is never printed or stored.
    pub fn key_id(&self) -> String {
        match self {
            SigningKey::Ed25519(_) => sha256_hex(self.public_pem().unwrap_or_default().as_bytes()),
            SigningKey::Hmac(secret) => {
                let mut salted = b"zword-receipts:hmac-key:".to_vec();
                salted.extend_from_slice(secret);
                format!("hmac-fp:{}", &sha256_hex(&salted)[..32])
            }
        }
    }

    /// The public half, when the key has one.
    pub fn public_pem(&self) -> Option<String> {
        match self {
            SigningKey::Ed25519(key) => Some(
                key.verifying_key()
                    .to_public_key_pem(pkcs8::LineEnding::LF)
                    .ok()?,
            ),
            SigningKey::Hmac(_) => None,
        }
    }

    /// The private key in PKCS8 PEM, for the producer to keep.
    pub fn private_pem(&self) -> Option<String> {
        match self {
            SigningKey::Ed25519(key) => {
                let pem = key.to_pkcs8_pem(pkcs8::LineEnding::LF).ok()?;
                Some(pem.as_str().to_string())
            }
            SigningKey::Hmac(_) => None,
        }
    }

    /// The signature algorithm this key produces.
    pub fn alg(&self) -> &'static str {
        match self {
            SigningKey::Ed25519(_) => "ed25519",
            SigningKey::Hmac(_) => "hmac-sha256",
        }
    }

    /// Sign with whatever this key is.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            SigningKey::Ed25519(key) => {
                use ed25519_dalek::Signer;
                Ok(key.sign(message).to_bytes().to_vec())
            }
            SigningKey::Hmac(secret) => {
                use hmac::{Hmac, Mac};
                let mut mac = <Hmac<sha2::Sha256>>::new_from_slice(secret)
                    .map_err(|e| Error::Key(format!("cannot use the secret: {e}")))?;
                mac.update(message);
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }

    /// Sign with an asymmetric key only.
    pub fn sign_asymmetric(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            SigningKey::Ed25519(_) => self.sign(message),
            SigningKey::Hmac(_) => Err(Error::Key(
                "this dialect needs an asymmetric key: a symmetric key cannot carry an open chain"
                    .into(),
            )),
        }
    }
}

/// What the producer is doing.
pub struct EmitContext {
    pub producer: String,
    pub key: SigningKey,
    /// Milliseconds since the epoch, for the dialects whose format carries a
    /// timestamp. The layer's own dialects carry none: wall-clock inside
    /// hashed content is forbidden.
    pub ts: u64,
    /// The bridge for the dialects that delegate to a format this crate does
    /// not own. `cellledger` needs one; the others ignore it.
    pub bridge: Option<Box<dyn CellLedgerBridge>>,
}

/// The published half of a key: enough to verify, never enough to sign.
#[derive(Clone, Debug)]
pub struct Keyring {
    pub alg: String,
    pub key_id: String,
    pub signer_role: String,
    pub public_key_pem: Option<String>,
    pub dialect: String,
    pub tier: Tier,
}

/// A receipt chain.
#[derive(Clone, Debug)]
pub struct Chain {
    pub dialect: String,
    pub tier: Tier,
    pub rows: Vec<Value>,
    pub tip: String,
    pub keyring: Option<Keyring>,
    /// Whether this chain may be written to a file. A sealed chain must not be
    /// exported (doc 28, R7).
    pub exportable: bool,
}

/// One dialect. The contract is the byte spec; this is the shape of it.
pub trait Dialect {
    /// The dialect's name, as it appears in a config and in a keyring.
    fn id(&self) -> &'static str;
    /// The tier this dialect produces. Fixed per dialect: the tier is not a
    /// flag a producer can flip.
    fn tier(&self) -> Tier;
    /// Turn a slice into a chain. The context is mutable because the
    /// dialects that delegate to a format this crate does not own hold a
    /// mutable bridge in it.
    fn emit(&self, slice: &SweepSlice, ctx: &mut EmitContext) -> Result<Chain>;
}

/// The configuration that selects a dialect.
#[derive(Clone, Debug)]
pub struct DialectConfig {
    pub dialect: String,
    pub options: Map<String, Value>,
}

impl DialectConfig {
    pub fn from_json(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text)
            .map_err(|e| Error::Config(format!("cannot read the config: {e}")))?;
        let dialect = value
            .get("dialect")
            .and_then(|d| d.as_str())
            .ok_or_else(|| Error::Config("the config names no dialect".into()))?
            .to_string();
        let options = value
            .get("options")
            .and_then(|o| o.as_object())
            .cloned()
            .unwrap_or_default();
        Ok(DialectConfig { dialect, options })
    }

    pub fn option(&self, key: &str) -> Option<&Value> {
        self.options.get(key)
    }

    pub fn producer(&self) -> &str {
        self.option("producer")
            .and_then(|v| v.as_str())
            .unwrap_or("zword-receipts")
    }

    pub fn ts(&self) -> u64 {
        self.option("ts").and_then(|v| v.as_u64()).unwrap_or(0)
    }

    /// Build the dialect this config names.
    pub fn build(&self, _key: &SigningKey) -> Result<Box<dyn Dialect>> {
        match self.dialect.as_str() {
            "stone-v1" => Ok(Box::new(stone::Stone)),
            "qmr1" => Ok(Box::new(qmr::Qmr::new(self)?)),
            "cleanroom-v1" => Ok(Box::new(cleanroom::Cleanroom::new(self)?)),
            "cellledger" => Ok(Box::new(cellledger::CellLedger::new(self)?)),
            other => Err(Error::Config(format!("unknown dialect '{other}'"))),
        }
    }
}
