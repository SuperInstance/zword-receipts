//! The append path: a row someone else signed, checked and linked.
//!
//! The server must not reimplement the seal. Everything that decides whether
//! a row is accepted lives here - its shape, its position, its link, its id,
//! its signature - in the order the fleet server uses, with the same named
//! error codes.
//!
//! The order is the law: structure, then seq, then prev, then id, then
//! signature. A row that fails any of them is never written.

use crate::dialect::qmr::{id_of as qmr_id_of, IdAlg, SigAlg, GENESIS_PREV};
use crate::hash::sha256_hex;
use serde_json::{Map, Value};

/// The five fields every row carries.
pub const REQUIRED_FIELDS: [&str; 5] = ["seq", "prev", "body", "id", "sig"];

/// The one optional field: the signer, named.
pub const OPTIONAL_FIELDS: [&str; 1] = ["sigKeyFp"];

/// A signer the chain trusts.
#[derive(Clone, Debug)]
pub struct TrustedSigner {
    /// The fingerprint: sha256 over the canonical SPKI PEM.
    pub key_id: String,
    /// The public half, in the canonical PEM form.
    pub public_key_pem: String,
    /// What this signer is: producer, model, verifier.
    pub signer_role: String,
}

/// The signers a chain trusts.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    pub signers: Vec<TrustedSigner>,
}

impl TrustStore {
    /// The signer with this fingerprint, if it is trusted.
    pub fn get(&self, key_id: &str) -> Option<&TrustedSigner> {
        self.signers.iter().find(|s| s.key_id == key_id)
    }

    /// Read a trust store from JSON. Two shapes are accepted: the fleet
    /// keyring shape, a map from fingerprint to public key PEM, and this
    /// crate shape, a list of signer objects. A key filed under the wrong
    /// fingerprint is a broken trust root, not a signature failure.
    pub fn from_json(text: &str) -> Result<Self, AppendError> {
        let value: Value = serde_json::from_str(text).map_err(|e| {
            AppendError::new("E_BAD_KEYRING", format!("cannot read the trust store: {e}"))
        })?;
        let mut signers: Vec<TrustedSigner> = Vec::new();
        match &value {
            Value::Object(map) => {
                for (claimed, pem) in map {
                    let pem = pem.as_str().ok_or_else(|| {
                        AppendError::new(
                            "E_BAD_KEYRING",
                            "a trust store entry must hold a public key PEM",
                        )
                    })?;
                    signers.push(signer_from_pem(claimed, pem)?);
                }
            }
            Value::Array(items) => {
                for item in items {
                    let claimed = item.get("key_id").and_then(|v| v.as_str()).ok_or_else(|| {
                        AppendError::new("E_BAD_KEYRING", "a signer needs a key_id")
                    })?;
                    let pem = item
                        .get("public_key_pem")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            AppendError::new("E_BAD_KEYRING", "a signer needs a public_key_pem")
                        })?;
                    let role = item
                        .get("signer_role")
                        .and_then(|v| v.as_str())
                        .unwrap_or("signer");
                    let mut signer = signer_from_pem(claimed, pem)?;
                    signer.signer_role = role.to_string();
                    signers.push(signer);
                }
            }
            _ => {
                return Err(AppendError::new(
                    "E_BAD_KEYRING",
                    "a trust store must be an object of fingerprints, or a list of signers",
                ))
            }
        }
        Ok(TrustStore { signers })
    }
}

/// The chain being appended to, and the rules it is appended under.
#[derive(Clone, Debug)]
pub struct ChainPolicy {
    /// How the id is computed.
    pub id_alg: IdAlg,
    /// How the signature is made.
    pub sig_alg: SigAlg,
    /// The shared secret, when the chain is sealed with hmac-sha256.
    pub secret: Option<Vec<u8>>,
    /// The trusted signers. The first one is the key the chain itself was
    /// written with.
    pub signers: Vec<TrustedSigner>,
}

impl ChainPolicy {
    /// A policy with no signers and no secret: nothing can be appended to it
    /// yet, and nothing can be verified under it.
    pub fn new(id_alg: IdAlg, sig_alg: SigAlg) -> Self {
        ChainPolicy {
            id_alg,
            sig_alg,
            secret: None,
            signers: Vec::new(),
        }
    }

    /// The shared secret of a sealed chain.
    pub fn with_secret(mut self, secret: Vec<u8>) -> Self {
        self.secret = Some(secret);
        self
    }

    /// A trusted signer. The first one added is the key the chain itself was
    /// written with.
    pub fn with_signer(mut self, signer: TrustedSigner) -> Self {
        self.signers.push(signer);
        self
    }
}

/// A refusal, in the fleet named form: a code, a detail, and the row it
/// happened at.
#[derive(Clone, Debug)]
pub struct AppendError {
    pub code: &'static str,
    pub detail: String,
    pub at_seq: Option<u64>,
}

impl AppendError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        AppendError {
            code,
            detail: detail.into(),
            at_seq: None,
        }
    }

    pub fn at(code: &'static str, detail: impl Into<String>, seq: u64) -> Self {
        AppendError {
            code,
            detail: detail.into(),
            at_seq: Some(seq),
        }
    }
}

impl std::fmt::Display for AppendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for AppendError {}

/// What an accepted append produced.
#[derive(Clone, Debug)]
pub struct AppendOutcome {
    pub seq: u64,
    pub id: String,
    pub tip: String,
    pub count: usize,
}

/// Check a row against the chain it claims to extend. Nothing is written
/// unless every check passes.
pub fn validate_row(
    rows: &[Value],
    receipt: &Value,
    policy: &ChainPolicy,
) -> Result<(), AppendError> {
    let Some(object) = receipt.as_object() else {
        return Err(AppendError::new(
            "E_BODY_INVALID",
            "the receipt must be a JSON object",
        ));
    };
    for field in REQUIRED_FIELDS {
        if !object.contains_key(field) {
            return Err(AppendError::new(
                "E_MISSING_FIELD",
                format!("the row is missing the field {field}"),
            ));
        }
    }
    for key in object.keys() {
        if !REQUIRED_FIELDS.contains(&key.as_str()) && !OPTIONAL_FIELDS.contains(&key.as_str()) {
            return Err(AppendError::new(
                "E_UNKNOWN_FIELD",
                format!("the row carries the unknown field {key}"),
            ));
        }
    }
    let Some(seq) = object
        .get("seq")
        .and_then(|s| s.as_u64())
        .filter(|s| *s > 0)
    else {
        let got = object
            .get("seq")
            .map(|v| v.to_string())
            .unwrap_or_else(|| "nothing".to_string());
        return Err(AppendError::new(
            "E_SEQ_MISMATCH",
            format!("seq must be a positive integer, got {got}"),
        ));
    };
    let body = object.get("body").cloned().unwrap_or(Value::Null);
    let Some(body_object) = body.as_object() else {
        return Err(AppendError::new(
            "E_BODY_INVALID",
            "the body must be a JSON object",
        ));
    };
    let kind = body_object
        .get("kind")
        .and_then(|k| k.as_str())
        .unwrap_or("");
    if kind.is_empty() {
        return Err(AppendError::new(
            "E_BODY_INVALID",
            "body.kind must be a non-empty string",
        ));
    }
    if let Err(why) = crate::canon::check_exact(receipt) {
        return Err(AppendError::new("E_BODY_INVALID", why));
    }
    let expected_seq = rows.len() as u64 + 1;
    if seq != expected_seq {
        return Err(AppendError::at(
            "E_SEQ_MISMATCH",
            format!("expected seq {expected_seq}, got {seq} - a replay or a gap"),
            seq,
        ));
    }
    let expected_prev = rows
        .last()
        .and_then(|row| row.get("id"))
        .and_then(|id| id.as_str())
        .unwrap_or(GENESIS_PREV)
        .to_string();
    let prev = object.get("prev").and_then(|p| p.as_str()).unwrap_or("");
    if prev != expected_prev {
        return Err(AppendError::at(
            "E_PREV_MISMATCH",
            format!(
                "expected prev {}, got {}",
                short(&expected_prev),
                short(prev)
            ),
            seq,
        ));
    }
    let expected_id = qmr_id_of(policy.id_alg, seq, prev, &body);
    let submitted_id = object.get("id").and_then(|id| id.as_str()).unwrap_or("");
    if submitted_id != expected_id {
        return Err(AppendError::at(
            "E_HASH_MISMATCH",
            format!(
                "the recomputed id {} does not match the submitted id {}",
                short(&expected_id),
                short(submitted_id)
            ),
            seq,
        ));
    }
    let sig = object.get("sig").and_then(|s| s.as_str()).unwrap_or("");
    verify_signature(policy, object, submitted_id, sig, seq)?;
    Ok(())
}

/// Validate a row and link it into the chain.
pub fn append_row(
    rows: &mut Vec<Value>,
    receipt: Value,
    policy: &ChainPolicy,
) -> Result<AppendOutcome, AppendError> {
    validate_row(rows, &receipt, policy)?;
    let seq = receipt.get("seq").and_then(|s| s.as_u64()).unwrap_or(0);
    let id = receipt
        .get("id")
        .and_then(|id| id.as_str())
        .unwrap_or("")
        .to_string();
    rows.push(receipt);
    Ok(AppendOutcome {
        seq,
        id: id.clone(),
        tip: id,
        count: rows.len(),
    })
}

/// The signature check, last in the order: the row is structurally sound, it
/// sits where it says, it links to the row before it, and its id is the id
/// of its body. What is left is whether the signer is who they claim to be.
fn verify_signature(
    policy: &ChainPolicy,
    object: &Map<String, Value>,
    id: &str,
    sig: &str,
    seq: u64,
) -> Result<(), AppendError> {
    let message = format!("qmr1:sig:{id}");
    match policy.sig_alg {
        SigAlg::Hmac => {
            let Some(secret) = policy.secret.as_ref() else {
                return Err(AppendError::at(
                    "E_BAD_SIGNATURE",
                    "this chain is sealed with hmac-sha256 and no secret was given",
                    seq,
                ));
            };
            if !hmac_matches(secret, &message, sig) {
                return Err(AppendError::at(
                    "E_BAD_SIGNATURE",
                    "the HMAC over the id does not match - the wrong secret, or an altered id",
                    seq,
                ));
            }
            Ok(())
        }
        SigAlg::Ed25519 => {
            if !is_lower_hex(sig, 128) {
                return Err(AppendError::at(
                    "E_BAD_SIGNATURE",
                    "the signature is not 128 lowercase hex characters",
                    seq,
                ));
            }
            match object.get("sigKeyFp").and_then(|f| f.as_str()) {
                Some(claimed) => {
                    if !is_lower_hex(claimed, 64) {
                        return Err(AppendError::at(
                            "E_SIGNER_MALFORMED",
                            "sigKeyFp must be 64 lowercase hex characters",
                            seq,
                        ));
                    }
                    let Some(signer) = policy.signers.iter().find(|s| s.key_id == claimed) else {
                        return Err(AppendError::at(
                            "E_UNKNOWN_SIGNER",
                            format!(
                                "no trusted key bears the fingerprint {claimed} - an unverifiable signer is an unknown signer"
                            ),
                            seq,
                        ));
                    };
                    match ed25519_verify(&signer.public_key_pem, &message, sig) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(AppendError::at(
                            "E_BAD_SIGNATURE",
                            format!("the signature does not verify under the key {claimed}"),
                            seq,
                        )),
                        Err(why) => Err(AppendError::at("E_BAD_SIGNATURE", why, seq)),
                    }
                }
                None => {
                    for signer in &policy.signers {
                        if matches!(
                            ed25519_verify(&signer.public_key_pem, &message, sig),
                            Ok(true)
                        ) {
                            return Ok(());
                        }
                    }
                    Err(AppendError::at(
                        "E_BAD_SIGNATURE",
                        "the signature verifies under no trusted key",
                        seq,
                    ))
                }
            }
        }
    }
}

/// The canonical public key PEM: the same bytes every time, whatever line
/// endings or trailing space the caller brought.
pub fn canonical_pem(pem: &str) -> Result<String, String> {
    use ed25519_dalek::VerifyingKey;
    use pkcs8::{DecodePublicKey, EncodePublicKey};
    let key = VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| format!("cannot read the public key: {e}"))?;
    key.to_public_key_pem(pkcs8::LineEnding::LF)
        .map_err(|e| format!("cannot re-encode the public key: {e}"))
}

/// The fingerprint law: sha256 over the canonical SPKI PEM.
pub fn key_id_of(pem: &str) -> Result<String, String> {
    Ok(sha256_hex(canonical_pem(pem)?.as_bytes()))
}

fn signer_from_pem(claimed: &str, pem: &str) -> Result<TrustedSigner, AppendError> {
    let canonical = canonical_pem(pem).map_err(|e| {
        AppendError::new("E_BAD_KEYRING", format!("cannot read the public key: {e}"))
    })?;
    let real = sha256_hex(canonical.as_bytes());
    if claimed != real {
        return Err(AppendError::new(
            "E_BAD_KEYRING",
            format!(
                "the trust store is mislabeled: the key bears the fingerprint {real}, not {claimed}"
            ),
        ));
    }
    Ok(TrustedSigner {
        key_id: real,
        public_key_pem: canonical,
        signer_role: "signer".to_string(),
    })
}

/// hmac-sha256 over a message, hex.
pub fn hmac_hex(secret: &[u8], message: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(secret).expect("hmac takes a key of any length");
    mac.update(message.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Check a lowercase-hex hmac-sha256, comparing in constant time.
pub(crate) fn hmac_matches(secret: &[u8], message: &str, sig_hex: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    if !is_lower_hex(sig_hex, 64) {
        return false;
    }
    let Some(bytes) = hex_bytes(sig_hex) else {
        return false;
    };
    let mut mac = <Hmac<Sha256>>::new_from_slice(secret).expect("hmac takes a key of any length");
    mac.update(message.as_bytes());
    mac.verify_slice(&bytes).is_ok()
}

/// Verify an ed25519 signature over a message, given the signers public PEM.
pub fn ed25519_verify(pem: &str, message: &str, sig_hex: &str) -> Result<bool, String> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| format!("cannot read the public key: {e}"))?;
    let bytes = hex_bytes(sig_hex).ok_or("the signature is not hex")?;
    let bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "the signature is not 64 bytes".to_string())?;
    Ok(key
        .verify(message.as_bytes(), &Signature::from_bytes(&bytes))
        .is_ok())
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::with_capacity(chars.len() / 2);
    for pair in chars.chunks(2) {
        let s: String = pair.iter().collect();
        out.push(u8::from_str_radix(&s, 16).ok()?);
    }
    Some(out)
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn short(text: &str) -> String {
    let mut out: String = text.chars().take(12).collect();
    if text.chars().count() > 12 {
        out.push('…');
    }
    out
}
