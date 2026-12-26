//! Re-deriving a chain: the layer's own verdicts.
//!
//! Two verdicts, never one: the chain can be intact and the signature can be
//! bad. A verifier that reports "verified" for both at once is the thing this
//! crate exists to avoid.

use crate::append::ChainPolicy;
use crate::canon::{canonical_json, check_exact};
use crate::dialect::qmr::SigAlg;
use crate::dialect::stone;
use crate::hash::sha256_hex;
use serde_json::Value;

/// The canonical verdict.
#[derive(Clone, Debug)]
pub struct Verdict {
    pub dialect: String,
    pub chain_ok: bool,
    pub signature_ok: bool,
    pub covers_tip: bool,
    pub tip: Option<String>,
    pub links: usize,
    pub why: Option<String>,
    pub signature_why: Option<String>,
}

/// Which dialect a chain is in.
pub fn detect(rows: &[Value]) -> Option<&'static str> {
    let first = rows.first()?;
    let kind = first.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    if kind == "stone.header" {
        return Some("stone-v1");
    }
    if first.get("id").is_some() {
        // qmr1 carries a body object; cleanroom-v1 carries the body as a string.
        return match first.get("body") {
            Some(Value::String(_)) => Some("cleanroom-v1"),
            _ => Some("qmr1"),
        };
    }
    if first.get("hash").is_some() && first.get("prev_hash").is_some() {
        return Some("cellledger");
    }
    None
}

/// Verify a chain.
pub fn verify(rows: &[Value], public_key_pem: Option<&str>) -> Verdict {
    if let Some(refused) = inexact(rows) {
        return refused;
    }
    let dialect = detect(rows).unwrap_or("unknown");
    match dialect {
        "stone-v1" => verify_stone(rows, public_key_pem),
        "qmr1" => verify_qmr(rows, public_key_pem),
        "cleanroom-v1" => verify_cleanroom(rows),
        "cellledger" => refusal(
            rows,
            "cellledger chains are not checked here: use quilt-rust's CellLedger::verify_chain",
        ),
        _ => Verdict {
            dialect: dialect.to_string(),
            chain_ok: false,
            signature_ok: false,
            covers_tip: false,
            tip: None,
            links: rows.len(),
            why: Some("undetectable dialect".into()),
            signature_why: None,
        },
    }
}

/// Verify a chain under an explicit policy.
///
/// A chain with more than one signer - the producer rows and the rows a
/// model added - verifies only when every row verifies under a key the chain
/// trusts. The policy says which keys those are, and how the ids and the
/// signatures are made.
pub fn verify_with_policy(rows: &[Value], policy: &ChainPolicy) -> Verdict {
    if let Some(refused) = inexact(rows) {
        return refused;
    }
    match detect(rows) {
        Some("qmr1") => verify_qmr_with_policy(rows, policy),
        Some("cleanroom-v1") => verify_cleanroom(rows),
        _ => verify(rows, None),
    }
}

fn refusal(rows: &[Value], why: &str) -> Verdict {
    Verdict {
        dialect: detect(rows).unwrap_or("unknown").to_string(),
        chain_ok: false,
        signature_ok: false,
        covers_tip: false,
        tip: None,
        links: rows.len(),
        why: Some(why.to_string()),
        signature_why: None,
    }
}

/// A chain holding a number without an exact canonical text is not verified.
fn inexact(rows: &[Value]) -> Option<Verdict> {
    let why = rows.iter().find_map(|row| check_exact(row).err())?;
    Some(refusal(rows, &why))
}

fn verify_qmr_with_policy(rows: &[Value], policy: &ChainPolicy) -> Verdict {
    let mut chain_ok = true;
    let mut why = None;
    let mut prev = crate::dialect::qmr::GENESIS_PREV.to_string();
    let mut last_id = prev.clone();
    for (index, row) in rows.iter().enumerate() {
        let seq = row
            .get("seq")
            .and_then(|s| s.as_u64())
            .unwrap_or(index as u64 + 1);
        let body = row.get("body").cloned().unwrap_or(Value::Null);
        let row_prev = row.get("prev").and_then(|p| p.as_str()).unwrap_or("");
        if row_prev != prev {
            chain_ok = false;
            why = Some(format!("prev mismatch at row {index}"));
            break;
        }
        let expected = crate::dialect::qmr::id_of(policy.id_alg, seq, row_prev, &body);
        let stored = row.get("id").and_then(|i| i.as_str()).unwrap_or("");
        if stored != expected {
            chain_ok = false;
            why = Some(format!("id mismatch at row {index}"));
            break;
        }
        prev = expected.clone();
        last_id = expected;
    }
    let (signature_ok, signature_why, covers_tip) = if chain_ok {
        verify_qmr_signatures(rows, policy)
    } else {
        (
            false,
            Some("the chain breaks before the signatures can be read".to_string()),
            false,
        )
    };
    Verdict {
        dialect: "qmr1".into(),
        chain_ok,
        signature_ok,
        covers_tip,
        tip: Some(last_id),
        links: rows.len(),
        why,
        signature_why,
    }
}

/// The signatures, row by row. A row that names its signer is checked under
/// that signer; a row that does not is checked under every key the chain
/// trusts. A row signed by a key the chain does not trust fails.
fn verify_qmr_signatures(rows: &[Value], policy: &ChainPolicy) -> (bool, Option<String>, bool) {
    for (index, row) in rows.iter().enumerate() {
        let id = row.get("id").and_then(|i| i.as_str()).unwrap_or("");
        let sig = row.get("sig").and_then(|s| s.as_str()).unwrap_or("");
        let message = format!("qmr1:sig:{id}");
        let ok = match policy.sig_alg {
            SigAlg::Hmac => match policy.secret.as_ref() {
                Some(secret) => crate::append::hmac_matches(secret, &message, sig),
                None => false,
            },
            SigAlg::Ed25519 => match row.get("sigKeyFp").and_then(|f| f.as_str()) {
                Some(claimed) => match policy.signers.iter().find(|s| s.key_id == claimed) {
                    Some(signer) => {
                        crate::append::ed25519_verify(&signer.public_key_pem, &message, sig)
                            .unwrap_or(false)
                    }
                    None => false,
                },
                None => policy.signers.iter().any(|signer| {
                    crate::append::ed25519_verify(&signer.public_key_pem, &message, sig)
                        .unwrap_or(false)
                }),
            },
        };
        if !ok {
            return (
                false,
                Some(format!("the signature at row {index} does not verify")),
                false,
            );
        }
    }
    (true, None, true)
}

fn verify_stone(rows: &[Value], public_key_pem: Option<&str>) -> Verdict {
    let mut chain_ok = true;
    let mut why = None;
    let mut prev = stone::GENESIS.to_string();
    for (index, row) in rows.iter().enumerate() {
        let expected = stone::hash_of(row, &prev);
        let stored = row.get("row_hash").and_then(|h| h.as_str()).unwrap_or("");
        if stored != expected {
            chain_ok = false;
            why = Some(if stone::is_annotation(row) {
                format!("annotation hash mismatch at row {index}")
            } else {
                format!("hash mismatch at row {index}")
            });
            break;
        }
        if !stone::is_annotation(row) {
            prev = expected;
        }
    }
    let tip = stone::body_tip(rows);
    let (signature_ok, signature_why, covers_tip) =
        verify_stone_signature(rows, &tip, public_key_pem);
    Verdict {
        dialect: "stone-v1".into(),
        chain_ok,
        signature_ok,
        covers_tip,
        tip: Some(tip),
        links: rows.len(),
        why,
        signature_why,
    }
}

fn verify_stone_signature(
    rows: &[Value],
    tip: &str,
    public_key_pem: Option<&str>,
) -> (bool, Option<String>, bool) {
    let sign_row = rows
        .iter()
        .find(|r| r.get("kind").and_then(|k| k.as_str()) == Some("stone.sign"));
    let Some(sign_row) = sign_row else {
        return (false, Some("no signature row stapled".into()), false);
    };
    let signed_tip = sign_row.get("tip").and_then(|t| t.as_str()).unwrap_or("");
    if signed_tip != tip {
        return (
            false,
            Some("the signature does not cover the chain tip".into()),
            false,
        );
    }
    let Some(pem) = public_key_pem else {
        return (false, Some("no public key to verify with".into()), false);
    };
    let sig_hex = sign_row.get("sig").and_then(|s| s.as_str()).unwrap_or("");
    let bytes = match hex_bytes(sig_hex) {
        Some(b) => b,
        None => return (false, Some("the signature is not hex".into()), false),
    };
    let mut message = b"stone-v2".to_vec();
    message.extend_from_slice(tip.as_bytes());
    match verify_ed25519(&message, &bytes, pem) {
        Ok(true) => (true, None, true),
        Ok(false) => (false, Some("signature invalid for this tip".into()), false),
        Err(why) => (false, Some(why), false),
    }
}

fn verify_qmr(rows: &[Value], public_key_pem: Option<&str>) -> Verdict {
    let mut chain_ok = true;
    let mut why = None;
    let mut prev = crate::dialect::qmr::GENESIS_PREV.to_string();
    let mut last_id = prev.clone();
    for (index, row) in rows.iter().enumerate() {
        let seq = row
            .get("seq")
            .and_then(|s| s.as_u64())
            .unwrap_or(index as u64 + 1);
        let body = row.get("body").cloned().unwrap_or(Value::Null);
        let row_prev = row.get("prev").and_then(|p| p.as_str()).unwrap_or("");
        if row_prev != prev {
            chain_ok = false;
            why = Some(format!("prev mismatch at row {index}"));
            break;
        }
        let preimage = format!("qmr1:{seq}:{prev}:{}", canonical_json(&body));
        let expected = sha256_hex(preimage.as_bytes());
        let stored = row.get("id").and_then(|i| i.as_str()).unwrap_or("");
        if stored != expected {
            chain_ok = false;
            why = Some(format!("id mismatch at row {index}"));
            break;
        }
        prev = expected.clone();
        last_id = expected;
    }
    let (signature_ok, signature_why, covers_tip) = match public_key_pem {
        Some(pem) => {
            let mut ok = true;
            let mut reason = None;
            for (index, row) in rows.iter().enumerate() {
                let id = row.get("id").and_then(|i| i.as_str()).unwrap_or("");
                let sig_hex = row.get("sig").and_then(|s| s.as_str()).unwrap_or("");
                let Some(bytes) = hex_bytes(sig_hex) else {
                    ok = false;
                    reason = Some(format!("the signature at row {index} is not hex"));
                    break;
                };
                match verify_ed25519(format!("qmr1:sig:{id}").as_bytes(), &bytes, pem) {
                    Ok(true) => {}
                    Ok(false) => {
                        ok = false;
                        reason = Some(format!("signature invalid at row {index}"));
                        break;
                    }
                    Err(why) => {
                        ok = false;
                        reason = Some(why);
                        break;
                    }
                }
            }
            (ok, reason, ok)
        }
        None => (
            false,
            Some("no public key to verify with; a symmetric chain is sealed".into()),
            false,
        ),
    };
    Verdict {
        dialect: "qmr1".into(),
        chain_ok,
        signature_ok,
        covers_tip,
        tip: Some(last_id),
        links: rows.len(),
        why,
        signature_why,
    }
}

fn verify_cleanroom(rows: &[Value]) -> Verdict {
    let mut chain_ok = true;
    let mut why = None;
    let mut prev = crate::dialect::cleanroom::GENESIS_PREV.to_string();
    let mut last_id = prev.clone();
    for (index, row) in rows.iter().enumerate() {
        let seq = row
            .get("seq")
            .and_then(|s| s.as_u64())
            .unwrap_or(index as u64 + 1);
        let bytes = row.get("body").and_then(|b| b.as_str()).unwrap_or("");
        if row.get("prev").and_then(|p| p.as_str()) != Some(prev.as_str()) {
            chain_ok = false;
            why = Some(format!("prev mismatch at row {index}"));
            break;
        }
        let preimage = format!("cleanroom-v1:{seq}:{prev}:{bytes}");
        let expected = sha256_hex(preimage.as_bytes());
        let stored = row.get("id").and_then(|i| i.as_str()).unwrap_or("");
        if stored != expected {
            chain_ok = false;
            why = Some(format!("id mismatch at row {index}"));
            break;
        }
        prev = expected.clone();
        last_id = expected;
    }
    Verdict {
        dialect: "cleanroom-v1".into(),
        chain_ok,
        // A sealed chain is verified inside the room, with the secret. Outside
        // it, there is nothing to verify with.
        signature_ok: false,
        covers_tip: false,
        tip: Some(last_id),
        links: rows.len(),
        why,
        signature_why: Some("sealed: the signature needs the room's secret".into()),
    }
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let chars: Vec<char> = text.chars().collect();
    for pair in chars.chunks(2) {
        let s: String = pair.iter().collect();
        if !pair.iter().all(char::is_ascii_hexdigit) {
            return None;
        }
        out.push(u8::from_str_radix(&s, 16).ok()?);
    }
    Some(out)
}

fn verify_ed25519(message: &[u8], signature: &[u8], pem: &str) -> Result<bool, String> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| format!("cannot read the public key: {e}"))?;
    let bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| "the signature is not 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&bytes);
    Ok(key.verify(message, &signature).is_ok())
}
