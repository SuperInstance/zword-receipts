//! Numbers, dialect coverage and length reporting.
use serde_json::{json, Value};
use zword_receipts::append::{hmac_hex, ChainPolicy};
use zword_receipts::canon::{canonical_json, check_exact};
use zword_receipts::dialect::qmr::{id_of, IdAlg, SigAlg};
use zword_receipts::verify::{verify, verify_with_policy};

/// JavaScript's Number-to-string for finite values below 1e21, from the digits
/// of Rust's exponent form (a second route to the same text).
fn js(f: f64) -> String {
    if f == 0.0 {
        return "0".into();
    }
    let e = format!("{:e}", f.abs());
    let (mantissa, exp) = e.split_once('e').unwrap();
    let mut digits = mantissa.replace('.', "");
    let exp: i32 = exp.parse().unwrap();
    // When `f` lies exactly half way between two shortest texts, Rust takes the
    // upper one and JavaScript the even one.
    let exact = format!("{:.800e}", f.abs());
    let tail = exact.split_once('e').unwrap().0.replace('.', "");
    let tail = tail[digits.len() - 1..].trim_end_matches('0');
    let last = digits.as_bytes()[digits.len() - 1] - b'0';
    if tail.len() == 2 && tail.ends_with('5') && last % 2 == 1 && tail.as_bytes()[0] - b'0' < last {
        digits.pop();
        digits.push(char::from(b'0' + last - 1));
    }
    let mantissa = if digits.len() > 1 {
        format!("{}.{}", &digits[..1], &digits[1..])
    } else {
        digits.clone()
    };
    let body = if exp < -6 {
        format!("{mantissa}e{exp}")
    } else if exp < 0 {
        format!("0.{}{digits}", "0".repeat((-exp - 1) as usize))
    } else if digits.len() as i32 <= exp + 1 {
        format!("{digits}{}", "0".repeat((exp + 1) as usize - digits.len()))
    } else {
        let (a, b) = digits.split_at(exp as usize + 1);
        format!("{a}.{b}")
    };
    format!("{}{body}", if f < 0.0 { "-" } else { "" })
}

#[test]
fn floats_are_written_as_javascript_writes_them() {
    let mut x = 7u64;
    for i in 0..20_000 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let f = (x >> 12) as f64 * 10f64.powi(i % 30 - 25) * if x & 1 == 0 { 1.0 } else { -1.0 };
        if f.fract() == 0.0 && f.abs() >= 9007199254740992.0 {
            continue;
        }
        assert_eq!(canonical_json(&json!(f)), js(f), "{f:e}");
        let back: Value = serde_json::from_str(&canonical_json(&json!(f))).unwrap();
        assert_eq!(back.as_f64(), Some(f));
    }
}

#[test]
fn different_numbers_never_share_a_text_and_inexact_ones_are_refused() {
    let big = [
        json!(1e19),
        json!(1e20),
        json!(i64::MAX),
        json!(1152921504606846976.0_f64),
    ];
    let texts: std::collections::HashSet<String> = big.iter().map(canonical_json).collect();
    assert_eq!(texts.len(), big.len());
    for v in [
        json!(1e19),
        json!(9007199254740992.0_f64),
        json!({"a": [1e300]}),
    ] {
        assert!(check_exact(&v).is_err(), "{v}");
    }
    assert!(check_exact(&json!([u64::MAX, i64::MIN, 0.5, 9007199254740991.0_f64])).is_ok());
}

fn row(prev: &str, seq: u64, body: Value) -> Value {
    let id = id_of(IdAlg::Sha256, seq, prev, &body);
    let sig = hmac_hex(b"k", &format!("qmr1:sig:{id}"));
    json!({"seq": seq, "prev": prev, "body": body, "id": id, "sig": sig})
}

#[test]
fn verifier_reports_length_and_tip_and_refuses_inexact_rows() {
    let policy = ChainPolicy::new(IdAlg::Sha256, SigAlg::Hmac).with_secret(b"k".to_vec());
    let one = row(
        zword_receipts::dialect::qmr::GENESIS_PREV,
        1,
        json!({"kind": "a"}),
    );
    let two = row(one["id"].as_str().unwrap(), 2, json!({"kind": "b"}));
    let full = verify_with_policy(&[one.clone(), two.clone()], &policy);
    let cut = verify_with_policy(std::slice::from_ref(&one), &policy);
    // A shortened chain is intact; only its length and tip give it away.
    assert!(full.chain_ok && full.signature_ok && cut.chain_ok && cut.signature_ok);
    assert_eq!((full.links, cut.links), (2, 1));
    assert_ne!(full.tip, cut.tip);

    let mut bad = two.clone();
    bad["sig"] = json!("00");
    assert!(!verify_with_policy(&[one.clone(), bad], &policy).signature_ok);

    let inexact = row(
        one["id"].as_str().unwrap(),
        2,
        json!({"kind": "b", "n": 1e19}),
    );
    assert!(!verify_with_policy(&[one, inexact], &policy).chain_ok);
}

#[test]
fn every_detected_dialect_gets_a_plain_answer() {
    let ledger = [json!({"hash": "h", "prev_hash": "0"})];
    let v = verify(&ledger, None);
    assert_eq!(v.dialect, "cellledger");
    assert!(!v.chain_ok && v.why.unwrap().contains("not checked"));
}

#[test]
fn a_cleanroom_row_with_an_altered_prev_fails() {
    let vector: Value = serde_json::from_str(include_str!("../vectors/cleanroom-v1.json")).unwrap();
    let mut rows = vector["rows"].as_array().unwrap().clone();
    assert!(verify(&rows, None).chain_ok);
    rows[1]["prev"] = json!("0");
    assert!(!verify(&rows, None).chain_ok);
}
