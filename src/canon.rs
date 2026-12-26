//! The canonical JSON form, specified in bytes.
//!
//! The rules, in full:
//!
//! 1. no whitespace;
//! 2. object keys sorted by UTF-8 byte order, recursively; arrays keep order;
//! 3. **null-valued fields are kept** and serialise as `null`;
//! 4. integers render as integers; floats render in JavaScript's shortest
//!    round-trip form, so a whole float loses its marker (`85.0` -> `85`).
//!
//! Rule 3 is the one the fleet's readers disagree about: `quilt-stone`'s
//! `canonicalJSON` and `quilt-rust`'s `canonical_json` keep nulls, and the
//! independent Python reader drops them. This crate follows the *keep* rule,
//! because two of the three substrates already use it - and because the writer
//! rule below makes the disagreement unreachable in practice.
//!
//! Rule 4 is stated so that a second implementation can reproduce this crate's
//! bytes exactly. It is never exercised by this crate's own writer, which
//! writes no floats into hashed content (floats inside hashed content are
//! forbidden by `STONE-SPEC.md` 4.6, and two of the three readers render a
//! whole float differently).
//!
//! **Writer rule.** A row is defined by the fields it carries: a field that is
//! absent is not a field that is null. The layer therefore omits null-valued
//! fields from what it writes. It keeps them when it *reads*, so that a chain
//! written by a producer that did put nulls in still verifies.

use serde_json::Value;

/// Render `value` in the canonical form.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) => {
            // Serializing a bare string cannot fail.
            out.push_str(&serde_json::to_string(s).expect("string -> json is infallible"))
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key.as_str()).expect("infallible"));
                out.push(':');
                write_value(map.get(*key).expect("key came from the map"), out);
            }
            out.push('}');
        }
    }
}

/// JavaScript-compatible number rendering: integers as integers, floats in
/// shortest round-trip form with a whole float losing its marker.
fn number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    if f == 0.0 {
        return "0".to_string();
    }
    // A whole float this large has no exact text that other readers agree on.
    // `check_exact` refuses it; the exponent form keeps it distinct from every
    // other number.
    if f.abs() < 1e-6 {
        return n.to_string();
    }
    if f == f.trunc() && f.abs() > MAX_EXACT {
        return format!("{f:e}");
    }
    // `serde_json` picks the same shortest digits as JavaScript, ties going to
    // the even one; Rust's `Display` does not. Only the layout differs.
    plain_decimal(&n.to_string())
}

/// Write `serde_json`'s float text without an exponent and without ".0".
fn plain_decimal(text: &str) -> String {
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let mantissa = mantissa.strip_suffix(".0").unwrap_or(mantissa);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let point = whole.len() as i64 + exponent.parse::<i64>().unwrap_or(0);
    let len = digits.len() as i64;
    if point <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
    } else if point >= len {
        format!("{sign}{digits}{}", "0".repeat((point - len) as usize))
    } else {
        let (a, b) = digits.split_at(point as usize);
        format!("{sign}{a}.{b}")
    }
}

/// The largest whole float that stands for one integer only (2^53 - 1).
const MAX_EXACT: f64 = 9_007_199_254_740_991.0;

/// Refuse numbers that cannot be written exactly: whole floating-point values
/// beyond 2^53 - 1. Integers that fit `i64` or `u64` are exact.
///
/// JSON numbers with a fraction or exponent are 64-bit floats once parsed, so
/// digits beyond that precision are already gone before this crate sees them.
pub fn check_exact(value: &Value) -> Result<(), String> {
    match value {
        Value::Number(n) if n.as_i64().is_none() && n.as_u64().is_none() => {
            let f = n.as_f64().unwrap_or(0.0);
            if f == f.trunc() && f.abs() > MAX_EXACT {
                return Err(format!("the number {f:e} cannot be written exactly"));
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(check_exact),
        Value::Object(map) => map.values().try_for_each(check_exact),
        _ => Ok(()),
    }
}

/// Remove null-valued fields, recursively. The writer rule: a row is defined by
/// the fields it carries.
pub fn strip_nulls(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let doomed: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.is_null())
                .map(|(k, _)| k.clone())
                .collect();
            for key in doomed {
                map.remove(&key);
            }
            for (_, v) in map.iter_mut() {
                strip_nulls(v);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                strip_nulls(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_are_sorted_and_nulls_are_kept() {
        let v = json!({"b": 1, "a": null, "c": {"z": true, "y": [1, 2]}});
        assert_eq!(
            canonical_json(&v),
            "{\"a\":null,\"b\":1,\"c\":{\"y\":[1,2],\"z\":true}}"
        );
    }

    #[test]
    fn whole_floats_lose_their_marker() {
        assert_eq!(canonical_json(&json!(85.0)), "85");
        assert_eq!(
            canonical_json(&json!(39.010989010989015)),
            "39.010989010989015"
        );
    }

    #[test]
    fn strip_nulls_removes_only_nulls() {
        let mut v = json!({"a": null, "b": {"c": null, "d": 0}});
        strip_nulls(&mut v);
        assert_eq!(v, json!({"b": {"d": 0}}));
    }
}
