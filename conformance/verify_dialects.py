#!/usr/bin/env python3
"""An independent reader for the qmr1 and cleanroom-v1 dialects.

Written from the byte spec, not from the Rust implementation: this is a
conformance target, not a port. It re-derives every id and checks every
signature, using its own canonicalisation and its own ed25519 verifier.

Usage: python3 verify_dialects.py <dir-with-chain.jsonl-and-keyring.json>
"""
import hashlib
import json
import sys

try:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
except ImportError:  # pragma: no cover
    load_pem_public_key = None


def canonical(value):
    """The canonical form: compact, keys sorted by UTF-8 byte order, nulls kept."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = [
            json.dumps(key, ensure_ascii=False) + ":" + canonical(item)
            for key, item in sorted(value.items(), key=lambda kv: kv[0].encode("utf-8"))
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"cannot canonicalise {type(value).__name__}")


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ed25519_verify(public_pem, message, signature_hex):
    if load_pem_public_key is None:
        return None, "the cryptography module is not installed"
    try:
        key = load_pem_public_key(public_pem.encode("utf-8"))
    except Exception as exc:
        return False, f"cannot read the public key: {exc}"
    try:
        key.verify(bytes.fromhex(signature_hex), message)
    except Exception:
        return False, "signature invalid"
    return True, None


def verify_qmr1(rows, public_pem):
    """qmr1: id = sha256("qmr1:" + seq + ":" + prev + ":" + canonical(body))."""
    prev = "0" * 64
    tip = prev
    for index, row in enumerate(rows):
        seq = row.get("seq", index + 1)
        body = row.get("body")
        want = sha256_hex(f"qmr1:{seq}:{prev}:{canonical(body)}")
        if row.get("id") != want:
            return {"chain_ok": False, "why": f"id mismatch at row {index}", "tip": tip}
        prev = want
        tip = want
    return {"chain_ok": True, "why": None, "tip": tip}


def verify_cleanroom(rows):
    """cleanroom-v1: the id covers the literal bytes the row carries."""
    prev = "0" * 64
    tip = prev
    for index, row in enumerate(rows):
        seq = row.get("seq", index + 1)
        body = row.get("body")
        if not isinstance(body, str):
            return {"chain_ok": False, "why": f"row {index} does not carry a byte body", "tip": tip}
        want = sha256_hex(f"cleanroom-v1:{seq}:{prev}:{body}")
        if row.get("id") != want:
            return {"chain_ok": False, "why": f"id mismatch at row {index}", "tip": tip}
        prev = want
        tip = want
    return {"chain_ok": True, "why": None, "tip": tip}


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    directory = sys.argv[1]
    rows = []
    with open(f"{directory}/chain.jsonl", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    keyring = {}
    try:
        with open(f"{directory}/keyring.json", encoding="utf-8") as handle:
            keyring = json.load(handle)
    except FileNotFoundError:
        pass

    first = rows[0] if rows else {}
    sealed = keyring.get("tier") == "sealed"
    body = first.get("body")
    if isinstance(body, str):
        dialect = "cleanroom-v1"
        verdict = verify_cleanroom(rows)
    else:
        dialect = "qmr1"
        verdict = verify_qmr1(rows, keyring.get("public_key_pem"))

    signature_ok = False
    signature_why = None
    covers_tip = False
    if sealed:
        signature_why = "sealed: the signature needs the room's secret"
    else:
        public_pem = keyring.get("public_key_pem")
        ok = True
        for index, row in enumerate(rows):
            identifier = row.get("id", "")
            message = f"qmr1:sig:{identifier}".encode("utf-8")
            result, why = ed25519_verify(public_pem, message, row.get("sig", ""))
            if result is None or not result:
                ok = False
                signature_why = why or f"signature invalid at row {index}"
                break
        signature_ok = ok
        covers_tip = ok

    out = {
        "reader": "independent (python)",
        "dialect": dialect,
        "chain_ok": verdict["chain_ok"],
        "why": verdict["why"],
        "tip": verdict["tip"],
        "signature_ok": signature_ok,
        "signature_why": signature_why,
        "covers_tip": covers_tip,
        "links": len(rows),
    }
    print(json.dumps(out, indent=2))
    return 0 if (verdict["chain_ok"] and signature_ok and covers_tip) else 1


if __name__ == "__main__":
    sys.exit(main())
