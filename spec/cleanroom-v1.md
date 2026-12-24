# `cleanroom-v1` - always sealed, and with no canonicalisation rule

The clean-room path: a dialect of its own, sealed by construction, and
**without a canonicalisation rule at all**.

## Why no canonicalisation

The null-handling and float-marker ambiguities that split the fleet's readers
are *canonicalisation* problems. A dialect that hashes **the literal bytes the
row carries** has no canonicalisation step to get wrong, and no second
implementation can disagree about it.

## The row

```json
{"seq": 1, "prev": "0000…64-hex", "body": "{\"kind\":\"…\"}",
 "id": "…64-hex", "sig": "…64-hex"}
```

The body is a **string**: the exact bytes the row carries. The verifier decodes
it and re-derives from the same bytes.

## The rules

- `GENESIS_PREV` is 64 zeros.
- **The id**:
  ```
  id = sha256_hex( "cleanroom-v1:" + seq + ":" + prev + ":" + body_bytes )
  ```
  where `body_bytes` is the UTF-8 of the body string, exactly as carried.
- **The signature**:
  ```
  sig = HMAC-SHA256(secret, "cleanroom-v1:sig:" + id)
  ```
  The key is symmetric, so the tier is **sealed**.

## The tier

Row 0's body declares `"tier":"sealed"`. A sealed chain is **not exported**:
the layer refuses to write it to a file, and it may not be referenced by an
open chain.
