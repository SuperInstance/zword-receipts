# `qmr1` - the five-field receipt

The dialect `quilt-mcp-receipts` defines (`DESIGN.md` §2, and the lab's
`lib.mjs`). This file states it in bytes.

## The row

Exactly five fields, no more and no fewer:

```json
{"seq": 6, "prev": "3f2a…64-hex", "body": {"kind": "…"},
 "id": "9c1b…64-hex", "sig": "5d0e…64-hex"}
```

## The rules

- `GENESIS_PREV` is 64 zeros. The first row has `seq = 1` and
  `prev = GENESIS_PREV`.
- **The id**:
  ```
  id = sha256_hex( "qmr1:" + seq + ":" + prev + ":" + canonicalJSON(body) )
  ```
  The canary variant replaces the sha256 with fnv1a64 and prefixes the result
  with `0x` (16 hex characters) - the shape `fnv1a64-rawpipe` chains carry.
- **The signature**, over the id:
  ```
  sig = HMAC-SHA256(secret, "qmr1:sig:" + id)      (the spike scheme)
  sig = ed25519("qmr1:sig:" + id, key)              (the asymmetric variant)
  ```

## The tier

Row 0 declares it, in the body: `{"kind":"receipt.header","tier":"open"…}`.

A chain sealed with HMAC is **sealed, never open**: verifying needs the
secret, and holding the secret also grants signing. A chain sealed with
ed25519 can be open, and then the keyring publishes the SPKI PEM.

## The body

The body is the receipt's content, with `kind` first: `"result.function"`,
`"result.blindspot"`, or `"receipt.header"` in row 0. The body is hashed, so
it carries no wall-clock and no floats.
