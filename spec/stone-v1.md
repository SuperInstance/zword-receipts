# `stone-v1` - the forward format

The dialect `quilt-stone` defines as the forward format for new chains
(`STONE-SPEC.md` §4.6). This file states it in bytes.

## The chain

An append-only JSONL file, one row per line, no pretty-printing.

| Field | Where | Rule |
|---|---|---|
| `kind` | every row | `stone.header` in row 0; `result.function` and `result.blindspot` in body rows; `stone.sign` in the stapled annotation |
| `tier` | row 0 | `"open"` or `"sealed"`. A verifier that meets an unknown tier refuses |
| `alg` | row 0 | `"stone-v1"` |
| `genesis` | row 0 | `"STONE-GENESIS-1"` |
| `seq` | row 0 and body rows | 0 for the header, then 1, 2, 3 … in chain order |
| `row_hash` | every row | the seal, below |
| `producer` | body rows | who wrote it |

## The seal

```
row_hash = sha256_hex( canonicalJSON([prev, row without row_hash]) )
```

`prev` is the genesis for row 0, and afterwards the previous **body** row's
`row_hash`.

**Annotation rows.** A row whose `kind` starts with `stone.` but is not
`stone.header` is an annotation: it is sealed against the *current* tip, and
the tip **does not advance into it**. The stapled tip signature is one. An
annotation is still tamper-evident: editing it breaks its own self-hash.

## The tip signature

```
message = "stone-v2" || tip        (UTF-8 bytes, no separator)
sig     = ed25519(message, producer_key)
```

The signature is stapled as an annotation row:

```json
{"kind":"stone.sign","alg":"ed25519","key_id":"<sha256 of the SPKI PEM>",
 "signer_role":"producer","tip":"<the body tip>","sig":"<hex>","row_hash":"<seal>"}
```

The key id is the **sha256 of the SPKI PEM** the keyring publishes. The
signature must cover the tip, and the tip is re-derived from the rows rather
than trusted from the file.

## Two verdicts, never one

**Chain ok** says the links are intact. **Signature ok** says the tip was
signed. A chain can be intact and its signature bad; a verifier that reports
one verdict for both is the thing this format exists to avoid.
