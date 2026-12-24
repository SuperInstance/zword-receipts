# The append contract

The append path: how a row someone else signed is checked and linked into a
chain, in bytes. This file is the interface. The crate is one implementation of
it.

## Who signs

The client signs the row. The server never signs for the client, and never
rewrites what the client sent: the row that is written is the row that was
validated, byte for byte.

## The order

1. structure
2. seq
3. prev
4. id
5. signature

The order matters because it is what makes a refusal explainable: the first
thing wrong with a row is the reason it was refused.

## The checks, one at a time

**Structure.** The row is a JSON object with the five fields `seq`, `prev`,
`body`, `id`, `sig`. A field that is missing is `E_MISSING_FIELD`; a field the
dialect does not define is `E_UNKNOWN_FIELD`; a row that is not an object, or
a body that is not an object, or a body with no `kind`, is `E_BODY_INVALID`.

**Seq.** `seq` is a positive integer, and it must be the next one: the length
of the chain plus one. Anything else is `E_SEQ_MISMATCH` - a replay and a gap
are the same refusal.

**Prev.** `prev` must be the id of the last row in the chain, or the genesis
prev (64 zeros) when the chain is empty. Anything else is `E_PREV_MISMATCH`.

**Id.** The id is the id of the body:

```
id = sha256_hex( "qmr1:" + seq + ":" + prev + ":" + canonicalJSON(body) )
```

The canary dialect replaces sha256 with fnv1a64 and prefixes the result with
`0x`. A recomputed id that differs from the submitted one is
`E_HASH_MISMATCH`.

**Signature.** Over the id:

```
sig = ed25519( "qmr1:sig:" + id, key )        (the open variant)
sig = hmac-sha256( secret, "qmr1:sig:" + id )  (the sealed variant)
```

A row that names its signer is checked under that signer. A row that does
not is checked under every key the chain trusts. A signer that is not trusted
is `E_UNKNOWN_SIGNER`; a signature that does not verify is
`E_BAD_SIGNATURE`.

## The one optional field

`sigKeyFp` - 64 lowercase hex - names the signer: sha256 over the signers
canonical SPKI PEM. It is the only field beyond the five, and it is optional.
A row without it is a row signed by the chains own key.

The field never changes the id: the id covers the body only. So a row that
names its signer verifies exactly as a row that does not - it is the
attribution that is added, not a different row shape.

## The codes

| code | what it means |
|---|---|
| `E_BAD_ARGS` | the callers arguments are wrong |
| `E_BAD_KEYRING` | the trust store is broken: a key filed under the wrong fingerprint |
| `E_STORE_CORRUPT` | the store holds a line that does not parse; nothing is appended onto it |
| `E_MISSING_FIELD` | a field the row must carry is missing |
| `E_UNKNOWN_FIELD` | the row carries a field the dialect does not define |
| `E_BODY_INVALID` | the row or the body is not an object, or the body has no kind |
| `E_SEQ_MISMATCH` | the row is not the next one: a replay or a gap |
| `E_PREV_MISMATCH` | the row does not link to the chain |
| `E_HASH_MISMATCH` | the id is not the id of the body |
| `E_BAD_SIGNATURE` | the signature does not verify |
| `E_UNKNOWN_SIGNER` | the row names a signer the chain does not trust |
| `E_SIGNER_MALFORMED` | `sigKeyFp` is not a fingerprint |

## The store

Append-only. A line that does not parse is reported by its line number, never
skipped, and a store that holds such a line is never appended to:
`E_STORE_CORRUPT`.

## What this does not settle

- **Who may append** is the trust stores business: the keyring decides, and
  the keyring is the owners call.
- **A row signed by a key the chain does not trust** cannot be told apart
  from a row with a broken signature unless it names its signer. That is why
  `sigKeyFp` exists.
- **The tier.** A sealed chain verifies inside the room that produced it. An
  open chain is evidence to anyone.