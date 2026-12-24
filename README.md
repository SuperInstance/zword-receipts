# zword-receipts

Receipt chains as a **layer**: one sweep slice in, one verifiable receipt chain
out, in the dialect the project chose — by configuration, not by code.

The contract is not this crate. It is the byte spec in [`spec/`](spec/) and the
conformance vectors in [`vectors/`](vectors/). This crate is one implementation
of them; a second implementation in another language is a **conformance
target, not a port**, and the vectors are how it is checked.

## The dialects

| dialect | tier | what it is |
|---|---|---|
| `stone-v1` | open | the forward format: a `stone.header` row 0, sha256 over `canonicalJSON([prev, row minus row_hash])`, an ed25519 tip signature stapled as an annotation row |
| `qmr1` | sealed or open | five-field receipts: `{seq, prev, body, id, sig}`. An hmac signature is sealed by construction; ed25519 can be open |
| `cellledger` | open | **delegated** to `quilt-rust`'s own `CellLedger` — the layer never reimplements its seal |
| `cleanroom-v1` | sealed, always | hashes the literal bytes the row carries, so it has **no canonicalisation rule** to get wrong |

## The blind-spot rows are not optional

The layer derives them from the sweep's own coverage and range reports, so a
producer cannot drop them by forgetting. A chain that says what a run **could
not see** is a different artifact from one that does not, and the difference is
the whole point: a forged chain that deletes its blind-spot rows reads as
complete to anything that trusts it.

## Usage

```bash
# mint a producer key
zword-receipts mint-key --out producer.key.pem

# emit a chain: the same slice, two dialects, one call each
zword-receipts emit --slice ./vectors/input --config stone.json --key producer.key.pem --out out/stone
zword-receipts emit --slice ./vectors/input --config qmr.json   --key producer.key.pem --out out/qmr1

# verify: two verdicts, never one
zword-receipts verify --chain out/stone/chain.jsonl --keyring out/stone/keyring.json

# regenerate the conformance vectors
zword-receipts vectors --slice ./vectors/input --out ./vectors
```

A config is a small document:

```json
{"dialect": "stone-v1", "options": {"producer": "zword-receipts-lab"}}
```

## The CellLedger bridge

The `cellledger` dialect delegates to quilt-rust's own `CellLedger`, and the
layer never reimplements its seal. The layer depends on no ledger code: it asks
a **`CellLedgerBridge`**, which the caller supplies, to start the chain, record
the double entries and report the chain hash.

```rust
let chain = zword_receipts::emit_with_bridge(
    &config, &slice, &key, Some(Box::new(QuiltLedgerBridge::new())),
)?;
```

The bridge that binds quilt-rust's ledger is its own crate
(`zword-receipts-cellledger`), and it is deliberately unpublished: `quilt-core`
on crates.io is a different crate from the same family, so a published
dependency on it would silently be the wrong code.

The conformance vector for the dialect ships here either way, so the delegation
can be checked without building quilt-rust at all.

## Conformance

```bash
cargo test                    # the vectors still match
cargo test --features cellledger   # and quilt-rust's own verifier agrees
```

`conformance/verify_dialects.py` is an independent reader for the `qmr1` and
`cleanroom-v1` dialects, written from the spec. The `stone-v1` dialect is
checked against `quilt-stone`'s own `stone.mjs` and against the independent
Python reader the join lab published.

## Licence

MIT. Copyright (c) 2026 Casey Digennaro.
