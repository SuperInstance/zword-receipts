# zword-receipts

Receipt chains as a **layer**: one sweep slice in, one verifiable receipt chain
out, in the dialect the project chose — by configuration, not by code.

The contract is not this crate. It is the byte spec in [`spec/`](spec/) and the
conformance vectors in [`vectors/`](vectors/). This crate is one implementation
of them; a second implementation in another language is a **conformance
target, not a port**, and the vectors are how it is checked.

## Install

```sh
cargo add zword-receipts
```

## The dialects

| dialect | tier | what it is |
|---|---|---|
| `stone-v1` | open | the forward format: a `stone.header` row 0, sha256 over `canonicalJSON([prev, row minus row_hash])`, an ed25519 tip signature stapled as an annotation row |
| `qmr1` | sealed or open | five-field receipts: `{seq, prev, body, id, sig}`. An hmac signature is sealed by construction; ed25519 can be open |
| `cellledger` | open | **delegated** to `quilt-rust`'s own `CellLedger` — the layer never reimplements its seal |
| `cleanroom-v1` | sealed, always | hashes the literal bytes the row carries, so it has **no canonicalisation rule** to get wrong |

## What a chain alone cannot show

A chain shows that its rows were not edited or reordered. It does not show that
rows were not cut off the end: a shortened chain verifies. The verifier reports
`links` (the number of rows) and `tip` (the last hash); record them somewhere
else and compare. It also does not show that a whole chain was not rewritten by
someone who holds the signing key. In `stone-v1`, annotation rows are not linked
into the chain and can be added or removed.

`cellledger` chains are not checked by this verifier; use quilt-rust's
`CellLedger::verify_chain`.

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

## The append path

A chain is not only emitted: it is **appended to**. The layer owns that path,
so the server never reimplements the seal:

```rust
let policy = ChainPolicy::new(IdAlg::Sha256, SigAlg::Ed25519)
    .with_signer(producer)
    .with_signer(model);
let outcome = zword_receipts::append_row(&mut rows, receipt, &policy)?;
```

The client signs the whole row; the layer checks it in one order — structure,
seq, prev, id, signature — and refuses anything that fails it with a named
code (`E_HASH_MISMATCH`, `E_PREV_MISMATCH`, `E_BAD_SIGNATURE`,
`E_UNKNOWN_SIGNER`, …). The contract is [`spec/append.md`](spec/append.md).

## The chain graph

A receipt is not a row in a file: it is an edge in a graph. The layer builds
that graph over a chain — **one edge per asserted fact, every edge naming the
receipt that backs it** — so the chain stays the evidence trail and the index
stays an index.

```rust
let graph = zword_receipts::Graph::index(&rows)?;      // derive it
let edges = graph.incident("fn:<binary>@0x1bc");        // a hop, not a scan
let index = graph.to_index();                           // the document
let verdict = graph.verify_against(&rows);              // drift is detected
```

The index is a document (`spec/graph.md`), it ships as the vector
`vectors/graph.json`, and `conformance/verify_graph.py` is an independent
reader that reproduces it. The rows that named no stable identifier are
listed by `unaddressed()`, out loud: a receipt is never a silence, and a
label is not an id.

## The server

The receipt chain is exposed over MCP by [`zword-receipts-mcp`](mcp/): read,
verify, append and **index** over stdio JSON-RPC 2.0, with no SDK. It holds
two chains, and a verification row is written to its own chain, never to the
chain being verified.

Its `read_graph` tool (offered with `--graph`, the way the upstream
versions its own extra tools) serves the graph above: one edge per asserted
fact, every edge naming the receipt behind it, and the answer says what it
cost — a hop from the node it names, or a walk of the whole index.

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

## Version history

See crates.io for releases and CHANGELOG.md for what changed.
