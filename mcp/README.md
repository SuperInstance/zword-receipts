# zword-receipts-mcp

The receipt chain over **MCP**: read it, verify it, append to it, index it —
over stdio, newline-delimited JSON-RPC 2.0, with **no SDK**.

The protocol is the contract, and the protocol is small. The tool names, the
shapes and the error codes are the upstream's (`quilt-mcp-receipts`): this
server is an implementation of that surface, not a reinterpretation of it.

## The tools

| tool | verb | semantics |
|---|---|---|
| `read_receipts` | recall | rows with `seq > since_seq`, up to `limit`; unparseable store lines are **flagged**, never skipped. Addressable three ways: by `seq`, by `kind`, by `address` |
| `verify_chain` | self-audit | re-derives the chain from genesis → **two verdicts**: `chain_ok` and `signature_ok`, never one. The verdict is recorded as a row in this server's own chain |
| `append_receipt` | commit | the **client** signs the whole row; the server validates fail-closed, in the order structure → seq → prev → id → signature, with the upstream's named codes |
| `read_graph` | index | the **chain graph** as a queryable index: one edge per asserted fact, every edge naming the receipt behind it |

The rows are addressable so a decision model can ask "what did this run say
about 0x1bc?" without reading the whole chain.

## The graph tool

The layer builds the graph ([`spec/graph.md`](https://github.com/SuperInstance/zword-receipts/blob/main/spec/graph.md));
this server hands it out and **says what the answer cost**:

```json
{"name": "read_graph", "arguments": {"address": "0x1bc"}}
```

```json
{
  "ok": true,
  "graph": {"chain": "chain:0ecd53…", "nodes": 44, "edges": 48, "receipts": 14},
  "count": 4,
  "edges_visited": 4,
  "visited": "hop",
  "edges": [
    {"id": "…#asserts#fn:…@0x1bc", "kind": "asserts", "source": "chain:…",
     "target": "fn:…@0x1bc", "receipt": "…", "props": {"claim": {"status": "partial"}}}
  ],
  "unaddressed": {"count": 0, "receipts": []},
  "chain_ok": true,
  "signature_ok": true
}
```

- **A hop or a scan.** Asking about a node or an address is answered from the
  edges touching it (`"visited": "hop"`); asking about a relation walks the
  index (`"visited": "scan"`). The cost is in the answer, because the cost is
  what the reader is buying.
- **The honest report.** `unaddressed` names the receipts that named no
  stable identifier — the rows that do not satisfy rule 2.2's first
  requirement, said out loud rather than papered over.
- **Two verdicts.** The graph says what it is an index of: `chain_ok` and
  `signature_ok`, never one.
- **It writes nothing.** Reading a chain never changes it, and the graph tool
  never records a verdict.
- **It can hand over the index.** With `{"index": true}` the whole
  `graph-1` document comes back, so a client can carry it and query it itself.

The graph is **additive, and versioned the way the upstream versions its
own extra tools** (its `--qmr2`): the default surface is the upstream's exact
three, and `--graph` (or `GRAPH=1`) adds the fourth. The interoperability
check runs the default, so the upstream's own client never meets a tool it does
not know, and no assertion of it was weakened.

## The two chains, and the law

| chain | what it is | who writes it |
|---|---|---|
| `run` | the chain of the run being exposed | the server, and the signers the keyring trusts |
| `own` | the organ's own chain: one row per verification performed | the server only |

**A verification row is written to `own`, never to the chain being verified.**
Auditing a chain never changes it — that is what makes the exit test true, and
it is checked, not asserted.

## Run it

```bash
# from the registry
cargo install zword-receipts-mcp --version 0.2.0

# the server needs its own key: a PKCS8 PEM for an open chain, a raw secret
# for a sealed one
zword-receipts-mcp --key producer.key.pem --store store.jsonl --own own-chain.jsonl

# the graph tool as well, on top of the upstream's three
zword-receipts-mcp --key producer.key.pem --graph

# point an MCP client at it
```json
{
  "mcpServers": {
    "receipts": {
      "command": "zword-receipts-mcp",
      "args": ["--key", "/path/to/server.key.pem", "--store", "/path/to/store.jsonl"],
    }
  }
}
```

## What the server will not do

- It will not sign for a client. The client signs the row; the server checks
  it.
- It will not write a row it did not validate. A refused row leaves no trace:
  the store is byte for byte what it was.
- It will not verify a chain and write the verdict into that chain.
- It will not skip a store line it cannot parse: it names the line and
  refuses.
- It will not write anything when the graph is read: an index is derived, and
  the chain it came from is untouched.

## The exit test

`tests/exit.rs` is the exit test the design set out: a second process audits a
**published** `stone-v1` chain — the ARM32 export that ships in the crates
published vectors — over MCP, the server writes a verification row into its
own chain, and the subject's digest is unchanged afterwards.

```bash
cargo test -p zword-receipts-mcp
```

## The interoperability check

`interop/client-demo.upstream.mjs` is the upstream's own client code,
vendored with three documented edits (the server it spawns, and the name it
expects the server to call itself). Every check it makes is the upstream's:
the handshake, the tool list, the read, the verify, the append, the
fail-closed control with the broken link, and the catch-up read.

The runner starts the server with `--no-graph`, so the upstream's check for
exactly three tools passes **unmodified**: the graph is additive, and the
upstream's client is never asked to know about it.

```bash
sh mcp/interop/run.sh
```

## Licence

MIT. Copyright (c) 2026 Casey Digennaro.