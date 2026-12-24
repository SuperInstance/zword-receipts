# zword-receipts-mcp

The receipt chain over **MCP**: read it, verify it, append to it — over stdio,
newline-delimited JSON-RPC 2.0, with **no SDK**.

The protocol is the contract, and the protocol is small. The tool names, the
shapes and the error codes are the upstream's (`quilt-mcp-receipts`): this
server is an implementation of that surface, not a reinterpretation of it.

## The three tools

| tool | verb | semantics |
|---|---|---|
| `read_receipts` | recall | rows with `seq > since_seq`, up to `limit`; unparseable store lines are **flagged**, never skipped. Addressable three ways: by `seq`, by `kind`, by `address` |
| `verify_chain` | self-audit | re-derives the chain from genesis → **two verdicts**: `chain_ok` and `signature_ok`, never one. The verdict is recorded as a row in this server's own chain |
| `append_receipt` | commit | the **client** signs the whole row; the server validates fail-closed, in the order structure → seq → prev → id → signature, with the upstream's named codes |

The rows are addressable so a decision model can ask "what did this run say
about 0x1bc?" without reading the whole chain.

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
# the server needs its own key: a PKCS8 PEM for an open chain, a raw secret
# for a sealed one
zword-receipts-mcp --key producer.key.pem --store store.jsonl --own own-chain.jsonl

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

```bash
sh mcp/interop/run.sh
```

## Licence

MIT. Copyright (c) 2026 Casey Digennaro.