# `cellledger` - delegated to quilt-rust

This dialect is **not specified here**, because it is not this crate's to
specify: the rows are `quilt-rust`'s own ledger entries, and the seal is
`quilt-rust`'s. What this file states is the **mapping** - how a receipt
becomes a ledger entry - so that a second implementation can check the result
against the vectors.

## The mapping

| Receipt concept | CellLedger concept |
|---|---|
| the chain | one `CellLedger`, cell id = the subject's stable id (the `binary_id`) |
| the declaration | the ledger's **genesis**, committed by the chain root hash |
| a receipt row | one **double entry**: the input posting carries the previous row's payload, the output posting carries this row's payload |
| the row's seal | `LedgerEntry.hash = sha256(canonical_json(entry minus hash))` |
| the chain tip | `CellLedger::chain_hash()` |
| verification | `CellLedger::verify_chain()` -> `ChainAudit` |

## The upstream rules this inherits

- The canonical form is `quilt-rust`'s: compact, keys sorted by UTF-8 byte
  order, **nulls kept**, and floats rendered **with** their marker
  (`85.0` -> `"85.0"`).
- Each entry posts both sides; the state before and after the transaction is
  the `delta`, and the `imbalance` is the surprise.
- The genesis is committed by the chain root, so it cannot be swapped later.

The one difference from the other dialects: a CellLedger entry carries a
timestamp, and this dialect inherits that from the format it delegates to.

## The bridge

The layer does not depend on quilt-rust. It asks a **`CellLedgerBridge`** — supplied by the
caller — to start a chain, to record each double entry, and to report the
entries and the chain hash:

```rust
pub trait CellLedgerBridge {
    fn new_chain(&mut self, cell_id: &str, genesis: Value, ts: u64);
    fn record(&mut self, input: Value, output: Value, ts: u64);
    fn entries(&self) -> Vec<Value>;
    fn chain_hash(&self) -> String;
}
```

The bridge lives in its own crate, `zword-receipts-cellledger`, which binds
`quilt_core::ledger::CellLedger`. It is **not published**: `quilt-core` on
crates.io is a *different* crate from the same family (the polyformalism core
traits), and quilt-rust's ledger package is not on crates.io under a name of its
own — so a published dependency on `quilt-core 0.1.0` would silently be the
wrong code. The dependency belongs in the crate that binds quilt-rust, and
nowhere else.

The conformance vector for this dialect ships here anyway, so the delegation can
be checked without building quilt-rust at all.
