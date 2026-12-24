//! Receipt chains as a layer.
//!
//! One sweep slice in; one verifiable receipt chain out; the dialect chosen by
//! configuration, not by code. The contract is the byte spec in `spec/` and the
//! conformance vectors in `vectors/` - this crate is one implementation of
//! them, and a second implementation in another language is a conformance
//! target, not a port.
//!
//! Four dialects, and what each one is for:
//!
//! | dialect | tier | what it is |
//! |---|---|---|
//! | `stone-v1` | open | the forward format: a `stone.header` row 0, sha256 over `canonicalJSON([prev, row minus row_hash])`, an ed25519 tip signature |
//! | `qmr1` | sealed or open | five-field receipts: `{seq, prev, body, id, sig}` |
//! | `cellledger` | open | delegated to quilt-rust's own `CellLedger` - never reimplemented |
//! | `cleanroom-v1` | sealed, always | hashes the literal bytes the row carries, so it has no canonicalisation rule to get wrong |
//!
//! The blind-spot rows are not optional: the layer derives them from the
//! sweep's own coverage and range reports, so a producer cannot drop them by
//! forgetting.

pub mod canon;
pub mod dialect;
pub mod hash;
pub mod model;
pub mod verify;

pub use verify::Verdict;

pub use dialect::{Chain, Dialect, DialectConfig, EmitContext, Error, Keyring, Result, SigningKey, Tier};
pub use model::{BlindSpot, FunctionObservation, Receipt, SweepSlice};

/// Emit a chain for `slice` in the dialect named by `config`.
pub fn emit(config: &DialectConfig, slice: &SweepSlice, key: &SigningKey) -> Result<Chain> {
    let dialect = config.build(key)?;
    let ctx = EmitContext {
        producer: config.producer().to_string(),
        key: key.clone(),
        ts: config.ts(),
    };
    dialect.emit(slice, &ctx)
}
