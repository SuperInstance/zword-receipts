# Changelog

## 0.4.0 (server: 0.3.0)

Some chains that verified before no longer do:

- Whole floating-point numbers beyond 2^53 - 1 are refused. They used to be written as
  `9223372036854775807`, whatever their value.
- Floats between 1e-7 and 1e-5 are now written as JavaScript writes them, so their hash changes.
- A `cleanroom-v1` row whose `prev` field was altered used to pass.

Also:

- HMACs are compared in constant time.
- `cellledger` chains get a plain "not checked here" instead of "undetectable dialect".
- Signatures with non-hex characters are rejected.
- Floats are parsed exactly (`serde_json` `float_roundtrip`).
