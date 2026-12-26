use zword_receipts::canon::canonical_json;

/// Expected text is what `JSON.stringify` gives in Node.js 22. The first rows
/// lie exactly half way between two shortest candidates.
#[test]
fn floats_are_written_as_javascript_writes_them() {
    for (bits, want) in [
        (0xc31ec6377e4c4f69_u64, "-2165547736437722.2"),
        (0xc2e2f229509ca764, "-166650276275515.12"),
        (0x431256480f8cdeb5, "1290354269829037.2"),
        (0x3ee4f8b588e368f1, "0.00001"),
        (0x3eb0c6f7a0b5ed8d, "0.000001"),
        (0x3e7ad7f29abcaf48, "1e-7"),
        (0x4055400000000000, "85"),
    ] {
        let got = canonical_json(&serde_json::json!(f64::from_bits(bits)));
        assert_eq!(got, want, "{bits:016x}");
    }
}
