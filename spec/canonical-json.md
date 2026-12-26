# The canonical form

The byte form every hash in this crate is taken over. It is specified here so
that an implementation in another language reproduces the same bytes, not the
same code.

## The rules

1. **No whitespace.** No spaces, no newlines, no indentation.
2. **Object keys sorted by UTF-8 byte order**, recursively. Arrays keep their
   order.
3. **Null-valued fields are kept** and serialise as `null`.
4. **Integers render as integers.** **Floats render in JavaScript's shortest
   round-trip form**, so a whole float loses its marker: `85.0` becomes `85`,
   and `39.010989010989015` stays `39.010989010989015`.
5. **Strings** are escaped as JSON escapes: `"` becomes `\"`, `\\` becomes
   `\\\\`, and control characters become `\u00xx`.

## Exact numbers

A whole floating-point value beyond 2^53 - 1 is refused: it cannot be written so
that every reader recovers the same number. Integers that fit 64 bits are kept
as integers. Below 1e-6 a float takes exponent form (`1e-7`), as in JavaScript.

## The writer rule

A row is defined by the fields it carries: **a field that is absent is not a
field that is null**. A producer omits null-valued fields from what it writes.

This is not the same as rule 3. Rule 3 is about how a value that *is* present
is rendered; the writer rule is about what is present at all. The two exist
because the fleet's readers disagree: `quilt-stone`'s `canonicalJSON` and
`quilt-rust`'s `canonical_json` keep nulls, and one independent reader drops
them, so the two compute different hashes for exactly the rows carrying a null.

## The float rule

Floats inside hashed content are **forbidden** by `STONE-SPEC.md` §4.6, and two
of the fleet's readers render a whole float differently. Rule 4 is stated so
that a verifier can re-derive a chain somebody else wrote; this crate's own
writer never exercises it, and writes a percentage as its exact decimal
**string** instead.

## A worked example

```
{"b": 1, "a": null, "c": {"z": true, "y": [1, 2]}}
  ->  {"a":null,"b":1,"c":{"y":[1,2],"z":true}}
```
