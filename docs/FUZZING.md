# Fuzzing

Property tests run in-tree. They use only the stable Rust toolchain and cover
the parser and codec surfaces listed below.

## Context

`dpa` consumes untrusted bytes in several places: YAML flow files, codec
decode paths, ASN.1 / X.509 / JSON / regex parsers, and crypto primitives.
The build, test, and release gates are stable-only; no nightly dependency is
required.

## Current coverage

| Surface | Tool | What is asserted |
| --- | --- | --- |
| codec encode/decode | `proptest` (`tests/proptest_parsers.rs`) | `decode(encode(x)) == x` for hex, base32/45/58/62/64/64url/85, pem, qp, url |
| crypto | `proptest` (`tests/proptest_parsers.rs`) | xor involution, AES-CTR / ChaCha20 / RC4 round-trips, hash length invariants, HMAC determinism |
| parsers | `proptest` (`tests/proptest_parsers.rs`) | "never panics on arbitrary bytes" for ASN.1, X.509, JSON, PKCS#1<->PKCS#8, regex |
| known vectors | plain tests (`tests/proptest_parsers.rs`) | FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, NIST SP 800-38A CTR-AES128 |

## Explicit non-goals

- No nightly toolchain in the build, test, clippy, or fmt gates.
- No fuzz loop inside the library: harnesses, if added, live outside `src/`.
