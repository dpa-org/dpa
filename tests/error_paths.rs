//! High-risk error-path regression matrix.
//!
//! The golden vectors prove every registered op has a working reference
//! vector and `op_contract` proves registry-wide structural invariants. This
//! suite covers the third layer: malformed input, invalid arguments and
//! boundary values on the paths most likely to panic, silently accept bad
//! data or diverge between the in-memory and streaming implementations.
//!
//! Scope is intentionally risk-based, not a Cartesian product of every
//! argument value: every op gets a malformed-argument no-panic sweep, while
//! codec/crypto/compress/parser/generator/transform families get targeted
//! assertions for documented error boundaries.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use dpa::ops;

type ArgPair<'a> = (&'a str, &'a str);
type ByteCase<'a> = (&'a str, &'a [u8], &'a [ArgPair<'a>]);

fn args(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn op(name: &str) -> &'static ops::Op {
    ops::find_op(name).unwrap_or_else(|| panic!("{name} not registered"))
}

fn expect_err(name: &str, input: &[u8], pairs: &[(&str, &str)]) {
    let op = op(name);
    let call_args = args(pairs);
    let outcome = catch_unwind(AssertUnwindSafe(|| (op.run)(input, &call_args)));
    match outcome {
        Ok(Ok(out)) => panic!(
            "{name}: expected error for input={input:?} args={pairs:?}, got {} bytes",
            out.len()
        ),
        Ok(Err(_)) => {}
        Err(_) => panic!("{name}: panicked instead of returning an error for args={pairs:?}"),
    }
}

fn expect_ok(name: &str, input: &[u8], pairs: &[(&str, &str)]) -> Vec<u8> {
    let op = op(name);
    (op.run)(input, &args(pairs)).unwrap_or_else(|e| panic!("{name} failed: {e}"))
}

fn stream_run(
    factory: &ops::StreamFactory,
    op_args: &HashMap<String, String>,
    chunks: &[&[u8]],
) -> anyhow::Result<Vec<u8>> {
    let Some(mut handler) = factory(op_args)? else {
        anyhow::bail!("op has no streaming handler");
    };
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(handler.write(chunk)?);
    }
    out.extend(handler.finish()?);
    Ok(out)
}

fn expect_stream_err(name: &str, pairs: &[(&str, &str)], chunks: &[&[u8]]) {
    let op = op(name);
    let factory = op
        .stream
        .as_ref()
        .unwrap_or_else(|| panic!("{name} must have a streaming handler"));
    let call_args = args(pairs);
    let outcome = catch_unwind(AssertUnwindSafe(|| stream_run(factory, &call_args, chunks)));
    match outcome {
        Ok(Err(_)) => {}
        Ok(Ok(out)) => panic!(
            "{name}: streaming path expected error for args={pairs:?}, got {} bytes",
            out.len()
        ),
        Err(_) => panic!("{name}: streaming path panicked instead of returning an error"),
    }
}

/// Every op must reject or ignore malformed argument values without panicking,
/// on both the in-memory and streaming paths. This deliberately does not
/// assert `Err` for every value (some string arguments accept arbitrary text),
/// only that no argument shape can crash the engine.
#[test]
fn malformed_argument_sweep_never_panics() {
    let nasty_values = ["", "-1", "18446744073709551616", "not-a-value", "\0"];
    let input: &[u8] = b"\xff\x00not valid input";
    let mut panics = Vec::new();

    for op in ops::all_ops() {
        for value in nasty_values {
            // One declared arg at a time (required siblings stay missing).
            for arg in op.args {
                let mut call_args = HashMap::new();
                call_args.insert(arg.name.to_string(), value.to_string());
                let label = format!("{} {}={value:?}", op.name, arg.name);
                if catch_unwind(AssertUnwindSafe(|| (op.run)(input, &call_args))).is_err() {
                    panics.push(format!("{label}: in-memory panic"));
                }
                if let Some(factory) = &op.stream
                    && catch_unwind(AssertUnwindSafe(|| {
                        stream_run(factory, &call_args, &[b"ab", b"", b"cd"])
                    }))
                    .is_err()
                {
                    panics.push(format!("{label}: streaming panic"));
                }
            }

            // All declared args at once, so required-arg checks pass and every
            // argument parser is reached.
            if !op.args.is_empty() {
                let all_malformed: HashMap<String, String> = op
                    .args
                    .iter()
                    .map(|a| (a.name.to_string(), value.to_string()))
                    .collect();
                let label = format!("{} (all args={value:?})", op.name);
                if catch_unwind(AssertUnwindSafe(|| (op.run)(input, &all_malformed))).is_err() {
                    panics.push(format!("{label}: in-memory panic"));
                }
                if let Some(factory) = &op.stream
                    && catch_unwind(AssertUnwindSafe(|| {
                        stream_run(factory, &all_malformed, &[b"ab", b"", b"cd"])
                    }))
                    .is_err()
                {
                    panics.push(format!("{label}: streaming panic"));
                }
            }
        }
    }

    assert!(
        panics.is_empty(),
        "argument sweep panics:\n{}",
        panics.join("\n")
    );
}

#[test]
fn codec_decoders_reject_malformed_input() {
    let cases: &[ByteCase] = &[
        ("dpa:hex:decode", b"zz", &[]),
        ("dpa:hex:decode", b"abc", &[]),
        ("dpa:base64:decode", b"!!!!", &[]),
        ("dpa:base64:url:decode", b"!!!!", &[]),
        ("dpa:base32:decode", b"!!!", &[]),
        ("dpa:base45:decode", b"!!!", &[]),
        ("dpa:base45:decode", b"A", &[]),
        ("dpa:base58:decode", b"0OIl", &[]),
        ("dpa:base62:decode", b"!!!", &[]),
        ("dpa:base85:decode", b"~~~", &[]),
        ("dpa:utf8:unescape", b"%ZZ", &[]),
        ("dpa:utf8:unescape", b"%", &[]),
        ("dpa:binary:decode", b"101", &[]),
        ("dpa:binary:decode", b"102", &[]),
        ("dpa:octal:decode", b"12", &[]),
        ("dpa:octal:decode", b"999", &[]),
        ("dpa:decimal:decode", b"256", &[]),
        ("dpa:decimal:decode", b"-1", &[]),
        ("dpa:utf16:decode", b"\x41", &[]),
        ("dpa:utf16:decode", b"\x00\xd8", &[]),
        ("dpa:punycode:decode", b"abc", &[("use_prefix", "true")]),
        ("dpa:json:to-yaml", b"{", &[]),
        ("dpa:yaml:to-json", b"a: [1, 2", &[]),
        ("dpa:json:pretty", b"{", &[]),
        ("dpa:json:minify", b"{", &[]),
        ("dpa:json:to-csv", b"[", &[]),
        ("dpa:pkcs1:to:pkcs8", b"not a pem key", &[]),
        ("dpa:pkcs8:to:pkcs1", b"not a pem key", &[]),
        ("dpa:pem:to:jwk", b"not a pem key", &[]),
        ("dpa:jwk:to:pem", b"{}", &[]),
        ("dpa:pubkey:extract", b"not a cert or csr", &[]),
        ("dpa:sm2:pubkey:extract", b"not a sm2 key", &[]),
    ];
    for (name, input, pairs) in cases {
        expect_err(name, input, pairs);
    }

    // Invalid enum/flag values on codec arguments.
    expect_err("dpa:hex:encode", b"x", &[("bytes_per_line", "100")]);
    expect_err("dpa:base64:decode", b"AAAA", &[("strict_mode", "maybe")]);
    expect_err(
        "dpa:base64:decode",
        b"AAAA",
        &[("ignore_non_alphabet", "maybe")],
    );
    expect_err("dpa:hexdump:encode", b"x", &[("bytes_per_line", "7")]);
    expect_err("dpa:html:decode", b"x", &[("mode", "bogus")]);
    expect_err("dpa:html:encode", b"x", &[("format", "bogus")]);
}

#[test]
fn streaming_decoders_report_errors_consistently() {
    let cases: &[(&str, &[&[u8]])] = &[
        ("dpa:hex:decode", &[b"z", b"z"]),
        ("dpa:base64:decode", &[b"!!", b"!!"]),
        ("dpa:base32:decode", &[b"!", b"!!"]),
        ("dpa:binary:decode", &[b"10", b"1"]),
        ("dpa:octal:decode", &[b"99", b"9"]),
        ("dpa:decimal:decode", &[b"9", b"99"]),
        ("dpa:utf8:unescape", &[b"%", b"ZZ"]),
        ("dpa:utf16:decode", &[b"\x41", b""]),
    ];
    for (name, chunks) in cases {
        let joined: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        expect_err(name, &joined, &[]);
        expect_stream_err(name, &[], chunks);
    }
}

#[test]
fn block_cipher_error_paths() {
    let aes_key = "0x000102030405060708090a0b0c0d0e0f";
    let aes_iv = "0x101112131415161718191a1b1c1d1e1f";

    // Valid round trip baseline, then boundary failures.
    let ciphertext = expect_ok(
        "dpa:aes:encrypt",
        b"secret",
        &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)],
    );
    assert_eq!(
        expect_ok(
            "dpa:aes:decrypt",
            &ciphertext,
            &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)]
        ),
        b"secret"
    );

    // Key lengths: AES accepts 16/24/32 only.
    for bad_key in ["0x00", "0x000102030405060708090a0b0c0d0e", "0x"] {
        expect_err(
            "dpa:aes:encrypt",
            b"secret",
            &[("key", bad_key), ("mode", "cbc"), ("iv", aes_iv)],
        );
    }
    // Unknown mode/padding, misaligned input with padding=none, bad PKCS#7.
    expect_err(
        "dpa:aes:encrypt",
        b"secret",
        &[("key", aes_key), ("mode", "bogus"), ("iv", aes_iv)],
    );
    expect_err(
        "dpa:aes:encrypt",
        b"secret",
        &[("key", aes_key), ("padding", "bogus")],
    );
    expect_err(
        "dpa:aes:encrypt",
        b"hi",
        &[
            ("key", aes_key),
            ("mode", "cbc"),
            ("iv", aes_iv),
            ("padding", "none"),
        ],
    );
    let mut tampered = ciphertext.clone();
    *tampered.last_mut().unwrap() ^= 1;
    expect_err(
        "dpa:aes:decrypt",
        &tampered,
        &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)],
    );
    expect_stream_err(
        "dpa:aes:decrypt",
        &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)],
        &[&tampered[..7], &tampered[7..]],
    );
    expect_err(
        "dpa:aes:decrypt",
        b"abc",
        &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)],
    );
    expect_stream_err(
        "dpa:aes:decrypt",
        &[("key", aes_key), ("mode", "cbc"), ("iv", aes_iv)],
        &[b"a", b"bc"],
    );

    // GCM: tampered tag and tampered ciphertext must fail authentication.
    let gcm = expect_ok(
        "dpa:aes:encrypt",
        b"authenticated payload",
        &[("key", aes_key), ("mode", "gcm"), ("iv", aes_iv)],
    );
    assert!(gcm.len() > 16);
    let (gcm_ct, gcm_tag) = gcm.split_at(gcm.len() - 16);
    let good_tag = format!(
        "0x{}",
        gcm_tag
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let mut bad_tag = gcm_tag.to_vec();
    *bad_tag.last_mut().unwrap() ^= 0x80;
    let bad_tag_hex = format!(
        "0x{}",
        bad_tag
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(
        expect_ok(
            "dpa:aes:decrypt",
            gcm_ct,
            &[
                ("key", aes_key),
                ("mode", "gcm"),
                ("iv", aes_iv),
                ("tag", &good_tag)
            ]
        ),
        b"authenticated payload"
    );
    expect_err(
        "dpa:aes:decrypt",
        gcm_ct,
        &[
            ("key", aes_key),
            ("mode", "gcm"),
            ("iv", aes_iv),
            ("tag", &bad_tag_hex),
        ],
    );
    let mut tampered_ct = gcm_ct.to_vec();
    *tampered_ct.last_mut().unwrap() ^= 1;
    expect_err(
        "dpa:aes:decrypt",
        &tampered_ct,
        &[
            ("key", aes_key),
            ("mode", "gcm"),
            ("iv", aes_iv),
            ("tag", &good_tag),
        ],
    );
    expect_stream_err(
        "dpa:aes:decrypt",
        &[
            ("key", aes_key),
            ("mode", "gcm"),
            ("iv", aes_iv),
            ("tag", &good_tag),
        ],
        &[&tampered_ct[..3], &tampered_ct[3..]],
    );

    // Other block ciphers: key lengths and unsupported modes.
    expect_err("dpa:blowfish:encrypt", b"hi", &[("key", "0x00")]);
    expect_err(
        "dpa:blowfish:encrypt",
        b"hi",
        &[("key", "0x0102030405060708"), ("mode", "gcm")],
    );
    expect_err(
        "dpa:des:encrypt",
        b"hi",
        &[("key", "0x00010203040506"), ("mode", "cbc")],
    );
    expect_err(
        "dpa:des3:encrypt",
        b"hi",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "cbc"),
        ],
    );
    expect_err(
        "dpa:sm4:encrypt",
        b"hi",
        &[("key", "0x000102030405060708090a0b0c0d0e")],
    );
    expect_err(
        "dpa:sm4:encrypt",
        b"hi",
        &[("key", aes_key), ("mode", "bogus")],
    );
    expect_err("dpa:sm4:mac", b"hi", &[("key", "0x00")]);
    expect_err(
        "dpa:sm4:mac",
        b"hi",
        &[("key", aes_key), ("padding", "none")],
    );
    expect_err("dpa:sm4:cmac", b"hi", &[("key", "0x00")]);
}

#[test]
fn stream_cipher_and_kdf_error_paths() {
    // TEA family: bad key, bad padding, misaligned block, invalid PKCS#7.
    for name in ["dpa:tea:encrypt", "dpa:xtea:encrypt", "dpa:xxtea:encrypt"] {
        expect_err(name, b"hi", &[("key", "0x00112233445566778899aabbccddee")]);
        expect_err(
            name,
            b"hi",
            &[
                ("key", "0x00112233445566778899aabbccddeeff"),
                ("padding", "bogus"),
            ],
        );
        expect_err(
            name,
            b"123",
            &[
                ("key", "0x00112233445566778899aabbccddeeff"),
                ("padding", "none"),
            ],
        );
    }
    for name in ["dpa:tea:decrypt", "dpa:xtea:decrypt", "dpa:xxtea:decrypt"] {
        expect_err(
            name,
            b"not aligned",
            &[
                ("key", "0x00112233445566778899aabbccddeeff"),
                ("padding", "none"),
            ],
        );
        expect_err(
            name,
            &[0u8; 8],
            &[
                ("key", "0x00112233445566778899aabbccddeeff"),
                ("padding", "pkcs7"),
            ],
        );
        expect_err(
            name,
            &[0u8; 8],
            &[
                ("key", "0x00112233445566778899aabbccddeeff"),
                ("padding", "bogus"),
            ],
        );
    }

    // ChaCha20: key/nonce lengths.
    expect_err(
        "dpa:chacha20",
        b"hi",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("nonce", "0x000102030405060708090a0b"),
        ],
    );
    expect_err(
        "dpa:chacha20",
        b"hi",
        &[
            (
                "key",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            ("nonce", "0x000102030405060708090a"),
        ],
    );
    expect_err("dpa:rc4", b"hi", &[("key", "")]);

    // Stream init rejects malformed key material without waiting for finish.
    expect_stream_err(
        "dpa:chacha20",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("nonce", "0x000102030405060708090a0b"),
        ],
        &[b"hi"],
    );

    // HMAC/KDFs: empty key, unknown algorithms, zero/broken iteration counts,
    // and length limits that would otherwise wrap counters.
    expect_err("dpa:hmac", b"hi", &[("key", "")]);
    expect_err("dpa:hmac", b"hi", &[("key", "0x0102"), ("algo", "md5")]);
    expect_err("dpa:pbkdf2", b"p", &[("iterations", "0")]);
    expect_err("dpa:pbkdf2", b"p", &[("iterations", "abc")]);
    expect_err("dpa:pbkdf2", b"p", &[("length", "-1")]);
    expect_err("dpa:pbkdf2", b"p", &[("hash", "md5")]);
    expect_err("dpa:hkdf", b"ikm", &[("length", "999999")]);
    expect_err("dpa:hkdf", b"ikm", &[("length", "-1")]);
    expect_err("dpa:hkdf", b"ikm", &[("hash", "md5")]);

    // XOR schemes and argument validation.
    expect_err("dpa:xor", b"hi", &[("key", "k"), ("scheme", "bogus")]);
    expect_err(
        "dpa:xor",
        b"hi",
        &[("key", "k"), ("null_preserving", "maybe")],
    );
    expect_err("dpa:xor:bruteforce", b"hi", &[("top", "0")]);
    expect_err("dpa:xor:bruteforce", b"hi", &[("top", "257")]);
    expect_err("dpa:xor:bruteforce", b"hi", &[("key_length", "3")]);
    expect_err("dpa:xor:bruteforce", b"hi", &[("scheme", "cascade")]);
    expect_err(
        "dpa:xor:bruteforce",
        b"hi",
        &[("null_preserving", "notbool")],
    );
}

#[test]
fn signature_verify_ops_reject_malformed_inputs() {
    for name in ["dpa:rsa:verify", "dpa:ecdsa:verify", "dpa:sm2:verify"] {
        // Missing/malformed key and signature material must error, not return
        // a silent false or panic.
        expect_err(
            name,
            b"message",
            &[("key", "not a key"), ("signature", "00")],
        );
        expect_err(name, b"message", &[("key", ""), ("signature", "")]);
    }
    expect_err(
        "dpa:rsa:verify",
        b"message",
        &[
            ("key", "not a key"),
            ("signature", "00"),
            ("sig_format", "bogus"),
        ],
    );
    expect_err(
        "dpa:ecdsa:verify",
        b"message",
        &[
            ("key", "not a key"),
            ("signature", "00"),
            ("sig_type", "bogus"),
        ],
    );
}

#[test]
fn compress_and_decompress_error_paths() {
    let compressors = [
        "dpa:gzip:compress",
        "dpa:zlib:compress",
        "dpa:deflate:compress",
        "dpa:brotli:compress",
        "dpa:lzma:compress",
        "dpa:bzip2:compress",
    ];
    for enc in compressors {
        let dec = enc.replace(":compress", ":decompress");
        // Garbage input must be rejected on both paths.
        expect_err(&dec, b"not a compressed stream", &[]);
        expect_stream_err(&dec, &[], &[b"not a ", b"compressed stream"]);

        // Truncating a valid compressed stream must fail rather than return
        // partial data as success.
        let valid = expect_ok(enc, b"the quick brown fox jumps over the lazy dog", &[]);
        let cut = valid.len() / 2;
        expect_err(&dec, &valid[..cut], &[]);
        expect_stream_err(&dec, &[], &[&valid[..cut / 2], &valid[cut / 2..cut]]);
    }

    // Compressor argument bounds and unknown formats.
    expect_err("dpa:gzip:compress", b"x", &[("level", "10")]);
    expect_err("dpa:gzip:compress", b"x", &[("level", "-1")]);
    expect_err("dpa:gzip:compress", b"x", &[("filename", "a\0b")]);
    expect_err("dpa:gzip:compress", b"x", &[("comment", "a\0b")]);
    expect_err(
        "dpa:gzip:compress",
        b"x",
        &[("comment", "a\0b"), ("fhcrc", "true")],
    );
    expect_stream_err("dpa:gzip:compress", &[("comment", "a\0b")], &[b"x"]);
    expect_err("dpa:zlib:compress", b"x", &[("level", "10")]);
    expect_err("dpa:deflate:compress", b"x", &[("level", "10")]);
    expect_err("dpa:brotli:compress", b"x", &[("quality", "12")]);
    expect_err("dpa:bzip2:compress", b"x", &[("quality", "0")]);
    expect_err("dpa:lzma:compress", b"x", &[("format", "bogus")]);
}

#[test]
fn protocol_and_crypto_parsers_reject_malformed_bytes() {
    let cases: &[ByteCase] = &[
        ("dpa:parse:ethernet", b"\x00\x01", &[]),
        ("dpa:parse:ethernet", b"zz", &[("input_type", "hex")]),
        ("dpa:parse:ipv4", &[0u8; 19], &[]),
        ("dpa:parse:ipv6", &[0u8; 39], &[]),
        ("dpa:parse:tcp", &[0u8; 19], &[]),
        ("dpa:parse:udp", &[0u8; 7], &[]),
        ("dpa:parse:tls", b"\x16\x03\x03", &[]),
        ("dpa:parse:tls", &[22, 3, 3, 0, 10, 1, 2], &[]),
        ("dpa:x509", b"not a certificate", &[]),
        ("dpa:csr:parse", b"not a csr", &[]),
        ("dpa:ssh:parse", b"not-an-ssh-key", &[]),
        ("dpa:asn1:parse", b"abc", &[]),
        ("dpa:asn1:parse", b"\x30\x05\x01", &[]),
        ("dpa:asn1:parse", b"\x30\x80\x00\x00", &[]),
        ("dpa:sm2:parse", b"not sm2", &[]),
        ("dpa:sm2:key:parse", b"not sm2", &[]),
        ("dpa:analyze:hash", b"", &[]),
        ("dpa:analyze:hash", b"   \n", &[]),
        ("dpa:datetime:parse", b"not a date", &[]),
        (
            "dpa:datetime:parse",
            b"2024-01-01",
            &[("on_error", "bogus")],
        ),
        ("dpa:datetime:translate", b"2024-01-01", &[("format", "%Q")]),
        ("dpa:datetime:delta", b"2024-01-01T00:00:00Z", &[]),
        (
            "dpa:datetime:delta",
            b"2024-01-01T00:00:00Z\n5 fortnights",
            &[("operation", "delta")],
        ),
        ("dpa:distance:hamming", b"abc", &[]),
        ("dpa:distance:hamming", b"abc\n\nab", &[]),
        ("dpa:distance:levenshtein", b"abc", &[]),
        (
            "dpa:distance:levenshtein",
            b"a\n\nb",
            &[("algorithm", "bogus")],
        ),
        (
            "dpa:distance:levenshtein",
            b"a\n\nb",
            &[("insert_cost", "abc")],
        ),
        ("dpa:similarity:jaccard", b"abc", &[]),
        ("dpa:extract:hashes", b"abcd", &[("length", "17")]),
        ("dpa:extract:strings", b"hello", &[("sort", "maybe")]),
        (
            "dpa:extract:domains",
            b"example.com",
            &[("underscore", "maybe")],
        ),
        ("dpa:json:get", b"{\"a\":1}", &[("path", ".[0]")]),
        ("dpa:json:get", b"{\"a\":1}", &[("path", ".missing")]),
        ("dpa:regex:match", b"abc", &[("pattern", "(")]),
        ("dpa:regex:match", b"abc", &[]),
        ("dpa:regex:match", b"\xff", &[("pattern", "a")]),
        (
            "dpa:regex:replace",
            b"abc",
            &[("pattern", "("), ("replacement", "x")],
        ),
        (
            "dpa:regex:replace",
            b"abc",
            &[("pattern", ""), ("replacement", "x")],
        ),
    ];
    for (name, input, pairs) in cases {
        expect_err(name, input, pairs);
    }

    // IPv4 version mismatch (first byte high nibble 6 instead of 4).
    let mut bad_ipv4 = [0u8; 20];
    bad_ipv4[0] = 0x60;
    expect_err("dpa:parse:ipv4", &bad_ipv4, &[]);
    // IPv6 version mismatch.
    let mut bad_ipv6 = [0u8; 40];
    bad_ipv6[0] = 0x40;
    expect_err("dpa:parse:ipv6", &bad_ipv6, &[]);
    // TCP data offset < 20 (byte 12 high nibble 0) and > length.
    let mut bad_tcp = [0u8; 20];
    bad_tcp[12] = 0x00;
    expect_err("dpa:parse:tcp", &bad_tcp, &[]);
    let mut bad_tcp2 = [0u8; 20];
    bad_tcp2[12] = 0xf0;
    expect_err("dpa:parse:tcp", &bad_tcp2, &[]);
}

#[test]
fn hash_and_checksum_error_paths() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        ("dpa:crc32", &[("variant", "bogus")]),
        ("dpa:crc32c", &[("variant", "bogus")]),
        ("dpa:crc16", &[("variant", "bogus")]),
        ("dpa:keccak", &[("variant", "128")]),
        ("dpa:shake", &[("variant", "512")]),
        ("dpa:shake", &[("length", "abc")]),
        ("dpa:xxhash32", &[("seed", "abc")]),
        ("dpa:xxhash64", &[("seed", "18446744073709551616")]),
    ];
    for (name, pairs) in cases {
        expect_err(name, b"checksum", pairs);
    }
}

#[test]
fn transform_and_generate_boundary_errors() {
    let cases: &[ByteCase] = &[
        ("dpa:reverse", b"abc", &[("mode", "bogus")]),
        ("dpa:upper", b"abc", &[("mode", "bogus")]),
        ("dpa:replace", b"abc", &[("from", ""), ("to", "x")]),
        ("dpa:substitute", b"abc", &[("from", "\\q"), ("to", "x")]),
        ("dpa:substitute", b"abc", &[("from", "z-a"), ("to", "x")]),
        ("dpa:vigenere:encode", b"abc", &[("key", "12345")]),
        ("dpa:rot13", b"abc", &[("amount", "abc")]),
        ("dpa:rot13", b"abc", &[("amount", "999")]),
        ("dpa:rot13:bruteforce", b"abc", &[("top", "0")]),
        ("dpa:rot13:bruteforce", b"abc", &[("top", "257")]),
        ("dpa:rot13:bruteforce", b"abc", &[("sample_offset", "-1")]),
        ("dpa:bitwise:rotate-left", b"a", &[("bits", "0")]),
        ("dpa:bitwise:rotate-left", b"a", &[("bits", "8")]),
        ("dpa:bitwise:rotate-right", b"a", &[("bits", "abc")]),
        ("dpa:bitwise:shift-left", b"a", &[("bits", "9")]),
        ("dpa:bitwise:shift-right", b"a", &[("bits", "8")]),
        (
            "dpa:bitwise:shift-right",
            b"a",
            &[("bits", "1"), ("mode", "bogus")],
        ),
        ("dpa:byteswap", b"abcd", &[("width", "3")]),
        ("dpa:json:pretty", b"{\"a\":1}", &[("indent", "33")]),
        ("dpa:json:pretty", b"{", &[]),
        ("dpa:take:bytes", b"abc", &[("n", "-1")]),
        ("dpa:take:bytes", b"abc", &[("n", "abc")]),
        ("dpa:drop:bytes", b"abc", &[("n", "x")]),
        ("dpa:drop:bytes", b"abc", &[("n", "1"), ("offset", "-1")]),
        ("dpa:head", b"a\nb\n", &[("n", "abc")]),
        ("dpa:tail", b"a\nb\n", &[("n", "-1")]),
        ("dpa:count", b"abc", &[("mode", "bogus")]),
        ("dpa:count", b"abc", &[("mode", "sub")]),
        ("dpa:count", b"abc", &[("mode", "sub"), ("sub", "")]),
        ("dpa:split", b"abc", &[("delimiter", "")]),
        ("dpa:filter", b"abc", &[("sub", ""), ("regex", "false")]),
        ("dpa:filter", b"abc", &[("sub", "("), ("regex", "true")]),
        ("dpa:defang:url", b"x", &[("escape_dots", "yes")]),
        ("dpa:defang:url", b"x", &[("process", "bogus")]),
        ("dpa:sets:union", b"abc", &[]),
        ("dpa:sort", b"a\nb\n", &[("type", "bogus")]),
        ("dpa:strip:ethernet", b"short", &[]),
        ("dpa:strip:ipv4", b"\x45", &[]),
        ("dpa:strip:ipv6", b"short", &[]),
        ("dpa:strip:tcp", b"short", &[]),
        ("dpa:strip:udp", b"short", &[]),
        ("dpa:de:bruijn", b"", &[("size", "1")]),
        ("dpa:de:bruijn", b"", &[("size", "10")]),
        ("dpa:de:bruijn", b"", &[("order", "1")]),
        ("dpa:de:bruijn", b"", &[("size", "9"), ("order", "6")]),
        ("dpa:filetime:from:unix", b"abc", &[]),
        ("dpa:filetime:from:unix", b"1", &[("unit", "years")]),
        ("dpa:filetime:from:unix", b"999999999999999999999999", &[]),
        ("dpa:filetime:to:date", b"0xzz", &[]),
        ("dpa:filetime:to:date", b"1", &[("unit", "years")]),
        ("dpa:timestamp", b"", &[("unit", "years")]),
        ("dpa:timestamp:to:date", b"abc", &[]),
        ("dpa:timestamp:to:date", b"1", &[("unit", "years")]),
        ("dpa:uuid", b"", &[("version", "9")]),
        ("dpa:uuid", b"", &[("version", "3")]),
        (
            "dpa:uuid",
            b"",
            &[("version", "3"), ("namespace", "bogus"), ("name", "x")],
        ),
        ("dpa:random", b"", &[("bytes", "0")]),
        ("dpa:random", b"", &[("bytes", "1000001")]),
        ("dpa:random", b"", &[("bytes", "abc")]),
        ("dpa:random:hex", b"", &[("bytes", "-1")]),
        ("dpa:prime", b"", &[("bits", "63")]),
        ("dpa:prime", b"", &[("bits", "4097")]),
        ("dpa:prime", b"", &[("bits", "abc")]),
        ("dpa:prime", b"", &[("grade", "maybe")]),
        ("dpa:prime", b"", &[("rounds", "0")]),
        ("dpa:prime", b"", &[("format", "bogus")]),
        ("dpa:hotp", b"", &[("key", "!!!")]),
        (
            "dpa:hotp",
            b"",
            &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("digits", "5")],
        ),
        (
            "dpa:hotp",
            b"",
            &[
                ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                ("counter", "-1"),
            ],
        ),
        (
            "dpa:hotp",
            b"",
            &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("algo", "md5")],
        ),
        (
            "dpa:totp",
            b"",
            &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("period", "0")],
        ),
        (
            "dpa:totp",
            b"",
            &[
                ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                ("period", "86401"),
            ],
        ),
        (
            "dpa:totp",
            b"",
            &[
                ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                ("time", "0"),
                ("epoch", "10"),
            ],
        ),
        (
            "dpa:totp",
            b"",
            &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("digits", "9")],
        ),
        (
            "dpa:totp",
            b"",
            &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("algo", "md5")],
        ),
    ];
    for (name, input, pairs) in cases {
        expect_err(name, input, pairs);
    }
}
