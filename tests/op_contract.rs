//! Cross-op contract suite: invariants that must hold for every op in the
//! built-in registry, independent of each op's individual semantics.
//!
//! Covered here (per op, no per-op hand-written case needed):
//! - metadata shape (unique `dpa:` names, known category, non-empty
//!   family/kind/description, unique arg names, resolved descriptions);
//! - declared `required` args are actually enforced (missing args must error);
//! - empty input with no args (and with an unknown arg) must never panic, on
//!   both the in-memory and the streaming path;
//! - the streaming path must accept empty chunks and produce the same result
//!   as the in-memory path for deterministic ops without required args;
//! - compress ops round-trip through their streaming handlers with empty and
//!   mid-stream chunks interleaved.
//!
//! Individual golden vectors / behavior boundaries live in the per-op unit
//! tests next to each op implementation.

use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use dpa::{ops, registry};

const CATEGORIES: &[&str] = &[
    "analyze",
    "codec",
    "crypto",
    "extract",
    "generate",
    "hash",
    "transform",
];

fn empty_args() -> HashMap<String, String> {
    HashMap::new()
}

fn args(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Ops whose output legitimately varies between two calls (randomness, clock).
fn is_nondeterministic(name: &str) -> bool {
    [
        "random",
        "uuid",
        "filetime",
        "timestamp",
        "prime",
        "hotp",
        "totp",
    ]
    .iter()
    .any(|k| name.contains(k))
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

#[test]
fn metadata_contract_holds_for_every_builtin_op() {
    let all = ops::all_ops();
    assert!(
        all.len() > 200,
        "registry unexpectedly small: {}",
        all.len()
    );
    let mut seen = HashSet::new();
    let mut problems = Vec::new();
    for op in &all {
        if !seen.insert(op.name.clone()) {
            problems.push(format!("{}: duplicate op name", op.name));
        }
        if !op.name.starts_with("dpa:") {
            problems.push(format!("{}: name must start with dpa:", op.name));
        }
        if !CATEGORIES.contains(&op.category.as_str()) {
            problems.push(format!("{}: unknown category {:?}", op.name, op.category));
        }
        if op.family.is_empty() || op.kind.is_empty() {
            problems.push(format!("{}: empty family/kind", op.name));
        }
        if op.description.is_empty() || dpa::i18n::t_str(&op.description).is_empty() {
            problems.push(format!("{}: empty description", op.name));
        }
        if let Some(ex) = op.example
            && dpa::i18n::t_str(ex).is_empty()
        {
            problems.push(format!("{}: example resolves to empty", op.name));
        }
        let mut arg_names = HashSet::new();
        for a in op.args {
            if a.name.is_empty() {
                problems.push(format!("{}: empty arg name", op.name));
            }
            if !arg_names.insert(a.name) {
                problems.push(format!("{}: duplicate arg {:?}", op.name, a.name));
            }
            if a.description.is_empty() || dpa::i18n::t_str(a.description).is_empty() {
                problems.push(format!("{}: arg {:?} description empty", op.name, a.name));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "metadata problems:\n{}",
        problems.join("\n")
    );
}

#[test]
fn missing_required_args_are_rejected_for_every_op_that_declares_them() {
    let no_args = empty_args();
    let mut accepted = Vec::new();
    for op in &ops::all_ops() {
        let required: Vec<&str> = op
            .args
            .iter()
            .filter(|a| a.required)
            .map(|a| a.name)
            .collect();
        if required.is_empty() {
            continue;
        }
        if (op.run)(&[], &no_args).is_ok() {
            accepted.push(format!("{} (required: {:?})", op.name, required));
        }
    }
    assert!(
        accepted.is_empty(),
        "ops accepted a call with missing required args:\n{}",
        accepted.join("\n")
    );
}

#[test]
fn every_op_handles_empty_input_and_unknown_args_without_panicking() {
    let no_args = empty_args();
    let mut with_unknown = empty_args();
    with_unknown.insert("bogus-arg".to_string(), "1".to_string());
    let mut panics = Vec::new();
    for op in &ops::all_ops() {
        for (label, call_args) in [("no args", &no_args), ("unknown arg", &with_unknown)] {
            if catch_unwind(AssertUnwindSafe(|| (op.run)(&[], call_args))).is_err() {
                panics.push(format!(
                    "{}: in-memory panic on empty input ({label})",
                    op.name
                ));
            }
            if let Some(factory) = &op.stream
                && catch_unwind(AssertUnwindSafe(|| {
                    stream_run(factory, call_args, &[&[], &[]])
                }))
                .is_err()
            {
                panics.push(format!(
                    "{}: streaming panic on empty chunks ({label})",
                    op.name
                ));
            }
        }
    }
    assert!(panics.is_empty(), "panics:\n{}", panics.join("\n"));
}

#[test]
fn streaming_and_in_memory_paths_agree_on_empty_input() {
    let no_args = empty_args();
    let mut mismatches = Vec::new();
    for op in &ops::all_ops() {
        if op.args.iter().any(|a| a.required) {
            continue;
        }
        let Some(factory) = &op.stream else { continue };
        let mem = (op.run)(&[], &no_args);
        let stream = stream_run(factory, &no_args, &[&[]]);
        match (&mem, &stream) {
            (Ok(a), Ok(b)) if a == b => {}
            (Err(_), Err(_)) => {}
            _ => mismatches.push(format!(
                "{}: in-memory ok={:?} vs streaming ok={:?}",
                op.name,
                mem.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
                stream.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
            )),
        }
    }
    assert!(
        mismatches.is_empty(),
        "empty-input path mismatches:\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn streaming_and_in_memory_paths_agree_on_sample_input() {
    let no_args = empty_args();
    let input: &[u8] = b"hello world";
    // Empty chunks are interleaved on purpose: arbitrary chunk splits must be
    // accepted by every streaming handler (regression guard for the gzip/zlib
    // pump that used to grow its output buffer until OOM on an empty chunk).
    let chunks: &[&[u8]] = &[&[], b"hel", &[], b"lo world", &[]];
    let mut mismatches = Vec::new();
    for op in &ops::all_ops() {
        if is_nondeterministic(&op.name) || op.args.iter().any(|a| a.required) {
            continue;
        }
        let Some(factory) = &op.stream else { continue };
        let mem = (op.run)(input, &no_args);
        let stream = stream_run(factory, &no_args, chunks);
        match (&mem, &stream) {
            (Ok(a), Ok(b)) if a == b => {}
            (Err(_), Err(_)) => {}
            _ => mismatches.push(format!(
                "{}: mem={:?} stream={:?}",
                op.name,
                mem.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
                stream.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
            )),
        }
    }
    assert!(
        mismatches.is_empty(),
        "sample-input path mismatches:\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn compress_ops_round_trip_with_empty_and_interleaved_chunks() {
    let pairs = [
        ("dpa:gzip:compress", "dpa:gzip:decompress", &[][..]),
        ("dpa:zlib:compress", "dpa:zlib:decompress", &[][..]),
        ("dpa:deflate:compress", "dpa:deflate:decompress", &[][..]),
        ("dpa:brotli:compress", "dpa:brotli:decompress", &[][..]),
        ("dpa:lzma:compress", "dpa:lzma:decompress", &[][..]),
        (
            "dpa:bzip2:compress",
            "dpa:bzip2:decompress",
            &[("level", "9")][..],
        ),
    ];
    let input: &[u8] = b"the quick brown fox jumps over the lazy dog";
    for (enc, dec, extra) in pairs {
        let enc_op = ops::find_op(enc).unwrap_or_else(|| panic!("{enc} missing"));
        let dec_op = ops::find_op(dec).unwrap_or_else(|| panic!("{dec} missing"));
        let enc_stream = enc_op.stream.as_ref().expect("compress op must stream");
        let dec_stream = dec_op.stream.as_ref().expect("decompress op must stream");
        let a = args(extra);

        let compressed = stream_run(enc_stream, &a, &[&[], &input[..10], &[], &input[10..], &[]])
            .unwrap_or_else(|e| panic!("{enc} streaming failed: {e}"));
        assert_eq!(
            compressed,
            (enc_op.run)(input, &a).expect("in-memory compress"),
            "{enc}: streaming and in-memory output must match"
        );
        let mid = compressed.len() / 2;
        let restored = stream_run(
            dec_stream,
            &a,
            &[&[], &compressed[..mid], &[], &compressed[mid..], &[]],
        )
        .unwrap_or_else(|e| panic!("{dec} streaming failed: {e}"));
        assert_eq!(restored, input, "{dec}: round-trip mismatch");
    }

    // Empty input through the whole streaming round trip.
    for (enc, dec) in [
        ("dpa:gzip:compress", "dpa:gzip:decompress"),
        ("dpa:zlib:compress", "dpa:zlib:decompress"),
        ("dpa:deflate:compress", "dpa:deflate:decompress"),
        ("dpa:brotli:compress", "dpa:brotli:decompress"),
        ("dpa:lzma:compress", "dpa:lzma:decompress"),
        ("dpa:bzip2:compress", "dpa:bzip2:decompress"),
    ] {
        let enc_op = ops::find_op(enc).unwrap();
        let dec_op = ops::find_op(dec).unwrap();
        let none = empty_args();
        let compressed = stream_run(enc_op.stream.as_ref().unwrap(), &none, &[&[], &[]])
            .unwrap_or_else(|e| panic!("{enc} empty streaming failed: {e}"));
        assert_eq!(compressed, (enc_op.run)(&[], &none).expect("in-memory"));
        // finish() without any prior write() must also stand for empty input.
        let finish_only = stream_run(enc_op.stream.as_ref().unwrap(), &none, &[])
            .unwrap_or_else(|e| panic!("{enc} finish-only streaming failed: {e}"));
        assert_eq!(
            finish_only, compressed,
            "{enc}: finish-only output must match empty-chunk output"
        );
        let restored = stream_run(
            dec_op.stream.as_ref().unwrap(),
            &none,
            &[&[], &compressed, &[]],
        )
        .unwrap_or_else(|e| panic!("{dec} empty streaming failed: {e}"));
        assert!(restored.is_empty(), "{dec}: empty round-trip must be empty");
    }
}

#[test]
fn fork_control_step_stays_hidden_from_listings() {
    assert!(ops::find_op("dpa:fork").is_some());
    let visible = ops::visible_ops();
    assert!(
        visible.iter().all(|o| o.name != "dpa:fork"),
        "visible_ops must exclude the engine control step dpa:fork"
    );
    assert_eq!(
        visible.len() + 1,
        ops::all_ops().len(),
        "visible_ops should differ from all_ops by the hidden dpa:fork entry only"
    );
    let listing = registry::list_ops(None, None, None, true).expect("list_ops");
    assert!(
        !listing.contains("dpa:fork"),
        "dpa:fork is an engine control step and must not be listed as a data op"
    );
}
