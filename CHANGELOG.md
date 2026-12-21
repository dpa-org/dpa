# Changelog

All notable changes to dpa are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-21

### Added

- Public provider-side contract: `docs/API_CONTRACT.md` and
  `docs/API_CONTRACT.zh-CN.md` define the stable Rust library surface (including
  the new `ops::OP_RESERVED_ARG_NAMES` / `ops::validate_op_args` /
  `OpArgError`), the Python/WASM export lists, operation-registry visibility
  rules, plugin metadata validation, 1.x compatibility rules and the downstream
  release handoff protocol; the release checklists link to it.
- Shared `ops::visible_ops()` helper filters out the hidden engine control step
  `dpa:fork` from user-facing listings; `dpa list`, Python `list_ops()`,
  `dpa-wasm` `list_ops()` and `meta()` now agree on the visible op count (224
  used to be 225 in WASM and Python).
- High-risk error-path regression suite (`tests/error_paths.rs`, 10 tests):
  a registry-wide malformed-argument no-panic sweep over every op on both the
  in-memory and streaming paths, plus targeted malformed-input/invalid-argument
  assertions for codec decoders, block/stream ciphers and KDFs, signature
  verification, all six compression formats, protocol/crypto/analyze parsers,
  hash/checksum variants, transforms and generators. Streaming decoders and
  compressors are checked for error parity with the in-memory path.
- Generated operation reference: `docs/ops-reference.md` and
  `docs/ops-reference.zh-CN.md` list every built-in operation from the
  registry (`scripts/gen_ops_reference.py`, `--check` mode wired into CI so the
  reference cannot drift from `dpa list` / `dpa ops`).
- Release checklist (`docs/RELEASE_CHECKLIST.md`) and performance baseline
  (`docs/benchmarks.md`) with Chinese counterparts.
- Python bindings: `load_plugins(path) -> int` (explicit plugin directory,
  append-only registry, returns the number of ops added; missing path raises
  `RuntimeError`), `flow_to_dict(flow) -> dict` and `flow_to_yaml(flow) -> str`
  (engine-side flow document parsing / block-style YAML serialization
  via `flow::to_yaml`, empty `steps` allowed, `meta.schema_version` filled in).
  The module now exports 10 functions (was 7).
- Python streaming bindings for large inputs: `run_file_stream(flow, input_path,
  output_path, output_format=None)` executes file-to-file incrementally through
  the engine's streaming handler chain with an atomic output commit (no
  whole-file read and no 1 GiB `run_file` cap; GIL released while running), and
  `open_stream(flow, output_format=None)` returns a `StreamSession` with
  `feed(chunk) -> bytes`, one-shot `finish() -> bytes`, and a `finished`
  property (GIL released while waiting on chunk processing). Both accept flow
  text or a `{steps: [...]}` dict; sessions preserve barrier fallbacks,
  per-step output caps and step-numbered errors, and reject flows containing
  `dpa:fork` at init. The module now exports 12 functions plus
  `StreamSession`. README / README.zh-CN.md document the new entry points.
- Per-op golden vector suite (`tests/op_golden.rs`), starting with the complete
  hash category: 35 ops / 85 independent reference vectors (Python hashlib,
  pycryptodome, xxhash, bitwise CRC/Fletcher reference code, libfuzzy
  signatures) checked on both the in-memory and streaming paths, plus a
  coverage test that fails if any hash op lacks a vector.
- Generate-category golden vectors: 47 independent reference vectors across the
  deterministic generate ops (De Bruijn, filetime/unix conversions, timestamp
  to date, UUID v3/v5, RFC 4226/6238 HOTP/TOTP) plus property assertions for
  clock/random ops (`filetime`, `timestamp`, `random`, `random:hex`, `uuid`,
  `prime`). All 12 generate ops are covered; hand-written behavior
  boundaries added to `docs/op-semantics.md` / `docs/op-semantics.zh-CN.md`
  section 9.
- Hand-written
  behavior boundaries for the hash family added to `docs/op-semantics.md` and
  `docs/op-semantics.zh-CN.md` (section 8).
- Codec-category golden vectors: 136 independent reference vectors across all
  65 codec ops (Base/Hex/URL/HTML/UTF-8/UTF-16/hexdump/EBCDIC, QP, punycode,
  CSV/JSON/YAML/XML, PEM/PKCS/JWK/key extraction, gzip/zlib/deflate/brotli/lzma/
  bzip2). Decompress vectors use Python-produced streams, compress streams are
  pinned after independent Python decompression, and every vector is checked on
  both in-memory and streaming paths. Hand-written behavior boundaries for the
  whole codec family added to `docs/op-semantics(.zh-CN).md` section 10.
- Crypto-category golden vectors: 83 independent reference vectors across all
  30 crypto ops (AES/Blowfish/DES/3DES/SM4 block modes including GCM and AAD,
  SM4-CBC-MAC/CMAC, ChaCha20, RC4, TEA/XTEA/XXTEA, XOR
  schemes with XOR bruteforce, HMAC/PBKDF2/HKDF, RSA/ECDSA/SM2 verify).
  Expected outputs come from pycryptodome, cryptography, Python hmac/hashlib,
  gmssl SM3 and pure-Python references covering ChaCha20, TEA family, XOR,
  HKDF, PBKDF2 and SM4-CMAC; every vector is checked on both the in-memory
  and streaming paths. Hand-written behavior boundaries for the crypto family
  added to `docs/op-semantics(.zh-CN).md` section 11.
- Transform-category golden vectors: 113 independent reference vectors across
  all 52 registered transform entries (reverse, upper/lower/swapcase/trim,
  atbash, remove:null, replace/substitute, rot13/rot47/rot13:bruteforce,
  vigenere and rail-fence encode/decode, and/or/xor/not/rotate/shift, byteswap,
  dedup, json pretty/minify/get, regex match/replace, take/drop/head/tail,
  count, split/filter, defang ip/ipv6/url, sets union/intersection/difference,
  sort/unique, the five protocol strip ops, plus the `dpa:fork` identity
  control step). Expected outputs come from independent Python references
  written from the specifications; the seven bitwise ops, byteswap, dedup and
  not are also replayed on the streaming path with an empty chunk between
  halves. Hand-written behavior boundaries added to
  `docs/op-semantics(.zh-CN).md` section 12.
- Analyze-category golden vectors: 77 independent reference vectors across all
  23 analyze ops (file type, hash-length candidates, entropy, byte frequency,
  normalized IC, Hamming/Levenshtein/Jaccard distances, datetime
  parse/translate/delta, Ethernet/IPv4/IPv6/TCP/UDP/TLS parsers, X.509, CSR,
  SSH keys, ASN.1 DER tree, SM2 public/private key parsing). Expected outputs
  come from independent Python references (stdlib plus cryptography/asn1crypto
  fixtures, including deterministic Ed25519 SAN certificate and RSA CSR inputs).
  Hand-written behavior boundaries added to `docs/op-semantics(.zh-CN).md`
  section 13.
- Extract-category golden vectors: 48 independent reference vectors across all
  8 extract ops (strings, URLs, emails, IPS with IPv6/remove-local, hashes with
  length filters and candidate annotations, domains with extension/extra TLD
  filters and underscore handling, MAC notations, dates). Expected outputs come
  from an independently written Python reference implementation (standard
  library `re`), not engine round-trips. Hand-written behavior boundaries
  added to `docs/op-semantics.md` / `docs/op-semantics.zh-CN.md` section 14;
  cumulative registered coverage is now 225/225 (224/224 visible).

### Removed

- `dpa:add:line-numbers` and `dpa:case:convert` are no longer built-in
  operations. They are editor / programmer conveniences rather than data
  transformation steps, so they leave the core registry before 1.0.0 freezes
  the operation IDs; they may return as plugin operations (`cc-extras`).
  The built-in count drops from 233 to 231.
- Deprecated compatibility aliases removed from the built-in registry ahead of
  1.0.0: `dpa:tea:encode` / `dpa:tea:decode` (use `dpa:tea:encrypt` /
  `dpa:tea:decrypt`), `dpa:xtea:encode` / `dpa:xtea:decode` (use
  `dpa:xtea:encrypt` / `dpa:xtea:decrypt`), `dpa:xxtea:encode` /
  `dpa:xxtea:decode` (use `dpa:xxtea:encrypt` / `dpa:xxtea:decrypt`), and
  `dpa:uuid4` (use `dpa:uuid`). Behavior of the canonical ops is unchanged;
  aliases are documented in `docs/op-semantics(.zh-CN).md` section 6. The
  visible built-in count drops from 231 to 224 (registered entries 232 to 225,
  including hidden `dpa:fork`), matching option 3 of the 1.0 op inventory.
  `dpa:bitwise:xor` remains and is now marked `shortcut` (equivalent to
  `dpa:xor` with the `standard` scheme and a UTF-8 key).

### Changed

- Dependency refresh before 1.0.0: `brotli` 9.1.6, `clap` 4.6.10,
  `clap_complete` 4.6.12, `js-sys` 0.3.107, and `wasm-bindgen` 0.2.130
  (superseding the corresponding Dependabot updates).
- Plugin macro `dpa_plugin!` now parses entries one by one, so `stream` and an
  optional `output_kind` (`bytes` / `utf8` / `json` / `yaml` / `hex`, default
  `bytes`) can be set independently per op; a plugin may mix streaming and
  whole-buffer ops. The macro exports the optional
  `dpa_plugin_op_output_kind(i)` symbol (ABI v2 compatible); the host reads it
  into `Op.output_kind` and falls back to `bytes` when absent, null or unknown.
  Plugin op naming keeps `plugin:<crate>:<name>` as a recommendation only —
  any prefix except `dpa:` is valid (`cc:*` / `ctf:*` collections included).
- Python bindings: `run_batch` accepts flow text or a `{"steps": [...]}` dict
  directly; `run`, `run_batch`, `run_op`, `inspect`, `flow_to_dict` and
  `flow_to_yaml` release the GIL while the engine runs.
- Plugin op registry is now **append-only**: plugin ops are appended to the
  visible op registry as soon as their library loads, so plugins loaded after
  the built-in registry was first accessed (`all_ops()` / `find_op()`) are
  still visible in lookups, listings and library hosts (desktop, Python).
  `ops::all_ops()` now returns `Vec<&'static Op>` (was `&'static [Op]`);
  `ops::find_op` keeps returning `Option<&'static Op>`. Loading the same
  library twice in one process is a no-op, and colliding names are still
  skipped with a warning (never shadowed). No unload or hot reload.
- Adopted `.dpaf` as the canonical extension for DPA Flow files. Flows remain
  UTF-8 YAML, and `.yaml` / `.yml` files continue to be accepted.
- Plugin op naming: the demo op is now `plugin:demo:rot` (was
  `dpa:plugin:rot`). `docs/PLUGIN.md` recommends `plugin:<crate>:<name>` for
  plugin ops and reserves the `dpa:` prefix for built-in operations; a plugin
  op that collides with a built-in is skipped with a warning.
- Migrated `bzip2` to 0.6 with its pure Rust backend, removing the C build
  dependency while preserving bzip2 compatibility tests.
- Updated `serde` to 1.0.230 (1.0.229 was yanked from crates.io).

### Security

- Updated `serde_json` to 1.0.157 to address `RawValue` validation and
  recursion-limit bypass issues (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
- Updated `ecdsa` to 0.17.1 for RUSTSEC-2026-0675: in 0.17.0 the P-521 prehash
  conversion used the wrong bit window, so long prehashes could reuse the
  RFC 6979 nonce and expose a signing key. dpa only verifies signatures, and
  only on P-256 / P-384 / secp256k1 (P-521 SPKI keys are rejected), so the
  affected path was never reachable here — the bump keeps the advisory gate
  green without an ignore entry.

### Fixed

- Plugin loading now validates operation metadata at the registry boundary
  (`ops::validate_op_args` + prefix check): plugin ops with an empty name, a
  reserved `dpa:` prefix, an empty/duplicate argument name or an argument name
  reserved by `dpa op` common options are skipped with a localized stderr
  warning instead of being registered. Updated `docs/PLUGIN(.zh-CN).md` (which
  previously also described `dpa:` as reserved for official plugins).
- `dpa op <name>` now rejects op argument names that collide with the common
  options using the actual clap ids and long names (`output_format` /
  `output-format`, `max-step-output-bytes`, `explain`, `help`, etc.) instead of
  letting clap panic with a duplicate-argument error. Plugin ops can no longer
  crash the CLI by declaring a parameter such as `output_format`; a regression
  test covers the reserved-name check.
- `dpa:gzip:compress` no longer panics when `filename` or `comment` contains a
  NUL byte: both are validated up front (including the `fhcrc` path) and return
  a normal error (`err.gzip_filename_nul` / `err.gzip_comment_nul`), keeping the
  in-memory and streaming paths consistent.
- TEA/XTEA/XXTEA now reject an unknown `padding` value (`err.tea_unknown_padding`)
  on both encrypt and decrypt instead of silently falling back to `zero`.
- `dpa:substitute` now rejects reversed byte ranges such as `z-a`
  (`err.substitute_range_order`) instead of silently treating them as literal
  characters.
- `dpa:pbkdf2` now rejects `iterations=0` (`err.kdf_iterations_zero`) instead of
  returning a result equivalent to one iteration; the documented `>= 1` bound is
  enforced.
- `dpa:uuid` now rejects unknown `version` values (`err.uuid_bad_version`)
  instead of silently producing a v4 UUID.
- `dpa:prime` now rejects invalid `grade` booleans (via `parse_bool`) and
  `rounds=0` (`err.prime_rounds_zero`); zero rounds previously skipped every
  Miller-Rabin check and could return a composite candidate.
- `dpa:rot13:bruteforce` now errors on non-numeric `sample_length` /
  `sample_offset` (`err.int_invalid`) instead of silently falling back to the
  defaults.
- `dpa:asn1:parse` now accepts hex input containing ASCII whitespace
  (spaces, tabs, newlines) as the input sniffer intended: whitespace is
  stripped before hex decoding instead of making the input fall through to
  raw DER bytes and fail with a DER length error. Covered by the
  `asn1:parse/hex-with-spaces` golden vector.
- Help text for several analyze/crypto ops now matches the implementation:
  `dpa:ic` is described as the normalized 0..1 Index of Coincidence (was
  "0-26 scale"), `dpa:csr:parse` no longer claims signature validation,
  `dpa:sm2:parse` / `dpa:sm2:key:parse` describe PEM/DER SPKI and PKCS#8/SEC1
  inputs (and `raw` as DER hex output), and `dpa:sm2:verify` documents its
  PEM/DER SPKI key, hex/base64 encoding and der/raw signature modes.
- `docs/op-semantics(.zh-CN).md` no longer claims that `dpa:split` drops the
  empty segment after a trailing delimiter; the implementation (and the new
  `split/trailing-delimiter` golden vector) preserves it, so `"a,"` with the
  default join produces `"a\n"`. The stale alignment and divergence rows were
  corrected in both languages.
- Streaming `dpa:xor` with `scheme=cascade` no longer consumes its pending
  last byte on an empty write chunk (which keyed the byte with 0 and emitted it
  early, producing output that differed from the in-memory path). Empty chunks
  are now no-ops in the cascade branch; found by the crypto golden vectors.
- Plugin ops declared without `stream` now fall back to the engine's barrier
  buffer on the streaming path instead of failing stream init with
  `op ... has no streaming factory`; `dpa_plugin_op_stream_init` returns null
  without setting an error for such entries. `plugins/demo` gains
  `plugin:demo:hex` as a whole-buffer `output_kind: "hex"` example, covered by
  the plugin smoke test's streaming-path fallback check.
- `dpa:base45:encode` / `dpa:base45:decode` now follow RFC 9285 digit order
  (least-significant base-45 digit first): `AB` encodes to `BB8` and
  `Hello!!` to `%69 VD92EX0`. Both directions previously used big-endian digit
  order, producing non-standard output that other Base45 readers rejected.
- `dpa:xml:to-json` now preserves self-closing elements (`<empty/>`,
  `<item id="1"/>`) instead of dropping them; they fold to `{}` or an
  attribute-only object, matching the start-tag + end-tag form.
- Streaming `dpa:html:encode` with `encode_all=true` now buffers the whole input
  before encoding, so a multi-byte UTF-8 character split across chunks is
  emitted as one Unicode entity (`&#xE9;`) instead of per-byte entities
  (`&#xC3;&#xA9;`), matching the in-memory path.
- Streaming `dpa:gzip:compress` / `dpa:zlib:compress` no longer grow their
  output buffer until OOM (allocation abort at ~64 GiB) when a streaming
  caller feeds an empty chunk. miniz reports `BufError` with zero progress
  for `FlushCompress::None` on an empty slice, which the shared pump
  misread as "output buffer too small"; empty chunks now feed nothing and
  produce no output. Found by the new cross-op contract suite
  (`tests/op_contract.rs`), which also adds streaming/in-memory parity and
  compress round-trip checks with empty chunks interleaved for every op.

## [1.0.0-rc3] - 2026-11-22

### Added

- **Structured execution-result outlet** (`src/api.rs`): `run_op` executes a
  single operation by name through the engine's one-step flow path and
  returns the raw pipeline bytes; `inspect` runs an arbitrary flow through
  the existing bytes pipeline and converts the final result to a structured
  value (`Structured::Bytes/Utf8/Json/Yaml/Hex`) according to the op's
  declared `output_kind` (or an explicit override); `to_structured` performs
  the conversion.
- **`OutputKind` metadata**: ops register a read-only `output_kind`
  (`bytes` / `utf8` / `json` / `yaml` / `hex`) via the registration macro or
  the central declaration table (`apply_output_kind_declarations`, e.g.
  `hex:encode` -> Hex, `json:to-yaml` -> Yaml, `xml:to-json` -> Json). The
  execution pipeline never consults it; `inspect` and `list_ops` / `op` do.
- **Python bindings**: `run_op` / `inspect` pyfunctions (`data` accepts
  `str | bytes`; structured returns map to the Rust `Structured` enum), and
  `list_ops` / `op` now include `output_kind`.
- **Windows import fix**: `build.rs` emits a temporary `dpa_python.def`
  exporting `PyInit_dpa` when the `python` feature is enabled on MSVC, so
  `import dpa` works after linking against the deliberately-empty `dpa.def`.
- **Engine execution control** (`src/engine.rs`, `src/error.rs`): `EngineConfig`
  gains `timeout: Option<Duration>` and `cancel: Option<Arc<AtomicBool>>`
  for embedding consumers and long-running jobs. Polled at step / chunk
  checkpoints — `Timeout`
  once the wall-clock window elapses, `Cancelled` when the shared flag is set;
  both surface as new structured error codes `TIMEOUT` / `CANCELLED`
  (`category: "run"`) with i18n messages (`err.timeout` / `err.cancelled`, en
  + zh-CN). `with_allow_env` now treats `Some(empty)` as a true empty
  whitelist (reject **all** `env:` reads) instead of falling back to
  allow-any.
- **Public batch outlet** (`src/api.rs`): `run_batch` runs a flow against a
  slice of inputs, returning one `Result` per item in input order with
  per-item failure isolation (mirrors the CLI batch path). Non-wasm builds
  parallelize through rayon (`jobs` workers, `0` = `available_parallelism`);
  wasm builds stay serial. Per-item engine limits (caps, timeout, cancel) come
  from one shared `EngineConfig`.
- **`desktop` feature** (`Cargo.toml`): `cli` becomes a real feature
  (`dep:clap`, `dep:clap_complete`); clap / clap_complete are optional and
  only compiled under `cli` (default). GUI/desktop consumers link the engine
  without the argument-parser / shell-completion layer via
  `--no-default-features --features desktop` (rayon + public-key analysis
  deps stay default).

### Changed

- Updated `base64` to 0.23, `ecb` to 0.2, and `libloading` to 0.9 after
  workspace-wide compatibility checks.
- Updated `serde_json` to 1.0.154.
- Updated `rand` to 0.10 and `getrandom` to 0.4:
  RngCore is no longer re-exported from `rand`; `fill_bytes` now comes from
  `rand::Rng` and `random()` from `rand::RngExt` (`src/ops/random.rs`,
  `src/ops/crypto/aes.rs`). WASM build verified with getrandom `wasm_js`.
- Updated `num-bigint` to 0.5: call sites in
  `src/ops/random.rs` (prime generation) remain API-compatible; verified
  with `dpa op prime` at 128/256/1024 bits.
- Updated `pem` to 4.0: `pem::parse` / `Pem::new` /
  `EncodeConfig` call sites in `src/ops/pubkey.rs` remain API-compatible;
  verified with PEM encode/decode round-trip.
- Updated `quick-xml` to 0.42: event payloads are now
  `BytesText` / `BytesCData` and attribute name/value expose `&str` instead of
  `&[u8]`; adapted `src/ops/codec/format.rs` accordingly (drop redundant
  UTF-8 conversions); verified with XML->JSON->XML round-trip including CDATA
  and attribute handling.
- Updated `brotli` to 9.1: `enc::BrotliEncoderParams`
  / `BrotliCompress` / `BrotliDecompress` call sites in `src/ops/compress.rs`
  remain API-compatible; verified compress/decompress round-trip on release
  binary.
- Updated `serde-saphyr` to 2.0: breaking changes in
  2.0 only affect `Error::AliasError` construction and multi-document
  deserialization bounds; dpa uses `to_string` / `from_str_with_options` /
  `options!` which are unchanged, so no call-site adaptation was needed;
  verified YAML<->JSON round-trip on release binary and wasm32 build of
  `dpa-wasm`.
- **`dpa-wasm` `run_batch` parity** (`dpa-wasm/src/lib.rs`): the wasm export
  now mirrors the native API — signature `run_batch(flow, inputs,
  output_format?, jobs?)`, failed items keep their input slot and carry a
  structured error JSON string instead of aborting the whole batch; wasm stays
  serial (`jobs` is accepted and ignored).
- Updated the RustCrypto password stack to digest 0.11 / cipher 0.5:
  `aes` 0.9, `blowfish` 0.10, `cbc` 0.2, `hkdf`
  0.13, `hmac` 0.13, `pbkdf2` 0.13, `md-5` 0.11, `md4` 0.11, `ripemd` 0.2,
  `sha1` 0.11, `sha2` 0.11, `sha3` 0.12, `sm3` 0.5, `sm4` 0.6, `whirlpool`
  0.11, plus the previously missed `des` 0.9.0 and `blake2` 0.11.0.
  Adaptations: hybrid-array 0.4 deprecated `clone_from_slice` /
  `from_mut_slice` in favor of `Block::try_from(&blk[..])` (13 sites in
  `src/ops/cipher.rs`, `src/ops/crypto/aes.rs`, `src/ops/crypto/classic.rs`,
  `src/ops/hash.rs`); removed a duplicate `KeyInit` import in
  `src/ops/cipher.rs`; explicit turbofish `<$t>::new_from_slice` inside the
  `run!` / `do_hmac!` macros (`src/ops/random.rs`,
  `src/ops/crypto/hmac_kdf.rs`); `blake2` 0.11 exposes only the generic
  `Blake2b<OutSize>`, so `type Blake2b384 = Blake2b<U48>` was added and
  ambiguous `update` calls were disambiguated via `Update::update`
  (`src/ops/hash.rs`); `des` 0.9 uses `BlockCipherEncrypt` /
  `BlockCipherDecrypt` instead of the removed `BlockEncrypt` /
  `BlockDecrypt` traits (`src/ops/hash.rs`); `sha3` 0.12 does not provide
  `CoreProxy`, so the `SimpleHmac` wrapper was replaced by a hand-rolled
  `HmacSha3Stream` in `src/ops/crypto/hmac_kdf.rs`. Verified with
  workspace build, tests, and clippy, plus release-binary round-trips:
  BLAKE2b-256/384/512 and BLAKE2s-256 against standard
  vectors, SHA-1/SHA-256/SHA3-256/SM3/MD5/MD4/RIPEMD-160 vectors,
  DES/AES/SM4 encrypt->decrypt round-trips (ECB/CBC/GCM), HMAC-SHA1/SHA256/
  SHA3-256/SHA3-512, PBKDF2-SHA256 (RFC 7914 vector), HKDF-SHA256 (RFC 5869
  vector), SM4-CMAC, LM-hash and NT-hash.

### Security

- Updated `crypto-bigint` to 0.7.10 and `ctutils` to 0.4.6 for
  RUSTSEC-2026-0387 and RUSTSEC-2026-0385. CI now checks advisories through
  the audited `deny.toml` policy.

## [1.0.0-rc2] - 2026-10-28

### Added

- **SM4-GCM (AEAD, NIST SP 800-38D)**: `sm4:encrypt` / `sm4:decrypt` now
  accept `--mode gcm` with `--iv` / `--aad` / `--tag`, mirroring AES-GCM:
  encryption outputs `ciphertext||tag`, decryption verifies the 16-byte tag
  before releasing plaintext. Unit tests cover known vectors, round-trips,
  tag tampering, AAD mismatch, and non-12-byte IVs; the differential suite
  cross-checks against an independent Python reference (pysm4 + GCM).
- **Perfect-pick list additions (CLI parity)**:
  - `sha3:224` / `sha3:384` join the existing 256/512 variants.
  - `hmac` and `pbkdf2` accept `--algo`/`--hash` values `sm3`, `sha3-256`,
    `sha3-512` in addition to sha1/sha256/sha512.
  - `totp` / `hotp` gain `--algo sha1|sha256|sha512` (RFC 4226/6238).
  - `xxhash32` / `xxhash64` gain `--seed` (default 0 preserves prior output).
  - New `bitwise:xor` (keyed XOR alongside and/or/rotate/shift/not).
  - `timestamp:to:date` accepts `--unit s|ms|us|ns` matching
    `generate:timestamp`.
  - `count` accepts `--mode lines` (wc -l equivalent) alongside substring.
  - Empty-key `totp` / `hotp` now prints the generated random secret and an
    `otpauth://` URI plus a demo-only note instead of outputting an
    unverifiable code.
- **Perfect-pick decisions (14-item review)**:
  - **`sm4:cmac`** joins `sm4:mac`: SM4-CMAC (GM/T 0005-2012, RFC 4493
    construction) fixes the length-extension weakness of CBC-MAC; key required.
  - **`extract:hashes` length classes**: candidates now also cover 56/96/128
    hex digits (SHA-224 / SHA3-384 / SHA-512 groups etc.) alongside the
    existing 32/40/64 classes.
  - **`--hex` shorthand** for `--output-format hex` on `dpa op`; an explicit
    `--output-format` still wins when both are given.
  - **Boolean arguments accept bare flags**: semantic booleans (e.g.
    `filter --regex`, `--invert`, `analyze:entropy --show-zero`, `compress
    --fhcrc`, `sm2 --raw`) can be used as bare `--flag` (implies `true`) or
    with an explicit `--flag true|false`; invalid values report
    `expected true|false`. Flow files keep the string form.
  - **zh-CN clap error localization**: under `--lang zh`, the four high
    frequency clap error classes (invalid value, missing required value,
    unknown argument, unknown subcommand) are wrapped with localized text
    instead of raw English.
  - **`--batch-separator` for `dpa run`**: batch stdout carries no separator
    by default so binary chains stay byte-exact; text scenarios can opt into a
    visible delimiter between outputs (`--batch-separator "---"`). Empty value
    is normalized to no separator. See README for the binary-chain semantics.
- **`--explain`**: `dpa run --explain` prints a static per-step input/output
  estimate to stderr before executing, as a pre-run guard for long flows.
- **`--generate-completion <shell>`**: emit a completion script for bash, zsh,
  fish, or PowerShell.
- **Non-UTF-8 console hint**: when stdout is a real console whose codepage is
  not 65001, dpa prints a one-time `chcp 65001` hint to stderr; piped and
  scripted runs stay silent.

### Changed

- **YAML parser migrated to `serde-saphyr`**: flow/recipe/package YAML
  parsing and serialization moved from `serde_yaml_ng` (unsafe-libyaml,
  RUSTSEC-2024-0449, unmaintained) to `serde-saphyr` 1.3.x (safe Rust + serde
  integration). All entry points use the dpa-wide options
  (`strict_booleans: true`, `MergeKeyPolicy::AsOrdinary`,
  `DuplicateKeyPolicy::Error`) so YAML 1.1 `yes`/`no` stay strings, `<<` merge
  keys stay literal, and duplicate keys remain a hard error carrying the key
  name (now raised by the parser layer instead of the serde map visitor).
  MSRV raised 1.85 → 1.89. Verified: build + full test suite green, release
  build + `release_smoke.ps1` pass, `cargo deny check advisories` clean.
- **Flow args reject unquoted scalars**: YAML argument values must be
  quoted strings; unquoted numbers/booleans are rejected with a key-named i18n
  error because YAML 1.2 core-schema conversion silently drops `0x`/`0o`/`0b`
  prefixes. Quoted `"0x2A"` reaches numeric ops as-is and hex codec ops never
  strip prefixes.
- **Duplicate YAML flow keys are an error**: duplicate `args` keys now
  fail parsing with the key name (i18n bilingual) instead of silently keeping
  the last value; detection is implemented at the serde map-visitor level,
  independent of the parser migration.
- **Non-GCM implicit zero IV now warns**: aes/sm4/des encryption
  (CBC/CFB/OFB/CTR) without an explicit `iv` prints a one-line stderr
  warning (i18n en/zh-CN) that the all-zero IV can reuse the keystream under
  a repeated key; pass a random `iv` or use `gcm` mode. Defaults and output
  formats are unchanged — decryption and legacy ciphertexts are unaffected.
- **cap-0 semantics documented**: README (en/zh-CN) now states
  explicitly that `--max-step-output-bytes 0` disables the per-step cap
  (no limit); runtime behavior is unchanged.
- **Differential suite aligned with CLI conventions**: `scripts/difftest.py`
  round-trip and quoted-printable comparisons now fetch exact encoding bytes
  through the hex output channel instead of the raw channel, so the CLI's
  text-op trailing LF (`text_tail`) no longer pollutes decode inputs or QP
  baselines; html `encode_all` round-trips accept the WHATWG U+FFFD
  substitution for numeric entity U+0000 (see the `61eb32f` codec fix), and
  the script's Python syntax/comments were corrected. Full run (all cases,
  6996 differential checks) is green again.

- **datetime parse / translate tolerance**: `dpa:datetime:parse` /
  `dpa:datetime:translate` accept minute precision (`2024-01-02 03:04`),
  slash-separated dates (`2026/10/02 14:05`), and fractional seconds
  (truncated to whole seconds). New `on_error=skip` argument drops invalid
  lines instead of failing the whole batch and appends a
  `# [dpa] skipped N invalid line(s)` summary (default remains `fail`).
- **extract:domains false positives**: common file extensions are no longer
  reported as TLDs (`app.js`, `style.css` filtered by default); new
  `filter_ext_tlds` (default `true`) and `extra_tld_blacklist` arguments
  control the behavior.
- **analyze:file:type text fallback**: inputs with no magic signature now fall
  back to a text sniff (ASCII / UTF-8 / UTF-16 LE/BE) with newline-style
  annotation (`LF` / `CRLF` / `None`) instead of reporting `Unknown file type`
  for readable text.
- **Binary renamed to `dpa`**: the CLI binary now carries the same name as the
  library crate (`dpa`), matching the conventional app+library layout.
  `cargo install dpa` installs the command as `dpa`, and release archives ship
  `dpa.exe` directly (no install-time rename). On Windows MSVC, cargo emits a
  known `dpa.pdb` output-name collision warning (cargo #6313) which does not
  affect build output.
- **sort alpha is now line-oriented**: default `--type alpha` sorts whole lines
  lexically (newline-terminated), matching numeric/ip/length; the previous
  whole-buffer byte ordering is preserved as explicit `--type bytes`.
  Help and list descriptions are aligned with the new behavior.
- **i18n list descriptions corrected**: `utf8:escape` no longer claims `'%%'`
  for `%` (it emits standard `%25`) and now documents the escape-range
  difference from `url:encode`; the damaged `ssh:parse` list entry was
  rewritten in both locales (residual sentence duplication removed).
- **`uuid4` renamed to `uuid`**: the op is now `dpa:uuid` with
  `--version 1|3|4|5` (default 4), `--namespace`, and `--name`;
  `uuid4` remains as a deprecated alias (`[deprecated alias] Same as dpa:uuid`).
- **Deprecated aliases for symmetric decrypts**: `chacha20:decrypt` and
  `rc4:decrypt` are now explicit ops (deprecation note, engine unchanged);
  `tea:encode` / `tea:decode` and `xtea:encode` / `xtea:decode` /
  `xxtea:encode` / `xxtea:decode` are marked `[deprecated alias]` pointing at
  the canonical `encrypt` / `decrypt` forms.
- **`add:line-numbers` family corrected to `transform`**: the op (id
  `dpa:add:line-numbers`) now lists under family `transform` (kind
  `line-numbers`) instead of a `add` family, aligning with its sibling line
  transforms.
- **Common options folded**: `dpa op` help groups shared flags (`--output`,
  `--output-format`, `--hex`, `--recursive`, `--jobs`, `--max-input-bytes`)
  under a single `Common options` section instead of inline per-op.
- **`fork` hidden from `dpa list`**: the op is no longer advertised in list
  output (engine kept for backward compatibility; explicitly usable via flow).
- **`sm4:mac` help warns about CBC-MAC**: the op's help now carries a SECURITY
  note (both locales) about length-extension forgery on variable-length
  messages with pkcs7 padding, recommending `sm4:cmac` for new designs.
- **User-facing polish**: zh-CN `dpa op --help` headings were
  mojibake and are now UTF-8 (smoke-tested); single-value op failures no
  longer echo the entire (potentially huge) input (truncated to 64 bytes with
  a total-length note); README drops the nonexistent `--input-file` promise
  and the PowerShell `--batch-separator` example uses double quotes
  (backtick-n escapes only inside double-quoted strings); YAML parser errors
  hide Rust API concepts (`Depth { depth: N }`, `set DuplicateKeyPolicy in
  Options`) while keeping line/column and a user action; `err.arg_type` shows
  the fix (`rounds: "3"`); `datetime:delta` human text agrees in number
  (`1 hour`, not `1 hours`); `datetime:parse` / `datetime:translate` strict
  errors name the failing line and strftime errors/help list common
  directives; `--batch-label` progress labels use relative paths instead of
  full absolute paths.
- **`-o` overwrite confirmation**: writing to an existing file now asks
  `[y/N]` on an interactive terminal and aborts on "no"; piped or redirected
  runs keep the previous silent-overwrite behavior.
- **SM4 help lists GCM**: `dpa ops sm4:encrypt` / `sm4:decrypt` now include
  `gcm` in their mode list (the mode already worked; the help omitted it).

### Fixed

- **Release workflow validation**: release builds now compare the embedded
  12-character commit with the triggering tag SHA, Windows smoke tests parse
  the final operation count without treating a trailing blank line as zero and
  check every native command's exit status, and the Linux cross-toolchain
  download fails closed with retries before the build starts. The differential
  suite is now a required release job with pinned reference dependencies.
- **Leading UTF-8 BOM in flow YAML**: a BOM is stripped before parsing instead
  of producing a YAML error.
- **Plugin panics no longer abort the host**: panics crossing the plugin ABI
  bridge are caught and reported as plugin errors.
- **HTML numeric entity `&#0;`**: decoded as U+FFFD per WHATWG instead of
  producing a NUL byte.
- **Batch and stream error reporting**: batch hex output is rendered once per
  file, fork fallback respects the output cap, and stream errors name the
  failing step.

### Security

- **KDF bounds**: `pbkdf2` iterations above `u32::MAX` are now
  rejected instead of being silently truncated to zero (an overflow previously
  collapsed the iteration count, degrading derived-key strength to a single
  hash); derived length is capped at 1 GiB; `hkdf` honors the RFC 5869 255-block
  limit. Each violation fails with a descriptive i18n error (`err.kdf_iterations_exceeded` /
  `err.kdf_length_exceeded`).
- **PEM error redaction**: `dpa:pem` decode failures no longer
  echo the first 120 bytes of the input (which could leak private-key / secret
  material into stderr, logs, or CI output); the message now reports the error
  and the input length only.
- **Python binding caps**: `python` feature enforces the same
  defenses as the CLI path — flow YAML capped at 8 MiB (`err.flow_too_large`),
  `run_file` input capped at 1 GiB (`err.input_too_large`), and file output goes
  through the engine's atomic tmp+commit writer (no half-written target file).
- **`env:` whitelist**: `dpa run` gains `--allow-env NAME,...`
  to restrict which environment variables `env:` arguments may resolve; unlisted
  variables are rejected with `err.env_not_allowed`. Without the flag, legacy
  behavior is preserved so existing flows keep working unchanged.
- **Hex stream partial-output disclosure**: `hex:decode` error
  messages now state that bytes already emitted before the failure are partial
  and must not be used (`err.hex_odd` / `err.hex_invalid`), closing the
  silent-half-output integrity gap for scripts that ignore the exit code.
- **Output temp file hardening**: engine output writers open
  temp files with `create_new` and retry with an incremented sequence on
  `AlreadyExists`, instead of `File::create` (which truncated a pre-existing
  file and followed symlinks).
- **Release version-metadata gate**: `scripts/release.ps1` now
  runs the release smoke gate against the freshly built binary and hard-fails
  the packaging if the embedded commit in `dpa --version` does not match HEAD.
  A stale `--version` (e.g. from a missing post-commit hook or an incremental
  build that skipped `build.rs`) can no longer be packaged silently.
- **CI feature matrix**: the `feature-matrix` job now checks
  the lib with `--no-default-features` and on `wasm32-unknown-unknown`
  (`--lib --no-default-features`), covering combinations that were previously
  untested.

### Removed

- **`serde_yaml_ng` / `unsafe-libyaml` dependency removed**: the migration
  to `serde-saphyr` eliminates the unsafe-libyaml C surface and closes
  RUSTSEC-2024-0449.
- **`hex:to:pem` / `pem:to:hex` removed**: the PEM-wrapper ops are gone from
  the registry and docs (no safe X.509 encoding guarantee; see README
  equivalence note below).
- **`lorem:ipsum` removed**: the placeholder generator op was dropped from the
  registry and docs.

## [1.0.0-rc1] - 2026-10-15

First public release.

### Added

- **Flows as code**: a flow is a YAML file executed by a single static binary
  (`dpa run flow.yaml input`); it can be reviewed, versioned, and run again.
- **Single operation calls**: `dpa op <name> [--arg value]... [INPUT]...` runs
  one operation without a flow file, taking its arguments from that operation's
  own definition.
- **233 built-in ops** across 7 categories (`codec` / `transform` / `hash` /
  `crypto` / `analyze` / `generate` / `extract`):
  - codecs: Base64 (std/URL/custom alphabet), Base32/58/62/85, Hex, binary,
    octal, decimal, charcode, URL, HTML, quoted-printable, punycode, UTF-8/16,
    hexdump, CSV/JSON, YAML/JSON, XML/JSON;
  - compression: gzip, zlib, raw deflate, Brotli, LZMA/XZ, bzip2;
  - symmetric crypto: AES-128/192/256 (ECB/CBC/CFB/OFB/CTR/GCM), SM4, DES,
    3DES, Blowfish, ChaCha20, RC4, XOR;
  - KDF/MAC: HMAC (SHA-1/256/512), PBKDF2, HKDF;
  - hashes: MD5, SHA-1, SHA-2, SHA-3, Keccak, SHAKE, BLAKE2, RIPEMD,
    Whirlpool, SM3, CRC16/32/32C, Adler-32, Fletcher, NT/LM, ssdeep;
  - analysis: entropy, byte frequency, hash identification, file-type
    detection (magic bytes), IoC extraction, TCP/UDP/IPv4/IPv6/TLS/Ethernet
    header parsing, X.509 / CSR / SSH / ASN.1 parsing and verify-only
    signature checks;
  - text/structural transforms, plus data generation (timestamps, UUID, primes,
    HOTP/TOTP).
- **Streaming pipeline**: chunked, incremental execution for large files and
  directories; only one chunk is held in memory.
- **Batch mode**: directory inputs (recursive with `-r`), file-level
  parallelism (`-j N`), and per-file error isolation that never aborts the run.
- **Introspection and interop**: `dpa list`, `dpa ops <name>`, and
  `dpa recipe convert` for URL / CHEF / JSON recipes (506-name zh/en map).
- **Plugin ABI**: out-of-tree ops in shared libraries, loaded only via an
  explicit `dpa --plugins <dir>`. Nothing is discovered implicitly; the
  `--discover-plugins` flag opts in to the conventional plugin directories and
  warns first. The ABI has no network surface.
- **Multi-target**: optional Python bindings (`--features python`) and a
  `dpa-wasm` crate for wasm32, both reusing the same engine.
- **Built-in i18n**: English (default) and Simplified Chinese
  (`--lang zh-CN` or `DPA_LANG=zh`).
- **`--to-step N`**: run only the first N steps of a flow, for debugging and
  previewing long flows.
- **`--verbose` / `-v`**: print each step's byte count and a 16-byte hex
  preview while running; data output stays clean for piping.
- **Recipe conversion boundaries**: `dpa recipe convert` interchange rules
  for URL / CHEF / JSON formats are documented in `docs/RECIPE_CONVERT.md`.

### Fixed

- **xxh64**: the four-byte branch read the block in the wrong byte order and
  produced incorrect digests for certain inputs; output now matches the
  reference implementation.
- **gzip**: an empty input produced a malformed stream header; it now emits a
  valid gzip stream with an empty payload.
- **AES-GCM (streaming)**: the streaming path computed the authentication tag
  differently from the in-memory path; both paths now produce identical
  ciphertext and tag.
- **from_chef**: the official `/` multi-operation separator was swallowed by
  the conversion; URL / CHEF / JSON recipes now preserve every operation
  (regression test added).

### Notes

- dpa is strictly local: no remote registry and no network calls. The
  `.dpaflow` package format and manifest APIs ship as extension points; the
  corresponding CLI surface is disabled in 1.0.
- Secret-class arguments can come from the environment (`env:NAME`) instead of
  flow files, shell history, or process listings.
- ChaCha20 keystream is limited to 256 GiB per key/nonce pair (RFC 8439
  32-bit counter); re-key before that.

[1.0.0-rc1]: https://github.com/dpa-org/dpa/releases/tag/v1.0.0-rc1
[1.0.0-rc2]: https://github.com/dpa-org/dpa/releases/tag/v1.0.0-rc2
[1.0.0-rc3]: https://github.com/dpa-org/dpa/releases/tag/v1.0.0-rc3
[1.0.0]: https://github.com/dpa-org/dpa/releases/tag/v1.0.0
