//! Op definitions and registration macros.
//!
//! Low-friction contribution: adding an op = one run function in the right submodule + one `op!` line,
//! then append that module's `ops()` to [`builtin_ops`].

/// Registration macro: declare an op in one line. Op submodules import it via `use crate::op;`.
/// Declares ops without a streaming implementation (`stream: None`); they run on the in-memory
/// whole-buffer path. In the streaming pipeline such steps are wrapped by the engine's
/// [`crate::engine::BarrierStream`], so a flow mixing streamable and non-streamable steps
/// still runs incrementally between barriers.
///
/// Two forms: the explicit 7-arg form passes `family`/`kind` directly; the 5-arg form derives
/// them from the op name (e.g. `dpa:gzip:compress` -> family `gzip`, kind `compress`; a bare
/// two-part name such as `dpa:md5` falls back to the category as family and the name as kind).
#[macro_export]
macro_rules! op {
    ($name:expr, $category:expr, $family:expr, $kind:expr, $desc:expr, $args:expr, $run:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $family.to_string(),
            kind: $kind.to_string(),
            level: $crate::ops::derive_level(&$kind),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $crate::ops::OutputKind::Bytes,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: None,
        }
    };
    ($name:expr, $category:expr, $family:expr, $kind:expr, $desc:expr, $args:expr, $run:expr, $out_kind:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $family.to_string(),
            kind: $kind.to_string(),
            level: $crate::ops::derive_level(&$kind),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $out_kind,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: None,
        }
    };
    ($name:expr, $category:expr, $desc:expr, $args:expr, $run:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $crate::ops::derive_family_kind(&$name, &$category).0,
            kind: $crate::ops::derive_family_kind(&$name, &$category).1,
            level: $crate::ops::derive_level(
                &$crate::ops::derive_family_kind(&$name, &$category).1,
            ),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $crate::ops::OutputKind::Bytes,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: None,
        }
    };
    ($name:expr, $category:expr, $desc:expr, $args:expr, $run:expr, $out_kind:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $crate::ops::derive_family_kind(&$name, &$category).0,
            kind: $crate::ops::derive_family_kind(&$name, &$category).1,
            level: $crate::ops::derive_level(
                &$crate::ops::derive_family_kind(&$name, &$category).1,
            ),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $out_kind,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: None,
        }
    };
}

/// Registration macro (streaming variant): besides the in-memory run function, declares a streaming handler factory.
/// Streaming ops use the incremental pipeline for batch/large-file writes, keeping whole files out of memory.
/// Same dual form as [`op!`]: the 8-arg form sets `family`/`kind` explicitly, the 6-arg form derives them.
#[macro_export]
macro_rules! stream_op {
    ($name:expr, $category:expr, $family:expr, $kind:expr, $desc:expr, $args:expr, $run:expr, $make:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $family.to_string(),
            kind: $kind.to_string(),
            level: $crate::ops::derive_level(&$kind),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $crate::ops::OutputKind::Bytes,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: Some(Box::new(
                |args: &::std::collections::HashMap<String, String>| {
                    let h: ::std::boxed::Box<dyn $crate::ops::StreamingOp> = ($make)(args)?;
                    ::std::result::Result::Ok(::std::option::Option::Some(h))
                },
            )),
        }
    };
    ($name:expr, $category:expr, $family:expr, $kind:expr, $desc:expr, $args:expr, $run:expr, $make:expr, $out_kind:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $family.to_string(),
            kind: $kind.to_string(),
            level: $crate::ops::derive_level(&$kind),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $out_kind,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: Some(Box::new(
                |args: &::std::collections::HashMap<String, String>| {
                    let h: ::std::boxed::Box<dyn $crate::ops::StreamingOp> = ($make)(args)?;
                    ::std::result::Result::Ok(::std::option::Option::Some(h))
                },
            )),
        }
    };
    ($name:expr, $category:expr, $desc:expr, $args:expr, $run:expr, $make:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $crate::ops::derive_family_kind(&$name, &$category).0,
            kind: $crate::ops::derive_family_kind(&$name, &$category).1,
            level: $crate::ops::derive_level(
                &$crate::ops::derive_family_kind(&$name, &$category).1,
            ),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $crate::ops::OutputKind::Bytes,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: Some(Box::new(
                |args: &::std::collections::HashMap<String, String>| {
                    let h: ::std::boxed::Box<dyn $crate::ops::StreamingOp> = ($make)(args)?;
                    ::std::result::Result::Ok(::std::option::Option::Some(h))
                },
            )),
        }
    };
    ($name:expr, $category:expr, $desc:expr, $args:expr, $run:expr, $make:expr, $out_kind:expr) => {
        $crate::ops::Op {
            name: $name.to_string(),
            category: $category.to_string(),
            family: $crate::ops::derive_family_kind(&$name, &$category).0,
            kind: $crate::ops::derive_family_kind(&$name, &$category).1,
            level: $crate::ops::derive_level(
                &$crate::ops::derive_family_kind(&$name, &$category).1,
            ),
            input: $crate::ops::OpIO::Unspecified,
            output: $crate::ops::OpIO::Unspecified,
            output_kind: $out_kind,
            description: $desc.to_string(),
            example: None,
            args: $args,
            run: Box::new($run),
            stream: Some(Box::new(
                |args: &::std::collections::HashMap<String, String>| {
                    let h: ::std::boxed::Box<dyn $crate::ops::StreamingOp> = ($make)(args)?;
                    ::std::result::Result::Ok(::std::option::Option::Some(h))
                },
            )),
        }
    };
}

pub mod analyze;
pub mod cipher;
pub mod codec;
pub mod compress;
pub mod crypto;
pub mod datetime;
pub mod gcm;
pub mod hash;
pub mod json;
pub mod protocol;
#[cfg(not(target_arch = "wasm32"))]
pub mod pubkey;
pub mod random;
pub mod regex;
pub mod transform;

use std::collections::HashMap;
use std::sync::OnceLock;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::RwLock;

use crate::i18n;

/// Parameter value format: explicit replacement for the implicit
/// `'0x..'` magic prefix. `Utf8` is the default and matches historical
/// behavior; `Hex` / `Base64` / `Number` / `Bool` make the parsing contract
/// explicit. See OPERATION_CONTRACT.md section 4.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ArgFormat {
    /// UTF-8 bytes (historical default).
    #[default]
    Utf8,
    /// Hex string; an optional `0x` / `0X` prefix is accepted and stripped,
    /// inner whitespace is tolerated.
    Hex,
    /// Historical dual-mode: hex when an `0x` / `0X` prefix is present,
    /// otherwise the raw UTF-8 bytes. Replaces the old `'0x..'` magic prefix
    /// convention for key/iv/nonce/tag/salt arguments without changing behavior.
    HexOrUtf8,
    /// Base64 string (standard alphabet with padding).
    Base64,
    /// Integer literal.
    Number,
    /// `true` / `false` (ASCII case-insensitive).
    Bool,
}

impl ArgFormat {
    /// Short display token used by `dpa ops <name>` (code-level, not localized).
    pub fn display(self) -> &'static str {
        match self {
            ArgFormat::Utf8 => "utf8",
            ArgFormat::Hex => "hex",
            ArgFormat::HexOrUtf8 => "hex-or-utf8",
            ArgFormat::Base64 => "base64",
            ArgFormat::Number => "number",
            ArgFormat::Bool => "bool",
        }
    }

    /// Inverse of [`ArgFormat::display`]; unknown tokens yield `None` so the
    /// caller can fall back to the `Utf8` default (used by the plugin ABI spec).
    pub fn parse(token: &str) -> Option<ArgFormat> {
        Some(match token {
            "utf8" => ArgFormat::Utf8,
            "hex" => ArgFormat::Hex,
            "hex-or-utf8" => ArgFormat::HexOrUtf8,
            "base64" => ArgFormat::Base64,
            "number" => ArgFormat::Number,
            "bool" => ArgFormat::Bool,
            _ => return None,
        })
    }
}

/// Hex-decode a string, stripping an optional `0x` / `0X` prefix and tolerating
/// inner whitespace (the canonical hex-arg parser for `ArgFormat::Hex`).
pub fn parse_hex(s: &str) -> anyhow::Result<Vec<u8>> {
    let t = s.trim();
    let hex_part = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let cleaned: String = hex_part.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(&cleaned).map_err(|e| anyhow::anyhow!("invalid hex value: {e}"))
}

/// Parse `true` / `false` (ASCII case-insensitive, plus `1`/`0` aliases).
pub fn parse_bool(s: &str) -> anyhow::Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => anyhow::bail!("invalid bool value: {other}"),
    }
}

/// Parse a signed integer literal. Accepts decimal by default, plus explicit
/// radix prefixes `0x`/`0o`/`0b` (case-insensitive, optional leading `-`).
/// This is the numeric-op path: only numeric arguments accept the
/// prefixes; hex codec ops keep their own no-strip input semantics.
pub fn parse_number(s: &str) -> anyhow::Result<i64> {
    let t = s.trim();
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let (radix, digits) =
        if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
            (16, h)
        } else if let Some(o) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
            (8, o)
        } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
            (2, b)
        } else {
            (10, body)
        };
    let v = i64::from_str_radix(digits, radix)
        .map_err(|e| anyhow::anyhow!("{}", i18n::tf("err.number_invalid", &[s, &e.to_string()])))?;
    Ok(if neg { -v } else { v })
}

/// Base64-decode a string (standard alphabet, padding required).
pub fn parse_base64(s: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| anyhow::anyhow!("invalid base64 value: {e}"))
}

/// Op argument spec (used by `dpa ops <name>` display and flow validation).
pub struct ArgSpec {
    pub name: &'static str,
    pub required: bool,
    pub description: &'static str,
    /// How the argument value is parsed; `Utf8` by default.
    pub format: ArgFormat,
}

impl Default for ArgSpec {
    fn default() -> Self {
        ArgSpec {
            name: "",
            required: false,
            description: "",
            format: ArgFormat::Utf8,
        }
    }
}

impl ArgSpec {
    /// Const constructor with the default `Utf8` format. The recommended way to
    /// declare args (plugin ABI included): callers do not need to spell every
    /// field, and future field additions to `ArgSpec` will not break call sites.
    pub const fn new(name: &'static str, required: bool, description: &'static str) -> Self {
        ArgSpec {
            name,
            required,
            description,
            format: ArgFormat::Utf8,
        }
    }

    /// Const constructor with an explicit [`ArgFormat`].
    pub const fn with_format(
        name: &'static str,
        required: bool,
        description: &'static str,
        format: ArgFormat,
    ) -> Self {
        ArgSpec {
            name,
            required,
            description,
            format,
        }
    }
}

/// Argument names reserved by the `dpa op` CLI command (its common options,
/// both clap ids and long flag spellings, plus clap's built-in help flag).
///
/// This is the library-side source of truth used by plugin metadata validation
/// and by the CLI's pre-parse check. `main.rs` has a unit test that derives the
/// clap ids/long names from the actual command definition and asserts this list
/// stays in sync.
pub const OP_RESERVED_ARG_NAMES: &[&str] = &[
    "input",
    "output",
    "output_format",
    "output-format",
    "hex",
    "recursive",
    "jobs",
    "max-input-bytes",
    "max-step-output-bytes",
    "explain",
    "help",
];

/// Why an op's declared argument list is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpArgError {
    /// An argument has an empty name.
    EmptyArgName,
    /// The same argument name is declared more than once.
    DuplicateArg(String),
    /// The argument name collides with a `dpa op` common option.
    ReservedArg(String),
}

/// Validate op argument metadata before it reaches the CLI parser or registry.
///
/// Built-in ops and plugin ops share this check: empty names, duplicate names
/// and reserved `dpa op` option names are rejected. Plugin loading skips an op
/// whose metadata fails this check (with a warning) instead of registering a
/// definition that would make the CLI panic later.
pub fn validate_op_args(args: &[ArgSpec]) -> Result<(), OpArgError> {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for a in args {
        if a.name.is_empty() {
            return Err(OpArgError::EmptyArgName);
        }
        if OP_RESERVED_ARG_NAMES.contains(&a.name) {
            return Err(OpArgError::ReservedArg(a.name.to_string()));
        }
        if !seen.insert(a.name) {
            return Err(OpArgError::DuplicateArg(a.name.to_string()));
        }
    }
    Ok(())
}

/// Streaming handler factory: builds an optional incremental handler from op args
/// (unified streaming interface). `Ok(None)` means the op has no native streaming
/// handler and the engine should fall back to a [`crate::engine::BarrierStream`].
/// Boxed (not a bare fn) so plugin ops can capture their loaded FFI pointers and
/// decide at init time that an entry has no streaming factory.
pub type StreamFactory = Box<
    dyn Fn(&HashMap<String, String>) -> anyhow::Result<Option<Box<dyn StreamingOp>>> + Send + Sync,
>;

/// Streaming op interface (core abstraction).
///
/// Batch streaming, pyo3 bindings and the plugin ABI share this interface:
/// input is fed into [`StreamingOp::write`] in chunks and per-chunk output is returned immediately
/// (can be written straight to disk; only one chunk stays in memory); after all input is fed,
/// [`StreamingOp::finish`] is called to flush internal buffers, emit trailing data and validate integrity.
///
/// Implementation constraints:
/// - `write` must handle arbitrary chunk splits on its own (cross-chunk state is kept inside);
/// - `finish` is called exactly once and returns all remaining output;
/// - for the same input, the streaming path and the `Op::run` in-memory path must produce identical output.
pub trait StreamingOp {
    /// Feed one chunk of input and return the output bytes produced by this chunk.
    fn write(&mut self, chunk: &[u8]) -> anyhow::Result<Vec<u8>>;
    /// Finish: process trailing buffered data and return the remaining output.
    fn finish(&mut self) -> anyhow::Result<Vec<u8>>;
}

/// Full definition of a single op.
#[allow(clippy::type_complexity)]
pub struct Op {
    /// Unique identifier, namespaced: `dpa:<category>:<name>`.
    pub name: String,
    /// Category: analyze / codec / crypto / extract / generate / hash / transform.
    pub category: String,
    /// Family: the technical family an op belongs to, e.g. gzip / base64 / sm4 / parse / timestamp.
    /// Derives from the second name segment unless the registration macro receives an explicit value.
    pub family: String,
    /// Kind: the verb of the operation, e.g. encode / decode / compress / encrypt / parse.
    /// Derives from the remaining name segments unless the registration macro receives an explicit value.
    pub kind: String,
    /// Granularity level: Primary (independent transform) / Variant (sub-path form of a
    /// family, e.g. `base64:url:decode`) / Shortcut (composite convenience, e.g.
    /// `random:hex` = `random` -> `hex:encode`). Defaults to Primary; used for the
    /// statistical dimension ("M families / N ops, including K shortcuts").
    pub level: OpLevel,
    /// Declared input data shape for the engine's step-chain type check (section 4).
    /// `Unspecified` (default) opts out of the check; explicit declarations are
    /// validated between adjacent steps (engine reports a hint when they clash).
    pub input: OpIO,
    /// Declared output data shape; see [`Op::input`].
    pub output: OpIO,
    /// Declared output shape for the structured-view API (`inspect`).
    /// Read-only metadata: never consulted by the execution pipeline.
    /// Defaults to [`OutputKind::Bytes`] unless declared at registration.
    pub output_kind: OutputKind,
    pub description: String,
    /// Optional i18n example key (`op.<name>.example`); rendered by `show_op`
    /// as an `Examples:` section when set.
    pub example: Option<&'static str>,
    pub args: &'static [ArgSpec],
    /// Run function: input bytes + args -> output bytes (in-memory whole-buffer path).
    /// Boxed (not a bare fn) so plugin ops can capture their loaded FFI pointers.
    pub run: Box<dyn Fn(&[u8], &HashMap<String, String>) -> anyhow::Result<Vec<u8>> + Send + Sync>,
    /// Streaming handler factory; `None` means the op has no streaming support (needs whole-buffer input).
    pub stream: Option<StreamFactory>,
}

/// Granularity level of an op: the "statistical dimension" of section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpLevel {
    /// Independent transform (`aes:encrypt`, `base64:decode`).
    #[default]
    Primary,
    /// Same-family sub-path form that cannot be reduced further (`base64:url:encode`).
    Variant,
    /// Composite shortcut (`random:hex` = `random` -> `hex:encode`); counted into
    /// its family but not as a standalone op in statistics.
    Shortcut,
}

impl OpLevel {
    pub fn display(&self) -> &'static str {
        match self {
            OpLevel::Primary => "primary",
            OpLevel::Variant => "variant",
            OpLevel::Shortcut => "shortcut",
        }
    }
}

/// Declared data shape of an op's input / output (section 4). The engine checks
/// the step chain only between *explicitly declared* neighbours: if both the
/// upstream `output` and the current step's `input` are declared (non-Unspecified)
/// and differ, it reports a mismatch hint (e.g. `random(raw) -> hex:decode(hex)`
/// suggests inserting `hex:encode` first). `Unspecified` opts out of the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpIO {
    /// No declaration: shape unknown / not checked.
    #[default]
    Unspecified,
    /// Raw bytes (default pipeline shape; e.g. `random`, decode outputs).
    Raw,
    /// UTF-8 text (e.g. `uuid`, `timestamp`, JSON/CSV text).
    Utf8,
    /// Hex-encoded text (`hex:encode` output, `hex:decode` input).
    Hex,
    /// Standard Base64 text (`base64:encode` output, `base64:decode` input).
    Base64,
    /// JSON document (text shape, but structurally meaningful; e.g. `json:get`).
    Json,
}

impl OpIO {
    pub fn display(&self) -> &'static str {
        match self {
            OpIO::Unspecified => "unspecified",
            OpIO::Raw => "raw",
            OpIO::Utf8 => "utf8",
            OpIO::Hex => "hex",
            OpIO::Base64 => "base64",
            OpIO::Json => "json",
        }
    }
}

/// Declared output shape of an op for the structured-view API (`inspect`,
/// see `crate::api`). Read-only metadata: the execution pipeline never
/// consults it, so adding a declaration cannot change runtime behaviour.
/// `Bytes` is the default and matches the historical pipeline shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputKind {
    /// Raw bytes (historical default; also the fallback for ops that do not
    /// declare any structured output).
    #[default]
    Bytes,
    /// UTF-8 text.
    Utf8,
    /// JSON document.
    Json,
    /// YAML document (parsed to the shared JSON-compatible DOM, matching
    /// `yaml:to-json`).
    Yaml,
    /// Hex-encoded text.
    Hex,
}

impl OutputKind {
    /// Stable lowercase identifier used by `dpa ops <name>` and the Python
    /// binding's `output_kind` argument.
    pub fn display(&self) -> &'static str {
        match self {
            OutputKind::Bytes => "bytes",
            OutputKind::Utf8 => "utf8",
            OutputKind::Json => "json",
            OutputKind::Yaml => "yaml",
            OutputKind::Hex => "hex",
        }
    }

    /// Parse a lowercase identifier back into an [`OutputKind`]; returns
    /// `None` for unknown names.
    pub fn parse(s: &str) -> Option<OutputKind> {
        match s.to_ascii_lowercase().as_str() {
            "bytes" => Some(OutputKind::Bytes),
            "utf8" => Some(OutputKind::Utf8),
            "json" => Some(OutputKind::Json),
            "yaml" => Some(OutputKind::Yaml),
            "hex" => Some(OutputKind::Hex),
            _ => None,
        }
    }
}

/// Derive the granularity level from an op kind when a registration macro is
/// used without an explicit level. Rule: a kind containing a `:` sub-path
/// (such as `base64:url:decode`'s `url:decode`, `timestamp:to:date`'s
/// `to:date`) is a Variant; everything else defaults to Primary. Shortcuts are
/// composite by design and are marked explicitly at registration (e.g.
/// `random:hex`).
///
/// The previous four-argument signature only consumed `kind`;
/// the unused `name`/`category`/`family` parameters were dropped.
pub fn derive_level(kind: &str) -> OpLevel {
    if kind.contains(':') {
        OpLevel::Variant
    } else {
        OpLevel::Primary
    }
}

/// Derive `(family, kind)` from an op id and its category when a registration
/// macro is used without explicit values. Rules:
/// - `dpa:gzip:compress` -> (`gzip`, `compress`)
/// - `dpa:parse:ethernet` -> (`parse`, `ethernet`)
/// - `dpa:timestamp:to:date` -> (`timestamp`, `to:date`)
/// - a two-part id such as `dpa:md5` (no family segment) -> (category, name),
///   e.g. (`hash`, `md5`); `dpa:reverse` -> (`transform`, `reverse`).
pub fn derive_family_kind(name: &str, category: &str) -> (String, String) {
    let stripped = name.strip_prefix("dpa:").unwrap_or(name);
    let mut parts = stripped.split(':');
    let first = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        (category.to_string(), first.to_string())
    } else {
        (first.to_string(), rest.join(":"))
    }
}

// The CLI presentation helpers (arg_alias / arg_short /
// arg_visible_aliases) moved to `crate::cli` so the core op domain model
// stays free of presentation-layer concerns.

/// All built-in ops. Append a line here when adding an op module.
pub fn builtin_ops() -> Vec<Op> {
    let mut ops = Vec::new();
    ops.extend(analyze::ops());
    ops.extend(codec::ops());
    ops.extend(transform::ops());
    ops.extend(crypto::ops());
    ops.extend(cipher::ops());
    ops.extend(hash::ops());
    ops.extend(compress::ops());
    ops.extend(datetime::ops());
    ops.extend(json::ops());
    #[cfg(not(target_arch = "wasm32"))]
    ops.extend(pubkey::ops());
    ops.extend(protocol::ops());
    ops.extend(random::ops());
    ops.extend(regex::ops());
    apply_io_declarations(&mut ops);
    apply_output_kind_declarations(&mut ops);
    apply_shortcut_marks(&mut ops);
    apply_examples(&mut ops);
    ops
}

/// Declared structured output shapes for the `inspect` API. Read-only
/// metadata layered on top of [`apply_io_declarations`]: this table only
/// drives the structured-view layer and is never consulted by the execution
/// pipeline. New ops may also declare `output_kind` directly through the
/// registration macros (op!/stream_op! trailing argument); keeping the
/// existing ops here mirrors the central IO table and avoids churning every
/// registration call site.
fn apply_output_kind_declarations(ops: &mut [Op]) {
    use OutputKind::*;
    let set = |ops: &mut [Op], name: &str, kind: OutputKind| {
        for op in ops.iter_mut() {
            if op.name == name {
                op.output_kind = kind;
            }
        }
    };
    // -- codec: hex text ---------------------------------------------------
    set(ops, "dpa:hex:encode", Hex);
    // -- codec: structured <-> text (JSON/YAML/XML produce parseable docs) --
    set(ops, "dpa:json:to-yaml", Yaml);
    set(ops, "dpa:yaml:to-json", Json);
    set(ops, "dpa:xml:to-json", Json);
    // -- json family -------------------------------------------------------
    set(ops, "dpa:json:pretty", Json);
    set(ops, "dpa:json:minify", Json);
}

/// Central `Examples:` annotations. High-frequency and multi-argument
/// ops (parameter count >= 2) get an `op.<name>.example`
/// i18n key here - one source of truth, resolved via `i18n::t` at help-render
/// time, so en/zh-CN share the same key and the registration macros stay clean.
/// Keep this list in sync with the matching keys in `i18n/en/common.ftl` and
/// `i18n/zh-CN/common.ftl`.
fn apply_examples(ops: &mut [Op]) {
    let examples: &[(&str, &str)] = &[
        ("dpa:sort", "op.sort.example"),
        ("dpa:unique", "op.unique.example"),
        ("dpa:count", "op.count.example"),
        ("dpa:replace", "op.replace.example"),
        ("dpa:aes:encrypt", "op.aes.encrypt.example"),
        ("dpa:aes:decrypt", "op.aes.decrypt.example"),
        ("dpa:hmac", "op.hmac.example"),
        ("dpa:base64:encode", "op.base64.encode.example"),
        ("dpa:base64:decode", "op.base64.decode.example"),
        ("dpa:hex:encode", "op.hex.encode.example"),
        ("dpa:hex:decode", "op.hex.decode.example"),
        ("dpa:url:encode", "op.url.encode.example"),
        ("dpa:timestamp:to:date", "op.timestamp.to.date.example"),
        ("dpa:json:to-yaml", "op.json.to.yaml.example"),
        ("dpa:yaml:to-json", "op.yaml.to.json.example"),
        ("dpa:json:to-csv", "op.json.to.csv.example"),
        ("dpa:csv:to-json", "op.csv.to.json.example"),
        ("dpa:json:pretty", "op.json.pretty.example"),
        ("dpa:md5", "op.md5.example"),
        ("dpa:sha256", "op.sha256.example"),
        ("dpa:uuid", "op.uuid.example"),
        ("dpa:random:hex", "op.random.hex.example"),
        ("dpa:gzip:compress", "op.gzip.compress.example"),
    ];
    for (name, key) in examples {
        for op in ops.iter_mut() {
            if op.name == *name {
                op.example = Some(key);
            }
        }
    }
}

/// Central shortcut marks: op chains composed of two or more primitives get
/// promoted to `OpLevel::Shortcut` here (single source of truth), instead of
/// scattering `o.level = Shortcut` across modules. The name-based derivation
/// cannot infer these, so they must be explicit. Keep in sync with the section 4
/// declaration table where the composite also declares its IO shape.
fn apply_shortcut_marks(ops: &mut [Op]) {
    for op in ops.iter_mut() {
        if matches!(
            op.name.as_str(),
            // codec composites: base64 -> url transform.
            "dpa:base64:url:encode"
                | "dpa:base64:url:decode"
                // datetime composites: epoch/ticks -> human date.
                | "dpa:timestamp:to:date"
                | "dpa:filetime:to:date"
                // pubkey format composites.
                | "dpa:pem:to:jwk"
                | "dpa:jwk:to:pem"
                | "dpa:pkcs1:to:pkcs8"
                | "dpa:pkcs8:to:pkcs1"
                // sm2 format composite: private key -> SPKI public key PEM.
                | "dpa:sm2:pubkey:extract"
                // XOR convenience: dpa:xor with standard scheme and UTF-8 key.
                | "dpa:bitwise:xor"
        ) {
            op.level = OpLevel::Shortcut;
        }
    }
    // `random:hex` stays a shortcut as well; its mark previously lived in
    // random.rs, now unified here.
    for op in ops.iter_mut() {
        if op.name == "dpa:random:hex" {
            op.level = OpLevel::Shortcut;
        }
    }
}

/// Central section 4 type declarations: mark the data shape of every built-in op so
/// the engine can type-check step chains. Ops left `Unspecified` opt out of the
/// check; coverage is additive and never changes runtime behaviour. Keep the
/// table grouped by module and in sync with `apply_shortcut_marks`.
fn apply_io_declarations(ops: &mut [Op]) {
    use OpIO::*;
    let set = |ops: &mut [Op], name: &str, input: OpIO, output: OpIO| {
        for op in ops.iter_mut() {
            if op.name == name {
                op.input = input;
                op.output = output;
            }
        }
    };
    // -- random / generators -----------------------------------------------
    set(ops, "dpa:random", Unspecified, Raw);
    set(ops, "dpa:random:hex", Unspecified, Hex);
    set(ops, "dpa:uuid", Unspecified, Utf8);
    set(ops, "dpa:timestamp", Unspecified, Utf8);
    set(ops, "dpa:timestamp:to:date", Utf8, Utf8);
    set(ops, "dpa:filetime", Unspecified, Utf8);
    set(ops, "dpa:filetime:from:unix", Utf8, Utf8);
    set(ops, "dpa:filetime:to:date", Utf8, Utf8);
    set(ops, "dpa:de:bruijn", Unspecified, Utf8);
    set(ops, "dpa:hotp", Unspecified, Utf8);
    set(ops, "dpa:totp", Unspecified, Utf8);
    set(ops, "dpa:prime", Unspecified, Utf8);
    // -- hex / base64 boundary (text encodings) ----------------------------
    set(ops, "dpa:hex:encode", Raw, Hex);
    set(ops, "dpa:hex:decode", Hex, Raw);
    set(ops, "dpa:base64:encode", Raw, Base64);
    set(ops, "dpa:base64:decode", Base64, Raw);
    set(ops, "dpa:base64:url:encode", Raw, Base64);
    set(ops, "dpa:base64:url:decode", Base64, Raw);
    // -- codec: text encodings of arbitrary bytes --------------------------
    set(ops, "dpa:base32:encode", Raw, Utf8);
    set(ops, "dpa:base32:decode", Utf8, Raw);
    set(ops, "dpa:base45:encode", Raw, Utf8);
    set(ops, "dpa:base45:decode", Utf8, Raw);
    set(ops, "dpa:base58:encode", Raw, Utf8);
    set(ops, "dpa:base58:decode", Utf8, Raw);
    set(ops, "dpa:base62:encode", Raw, Utf8);
    set(ops, "dpa:base62:decode", Utf8, Raw);
    set(ops, "dpa:base85:encode", Raw, Utf8);
    set(ops, "dpa:base85:decode", Utf8, Raw);
    set(ops, "dpa:binary:encode", Raw, Utf8);
    set(ops, "dpa:binary:decode", Utf8, Raw);
    set(ops, "dpa:octal:encode", Raw, Utf8);
    set(ops, "dpa:octal:decode", Utf8, Raw);
    set(ops, "dpa:decimal:encode", Raw, Utf8);
    set(ops, "dpa:decimal:decode", Utf8, Raw);
    set(ops, "dpa:charcode:encode", Raw, Utf8);
    set(ops, "dpa:charcode:decode", Utf8, Raw);
    set(ops, "dpa:ebcdic:encode", Raw, Utf8);
    set(ops, "dpa:ebcdic:decode", Utf8, Raw);
    set(ops, "dpa:hexdump:encode", Raw, Utf8);
    set(ops, "dpa:hexdump:decode", Utf8, Raw);
    set(ops, "dpa:qp:encode", Raw, Utf8);
    set(ops, "dpa:qp:decode", Utf8, Raw);
    // utf16 emits raw wide-char bytes, not text.
    set(ops, "dpa:utf16:encode", Utf8, Raw);
    set(ops, "dpa:utf16:decode", Raw, Utf8);
    // -- codec: text <-> text transforms -----------------------------------
    set(ops, "dpa:url:encode", Utf8, Utf8);
    set(ops, "dpa:url:decode", Utf8, Utf8);
    set(ops, "dpa:html:encode", Utf8, Utf8);
    set(ops, "dpa:html:decode", Utf8, Utf8);
    set(ops, "dpa:punycode:encode", Utf8, Utf8);
    set(ops, "dpa:punycode:decode", Utf8, Utf8);
    set(ops, "dpa:utf8:escape", Utf8, Utf8);
    set(ops, "dpa:utf8:unescape", Utf8, Utf8);
    // -- codec: structured <-> text ----------------------------------------
    set(ops, "dpa:json:to-xml", Json, Utf8);
    set(ops, "dpa:json:to-yaml", Json, Utf8);
    set(ops, "dpa:xml:to-json", Utf8, Json);
    set(ops, "dpa:yaml:to-json", Utf8, Json);
    // -- json boundary -----------------------------------------------------
    set(ops, "dpa:json:pretty", Json, Json);
    set(ops, "dpa:json:minify", Json, Json);
    set(ops, "dpa:json:get", Json, Utf8);
    set(ops, "dpa:json:to-csv", Json, Utf8);
    set(ops, "dpa:csv:to-json", Utf8, Json);
    // -- hash: raw bytes in, raw digest out --------------------------------
    for h in [
        "adler32",
        "blake2b:256",
        "blake2b:384",
        "blake2b:512",
        "blake2s:256",
        "crc16",
        "crc32",
        "crc32c",
        "fletcher16",
        "fletcher32",
        "fletcher64",
        "fletcher8",
        "keccak",
        "lm-hash",
        "md4",
        "md5",
        "nt-hash",
        "ripemd160",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha3:224",
        "sha3:256",
        "sha3:384",
        "sha3:512",
        "sha512",
        "shake",
        "sm3",
        "whirlpool",
        "xxhash32",
        "xxhash64",
    ] {
        // Hash ops emit raw digest bytes, so the IO type must
        // be Raw (Hex was wrong: it made stdout rendering treat the digest as
        // text and append a trailing newline, corrupting the byte stream).
        set(ops, &format!("dpa:{h}"), Raw, Raw);
    }
    // fuzzy hashes emit text; luhn works on digit text.
    set(ops, "dpa:ssdeep", Raw, Utf8);
    set(ops, "dpa:ssdeep:compare", Utf8, Utf8);
    set(ops, "dpa:luhn", Utf8, Utf8);
    // -- compress ----------------------------------------------------------
    for c in ["brotli", "bzip2", "deflate", "gzip", "lzma", "zlib"] {
        set(ops, &format!("dpa:{c}:compress"), Raw, Raw);
        set(ops, &format!("dpa:{c}:decompress"), Raw, Raw);
    }
    // -- crypto / cipher: raw in, raw out ----------------------------------
    for c in [
        "aes:encrypt",
        "aes:decrypt",
        "blowfish:encrypt",
        "blowfish:decrypt",
        "chacha20",
        "des:encrypt",
        "des:decrypt",
        "des3:encrypt",
        "des3:decrypt",
        "sm4:encrypt",
        "sm4:decrypt",
        "sm4:mac",
        "rc4",
        "xor",
        "xor:bruteforce",
        "hkdf",
        "hmac",
        "pbkdf2",
    ] {
        set(ops, &format!("dpa:{c}"), Raw, Raw);
    }
    // -- analyze / extract: text in, text out ------------------------------
    set(ops, "dpa:entropy", Raw, Utf8);
    set(ops, "dpa:analyze:file:type", Raw, Utf8);
    set(ops, "dpa:analyze:hash", Raw, Utf8);
    for a in [
        "distance:hamming",
        "distance:levenshtein",
        "similarity:jaccard",
        "ic",
        "freq:distribution",
        "extract:dates",
        "extract:domains",
        "extract:emails",
        "extract:hashes",
        "extract:ips",
        "extract:mac",
        "extract:strings",
        "extract:urls",
    ] {
        set(ops, &format!("dpa:{a}"), Utf8, Utf8);
    }
    // -- transform: text transforms ----------------------------------------
    for t in [
        "atbash",
        "count",
        "dedup",
        "defang:ip",
        "defang:ipv6",
        "defang:url",
        "filter",
        "head",
        "lower",
        "rail-fence:encode",
        "rail-fence:decode",
        "replace",
        "rot13",
        "rot13:bruteforce",
        "rot47",
        "sets:difference",
        "sets:intersection",
        "sets:union",
        "sort",
        "split",
        "substitute",
        "swapcase",
        "tail",
        "trim",
        "unique",
        "upper",
        "vigenere:encode",
        "vigenere:decode",
    ] {
        set(ops, &format!("dpa:{t}"), Utf8, Utf8);
    }
    // -- transform: byte-level ops -----------------------------------------
    for t in [
        "bitwise:and",
        "bitwise:or",
        "bitwise:rotate-left",
        "bitwise:rotate-right",
        "bitwise:shift-left",
        "bitwise:shift-right",
        "bitwise:xor",
        "byteswap",
        "drop:bytes",
        "remove:null",
        "not",
        "reverse",
        "take:bytes",
    ] {
        set(ops, &format!("dpa:{t}"), Raw, Raw);
    }
    // -- datetime ----------------------------------------------------------
    set(ops, "dpa:datetime:parse", Utf8, Utf8);
    set(ops, "dpa:datetime:delta", Utf8, Utf8);
    set(ops, "dpa:datetime:translate", Utf8, Utf8);
    // -- pubkey: textual key formats ---------------------------------------
    for k in [
        "pem",
        "pem:to:jwk",
        "jwk:to:pem",
        "pkcs1:to:pkcs8",
        "pkcs8:to:pkcs1",
        "asn1:parse",
        "csr:parse",
        "pubkey:extract",
        "ssh:parse",
        "x509",
        "ecdsa:verify",
        "rsa:verify",
        "sm2:parse",
        "sm2:pubkey:extract",
        "sm2:key:parse",
        "sm2:verify",
    ] {
        set(ops, &format!("dpa:{k}"), Utf8, Utf8);
    }
    // -- protocol: hex text in, json text out; strips keep raw payloads ----
    for p in ["ethernet", "ipv4", "ipv6", "tcp", "tls", "udp"] {
        set(ops, &format!("dpa:parse:{p}"), Utf8, Utf8);
        set(ops, &format!("dpa:strip:{p}"), Raw, Raw);
    }
    // -- regex -------------------------------------------------------------
    set(ops, "dpa:regex:match", Utf8, Utf8);
    set(ops, "dpa:regex:replace", Utf8, Utf8);
    // `fork` is a control step (engine skips it) and stays Unspecified.
}

/// Process-wide built-in registry: the built-in ops are materialized exactly
/// once, then served by reference. Plugin ops live in a separate, append-only
/// table (`PLUGIN_OPS`) so a plugin loaded *after* the built-ins were first
/// touched is still visible; `find_op` resolves names through both indexes
/// without allocating.
struct Registry {
    ops: Vec<Op>,
    index: HashMap<String, usize>,
}

static BUILTIN_REGISTRY: OnceLock<Registry> = OnceLock::new();

fn builtin_registry() -> &'static Registry {
    BUILTIN_REGISTRY.get_or_init(|| {
        let ops = builtin_ops();
        let mut index = HashMap::with_capacity(ops.len());
        for (i, op) in ops.iter().enumerate() {
            index.insert(op.name.clone(), i);
        }
        Registry { ops, index }
    })
}

/// Append-only table of plugin ops, in load order. Each op is leaked once to a
/// `&'static Op` (the plugin's shared library is never unloaded either, so the
/// entry lives for the rest of the process); the table itself only ever grows.
#[cfg(not(target_arch = "wasm32"))]
struct PluginRegistry {
    ops: Vec<&'static Op>,
    index: HashMap<String, &'static Op>,
}

#[cfg(not(target_arch = "wasm32"))]
static PLUGIN_OPS: OnceLock<RwLock<PluginRegistry>> = OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
fn plugin_registry() -> &'static RwLock<PluginRegistry> {
    PLUGIN_OPS.get_or_init(|| {
        RwLock::new(PluginRegistry {
            ops: Vec::new(),
            index: HashMap::new(),
        })
    })
}

/// Append plugin ops to the visible registry, in place, at any time.
///
/// Append-only by design: a plugin op must never shadow a built-in op, nor an
/// op appended earlier; a colliding name is skipped with a stderr warning.
/// Returns the number of ops actually appended.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn append_plugin_ops(ops: Vec<Op>) -> usize {
    let builtin = builtin_registry();
    let mut plugin = plugin_registry()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut appended = 0;
    for op in ops {
        if op.name.is_empty() {
            eprintln!("{}", crate::i18n::t("err.plugin_op_empty_name"));
            continue;
        }
        if op.name.starts_with("dpa:") {
            eprintln!(
                "{}",
                crate::i18n::tf("err.plugin_op_reserved_prefix", &[op.name.as_str()])
            );
            continue;
        }
        if let Err(err) = validate_op_args(op.args) {
            let (key, args): (&str, Vec<&str>) = match &err {
                OpArgError::EmptyArgName => ("err.plugin_op_arg_empty", vec![op.name.as_str()]),
                OpArgError::DuplicateArg(name) => (
                    "err.plugin_op_arg_duplicate",
                    vec![op.name.as_str(), name.as_str()],
                ),
                OpArgError::ReservedArg(name) => (
                    "err.plugin_op_arg_reserved",
                    vec![op.name.as_str(), name.as_str()],
                ),
            };
            eprintln!("{}", crate::i18n::tf(key, &args));
            continue;
        }
        if builtin.index.contains_key(&op.name) || plugin.index.contains_key(&op.name) {
            eprintln!("{}", i18n::tf("msg.plugin_op_skipped", &[op.name.as_str()]));
            continue;
        }
        // `find_op` / `all_ops` hand out `&'static Op`, so each appended op is
        // leaked once. Bounded by the number of plugin ops loaded in the process.
        let leaked: &'static Op = Box::leak(Box::new(op));
        plugin.index.insert(leaked.name.clone(), leaked);
        plugin.ops.push(leaked);
        appended += 1;
    }
    appended
}

/// All visible ops: built-ins followed by loaded plugin ops (plugin ABI).
///
/// The plugin table is append-only, so loading plugins after this call makes
/// their ops appear in the next snapshot. The result is a fresh snapshot of
/// static references; it is meant for listing / discovery boundaries, not the
/// per-step lookup path.
pub fn all_ops() -> Vec<&'static Op> {
    let builtin = builtin_registry();
    #[cfg(not(target_arch = "wasm32"))]
    {
        let plugin = plugin_registry()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out: Vec<&'static Op> = builtin.ops.iter().collect();
        out.extend(plugin.ops.iter().copied());
        out
    }
    #[cfg(target_arch = "wasm32")]
    {
        builtin.ops.iter().collect()
    }
}

/// User-visible ops: [`all_ops`] without the engine-level control step
/// `dpa:fork` (which stays resolvable through `find_op` for flows, but must
/// not appear in operation listings or counts exposed to hosts).
pub fn visible_ops() -> Vec<&'static Op> {
    all_ops()
        .into_iter()
        .filter(|o| o.name != "dpa:fork")
        .collect()
}

/// Find an op by name: built-ins first, then loaded plugin ops.
///
/// Accepts both the full namespaced ID (`dpa:aes:encrypt`) and
/// the display-layer short name (`aes:encrypt`, as printed by `dpa list`); a
/// name without the `dpa:` prefix is auto-completed before lookup, so CLI
/// output can be fed straight back into `dpa ops <name>` or flow references.
pub fn find_op(name: &str) -> Option<&'static Op> {
    let builtin = builtin_registry();
    if let Some(&i) = builtin.index.get(name) {
        return Some(&builtin.ops[i]);
    }
    if !name.starts_with("dpa:") {
        let full = format!("dpa:{}", name);
        if let Some(&i) = builtin.index.get(&full) {
            return Some(&builtin.ops[i]);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let plugin = plugin_registry()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(op) = plugin.index.get(name) {
            return Some(*op);
        }
        if !name.starts_with("dpa:") {
            let full = format!("dpa:{}", name);
            if let Some(op) = plugin.index.get(&full) {
                return Some(*op);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `dpa list` shows `aes:encrypt`-style short names; feeding
    /// them back into `dpa ops <name>` / flow references must resolve to the
    /// same op as the full `dpa:` namespaced id.
    #[test]
    fn find_op_auto_completes_missing_prefix() {
        // Full name still resolves unchanged.
        let full = find_op("dpa:base64:encode").expect("full name resolves");
        assert_eq!(full.name, "dpa:base64:encode");

        // Short name auto-completes to the same op (same registry entry).
        let short = find_op("base64:encode").expect("short name resolves");
        assert_eq!(short.name, full.name);
        assert!(std::ptr::eq(short, full));

        // Plugin-style nested short ids also complete.
        let hex_full = find_op("dpa:hex:encode").expect("full hex op");
        let hex_short = find_op("hex:encode").expect("short hex op");
        assert_eq!(hex_short.name, hex_full.name);

        // Truly unknown names still return None (both short and full forms).
        assert!(find_op("no:such:op").is_none());
        assert!(find_op("dpa:no:such:op").is_none());
    }

    /// section 3 statistical dimension: level derivation rule and the explicit
    /// shortcut marker on `random:hex`.
    #[test]
    fn derive_level_rules() {
        // Primary: no `:` sub-path in kind.
        assert_eq!(derive_level("encrypt"), OpLevel::Primary);
        assert_eq!(derive_level("decode"), OpLevel::Primary);
        // Two-part id (no family segment) is also Primary.
        assert_eq!(derive_level("md5"), OpLevel::Primary);

        // Variant: kind contains a `:` sub-path.
        assert_eq!(derive_level("url:decode"), OpLevel::Variant);
        assert_eq!(derive_level("to:date"), OpLevel::Variant);

        // Shortcut: marked explicitly at registration, not by derivation.
        assert_eq!(derive_level("hex"), OpLevel::Primary);
        let ops = crate::ops::builtin_ops();
        let rhex = ops.iter().find(|o| o.name == "dpa:random:hex").unwrap();
        assert_eq!(rhex.level, OpLevel::Shortcut);
        assert_eq!(rhex.level.display(), "shortcut");
    }

    /// Argument metadata validation catches names that would break the CLI or
    /// make an op definition ambiguous; every built-in op must pass.
    #[test]
    fn op_arg_validation_catches_bad_metadata() {
        assert_eq!(
            validate_op_args(&[ArgSpec::new("alpha", false, "")]),
            Ok(())
        );
        assert_eq!(
            validate_op_args(&[ArgSpec::new("", false, "")]),
            Err(OpArgError::EmptyArgName)
        );
        assert_eq!(
            validate_op_args(&[
                ArgSpec::new("dup", false, ""),
                ArgSpec::new("dup", true, "")
            ]),
            Err(OpArgError::DuplicateArg("dup".to_string()))
        );
        for reserved in OP_RESERVED_ARG_NAMES {
            assert_eq!(
                validate_op_args(&[ArgSpec::new(reserved, false, "")]),
                Err(OpArgError::ReservedArg((*reserved).to_string())),
                "reserved name {reserved} must be rejected"
            );
        }
        for op in builtin_ops() {
            assert!(
                validate_op_args(op.args).is_ok(),
                "built-in op {} has invalid arg metadata: {:?}",
                op.name,
                validate_op_args(op.args)
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn append_plugin_ops_rejects_invalid_metadata() {
        fn run(_: &[u8], _: &std::collections::HashMap<String, String>) -> anyhow::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        let bad_prefix = crate::op!(
            "dpa:not_a_builtin",
            "transform",
            "test",
            "bad",
            "test",
            &[],
            run
        );
        const BAD_RESERVED_ARGS: &[ArgSpec] = &[ArgSpec::new("output_format", false, "")];
        const BAD_DUP_ARGS: &[ArgSpec] =
            &[ArgSpec::new("x", false, ""), ArgSpec::new("x", false, "")];
        let bad_reserved = crate::op!(
            "plugin:test:bad_reserved",
            "transform",
            "test",
            "bad",
            "test",
            BAD_RESERVED_ARGS,
            run
        );
        let bad_duplicate = crate::op!(
            "plugin:test:bad_duplicate",
            "transform",
            "test",
            "bad",
            "test",
            BAD_DUP_ARGS,
            run
        );
        assert_eq!(
            append_plugin_ops(vec![bad_prefix, bad_reserved, bad_duplicate]),
            0,
            "invalid plugin metadata must never be appended to the registry"
        );
        assert!(find_op("dpa:not_a_builtin").is_none());
        assert!(find_op("plugin:test:bad_reserved").is_none());
        assert!(find_op("plugin:test:bad_duplicate").is_none());
    }

    /// Numeric-op argument parsing accepts explicit radix prefixes
    /// (0x/0o/0b, case-insensitive, optional leading `-`) while the plain
    /// decimal path is unchanged.
    #[test]
    fn parse_number_accepts_radix_prefixes() {
        assert_eq!(parse_number("0x2A").unwrap(), 0x2A);
        assert_eq!(parse_number("0X2a").unwrap(), 0x2A);
        assert_eq!(parse_number("0o52").unwrap(), 0o52);
        assert_eq!(parse_number("0O52").unwrap(), 0o52);
        assert_eq!(parse_number("0b1010").unwrap(), 0b1010);
        assert_eq!(parse_number("0B1010").unwrap(), 0b1010);
        // Negative prefixed literals.
        assert_eq!(parse_number("-0x2A").unwrap(), -0x2A);
        assert_eq!(parse_number("-0b1010").unwrap(), -0b1010);
        // Decimal unchanged (no prefix, plus sign tolerated via trim).
        assert_eq!(parse_number("42").unwrap(), 42);
        assert_eq!(parse_number(" -42 ").unwrap(), -42);
        // Invalid digits still fail with the i18n error.
        assert!(parse_number("0xZZ").is_err());
        assert!(parse_number("0b102").is_err());
        assert!(parse_number("0o8").is_err());
        // Empty body after prefix fails too.
        assert!(parse_number("0x").is_err());
    }
}
