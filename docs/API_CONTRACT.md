# dpa API contract (1.x)

[简体中文](API_CONTRACT.zh-CN.md) | English

This document defines what downstream projects and bindings (`dpa-python`,
`dpa-desktop`, `dpa-identify`, plugin projects) may rely on. Everything else is
an internal implementation detail and may change without a cross-project notice.

## 1. Stable Rust library surface

- `dpa::api`: `run_op`, `inspect`, `Structured` (plus structured error JSON via
  `dpa::error::to_json`).
- `dpa::engine`: `EngineConfig` builder/getters, `process_bytes`,
  `process_bytes_stream`, `process_stream_file`, `StreamSession`.
- `dpa::flow`: `Flow`, `FlowMeta`, `Step`, `OutputFormat`, `from_yaml`,
  `to_yaml`.
- `dpa::ops`: `ArgSpec`, `ArgFormat`, `Op`, `OpIO`, `OutputKind`, `OpLevel`,
  `builtin_ops`, `all_ops`, `visible_ops`, `find_op`, `OP_RESERVED_ARG_NAMES`,
  `validate_op_args`, `OpArgError`.
- `dpa::registry`: `list_ops`; `dpa::recipe`: recipe conversion helpers.
- `dpa::plugin`: ABI v2 loader (`load_plugins`, `load_default_plugins`,
  `dpa_plugin!`).
- `dpa::python`: available only with the `python` feature.

CLI (`main.rs`) is a consumer of the library and does not add public library
APIs. Modules marked `pub(crate)` or private are not part of this contract.

## 2. Operation registry contract

- **User-visible operations** are defined by `ops::visible_ops()`. At 1.0 this
  is **224 built-in operations** in 7 categories. The engine control step
  `dpa:fork` is registered internally (`ops::all_ops()` has 225 entries,
  `find_op("dpa:fork")` resolves) but is **never** listed or counted by
  `dpa list`, Python `list_ops()`, WASM `list_ops()`, or WASM
  `meta().ops_total`.
- Existing operation names, argument names and result semantics are stable in
  1.x. New operations and new optional arguments are additive.
- Invalid arguments must fail with a normal error (coded error for structured
  hosts); they must never fall back silently or panic.

## 3. Binding export contract

### Python (`import dpa`, 1.0)

Functions (12): `run`, `run_batch`, `run_file`, `run_file_stream`,
`open_stream`, `run_op`, `inspect`, `flow_to_dict`, `flow_to_yaml`, `list_ops`,
`op`, `load_plugins`. Class: `StreamSession`. Constant: `__version__`.

`list_ops()` uses `ops::visible_ops()` (224 user-visible built-in ops at 1.0).
Exported names and `__init__.pyi` are generated/checked on the `dpa-python`
side; any addition here is additive for 1.x.

### WASM (`dpa-wasm`, schema_version = 1)

Functions (14): `run`, `run_batch`, `run_op`, `inspect`, `list_ops`, `op`,
`version`, `meta`, `set_max_input_bytes`, `set_max_step_output_bytes`,
`set_verbose`, `get_max_input_bytes`, `get_max_step_output_bytes`,
`get_verbose`.

`list_ops()` and `meta().ops_total` use `ops::visible_ops()`. Field-layout
changes for `list_ops` / `op` bump `meta().schema_version`.

## 4. CLI and plugin metadata contract

- `dpa op <name>` rejects operation argument names that collide with its common
  options before building the clap parser. `ops::OP_RESERVED_ARG_NAMES` is the
  single source of truth; the CLI has a unit test proving it matches the actual
  clap ids / long flags.
- Plugin operations must not use the `dpa:` prefix. At load time the host skips
  (with a stderr warning, never registers) plugin ops whose name is empty or
  starts with `dpa:`, or whose args contain an empty name, duplicate name or
  reserved `dpa op` option name.
- Plugin ABI version is `2`; metadata symbols and optional `output_kind` keep
  their documented fallback behavior.

## 5. Compatibility rules

- `1.x` releases are additive only. Removing/renaming a public symbol, an
  operation ID, an argument, or a binding export requires a major version and a
  `CHANGELOG.md` entry.
- Behavior changes on malformed input/arguments are allowed as bug fixes when
  documented under `CHANGELOG.md` `Fixed` and announced to downstream projects.
- `CHANGELOG.md` is the human change log; `docs/ops-reference(.zh-CN).md` is the
  generated op catalog; both must be green before a release.

## 6. Downstream synchronization

1. **Pin to releases, not every commit.** Downstream projects pin the latest
   `dpa` release tag; routine commits on the main branch do not require
   rebuilding downstream projects.
2. **Release handoff.** When a release tag is cut (or a shared API changes),
   each affected downstream project receives one handoff notice recording the
   tag, commit hash, visible-op count, schema version, and rebuild steps. Do
   not send per-commit notices for routine changes.
3. **Expected checks on handoff**:
   - `dpa-python`: rebuild `dpa.pyd` from the pinned commit, run
     `scripts/gen_stubs.py`, verify `list_ops()` count and `__init__.pyi` diff.
   - `dpa-desktop`: rebuild/relink against the pinned `dpa`, run engine smoke.
   - `dpa-identify`: refresh `Cargo.lock` / pin, verify `--locked` build.
   - plugins: rebuild against ABI v2, verify `dpa --plugins <dir> list` and a
     smoke op (reserved-arg metadata is rejected at load, not at parse time).
4. **Consumer contract tests live in the consumer projects**, while `dpa` owns
   the provider-side contract tests (`tests/api_contract.rs`,
   `tests/op_contract.rs`, `tests/error_paths.rs`).