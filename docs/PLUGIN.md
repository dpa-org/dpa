# dpa Plugin ABI

[简体中文](PLUGIN.zh-CN.md) | English

Plugins add operations to dpa without changing the main binary. A plugin is a
shared library (`.dll`, `.so`, `.dylib`) built against the C ABI exported by the
`dpa_plugin!` macro.

## Security model

A plugin runs native code inside the dpa process. Loading one is equivalent to
running a local program with your privileges, so only load plugins you trust.

dpa does not look for plugins on its own:

- a plugin is loaded by naming its directory: `dpa --plugins <dir>`;
- nothing is read at startup. `dpa --discover-plugins` opts in to reading the two
  conventional locations — `<dpa dir>/plugins/` next to the binary, and the
  per-user directory (`%APPDATA%\dpa\plugins` on Windows, `~/.dpa/plugins`
  elsewhere). It prints a warning and lists the directories it is about to read,
  because a library placed in a user-writable directory is a known way to get
  code executed;
- dpa makes no network requests. A plugin is native code and can still do
  anything on its own — which is the reason for the two points above.

`plugins/demo` is the sample plugin. Build it with
`cargo build -p dpa-plugin-demo`, then load the produced library with
`dpa --plugins <dir> list`.

## Registry lifecycle (append-only)

Plugin operations enter the process-wide registry in append-only fashion:

- **Appended on load**: as soon as `load_plugins` loads a library successfully,
  its operations are appended to the visible registry. Even if the built-in
  registry was already accessed (`all_ops()` / `find_op()`) before the load,
  the plugin's operations still show up in `all_ops()`, `find_op()`,
  `dpa list` / `dpa ops`, and library hosts (desktop app, Python bindings).
- **Grow-only**: there is no unload or hot reload; registered operations are
  never replaced or removed. The shared library and its operations stay valid
  for the lifetime of the process.
- **Never shadows**: an operation whose name collides with a built-in or an
  earlier plugin op is skipped with a warning on stderr; the existing op is
  never overwritten.
- **Idempotent**: loading the same library again (same canonical path) in one
  process is skipped and `load_plugins` returns 0 for it; a copy loaded from a
  different path is skipped by the same name-collision rule.
- **Metadata validated at load**: an operation is skipped with a stderr warning
  (never registered) when its name is empty or starts with the built-in `dpa:`
  prefix, or when its argument list contains an empty name, a duplicate name, or
  a name reserved by `dpa op` common options (`ops::OP_RESERVED_ARG_NAMES`,
  including `input`, `output`, `output_format`, `output-format`,
  `max-input-bytes`, `max-step-output-bytes`, `explain`, `help`). This keeps
  malformed plugin metadata from panicking the CLI parser later.

## Writing a plugin

1. Create a `cdylib` crate that depends on dpa (`default-features = false` is
   enough):

   ```toml
   [lib]
   crate-type = ["cdylib"]

   [dependencies]
   dpa = { path = "../..", default-features = false }
   anyhow = "1"
   ```

2. Define a whole-buffer run function and, if the operation can work
   incrementally, a streaming factory. Export them with the `dpa_plugin!` macro:

   ```rust
   use std::collections::HashMap;
   use dpa::dpa_plugin;
   use dpa::ops::{ArgSpec, StreamingOp};

   fn my_run(input: &[u8], args: &HashMap<String, String>) -> anyhow::Result<Vec<u8>> {
       Ok(input.to_vec())
   }

   dpa_plugin! {
       version: 2,                    // must equal DPA_PLUGIN_ABI_VERSION
       ops: [
           {
               name: "plugin:demo:identity",  // own prefix; recommended plugin:<crate>:<name> (see below)
               category: "transform",
               description: "copy input to output",
               args: [],
               run: my_run,
           },
       ],
   }
   ```

   The `stream` field holds a streaming factory function; an operation that
   processes the whole input at once simply omits the field (`stream: None` is
   not accepted). `stream` and the optional `output_kind` field (`bytes` /
   `utf8` / `json` / `yaml` / `hex`; default `bytes`) are independent per
   entry, so one plugin may mix streaming and whole-buffer ops. Keep the field
   order `name, category, description, args, run[, stream][, output_kind]`.
   `plugins/demo` shows both paths (`plugin:demo:rot` streams, `plugin:demo:hex`
is whole-buffer with `output_kind: "hex"`). For an entry without `stream`,
`dpa_plugin_op_stream_init` returns null **without** setting an error; the host
then wraps that step in its barrier buffer, so whole-buffer plugin ops also run
on the streaming engine path.

   **Op naming**: a plugin picks its own prefix; the recommended form is
   `plugin:<crate>:<name>` (e.g. `plugin:demo:rot`), but any prefix other than
   `dpa:` is valid (e.g. `cc:*` / `ctf:*` collections). The `dpa:` prefix is
   reserved for built-in operations — plugins using it are skipped at load. A
   plugin op that collides with a built-in (or an earlier plugin op) is skipped
   with a warning on stderr; it never shadows an existing op.

3. Build the crate, then load the resulting library with `dpa --plugins <dir>`.

## ABI surface

The exported symbols are deliberately small and C-stable; the module
documentation in `src/plugin.rs` has the full signatures.

- `dpa_plugin_version()` — ABI version handshake;
- `dpa_plugin_op_count()` and
  `dpa_plugin_op_name/_category/_description/_args_json(i)` — static operation
  metadata;
- `dpa_plugin_op_output_kind(i)` — **optional** (ABI v2 compatible) declared
  output kind (`bytes` / `utf8` / `json` / `yaml` / `hex`). Plugins built with
  the current `dpa_plugin!` macro export it automatically; if the symbol is
  absent, returns null, or returns an unknown value, the host treats the op as
  `bytes`;
- `dpa_plugin_op_run(name, in, in_len, args_json, out, out_len)` — whole-buffer
  run;
- `dpa_plugin_op_stream_init/_write/_finish/_free` — streaming run;
- `dpa_plugin_last_error()` and `dpa_plugin_buf_free(ptr, len)` — error channel
  and buffer ownership. Allocation and freeing both happen inside the plugin.

Return convention: `0` means success; any non-zero value is a processing error.

## Naming

Operation names have the form `prefix:family:kind`. Built-in operations use the
`dpa:` prefix; a plugin may use any other prefix. Names beginning with `dpa:` are
reserved for built-in operations and are rejected when a plugin is loaded.

The listing strips only the built-in `dpa:` prefix, so a plugin operation named
`my:foo` appears unchanged as `my:foo`.

## Scope

The ABI is for operations that make sense outside the main crate: uncommon
formats, wrappers around large libraries, and operations contributed by third
parties. Operations that ship with dpa stay in the main crate; moving one out is
decided case by case.
