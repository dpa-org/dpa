# Release checklist

Use this before tagging a release (for the 1.0.0 release). It is a
checklist, not a script; commands run from the repository root on Windows
(PowerShell) unless noted. Nothing here pushes or publishes by itself.

## 1. Preconditions

- [ ] `git status` is clean and every gate below is green on the exact commit
      to be tagged (`--version` must not show `-dirty`).
- [ ] `CHANGELOG.md`: move the `[Unreleased]` entries under the new version
      heading (`## [1.0.0] - YYYY-MM-DD`) and leave a fresh empty
      `[Unreleased]` section.
- [ ] Version numbers agree: `Cargo.toml` (`package.version`),
      `dpa-wasm/Cargo.toml`, and the release notes.
- [ ] `README.md` / `README.zh-CN.md` statements still match reality (op count,
      installation, publication status).
- [ ] `docs/API_CONTRACT.md` / `docs/API_CONTRACT.zh-CN.md` reviewed; any public
      API, op registry or binding export change is listed in `CHANGELOG.md`.
- [ ] `dpa` on crates.io is reserved by this project.

## 2. Gates (all must pass on the release commit)

Rust gates:

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked` (build the demo plugin first so the
      plugin smoke test runs: `cargo build -p dpa-plugin-demo --locked`)
- [ ] `cargo build --release --locked --features cli`
- [ ] `powershell -ExecutionPolicy Bypass -File scripts\release_smoke.ps1`

Compatibility and documentation gates:

- [ ] `cargo check -p dpa --target wasm32-unknown-unknown --lib --no-default-features`
- [ ] `cargo check -p dpa --features python`
- [ ] `python scripts/check_i18n_keys.py`
- [ ] `python scripts/gen_ops_reference.py --exe target/debug/dpa --lang en --out docs/ops-reference.md --check`
      and the same with `--lang zh-CN --out docs/ops-reference.zh-CN.md`

Differential tests (use a Python interpreter with `requirements-difftest.txt` and
`cryptography` installed):

- [ ] `python scripts/difftest.py --exe target/release/dpa.exe --cases all`
      → expect `FAIL=0 SKIP=0` and `ALL PASSED`.

Supply chain (network needed):

- [ ] `cargo deny check advisories` (ignores in `deny.toml` are the only
      accepted advisories)
- [ ] `cargo package --allow-dirty --list` contains no `output/`, `temp/`,
      `dist/`, logs, or binaries.

## 3. Tag and publish (requires release approval)

- [ ] `git tag -a v1.0.0 -m "dpa 1.0.0"`
- [ ] `git push origin main` then `git push origin v1.0.0` — the tag triggers
      `.github/workflows/release.yml`, which attaches the prebuilt archives and
      their `SHA256` files to the GitHub Release.
- [ ] Verify the GitHub Release: six archives present (Windows x86_64 / arm64,
      Linux x86_64 glibc / musl, Linux arm64 musl, macOS universal), checksums
      present, and `dpa --version` in a downloaded archive shows the tagged
      commit.
- [ ] crates.io publish is automatic: `.github/workflows/release.yml` publishes
      `dpa` for stable tags through crates.io Trusted Publishing after the
      `release` environment's required reviewer approves it. Manual fallback:
      `cargo publish -p dpa --locked` from the tagged commit.
- [ ] Confirm `cargo install dpa` works from a clean shell after the index
      updates.

## 4. After publishing

- [ ] Re-check `dpa --version` of the published binary; smoke a flow
      (`dpa run examples/demo.dpaf ...`).
- [ ] Downstream update order confirmed with maintainers: `dpa-identify` (needs
      `dpa` on crates.io), `dpa-python` (needs the engine build), `dpa-desktop`
      (standalone installer).
- [ ] One release notice per affected downstream project with the release tag,
      commit hash, visible-op count (224), WASM schema version and rebuild steps
      per `docs/API_CONTRACT.md` §6 — not per ordinary commit.
- [ ] If a release has to be withdrawn: `cargo yank --version 1.0.0` and a
      follow-up patch release with the reason in `CHANGELOG.md`.

## 5. Notes

- Do not tag from a dirty worktree: `build.rs` embeds the commit hash and
  `scripts/release.ps1` refuses dirty trees.
- The release must not introduce behavior changes beyond what `CHANGELOG.md`
  documents; `1.x` is additive only.