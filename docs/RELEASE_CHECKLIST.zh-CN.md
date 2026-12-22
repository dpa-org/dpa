# 发布检查单

打 tag 之前逐项核对（当前对象：1.0.0 正式版）。这是检查单不是脚本；除注明外
命令都在仓库根目录的 Windows PowerShell 中运行。本文本身不会 push 或发布任何东西。

## 1. 前置条件

- [ ] `git status` 干净，且下面所有门禁都是在**要打 tag 的那个提交**上通过的
      （`--version` 不能带 `-dirty`）。
- [ ] `CHANGELOG.md`：把 `[Unreleased]` 下的条目移到新版本标题
      （`## [1.0.0] - YYYY-MM-DD`）下，并留出新的空 `[Unreleased]`。
- [ ] 版本号一致：`Cargo.toml`（`package.version`）、`dpa-wasm/Cargo.toml`、
      发布说明。
- [ ] `README.md` / `README.zh-CN.md` 的声明仍与事实相符（操作数量、安装方式、
      发布状态）。
- [ ] 已复核 `docs/API_CONTRACT.md` / `docs/API_CONTRACT.zh-CN.md`；任何公开 API、
      操作注册表或绑定导出变更都写入 `CHANGELOG.md`。
- [ ] crates.io 上的 `dpa` 名称已由本项目保留。

## 2. 门禁（必须在发布提交上全部通过）

Rust 门禁：

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`（先 `cargo build -p dpa-plugin-demo --locked`
      构建示例插件，插件冒烟测试才会真正运行）
- [ ] `cargo build --release --locked --features cli`
- [ ] `powershell -ExecutionPolicy Bypass -File scripts\release_smoke.ps1`

兼容性与文档门禁：

- [ ] `cargo check -p dpa --target wasm32-unknown-unknown --lib --no-default-features`
- [ ] `cargo check -p dpa --features python`
- [ ] `python scripts/check_i18n_keys.py`
- [ ] `python scripts/gen_ops_reference.py --exe target/debug/dpa --lang en --out docs/ops-reference.md --check`
      与 `--lang zh-CN --out docs/ops-reference.zh-CN.md` 同样各跑一次

差分测试（使用已安装 `requirements-difftest.txt` 各依赖与 `cryptography` 的
Python 解释器）：

- [ ] `python scripts/difftest.py --exe target/release/dpa.exe --cases all`
      → 应得到 `FAIL=0 SKIP=0` 与 `ALL PASSED`。

供应链（需要联网）：

- [ ] `cargo deny check advisories`（`deny.toml` 中登记 ignore 的公告是唯一
      被接受的例外）
- [ ] `cargo package --allow-dirty --list` 不包含 `output/`、`temp/`、`dist/`、
      日志或二进制文件。

## 3. 打 tag 与发布（须经发布确认）

- [ ] `git tag -a v1.0.0 -m "dpa 1.0.0"`
- [ ] `git push origin main`，再 `git push origin v1.0.0` —— tag 会触发
      `.github/workflows/release.yml`，把预编译归档与 `SHA256` 校验文件附到
      GitHub Release。
- [ ] 核对 GitHub Release：六个归档齐全（Windows x86_64 / arm64、Linux x86_64
      glibc / musl、Linux arm64 musl、macOS 通用），校验文件齐全，下载的归档里
      `dpa --version` 显示的提交与 tag 一致。
- [ ] crates.io 发布由 `.github/workflows/release.yml` 自动完成：稳定 tag 在
      `release` 环境 Required reviewers 确认后，通过 crates.io Trusted Publishing
      发布 `dpa`。手动兜底：从打了 tag 的提交执行 `cargo publish -p dpa --locked`。
- [ ] 索引更新后，在干净 shell 中确认 `cargo install dpa` 可用。

## 4. 发布之后

- [ ] 复核已发布二进制的 `dpa --version`，跑一个流程冒烟
      （`dpa run examples/demo.dpaf ...`）。
- [ ] 与下游维护者确认更新顺序：`dpa-identify`（依赖 crates.io 上的 `dpa`）、
      `dpa-python`（依赖引擎构建产物）、`dpa-desktop`（自带安装包）。
- [ ] 按 `docs/API_CONTRACT.md` §6，为每个受影响的下游项目发一条发布通知，写明
      发布 tag、提交哈希、可见操作数（224）、WASM schema 版本与重编步骤；常规
      提交不逐条通知。
- [ ] 如需撤回版本：`cargo yank --version 1.0.0`，并发布补丁版本、在
      `CHANGELOG.md` 写明原因。

## 5. 备注

- 不要在脏工作树上打 tag：`build.rs` 会嵌入提交哈希，`scripts/release.ps1`
  也会拒绝脏树。
- 发布不得引入 `CHANGELOG.md` 之外的未记录行为变化；`1.x` 只做加法。