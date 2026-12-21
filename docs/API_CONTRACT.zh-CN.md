# dpa API 契约（1.x）

[English](API_CONTRACT.md) | 简体中文

本文定义下游项目与绑定（`dpa-python`、`dpa-desktop`、`dpa-identify`、插件项目）可以依赖的
稳定面。未列出的内容都属于内部实现细节，可以变化而无需跨项目通知。

## 1. 稳定的 Rust 库公开面

- `dpa::api`：`run_op`、`inspect`、`Structured`（结构化错误 JSON 通过
  `dpa::error::to_json`）。
- `dpa::engine`：`EngineConfig` 构造器/getter、`process_bytes`、
  `process_bytes_stream`、`process_stream_file`、`StreamSession`。
- `dpa::flow`：`Flow`、`FlowMeta`、`Step`、`OutputFormat`、`from_yaml`、
  `to_yaml`。
- `dpa::ops`：`ArgSpec`、`ArgFormat`、`Op`、`OpIO`、`OutputKind`、`OpLevel`、
  `builtin_ops`、`all_ops`、`visible_ops`、`find_op`、`OP_RESERVED_ARG_NAMES`、
  `validate_op_args`、`OpArgError`。
- `dpa::registry`：`list_ops`；`dpa::recipe`：配方转换辅助。
- `dpa::plugin`：ABI v2 加载器（`load_plugins`、`load_default_plugins`、
  `dpa_plugin!`）。
- `dpa::python`：仅在 `python` feature 下可用。

CLI（`main.rs`）只是库的消费者，不新增库公开 API；`pub(crate)` 或私有模块不属于
本契约。

## 2. 操作注册表契约

- **用户可见操作**以 `ops::visible_ops()` 为准。1.0 为 **224 个内置操作**、7 个分类。
  引擎控制步骤 `dpa:fork` 仍在内部注册（`ops::all_ops()` 共 225 项，
  `find_op("dpa:fork")` 可解析），但**永远不**出现在 `dpa list`、Python
  `list_ops()`、WASM `list_ops()` 与 WASM `meta().ops_total` 中。
- 1.x 内已有操作名、参数名和结果语义保持稳定；新增操作与可选参数按加法演进。
- 非法参数必须返回正常错误（结构化宿主拿到 coded error），不允许静默回退或 panic。

## 3. 绑定导出契约

### Python（`import dpa`，1.0）

函数（12 个）：`run`、`run_batch`、`run_file`、`run_file_stream`、`open_stream`、
`run_op`、`inspect`、`flow_to_dict`、`flow_to_yaml`、`list_ops`、`op`、
`load_plugins`。类：`StreamSession`。常量：`__version__`。

`list_ops()` 使用 `ops::visible_ops()`（1.0 为 224 个用户可见内置操作）。导出名与
`__init__.pyi` 由 `dpa-python` 侧重生成/核对；1.x 内这里的新增都应为加法。

### WASM（`dpa-wasm`，schema_version = 1）

函数（14 个）：`run`、`run_batch`、`run_op`、`inspect`、`list_ops`、`op`、
`version`、`meta`、`set_max_input_bytes`、`set_max_step_output_bytes`、
`set_verbose`、`get_max_input_bytes`、`get_max_step_output_bytes`、
`get_verbose`。

`list_ops()` 与 `meta().ops_total` 使用 `ops::visible_ops()`；`list_ops` / `op`
字段布局变化时递增 `meta().schema_version`。

## 4. CLI 与插件元数据契约

- `dpa op <name>` 在构造 clap 解析器前拒绝与公共选项冲突的操作参数名。
  `ops::OP_RESERVED_ARG_NAMES` 是唯一事实源；CLI 单测保证它与实际 clap id / long
  flag 一致。
- 插件操作不得使用 `dpa:` 前缀。加载时宿主会跳过（stderr 警告，不注册）操作名为空、
  以 `dpa:` 开头，或参数存在空名、重名、与 `dpa op` 保留选项同名的插件操作。
- 插件 ABI 版本为 `2`；元数据符号与可选 `output_kind` 保持文档约定的回退行为。

## 5. 兼容规则

- `1.x` 只做加法。删除/重命名公开符号、操作 ID、参数或绑定导出需要大版本升级并在
  `CHANGELOG.md` 记录。
- 非法输入/参数行为收紧可作为 bug fix，但必须写入 `CHANGELOG.md` 的 `Fixed` 并
  通知下游项目。
- `CHANGELOG.md` 是人工变更日志；`docs/ops-reference(.zh-CN).md` 是生成的操作目录；
  发布前两者都必须通过检查。

## 6. 下游同步约定

1. **对齐发布版本，不追每个提交。** 下游项目固定最近一次 `dpa` 发布 tag；主分支上的
   常规提交不要求下游项目重编。
2. **发布通知。** 打发布 tag（或共享 API 变化）时，每个受影响的下游项目收到一条
   发布通知，写明 tag、提交哈希、可见操作数、schema 版本与重编步骤；常规改动不按
   提交逐条通知。
3. **收到通知后应做的检查**：
   - `dpa-python`：按 pin 的提交重编 `dpa.pyd`，跑 `scripts/gen_stubs.py`，核对
     `list_ops()` 数量与 `__init__.pyi` diff。
   - `dpa-desktop`：对 pin 的 `dpa` 重新链接，跑引擎冒烟。
   - `dpa-identify`：刷新 `Cargo.lock` / pin，验证 `--locked` 构建。
   - 插件项目：按 ABI v2 重建，验证 `dpa --plugins <dir> list` 与操作冒烟（保留参数名
     在加载时被拒绝，而不是等到解析阶段）。
4. **消费方契约测试放在消费方项目**，`dpa` 负责提供方契约测试（`tests/api_contract.rs`、
   `tests/op_contract.rs`、`tests/error_paths.rs`）。