# dpa 插件 ABI

[English](PLUGIN.md) | 简体中文

插件可以在不改动主程序的前提下为 dpa 增加操作。插件是一个动态库（`.dll`、`.so`、
`.dylib`），针对 `dpa_plugin!` 宏导出的 C ABI 构建。

## 安全模型

插件在 dpa 进程内运行原生代码。加载插件等同于以你的权限运行一个本地程序，
因此只应加载你信任的插件。

dpa 不会自行查找插件：

- 加载插件的方式是给出目录：`dpa --plugins <dir>`；
- 启动时不读取任何目录。`dpa --discover-plugins` 才是主动读取两个约定位置的
  选项——二进制旁边的 `<dpa 目录>/plugins/`，以及用户级目录（Windows 为
  `%APPDATA%\dpa\plugins`，其他平台为 `~/.dpa/plugins`）。它会先打印警告并列出
  即将读取的目录：把动态库放进用户可写的目录，是已知的代码执行手法；
- dpa 自身不发起网络请求。插件是原生代码，仍可自行做任何事——这正是上面两点存在
  的原因。

`plugins/demo` 是示例插件。用 `cargo build -p dpa-plugin-demo` 构建，再用
`dpa --plugins <dir> list` 加载生成的动态库。

## 注册表生命周期（追加式）

插件操作以追加（append-only）方式进入进程级注册表：

- **加载即追加**：`load_plugins` 成功加载一个库后，立刻把它的操作追加到可见
  注册表。即使此前已经访问过内置操作注册表（`all_ops()` / `find_op()`），
  之后加载的插件操作仍会出现在 `all_ops()`、`find_op()`、`dpa list` / `dpa ops`
  以及库宿主（桌面端、Python 绑定等）的查询里。
- **只增不减**：不支持卸载或热重载；已注册的操作不会被替换或移除。动态库与
  其操作在进程生命周期内保持有效。
- **不遮蔽**：与内置操作或更早加载的插件操作重名的操作会被跳过并在 stderr
  给出警告，不会覆盖已有操作。
- **幂等**：同一个库（按规范化路径判断）在同一进程中重复加载会被跳过，
  `load_plugins` 对其返回 0；从另一路径加载同名操作同样被重名规则跳过。
- **加载时校验元数据**：操作名为空、以内置 `dpa:` 前缀开头，或参数列表存在
  空参数名、重复参数名、与 `dpa op` 公共选项保留名冲突（`ops::OP_RESERVED_ARG_NAMES`，
  含 `input`、`output`、`output_format`、`output-format`、`max-input-bytes`、
  `max-step-output-bytes`、`explain`、`help`）时，该操作会被跳过并在 stderr 给出
  警告，不再注册；避免畸形插件元数据让 CLI 解析器在后续运行时 panic。

## 编写插件

1. 创建一个 `cdylib` crate，依赖 dpa（`default-features = false` 即可）：

   ```toml
   [lib]
   crate-type = ["cdylib"]

   [dependencies]
   dpa = { path = "../..", default-features = false }
   anyhow = "1"
   ```

2. 定义整块处理函数；若该操作可增量处理，再定义一个流式工厂函数。用 `dpa_plugin!`
   宏导出：

   ```rust
   use std::collections::HashMap;
   use dpa::dpa_plugin;
   use dpa::ops::{ArgSpec, StreamingOp};

   fn my_run(input: &[u8], args: &HashMap<String, String>) -> anyhow::Result<Vec<u8>> {
       Ok(input.to_vec())
   }

   dpa_plugin! {
       version: 2,                    // 必须等于 DPA_PLUGIN_ABI_VERSION
       ops: [
           {
               name: "plugin:demo:identity",  // 自选前缀，建议 plugin:<crate>:<name>；见下文
               category: "transform",
               description: "复制输入到输出",
               args: [],
               run: my_run,
           },
       ],
   }
   ```

   `stream` 字段填流式工厂函数；一次性处理整个输入的操作直接省略该字段
   （不接受 `stream: None`）。可选的 `output_kind` 字段（`bytes` / `utf8` /
   `json` / `yaml` / `hex`，默认 `bytes`）与 `stream` 一样按条目独立，因此同一
   插件可混用流式与整块操作。字段顺序固定为
   `name, category, description, args, run[, stream][, output_kind]`。
   `plugins/demo` 展示了两种路径（`plugin:demo:rot` 为流式，`plugin:demo:hex`
为整块操作并声明 `output_kind: "hex"`）。未声明 `stream` 的条目调用
`dpa_plugin_op_stream_init` 时返回空指针且**不设置错误**，宿主据此为该步回退到
屏障缓冲，因此整块插件操作也能在引擎流式路径下执行。

   **操作命名**：插件操作名自选前缀，建议 `plugin:<crate 短名>:<操作名>`
   （如 `plugin:demo:rot`），但除 `dpa:` 外任意前缀都合法（例如 `cc:*` / `ctf:*`
   合集）。`dpa:` 前缀保留给内置操作，使用它的插件操作会在加载时被跳过。插件操作
   与内置操作（或另一个插件操作）重名时，后者会被跳过并在 stderr 给出警告，
   不会覆盖已有操作。

3. 构建该 crate，然后用 `dpa --plugins <dir>` 加载生成的动态库。

## ABI 面

导出的符号刻意保持精简且 C ABI 稳定；完整签名见 `src/plugin.rs` 的模块文档。

- `dpa_plugin_version()`——ABI 版本握手；
- `dpa_plugin_op_count()` 与
  `dpa_plugin_op_name/_category/_description/_args_json(i)`——静态操作元数据；
- `dpa_plugin_op_output_kind(i)`——**可选**（兼容 ABI v2）声明输出类型
  （`bytes` / `utf8` / `json` / `yaml` / `hex`）。当前 `dpa_plugin!` 宏会自动导出；
  若符号缺失、返回空指针或未知值，宿主按 `bytes` 处理；
- `dpa_plugin_op_run(name, in, in_len, args_json, out, out_len)`——整块处理；
- `dpa_plugin_op_stream_init/_write/_finish/_free`——流式处理；
- `dpa_plugin_last_error()` 与 `dpa_plugin_buf_free(ptr, len)`——错误通道与缓冲区
  归属。分配与释放都在插件内部完成。

返回约定：`0` 表示成功，任何非零值表示处理出错。

## 命名

操作名形如 `prefix:family:kind`。内置操作使用 `dpa:` 前缀；插件可以使用其他任意
前缀。以 `dpa:` 开头的名字保留给内置操作，插件加载时会被拒绝。

列表展示只会去掉内置 `dpa:` 前缀，因此名为 `my:foo` 的插件操作原样显示为
`my:foo`。

## 适用范围

这套 ABI 面向适合放在主 crate 之外的操作：少见的格式、对大型库的封装，以及第三方
贡献的操作。随 dpa 发布的操作留在主 crate 中；把某个操作移出去需要逐个评估。
