
# dpa 算子语义（Op Semantics）

本文档是 dpa 各算子行为的规范性参考：说明算子与主流工具（CyberChef / Python /
OpenSSL / RFC）对齐之处，以及 dpa 有意保留自身行为之处。实现与本文档保持同步。

## 1. 总则

- **处处是原始字节。** 算子只消费和产出字节数组。文本渲染属于表现层；需要 hex 时用
  `dpa:hex:encode`，或 CLI 用 `--output-format hex`。
- **默认确定性。** 相同输入、相同显式参数下，配方在任何运行环境、任何平台必须产出
  相同字节。
- **所有时间转换一律 UTC。** 任何地方都不依赖本地时区。
- **尽量流式。** 算子的流式 / 整块缓冲行为由引擎标注；两条路径语义完全一致。
- **失败要响亮。** 非法输入、坏填充、畸形编码一律报错，不做静默的尽力而为输出；
  除非显式传入 `ignore_non_alphabet` / `strict_mode=false` 等参数主动放宽。

### 算子元数据：`output_kind`

自结构化执行结果出口（提交 `e0bcca7`）起，算子可声明只读的 `output_kind`
（`bytes` / `utf8` / `json` / `yaml` / `hex`）。它属于展示层元数据，执行流水线
从不读取，因此 `dpa run` 输出逐字节不变。声明来自注册宏的 `$out_kind` 变体或
集中声明表 `apply_output_kind_declarations`（如 `hex:encode` -> `Hex`、
`json:to-yaml` -> `Yaml`、`yaml:to-json` -> `Json`、`xml:to-json` -> `Json`）。
未声明的算子按 `bytes` 处理。`inspect` 入口（`src/api.rs`）按以下顺序解析转换
目标：显式 `output_kind` 参数 -> 最后一步算子的声明 -> `bytes` 兜底；随后
`to_structured` 严格校验字节（`Utf8` / `Json` / `Yaml` / `Hex` 对畸形内容响亮
报错）。完整契约见 OPERATION_CONTRACT.zh-CN.md 第 10 节。

## 2. 与主流工具的对齐项

以下行为已按主流参考修正，并有差分测试覆盖（`scripts/difftest.py`）：

> **覆盖范围。** 差分测试面向 codec、hash、压缩与对称加密这几类——因为它们
> 存在独立参考实现。它并**不**覆盖全部 224 个操作：transform、analyze、
> generate、extract 的操作由单元测试与文档化向量覆盖。脚本会打印自己的
> `TOTAL` / `FAIL` / `SKIP` 计数，CI 以 `--strict` 运行，因此缺少参考实现会
> 让任务失败，而不是被静默跳过。

| 算子 | 语义 | 参考 |
| --- | --- | --- |
| `dpa:filetime` | Windows FILETIME = 自 1601-01-01 起 100ns 计数，小端 hex。`dpa:filetime:from:unix` 将 Unix s/ms/us 转为 FILETIME；`dpa:filetime:to:date` 输出 UTC 日期。 | CyberChef "Filetime" |
| `dpa:xxhash32` / `dpa:xxhash64` | 摘要字节按**大端**输出（与 xxHash 参考实现及 CyberChef 输出一致）。 | xxHash spec / CyberChef |
| `dpa:split` | 按分隔符拆分并以 `\n` 连接各段；空输入输出空；空段（含末尾分隔符后的空段）原样保留，如 `"a,"` 输出 `"a\n"`。 | CyberChef "Split" |
| `dpa:tea:encrypt` / `dpa:tea:decrypt`（含 `dpa:xtea:*`、`dpa:xxtea:*`） | 64 位块分组密码族，可选填充：`zero`（历史默认）、`pkcs7`、`none`（严格模式，非对齐输入报错）。解密时校验 pkcs7，坏填充报错。 | CyberChef TEA/XTea/XXTEA + PKCS#7 |

## 3. 有意坚持的差异项

以下行为是设计上的选择，与部分主流工具不同。记录在此，使选择显式化而非偶然。

| 算子 | dpa 行为 | 原因 |
| --- | --- | --- |
| `dpa:gzip` | 头部 `MTIME = 0`、`OS = 0xff`，除非用 `timestamp` / `os` 参数覆盖。 | 字节稳定、可复现；不泄露墙钟时间。CyberChef 默认嵌入当前时间与操作系统。 |
| `dpa:timestamp` / `dpa:filetime:*` 及日期类算子 | 所有转换使用 **UTC**，渲染 `YYYY-MM-DD HH:MM:SS`。 | 跨时区确定；配方不依赖机器区域设置。 |
| `dpa:utf16:encode` / `dpa:utf16:decode` | 默认**不输出 BOM**；`bom=true` 才写入。 | 贴合原始字节预期；UTF-16 的 BOM 本来就是可选的。 |
| `dpa:base32:decode`（及 base64/hex/binary 族） | 默认严格：非字母表字节报错，除非 `ignore_non_alphabet=true`；`strict_mode` 控制填充校验。 | 失败要响亮，不静默丢弃损坏数据。 |
| 哈希族（`dpa:md5`、`dpa:sha256`、…） | 算子输出**原始摘要字节**；`dpa:hex:encode`（或 `--output-format hex`）负责 hex 渲染。 | 单一数据层契约，避免双重编码混淆。 |

## 4. 差异索引（速查）

| 主题 | 主流默认 | dpa 默认 | 位置 |
| --- | --- | --- | --- |
| gzip 头时间 | 当前 Unix 时间 | `0` | `dpa:gzip` |
| gzip 头 OS | 宿主机 OS | `0xff` | `dpa:gzip` |
| xxhash32/64 输出端序 | 部分库输出小端 | 大端 | `dpa:xxhash32`、`dpa:xxhash64` |
| TEA/XTeA/XXTEA 填充 | 仅零填充 | `zero` / `pkcs7` / `none` | tea 族 |
| 时间 / 日期渲染 | 本地时间 | UTC | `dpa:timestamp`、`dpa:filetime` |
| UTF-16 BOM | 各不相同 | 无（可选开启） | `dpa:utf16:*` |
| base32/base64 解码严格度 | 各不相同，常宽松 | 严格（可选放宽） | codec 族 |
| 哈希输出 | 部分工具输出 hex | 原始字节 | 哈希族 |

## 5. 边界清单

- **FILETIME 范围**：值为 `u64`；负 Unix 时间被拒绝。`filetime:from:unix` 接受
  `s`（默认）/ `ms` / `us`，输出小端 hex 或十进制（`format=dec`）。
- **XXTEA**：输入不足一块时补足整块；`none` 填充对非对齐输入报错。
- **gzip FHCRC**：仅当请求对应标志位时才输出可选的 CRC16 头字段；相同参数下流式与
  整块路径产出逐字节一致的头。
- **base32 严格模式**：末量子残留非零尾位在严格模式下报错；`strict_mode=false` 可接受。
- **UTF-16 解码**：奇数尾字节、拆分的代理对、拆分的 BOM 均按流处理；畸形输入报错。
- **哈希族**：所有摘要均为原始字节，算子层无 hex 选项——请经 `dpa:hex:encode` 管道。
- **datetime parse / translate**：默认严格——任一行无效即整批失败；设 `on_error=skip`
  可跳过无效行并在末尾追加 `# [dpa] skipped N invalid line(s)` 摘要注释。支持分钟精度
  （`2024-01-02 03:04`）、斜杠分隔日期（`2026/10/02 14:05`）与小数秒（截断为整秒）。
- **extract:domains**：默认过滤常见文件扩展名伪 TLD（`app.js`、`style.css`），避免路径
  片段被误报为域名；设 `filter_ext_tlds=false` 恢复旧宽松行为。`extra_tld_blacklist`
  提供逗号分隔、忽略大小写的附加 TLD 黑名单。
- **analyze:file:type**：无 magic 签名匹配时回退文本嗅探（ASCII / UTF-8 / UTF-16
  LE/BE），并标注换行风格（`LF` / `CRLF` / `None`）；确实不透明的缓冲区仍报
  `Unknown file type`。

## 6. 已删除算子与等价 flow 组合

以下算子已从注册表移除，请改用等价 flow 组合：

| 已删除算子 | 等价 flow 组合 |
| --- | --- |
| `dpa:hex:to:pem` | `dpa:hex:decode` → `dpa:pem`（action=encode，label=...） |
| `dpa:pem:to:hex` | `dpa:pem`（action=decode）→ `dpa:hex:encode` |
| `dpa:lorem:ipsum` | 无内置等价。请使用外部文本源，或由 `dpa:generate:random` / 字面输入在 flow 中拼装示例文本。 |
| `dpa:tea:encode` / `dpa:tea:decode` | `dpa:tea:encrypt` / `dpa:tea:decrypt`（行为完全一致） |
| `dpa:xtea:encode` / `dpa:xtea:decode` | `dpa:xtea:encrypt` / `dpa:xtea:decrypt`（行为完全一致） |
| `dpa:xxtea:encode` / `dpa:xxtea:decode` | `dpa:xxtea:encrypt` / `dpa:xxtea:decrypt`（行为完全一致） |
| `dpa:uuid4` | `dpa:uuid`（行为完全一致） |

## 7. 执行控制（引擎级）

与单个算子无关：`EngineConfig.timeout` 与 `EngineConfig.cancel` 为整个 flow
设界（桌面端第 2 轮协作请求）。在步骤 / 分块检查点轮询；超时窗口用尽报
`ErrorCode::Timeout`，取消标志置位报 `ErrorCode::Cancelled`。完整契约见
`OPERATION_CONTRACT.md` 第 11 节。

## 8. 逐操作行为边界：hash 族

范围：`hash` 分类全部 35 个算子。除 `dpa:luhn`、`dpa:ssdeep`、`dpa:ssdeep:compare`
输出 UTF-8 文本外，其余全部输出**原始字节**。未知参数值、数字解析失败和越界值一律报错
（不会静默回退）。每个算子的独立参考向量见 `tests/op_golden.rs`。

| 算子 | 参数与默认值 | 输出与边界行为 |
| --- | --- | --- |
| `md4`、`md5`、`sha3:224/256/384/512`、`blake2b:256/384/512`、`blake2s:256`、`whirlpool`、`sm3` | 无 | 输出标准长度的原始摘要。空输入合法，即对空消息求哈希。 |
| `sha1`、`sha224`、`sha256`、`sha384`、`sha512` | `rounds`：整数 `1..=100000`，默认 `1` | 原始摘要。`rounds=N` 表示连续迭代 `N` 次（下一轮以上一轮的原始摘要字节作为输入）。`0`、超过 `100000` 或非整数报错。`rounds > 1` 时流式路径内部缓冲整个输入。 |
| `ripemd160` | `size`：`128` / `160` / `256` / `320`，默认 `160` | 分别选择 RIPEMD-128 / 160 / 256 / 320，输出对应长度的原始摘要。 |
| `keccak` | `variant`：`224` / `256` / `384` / `512`，默认 `256` | 原始 Keccak（NIST 之前的填充，与 `Crypto.Hash.keccak` 一致），**不是** SHA-3。 |
| `shake` | `variant`：`128` / `256`（默认 `256`）；`length`：输出字节数（默认 `32`） | 可扩展输出函数，恰好返回 `length` 个原始字节。 |
| `xxhash32`、`xxhash64` | `seed`：无符号整数，默认 `0` | 摘要字节按**大端**输出（4 / 8 字节），与 `xxhash.xxh32/64(...).digest()` 一致。 |
| `adler32` | 无 | RFC 1950 Adler-32，大端 4 字节。 |
| `crc16` | `variant`：`arc`（默认）/ `modbus` / `maxim` / `usb` / `ccitt-false` / `xmodem` / `ccitt-true` / `kermit` / `x-25` / `dnp` / `buypass` / `gsm` / `dect-r` / `riello` / `spi-fujitsu` / `t10-dif` / `teledisk` / `genibus` / `ibm-3740` / `ibm-sdlc` / `mcrf4xx` / `custom` | 校验值大端输出（2 字节）。`variant=custom` 读取 `width`、`poly`、`init`、`refin`、`refout`、`xorout`；未知变体报错并列出支持列表。 |
| `crc32` | `variant`：`pkzip`（默认）/ `iso-hdlc` / `bzip2` / `mpeg-2` / `posix` / `xfer` / `jamcrc` / `c` / `d` / `q` / `xz` / `autosar` / `custom` | 大端 4 字节；`custom` 参数模型与 `crc16` 相同。 |
| `crc32c` | `variant`：`castagnoli`（默认）/ `iscsi` / `nvme` / `custom` | 大端 4 字节。`castagnoli`、`iscsi`、`nvme` 是同一组 Castagnoli 参数的别名。 |
| `fletcher16` | 无 | 大端 2 字节：`(s2 << 8) \| s1`，两个和初值 `0xFF`，模 `255`。空输入输出 `ffff`。 |
| `fletcher32` | 无 | 大端 4 字节：`(s2 << 16) \| s1`，按 16 位大端字累加，初值 `0xFFFF`，模 `65535`。末尾孤立单字节按字面值作为 16 位字（如 `c` → `0x0063`）；空输入输出 `ffffffff`。 |
| `fletcher8` | 无 | 1 字节：半字节和，初值 `0xFF`，模 `15`，输出 `(s2 << 4) \| s1`。空输入输出 `ff`。 |
| `fletcher64` | 无 | 8 字节：按 4 字节**小端**字累加（不足补零），初值 `0xFFFFFFFF`，模 `0xFFFFFFFF`；先输出 `s2` 再输出 `s1`，各为大端 4 字节。空输入输出 `ffffffffffffffff`。 |
| `lm-hash` | 无 | 16 原始字节。输入按 ASCII 处理，转大写、截断到 14 字节、补零，拆成两个 7 字节 DES key 对常量 `KGS!@#$%` 加密。空输入输出 `aad3b435b51404eeaad3b435b51404ee`。 |
| `nt-hash` | 无 | 16 原始字节：输入按 UTF-16LE（非法 UTF-8 有损替换）编码后的 MD4。 |
| `luhn` | `mode`：`check-digit`（默认）/ `append` / `verify` | 只筛选 ASCII 数字，忽略其他字节。`check-digit` 输出单个 ASCII 校验位（无数字报错）；`append` 输出数字串加校验位；`verify` 至少需要 2 位数字，输出 `true` 或 `false`。未知 mode 报错。 |
| `ssdeep` | 无 | 输出与 libfuzzy/ssdeep 2.14+ 兼容的 CTPH 文本签名（如空输入 → `3::`）。 |
| `ssdeep:compare` | `delimiter`：两段签名的分隔符，默认 `,` | 解析两段签名并输出十进制整数 `0`–`100`（基于 Levenshtein 的匹配分）。块大小相差超过 2 倍时得分为 `0`。 |

流式支持：上表中除 `luhn`、`ssdeep`、`ssdeep:compare`、`lm-hash`、`nt-hash`
为整块操作外，其余均支持流式；流式处理器在 `finish` 之前不输出，且相同参数下必须与
内存路径产出完全一致的字节。

## 9. 逐操作行为边界：generate 族

范围：`generate` 分类全部 12 个算子。文本输出为 UTF-8（除明确说明外不带尾换行）。
未知单位、越界数字和未知格式一律报错。确定性输出固定在 `tests/op_golden.rs`
（`GENERATE_VECTORS`，47 条向量）；时钟 / 随机类算子由同文件中的属性断言覆盖。

| 算子 | 参数与默认值 | 输出与边界行为 |
| --- | --- | --- |
| `de:bruijn` | `size`（字母表大小 k）：`2..=9`，默认 `2`；`order`（子串阶 n）：`>= 2`，默认 `3`；要求 `k^n <= 50000` | 基于 FKM Lyndon-word 构造、仅含数字 `0..k-1` 的 De Bruijn 序列。示例：默认 → `00010111`；`size=3 order=2` → `001021122`。忽略输入。 |
| `filetime` | `format`：`hex`（默认）/ `dec` | 当前 UTC 时间的 Windows FILETIME 刻度（1601-01-01 起的 100ns）。`hex` = 8 字节小端整数的 16 位小写 hex；`dec` = 十进制。 |
| `filetime:from:unix` | `unit`：`s`（默认）/ `ms` / `us`（支持长同义词）；`format`：`hex`（默认）/ `dec` | 解析输入中去除首尾空白的带符号整数，按截断除法折算为整秒（`ms/1000`、`us/1000000`），再算 `(unix_s + 11644473600) * 10^7`。输出格式同 `filetime`。溢出、未知单位或非整数报错。 |
| `filetime:to:date` | `unit`：`ticks`（默认）/ `us` / `ms` / `s`（支持同义词） | 输入为去空白文本：`0x`/`0X` 加 8 字节小端刻度的 hex，或十进制刻度值。数值 × 单位倍率（1/10/10000/10000000）后除以 `10^7` 再减去 1601→1970 偏移，按 UTC 渲染为 `YYYY-MM-DD HH:MM:SS`。hex/十进制畸形或未知单位报错。 |
| `timestamp` | `unit`：`s`（默认）/ `ms` / `us` / `ns` | 当前 Unix 时间按所选单位的十进制数字。未知单位报错。 |
| `timestamp:to:date` | `unit`：`s`（默认）/ `ms` / `us` / `ns`（支持同义词） | 解析去空白的带符号整数，按 `div_euclid` 向下取整为 UTC 整秒，再渲染 `YYYY-MM-DD HH:MM:SS`。负时间戳合法（1970 之前）。非整数或未知单位报错。 |
| `uuid` | `version`：`1` / `3` / `4`（默认）/ `5`，其它值报错；v3/v5 需要 `namespace` 和 `name` | 32 位小写十六进制、带连字符的 UUID 文本（36 字符）。v3 = MD5、v5 = SHA-1（namespace 字节 + UTF-8 name），并写入 RFC 4122 版本/变体位。`namespace` 接受 `dns` / `url` / `oid` / `x500` 或任意 32 位 hex UUID（连字符可选）。v3/v5 缺 namespace/name 或 namespace 非法报错。v1 使用当前时间、随机 clock sequence 和随机多播 node（不使用宿主 MAC）；v4 全随机。 |
| `random` | `bytes`：`1..=1_000_000`，默认 `16` | 恰好 `bytes` 字节的原始随机字节。越界或非整数报错。 |
| `random:hex` | `bytes`：`1..=1_000_000`，默认 `16` | 小写 hex 文本，长度 `2 * bytes`。 |
| `prime` | `bits`：`64..=4096`，默认 `512`；`grade`：`true`/`false`（默认 `false`，其它布尔值报错）；`rounds`：显式 Miller-Rabin 轮数（必须 ≥1）；`format`：`decimal`（默认）/ `hex` | 恰好 `bits` 位（最高位为 1、奇数）的随机可能素数。默认轮数：普通 24，`grade=true` 时 40；显式 `rounds` 始终优先。`hex` 输出 `0x` + 小写 hex。越界 bits、非法 grade、零轮 rounds 或未知格式报错。 |
| `hotp` | `key`：base32 密钥（默认空）；`digits`：`6` / `7` / `8`（默认 `6`）；`counter`：非负整数（默认 `0`）；`algo`：`sha1`（默认）/ `sha256` / `sha512` | RFC 4226 动态截断（31 位掩码、模 `10^digits`、左侧补零）。提供 `key` 时**只输出**数字验证码。`key` 为空时随机生成 20 字节密钥，输出四行文本：`secret: <base32>`、`otpauth://hotp/dpa:<base32>?digits=..&counter=..&secret=<base32>`、`code: <code>` 以及仅用于演示的说明——重复运行会得到不同密钥。非法 base32、digits、counter 或 algo 报错。 |
| `totp` | `key`、`digits`、`algo` 同 `hotp`；`period`：`1..=86400` 秒（默认 `30`）；`epoch`：时间原点 T0，Unix 秒（默认 `0`）；`time`：求值 Unix 秒（默认当前时间） | counter = `(time - epoch) / period`（整数除法）；RFC 6238，截断方式同 `hotp`。`time < epoch` 报错。无 key 时输出同样的四行演示块，URI 为 `otpauth://totp/dpa:...?...&period=..&secret=..`。提供 `key` 时只输出数字验证码。 |

## 10. 逐操作行为边界：codec 族

范围：`codec` 分类全部 65 个算子。独立参考向量见 `tests/op_golden.rs` 的
`CODEC_VECTORS`（136 条，覆盖 65/65）；期望值来自独立 Python 参考实现，压缩流与
YAML 渲染的逐字节输出在经外部解压 / `yaml.safe_load` 验证语义后固定。未知参数值、
越界数字和畸形编码一律报错，不静默修正；流式路径必须与内存路径逐字节一致。

| 算子 | 参数与默认值 | 输出与边界行为 |
| --- | --- | --- |
| `base64:encode`、`base64:decode` | encode：`alphabet`（预设或 64/65 字符，默认 `standard`，含 `=` 时输出填充）、`pad`（仅 64 字符字母表生效）；decode：`alphabet`、`ignore_non_alphabet`（默认 `false`）、`strict_mode`（默认 `true`） | 标准 Base64；`url` 等预设按 CyberChef 字母表展开。解码总是忽略空白；严格模式要求填充只出现在末尾且组完整、拒绝非零尾位；`strict_mode=false` 接受缺失填充。 |
| `base64:url:encode`、`base64:url:decode` | decode 另有 `alphabet`、`ignore_non_alphabet`、`strict_mode`（均同上，`alphabet` 默认 `url`） | URL 安全字母表（`-`/`_`），保留 `=` 填充。 |
| `base32:encode`、`base32:decode` | encode：`alphabet`（`standard` / `extended-hex` / `crockford` 或 32/33 字符）、`pad`；decode：`alphabet`、`ignore_non_alphabet`（默认 `false`）、`strict_mode`（默认 `true`） | 标准/extended-hex 默认带 `=` 填充；Crockford 默认无填充，解码时 `I/L→1`、`O→0`。严格模式拒绝非法尾长（1/3/6 mod 8）与非零尾位。 |
| `base45:encode`、`base45:decode` | decode：`ignore_non_alphabet`（默认 `false`） | RFC 9285：2 字节 → 3 字符、末字节 → 2 字符，**低位 45 进制数字在前**（如 `AB` → `BB8`，`Hello!!` → `%69 VD92EX0`）；解码拒绝大于 `0xFFFF` 的三字符组、大于 `0xFF` 的末尾组和孤立单字符，严格模式拒绝非字母表字符，`ignore_non_alphabet=true` 仅跳过 CR/LF/TAB 等非字母字符。 |
| `base58:encode`、`base58:decode` | encode：`alphabet`（`bitcoin` 默认 / `ripple` 或 58 字符）；decode：`alphabet`、`ignore_non_alphabet`（默认 `false`） | 大整数转换，无校验和；前导 `0x00` 字节逐个映射为字母表首字符；解码空白总是忽略。 |
| `base62:encode`、`base62:decode` | encode：`alphabet`（`standard` 或 62 字符）；decode：`alphabet`、`ignore_non_alphabet`（默认 `false`） | 同 Base58 的大整数风格，基数为 62；前导零字节映射为首字符。 |
| `base85:encode`、`base85:decode` | encode：`alphabet`（`ascii85` 默认 / `z85` / `rfc1924` 或 85 字符）、`remove_zeros`（默认 `true`）；decode：`alphabet`、`ignore_non_alphabet`（默认 `false`） | 4 字节 → 5 字符；ASCII85 全零组可折叠为 `z`，其余预设不折叠；末尾不足 4 字节按补零处理后截去多余字符；非法尾组和未知字母表报错。 |
| `hex:encode`、`hex:decode` | encode：`delimiter`（`none` 默认 / `space` / `comma` / `semicolon` / `colon` / `newline` / `crlf`）、`uppercase`（默认 `false`）、`bytes_per_line`（`0` 或 `8..=64`，默认 `0`）；decode：`delimiter`、`ignore_non_alphabet`（默认 `false`） | 小写 hex 默认无分隔；`bytes_per_line>0` 时在每行边界用 `\n` 代替分隔符；`bytes_per_line` 为其它数值报错。 |
| `url:encode`、`url:decode` | encode：`preserve_unreserved`（默认 `true`）、`use_plus`（默认 `false`）；decode：`use_plus`（默认 `false`） | RFC 3986 百分号编码，仅保留字母数字与 `-._~`（`preserve_unreserved=false` 时连 `-._~` 也编码）；`use_plus=true` 时空格 ↔ `+`；解码遇到非法 `%` 序列原样保留。 |
| `utf8:escape`、`utf8:unescape` | encode：`encode_all`（默认 `false`）、`uppercase`（默认 `true`） | 逐字节百分号转义（`%` 总是转成 `%25`）；默认只转义非可见 ASCII，`encode_all=true` 转义包括可打印字符在内的全部字节；解码拒绝不完整或非 hex 的 `%XX`。 |
| `binary:encode`、`binary:decode` | encode / decode：`delimiter`（默认 `none`）；decode 另有 `ignore_non_alphabet`（默认 `false`） | 每字节固定 8 位二进制文本；解码严格校验 8 位一组，`ignore_non_alphabet=true` 跳过字母表外字符。 |
| `octal:encode`、`octal:decode` | encode / decode：`delimiter`（默认 `none`）；decode 另有 `ignore_non_alphabet`（默认 `false`） | 每字节固定 3 位八进制（`000`–`377`）；解码严格按 3 位一组。 |
| `decimal:encode`、`decimal:decode` | encode：`delimiter`（默认 `space`）；decode：`delimiter`、`ignore_non_alphabet`（默认 `false`） | 每字节十进制 `0`–`255`；编码默认空格分隔，分隔符集合同 `hex`。 |
| `charcode:encode`、`charcode:decode` | encode / decode：`delimiter`（默认 `space`）、`base`（`decimal` 默认 / `hex` / `octal` / `binary`） | 按 UTF-8 字符的 Unicode 码点编解码（不是逐字节）；hex 输出 `0x` 前缀且大写；decimal 解码自动识别 `0x`/`0X` 前缀 token；解码总是容忍空白与逗号。 |
| `html:encode`、`html:decode` | encode：`encode_all`（默认 `false`）、`format`（`auto` 默认 / `named` / `numeric` / `hex`）；decode：`mode`（`both` 默认 / `named` / `numeric`） | 默认 `auto` 只转义 `& < > " '`（`'` → `&#39;`）；显式格式下五个特殊字符按 named/numeric/hex 输出，`encode_all=true` 时非 ASCII 按 Unicode 字符整体转义。`encode_all=true` 的流式路径整体缓冲以保证跨块 UTF-8 字符一致。解码只识别 `;` 结尾、长度 ≤12 的实体，`&#0;` 按 WHATWG 转成 U+FFFD，代理区/越界码点原样保留。 |
| `qp:encode`、`qp:decode` | encode：`wrap`（行宽，默认 `76`，`0` 关闭）、`header_mode`（默认 `false`）、`encode_all`（默认 `false`）；decode：`header_mode`（默认 `false`） | RFC 2045 Quoted-Printable；CR/LF 硬换行原样保留并重置列计数，超宽用 `=\r\n` 软换行；`header_mode=true` 切换 RFC 2047 Q 编码（空格 → `_`）；`encode_all=true` 连可打印 ASCII 也转义。解码丢弃软换行，`header_mode=true` 额外解码 `=?charset?Q/B?...?=`。 |
| `punycode:encode`、`punycode:decode` | encode / decode：`use_prefix`（默认 `false`） | RFC 3492；默认不带 `xn--` 前缀；`use_prefix=true` 时编码加前缀、解码要求并剥除前缀。非法码点或非法数字报错。 |
| `utf16:encode`、`utf16:decode` | encode：`endian`（`le` 默认 / `be`）、`bom`（默认 `false`）；decode：`endian`（`le` 默认 / `be`）、`bom`（默认 `true`） | UTF-16 编解码（含代理对）；解码 `bom=true` 时识别并剥除 BOM，否则按 `endian`；奇数尾字节、悬空代理项报错。 |
| `hexdump:encode`、`hexdump:decode` | encode：`bytes_per_line`（8 的倍数 `8..=64`，默认 `16`）；decode：`delimiter`（`space` 默认 / `comma` / `none`） | 编码输出 `hexdump -C` 风格行：`偏移(8 位 hex)  两组 8 字节 hex  |ASCII|`；解码 `space` 解析该格式，`comma` 解析逗号分隔（`0x` 可选），`none` 按裸 hex 流每 2 位一字节。 |
| `ebcdic:encode`、`ebcdic:decode` | 无 | IBM cp037 表逐字节双射；不做字符集转换，输入按字节查表。 |
| `csv:to-json`、`json:to-csv` | `csv:to-json`：`delimiter`（默认 `,`）、`format`（`dict` 默认 / `array`）、`row_delimiter`（`auto` 默认 / `lf` / `crlf`）；`json:to-csv`：`delimiter`、`row_delimiter`（默认 `lf`）、`flatten`（默认 `false`） | CSV → JSON 所有值均为字符串；`array` 把表头也作为首行数组；JSON → CSV 取所有行的键的并集（首次出现顺序），缺失/`null` 写空串，非字符串值写 JSON 文本，`flatten=true` 用点号展开嵌套对象/数组并保留空容器叶子。 |
| `yaml:to-json`、`json:to-yaml` | 无 | YAML → 紧凑 JSON（保留键顺序）；JSON → serde-saphyr YAML 文本（末尾带换行），不保证与 PyYAML 的缩进逐字节相同。 |
| `xml:to-json`、`json:to-xml` | 无 | 元素属性键为 `@name`、文本为 `#text`；纯文本叶子折成字符串；重复同名元素变数组；**自闭合元素 `<empty/>` 保留为空对象 `{}`**。JSON → XML 单键根对象展开为该键名，否则根名 `root`；数组按同名重复；`@` 前缀为属性、`#text` 为文本；转义 `& < >` 及属性中的 `"`。 |
| `pem` | `action`（`decode` 默认 / `encode`）、`label`（默认 `PUBLIC KEY`） | decode 取第一个 PEM 块的 DER 内容；encode 用 LF 换行、64 列 base64 包装 DER。 |
| `pkcs1:to:pkcs8`、`pkcs8:to:pkcs1` | 无 | RSA 公钥/私钥 PEM 在 PKCS#1（`RSA PUBLIC/PRIVATE KEY`）与 PKCS#8（`PUBLIC/PRIVATE KEY`）间重包装，LF 换行；输入非 PEM 或非 RSA 报错。 |
| `pem:to:jwk`、`jwk:to:pem` | 无 | 支持 RSA、P-256、P-384、secp256k1、SM2 公钥；JWK 为紧凑 JSON（`kty`/`n`/`e` 或 `kty`/`crv`/`x`/`y`，base64url 无填充）；`jwk:to:pem` 输出 LF 换行的 SPKI PEM（不支持 `SM2` JWK 往返）。 |
| `pubkey:extract` | 无 | 从 X.509 证书或 PKCS#10 CSR（PEM/DER）提取 SPKI，输出 `PUBLIC KEY` PEM；输出沿用 `pem` crate 默认的 CRLF 换行。 |
| `sm2:pubkey:extract` | 无 | 从 SM2 私钥（PKCS#8 或 SEC1，PEM/DER）推导公钥，输出 LF 换行的 SPKI PEM；非法密钥报错。 |
| `gzip:compress`、`gzip:decompress` | compress：`level`（`0..=9`，默认 `6`）、`filename`、`comment`、`timestamp`（Unix 秒）、`os`（`0..=255`，默认 `255`）、`fhcrc`（默认 `false`） | 标准 gzip 容器；默认头无文件名/注释/时间戳，`filename`/`comment` 含 NUL 时报错（`fhcrc` 路径同样校验）。解压流式校验 CRC 与长度，尾部截断或损坏报错。压缩输出字节固定且可被独立 zlib/gzip 解压。 |
| `zlib:compress`、`zlib:decompress` | `level`（`0..=9`，默认 `6`） | zlib 容器（带 2 字节头与 Adler-32）；未知级别报错。 |
| `deflate:compress`、`deflate:decompress` | `level`（`0..=9`，默认 `6`） | 裸 DEFLATE 流（RFC 1951，无 zlib/gzip 头）；压缩字节与 Python `zlib.compressobj(wbits=-15)` 解码兼容。 |
| `brotli:compress`、`brotli:decompress` | `quality`（`0..=11`，默认 `11`） | Brotli 容器；越界质量报错。 |
| `lzma:compress`、`lzma:decompress` | `format`（`xz` 默认 / `lzma`） | 支持 XZ 与 legacy `.lzma`（LZMA-alone）容器；未知格式报错。 |
| `bzip2:compress`、`bzip2:decompress` | `quality`（`1..=9`，默认 `9`） | 标准 bzip2 流（`BZhN`），越界质量报错；wasm32 目标不注册这两个算子。 |

流式支持：本分类中除 `yaml:to-json`、`json:to-yaml`、`xml:to-json`、`json:to-xml`、
`base45:*`、`ebcdic:*`、`csv:to-json`、`json:to-csv` 与 7 个公钥/PEM 算子为整块操作外，
其余均有流式处理器；`html:encode` 在 `encode_all=true` 时内部整块缓冲，`hex:encode`、
`base58:*`、`base62:*`、`base85:*`、`base45` 编码类同样整块缓冲后在 `finish` 输出，
其余流式编码/解码在块边界保持与内存路径逐字节一致。

## 11. 逐操作行为边界：crypto 族

范围：`crypto` 分类全部 30 个算子。独立参考向量见 `tests/op_golden.rs` 的
`CRYPTO_VECTORS`（83 条，覆盖 30/30）；期望值来自独立 Python 参考实现
（pycryptodome、cryptography、标准库 hmac/hashlib、gmssl SM3，以及纯 Python 的
ChaCha20 / TEA 家族 / XOR / HKDF / PBKDF2 / SM4-CMAC 参考实现），RSA/ECDSA 用
cryptography 私钥生成签名并交叉验证，SM2 使用仓库内 GM/T 公开向量夹具。未知模式、
未知摘要、错误密钥长度、非对齐输入和认证失败一律报错；GCM 与 TEA 家族的流式路径
整体缓冲到 `finish`，其它流式路径必须与内存路径逐字节一致。

| 算子 | 参数与默认值 | 输出与边界行为 |
| --- | --- | --- |
| `aes:encrypt`、`aes:decrypt`、`blowfish:encrypt`、`blowfish:decrypt`、`des:encrypt`、`des:decrypt`、`des3:encrypt`、`des3:decrypt`、`sm4:encrypt`、`sm4:decrypt` | `key`（必填，`0x` 前缀按 hex 并忽略其中空白，否则按 UTF-8）；`mode`（默认 `cbc`；AES/SM4 支持 `ecb/cbc/cfb/ofb/ctr/gcm`，Blowfish/DES/3DES 支持 `ecb/cbc/cfb/ofb/ctr`）；`iv`（HexOrUtf8，默认全零块；GCM 默认随机 12 字节）；`padding`（默认 `pkcs7`，可选 `none`，仅 `ecb/cbc` 生效）；GCM 另有 `aad`（HexOrUtf8，默认空）与解密 `tag`（16 字节，`0x` hex 或原始 UTF-8）；`zero-iv-ok`（默认 `false`） | 密钥长度固定：AES 16/24/32、Blowfish 4..56、DES 8、3DES 24、SM4 16 字节，否则报错。`ecb/cbc` 的 `pkcs7` 总是填充 1..块长字节（整块输入也追加整块），`none` 要求输入块对齐；CFB 为整块 CFB（段长=块长，非 CFB8）；CTR 按整块大端计数器递增。GCM 为 NIST SP 800-38D、16 字节 tag：显式传 `iv` 时加密输出 `ct‖tag`，解密可直接输入 `ct‖tag`（不传 `tag`），或输入 `ct` + `iv`+`tag`（`tag` 为 16 字节 `0x` hex 或原始 UTF-8，与输入尾部 tag 不一致报错）；省略 `iv` 时随机生成 12 字节 IV、加密输出 `iv‖ct‖tag`、解密自动拆分；`zero-iv-ok=true` 时使用 12 字节全零 IV 并保持 `ct‖tag` 布局。加密路径省略 `iv` 且使用 CBC/CFB/OFB/CTR 时在 stderr 提示一次零 IV 风险（不改变输出）。解密 PKCS#7 填充非法报错；GCM tag 校验失败报错。 |
| `sm4:mac` | `key`（必填，16 字节）；`iv`（HexOrUtf8，默认全零，16 字节）；`padding`（默认 `pkcs7`，可选 `none`） | SM4-CBC-MAC（GM/T 0002）：CBC 链逐块异或后加密，最后一块即 16 字节 MAC。`pkcs7` 先做 PKCS#7 填充（整块也追加整块）；`none` 要求输入 16 字节对齐。无流式工厂（内存路径）。 |
| `sm4:cmac` | `key`（必填，16 字节） | SM4-CMAC（GM/T 0005，RFC 4493 构造）：`L=E(K,0¹²⁸)`、`K1=dbl(L)`、`K2=dbl(K1)`，完整末块异或 `K1`，不足末块补 `0x80` 后异或 `K2`，空消息按不足末块处理；空/整块/非整块消息均输出 16 字节。无流式工厂。 |
| `chacha20`、`chacha20:decrypt` | `key`（必填，32 字节）；`nonce`（必填，12 字节） | RFC 8439 ChaCha20 流密码，32 位块计数器从 **0** 开始、每块 64 字节；两个算子行为相同（异或流，自反）。流式累计超过 2³⁸ 字节（2³² 块）报错，防止计数器回绕复用密钥流。 |
| `rc4`、`rc4:decrypt` | `key`（必填，非空，HexOrUtf8） | 标准 RC4（KSA + PRGA，无 drop）；两个算子行为相同（异或流，自反）。`rc4` 支持流式，`rc4:decrypt` 为兼容别名走内存路径。 |
| `hmac` | `key`（必填，HexOrUtf8，空密钥报错）；`algo`（默认 `sha256`，可选 `sha1/sha256/sha512/sm3/sha3-256/sha3-512`） | 标准 HMAC，输出为摘要原始字节（sha1 20、sha256/sm3/sha3-256 32、sha512/sha3-512 64 字节）。SM3 与 SHA3 使用标准 HMAC 构造（SM3 块长 64，SHA3-256 块长 136，SHA3-512 块长 72）；顶层 op 无流式工厂。 |
| `pbkdf2` | `key`（可选 UTF-8 密码；省略或为空时使用输入字节作为密码）；`salt`（HexOrUtf8，默认空）；`iterations`（默认 `10000`，必须 ≥1 且 ≤u32::MAX）；`length`（默认 `32`，上限 2³⁰ 字节）；`hash`（默认 `sha256`，可选 `sha1/sha256/sha512/sm3/sha3-256/sha3-512`） | RFC 2898 PBKDF2-HMAC，块索引从 1 大端编码；输出长度恰为 `length`（超长截断）。非法数字、零迭代、超上限和未知 hash 报错；`key` 参数不是 hex 解析，而是按 UTF-8 字节。 |
| `hkdf` | `key`（可选 HexOrUtf8，作用为 IKM；省略或为空时使用输入字节）；`salt`（HexOrUtf8，默认空，空 salt 用 HashLen 个零字节）；`info`（默认空，`0x` 前缀按 hex，否则 UTF-8，运行时为 HexOrUtf8 解析）；`length`（默认 `32`，上限 255×HashLen）；`hash`（默认 `sha256`，可选 `sha1/sha256/sha512/sm3/sha3-256/sha3-512`） | RFC 5869 HKDF-Extract + HKDF-Expand；`length` 超过 255 个摘要块报错而非回绕计数器；输出恰为 `length`。 |
| `xor` | `key`（必填，HexOrUtf8；`input-delimited` 下按 ASCII 空白切成多个 key token，每个 token 可各自带 `0x` 前缀）；`scheme`（默认 `standard`，可选 `input-delimited/input-differential/output-differential/cascade`）；`null_preserving`（默认 `false`） | `standard`：`out[i]=in[i]^key[i%len]`；`input-differential`：按位置循环的密钥字节在使用后替换为当前输入字节；`output-differential`：密钥字节替换为当前输出字节；`input-delimited`：空白按原样输出，第 i 个非空白 token 用第 i 个 key token 循环 XOR 并按字节循环，每个 token 重置字节相位，token 之间 key 轮换；`cascade`：`out[i]=in[i]^in[i+1]`，末字节与 0 异或即原样输出，流式跨块保留末字节，**空 chunk 不消费待定字节**。`null_preserving=true` 时若输入字节为 0 或等于当前密钥字节，则原样输出且不更新差分密钥。 |
| `xor:bruteforce` | `top`（默认 `5`，范围 1..=256）；`key_length`（默认 `1`，仅 `1` 或 `2`）；`scheme`（默认 `standard`，仅支持 `standard/input-differential/output-differential`，另两种报错）；`null_preserving`（默认 `false`）；`print_key`（默认 `true`）；`hex_output`（默认 `false`）；`sample`（HexOrUtf8，可选）；`sample_offset`（默认 `0`） | 枚举单字节或双字节 key（双字节按 `k0<<8|k1` 生成，显示 `0xNNNN`）；只取 `input[sample_offset..]` 的前 min(len,256) 字节作为评分/过滤窗口，窗口短于 sample 则无候选。输出按 `score_text` 降序、同分按枚举顺序稳定排序取前 `top` 行，每行 `0xNN: decoded\n`（`print_key=false` 省略 key 前缀，`hex_output=true` 输出小写 hex，文本解码使用 UTF-8 lossy）。输入为空或 `sample_offset>=len` 返回空输出。 |
| `tea:encrypt`、`tea:decrypt`、`xtea:encrypt`、`xtea:decrypt`、`xxtea:encrypt`、`xxtea:decrypt` | `key`（必填，16 字节，按 4 个大端 u32）；`padding`（默认 `zero`，可选 `zero/pkcs7/none`，其它值报错） | 64 位分组（TEA/XTEA 32 轮，XXTEA 使用标准 `6+52/n` 轮数与相邻字耦合），空输入直接返回空。加密：`zero` 仅不足 8 字节时补 0；`pkcs7` 总是补 1..8 字节（整块也追加整块）；`none` 要求 8 字节对齐。解密：`zero` 去除尾部 0 字节，若全被去光则保留 8 个 0 字节；`pkcs7` 校验并去除填充；`none` 不去填充；输入非 8 字节对齐报错；未知 `padding` 在加解密都报错而非回退到 `zero`。全部为内存路径（无流式工厂）。 |
| `rsa:verify` | `key`（必填，RSA 公钥 PEM，PKCS#8 或 PKCS#1）；`signature`（必填）；`sig_format`（默认 `hex`，可选 `base64`）；`padding`（默认 `pkcs1v15`，可选 `pss`）；`digest`（默认 `sha256`，可选 `sha384/sha512`） | 对输入消息验签，成功输出 UTF-8 文本 `true\n`，签名不匹配输出 `false\n`；PSS 使用 MGF1 同摘要且 salt 长度=摘要长度。未知 padding、digest 或非法签名编码、非法公钥报错。 |
| `ecdsa:verify` | `key`（必填，EC SPKI 公钥 PEM，曲线 P-256/P-384/secp256k1）；`signature`（必填）；`sig_format`（默认 `hex`，可选 `base64`）；`sig_type`（默认 `der`，可选 `raw`）；`digest`（默认 `sha256`，可选 `sha384/sha512/sm3`） | 对输入消息验签，成功输出 `true\n`，失败输出 `false\n`。`raw` 为定长 `r‖s`（按曲线宽度，P-256/secp256k1 64 字节、P-384 96 字节）；DER 编码错误报错而非返回 false；未知曲线/摘要/编码报错。 |
| `sm2:verify` | `key`（必填，SM2 公钥 SPKI PEM 或裸 DER）；`signature`（必填）；`sig_format`（默认 `hex`，可选 `base64`）；`sig_type`（默认 `der`，可选 `raw`）；`digest`（默认且仅支持 `sm3`）；`distid`（默认 `1234567812345678`） | 按 GM/T 0003 SM2-with-SM3 对输入消息验签，成功输出 `true\n`，失败输出 `false\n`；`raw` 要求恰好 64 字节 `r‖s`。`distid` 影响 ZA 计算，使用自定义 ID 签名时必须传入相同值；错误曲线、非 sm3 摘要、非法 key/签名报错。 |

## 12. 逐操作行为边界：transform 族

范围：`transform` 分类共 51 个用户可见算子（`dpa list` 合计 224 个可见算子）；
注册表 `ops::all_ops()` 在该分类下另含引擎级控制步骤 `dpa:fork`，因此覆盖校验按
52 个注册项计算。独立参考向量见 `tests/op_golden.rs` 的 `TRANSFORM_VECTORS`
（113 条，覆盖 52/52）；期望值来自按规格独立编写的 Python 参考实现，而非引擎回环。
仅 10 个算子带流式工厂：`bitwise:and`、`bitwise:or`、`bitwise:xor`、
`bitwise:rotate-left`、`bitwise:rotate-right`、`bitwise:shift-left`、
`bitwise:shift-right`、`byteswap`、`dedup`、`not`；向量同时校验内存路径与流式切块路径
（中途插入空 chunk），其余 42 个注册项为内存路径。文本算子若注明“lossy”，表示先把
输入按 UTF-8 解码、非法字节替换为 U+FFFD 再处理；按行处理采用 Rust `str::lines()`
语义（`\n` 或 `\r\n` 分隔、不产生末尾空行、每行输出时统一补 `\n`）。

| 算子 | 参数与默认值 | 输出与边界行为 |
| --- | --- | --- |
| `reverse` | `mode`（默认 `bytes`；可选 `bytes` / `chars` / `lines`） | `bytes`：逐字节反转；`chars`：对 lossy 文本按 Unicode 字符反转；`lines`：按 `str::lines()` 分行后逆序，并在每行后补 `\n`（原 CRLF 与末尾空行差异不保留）。未知 mode 报错。 |
| `upper` | `mode`（默认 `all`；可选 `all` / `words` / `sentences` / `paragraphs`） | 只转换 ASCII 字母而不改其它字节。`all`：全部转大写；`words`：每个连续 ASCII 字母串的首字母大写，其余字母保持原大小写；`sentences`：仅在句首（初始、或前一有效字符为 `.`/`!`/`?`/`\n`）大写字母，其他非空白字符结束句首状态；`paragraphs`：仅在开头及每个 `\n` 后的首个 ASCII 字母大写。未知 mode 报错。 |
| `lower`、`swapcase` | 无 | 逐字节 ASCII 转换：`lower` 仅把 `A-Z` 转小写，`swapcase` 互换 `A-Z`/`a-z` 大小写；非 ASCII 字节原样输出。 |
| `trim` | 无 | 删除首尾 ASCII 空白字节（空格、`\t`、`\n`、`\r`、`\x0c`，不含 `\x0b`）；全空白输入输出空。 |
| `atbash` | 无 | 仅对 ASCII 字母做 Atbash（`A↔Z`、`a↔z`）；其余字节不变。 |
| `remove:null` | 无 | 删除输入中的全部 `0x00` 字节，其余字节保序输出。 |
| `replace` | `from`、`to`（均必填，UTF-8 字符串；`from` 为空报错） | 输入按 lossy 文本处理，以 `to` 替换全部非重叠的字面 `from` 匹配；`to` 为空即删除；不对 `from` 做转义或正则解释。 |
| `substitute` | `from`、`to`（均必填）；`ignore_case`（默认 `false`） | `from`/`to` 按字节解析：支持 `\n`、`\t`、`\\`、`\xHH`，以及 ASCII 字母/数字区间（如 `a-z`，要求上界 ≥ 下界，反向区间如 `z-a` 报错）；未知转义或悬空 `\` 报错。按位置建立字节映射，`to` 不足时剩余源字节映射到自身，重复 `from` 字节以后者为准。`ignore_case=true` 时先查原字节，未命中再按大小写翻转后的字节查表，命中结果按输入字节的大小写调整（仅 ASCII）。 |
| `rot13` | `amount`（解析为 u8，默认 `13`）；`rot_lower`、`rot_upper`（默认 `true`）；`rot_numeric`（默认 `false`） | 仅在启用的字符类内旋转：ASCII 字母模 26、数字模 10；未启用的字符类和其它字节原样输出。`amount` 不限于 1..25，按 u8 取模生效；非整数 `amount` 报错。 |
| `rot47` | `amount`（解析为 u8，默认 `47`） | 仅对可打印 ASCII `33..=126` 在 94 字符区间内按 `amount` 模 94 旋转；空格及其它字节不变。 |
| `rot13:bruteforce` | `top`（默认 `5`，范围 `1..=256`）；`sample_length`（默认整个输入）；`sample_offset`（默认 `0`）；`known_plaintext`（默认空）；`sample_length`/`sample_offset` 非负整数，非数字报错 | 取 `input[sample_offset..]` 的前 `sample_length` 字节作为样窗；输入为空、样窗为空或 `sample_offset` 越界时输出空。枚举 shift `0..=25` 做凯撒解密，`known_plaintext` 非空时仅保留 lossy 文本（小写后）包含该子串的候选；按 `score_text` 降序稳定排序取前 `top` 条，每行 `shift NN: <明文>\n`（NN 为两位十进制）。 |
| `vigenere:encode`、`vigenere:decode` | `key`（必填；只取其中 ASCII 字母，其它字符忽略；过滤后为空报错） | key 相位按**输入字节下标**推进（非字母字节也消耗一个 key 位置并原样输出）；对 ASCII 字母按 key 字母的 0..25 偏移做加/解密并保持大小写，其它字节原样输出。 |
| `rail-fence:encode`、`rail-fence:decode` | `rails`（默认 `3`，必须为正整数）；`offset`（默认 `0`，非法值静默按 0） | 按字节处理。`rails<=1` 或输入长度 `<=1` 原样返回。折线周期 `2*(rails-1)`；第 `i` 个输入字节位于 `j=(i+offset)%n` 对应的行（`offset` 是下标相位偏移）。编码按行收集后顺序拼接各行；解码先统计每行长度、顺序切分行，再按同一行映射回填。 |
| `bitwise:and`、`bitwise:or`、`bitwise:xor` | `key`（必填，按 UTF-8 原始字节循环使用；空 key 报错；不做 hex 解析） | 输出第 `i` 字节 = 输入 `i` 与 `key[i % key.len()]` 的按位与/或/异或；流式处理器保持跨块 key 相位。`bitwise:xor` 标记为 shortcut，等价于 `dpa:xor` 的 `standard` 方案加 UTF-8 key；需要 hex key 或其他 scheme 时请用 `dpa:xor`。 |
| `bitwise:not` | 无 | 逐字节按位取反（`b ^ 0xFF`）；流式与内存一致。 |
| `bitwise:rotate-left`、`bitwise:rotate-right` | `bits`（必填整数，范围 `1..=7`）；`carry`（默认 `false`） | `carry=false`：8 位循环移位；`carry=true`：9 位带虚拟进位位旋转，进位初值为 0（左移时移出位进入低位；右移时按源码的 9 位进位链实现）。越界 `bits` 或非整数报错；跨块流式状态一致。 |
| `bitwise:shift-left`、`bitwise:shift-right` | `bits`（必填整数，范围 `1..=7`）；`bitwise:shift-right` 另有 `mode`（默认 `logical`，可选 `logical` / `arithmetic`） | 左移按 u8 截断高位；右移 `logical` 补 0，`arithmetic` 按有符号 i8 算术右移后转回 u8。未知右移 mode 或越界 `bits` 报错。 |
| `byteswap` | `width`（默认 `4`；只接受 `2` / `4` / `8`） | 将输入按 `width` 字节分组，每组内反转字节顺序；末尾不足一组的字节原样保留。其它宽度报错；流式保持跨块分组状态。 |
| `dedup` | 无 | 仅去除相邻连续重复字节，保留首次出现顺序（跨块重复同样合并）；流式与内存一致。 |
| `json:pretty` | `indent`（默认两个空格；`tab`、字面 `\t` 或实际制表符输出 `\t`；纯数字解析为 usize，`0..=32` 表示对应数量空格，`>32` 报错；其它字符串原样作为缩进） | 严格解析 JSON（保留对象键顺序），按 `indent` 缩进美化；输出末尾不加换行。非法 JSON 报错。 |
| `json:minify` | 无 | 严格解析 JSON（保留键顺序）并输出无多余空白的紧凑 JSON；输出末尾不加换行。非法 JSON 报错。 |
| `json:get` | `path`（必填；空 path 返回根值） | 支持 `.key` 键访问和 `[N]` 数组下标访问，依次从根值步进。目标值为 JSON 字符串时输出不带引号的原文，其它类型输出紧凑 JSON；键不存在、非数组索引或下标非法时报错。 |
| `regex:match` | `pattern`（裁剪后非空则优先使用）；否则 `builtin`（`ipv4`/`ipv6`/`email`/`url`/`domain`/`windows_path`/`unix_path`/`mac`/`uuid`/`date_ymd`/`date_dmy`/`date_mdy`/`strings`） | 输入必须是合法 UTF-8，否则报错；按 Rust regex 不重叠地查找全部匹配，每个匹配后追加 `\n`；无匹配输出空。`pattern` 与 `builtin` 都缺失或无效时报错。 |
| `regex:replace` | `pattern`、`replacement`（必填；`pattern` 裁剪后为空时回退到 `builtin`）；`builtin`（可选，模板同上） | 输入必须是合法 UTF-8；对全部非重叠匹配执行替换，支持 Rust `$1`、`${name}` 捕获组与 `$$` 字面 `$`；输出替换后文本，不追加换行。空 pattern 且无有效 builtin、非法 regex 或非法 UTF-8 报错。 |
| `take:bytes` | `n`（必填 usize）；`start`（默认 `0`）；`per_line`（默认 `false`） | `per_line=false`：取字节区间 `[min(start,len)..min(start+n,len)]`，`start` 越界输出空。`per_line=true`：对 lossy 文本的每一行独立取同一字节区间，并在每行后补 `\n`（即使结果为空也保留空行）。非法数字报错。 |
| `drop:bytes` | `n`（必填 usize）；`offset`（默认 `0`）；`per_line`（默认 `false`） | `per_line=false`：删除区间 `[min(offset,len)..min(offset+n,len)]`，保留前后两段。`per_line=true`：对每行删除该行同一区间并补 `\n`；`offset` 超过行长时该行原样保留（仍补 `\n`）。非法数字报错。 |
| `head`、`tail` | `n`（必填 usize；`head` 取前 n 行，`tail` 取后 n 行） | 对 lossy 文本按 `str::lines()` 分行，保留对应行并每行补 `\n`；`n=0`、空输入或行数不足时按实际行数输出（`n=0` 输出空）。输入末行无换行也会补上。 |
| `count` | `mode`（默认 `sub`；可选 `sub` / `lines`）；`sub`（`mode=sub` 时必填且非空） | `lines`：输出 `str::lines()` 行数的十进制文本（无换行）；`sub`：按字节非重叠扫描计数（命中后前进 `sub.len()`，否则前进 1），输出十进制文本。空输入计数为 0；未知 mode、缺失/空 `sub` 报错。 |
| `split` | `delimiter`（必填且非空）；`join`（默认 `\n`） | 空输入直接输出空（不产生空段）。非空输入按 lossy 文本的字面 `delimiter` 拆分，各段用 `join` 连接（等价于把分隔符替换为 `join`）；保留首尾及连续空段（如 `"a,"` 默认输出 `"a\n"`）。空 delimiter 报错。 |
| `filter` | `sub`（必填且非空）；`regex`（默认 `false`）；`invert`（默认 `false`） | 对 lossy 文本逐行判断：`regex=false` 用子串包含，`regex=true` 用 Rust 正则匹配（非法 regex 报错）；保留 `matched != invert` 的行，每行补 `\n`。空输入输出空。 |
| `defang:ip` | 无 | 对 lossy 文本按正则 `\b\d{1,3}(?:\.\d{1,3}){3}\b` 查找，匹配内每个 `.` 替换为 `[.]`；不做 0..255 范围校验，非匹配内容原样保留。 |
| `defang:ipv6` | 无 | 对 lossy 文本按正则 `(?i)(?:[0-9a-f]{1,4}:){1,7}[0-9a-f]{0,4}` 或 `:{1,2}[0-9a-f]{1,4}` 不重叠查找，仅把每个匹配内的 `:` 替换为 `[:]`；不做完整地址合法性校验，其它内容原样拼接。 |
| `defang:url` | `escape_dots`（默认 `true`）、`escape_http`（默认 `true`）、`escape_scheme`（默认 `false`）：三者只接受精确 `true` / `false`，其它值报错；`process`（默认 `everything`，可选 `urls` / `domains`，其它值报错） | 文本先按 lossy 处理。`process=everything`：全文依次做 HTTP 转义（`https://→hxxps://` 再 `http://→hxxp://`）、点转义（`.`→`[.]`）、协议分隔转义（`://→[://]`）。`urls`：只对 `https?://[^\s<>"']+` 匹配片段执行上述转义。`domains`：先同样处理 URL，再对 `(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d+)?` 的域名匹配执行转义；各开关只控制对应替换是否执行。 |
| `sets:union`、`sets:intersection`、`sets:difference` | `separator`（默认 `\n\n`）；`item_separator`（默认 `\n`） | 按首个 `separator` 把输入切成左右两部分，缺失则报错。取项：`item_separator` 为 `\n` 时按 `lines()` 后 `trim_end()`，否则按字面 `split(item_separator)` 后 `trim()`；均过滤空项。`union` 先左后右保序去重；`intersection`/`difference` 按左侧出现顺序去重并按右侧成员关系筛选。输出以 `\n` 连接，不加尾换行。 |
| `sort` | `type`（默认 `alpha`；可选 `bytes` / `alpha` / `numeric` / `length` / `ip`） | `bytes`：按字节值升序输出，不加换行。其余按 lossy 文本的 `lines()` 排序后每行补 `\n`：`alpha` 按 Rust 字符串字典序（不稳定排序）；`numeric` 对 `trim()` 后解析 f64，解析失败按 `-inf`，NaN 视为相等（稳定排序）；`length` 按行字节长度（稳定排序）；`ip` 对 `trim()` 后按 `.` 取前四段解析 u32（失败取 0）按四元组字典序排序（稳定排序）。未知 type 报错。 |
| `unique` | `separator`（可选）；`display_count`（默认 `false`） | 无 `separator`：按字节首次出现保序去重。有 `separator`：对 lossy 文本按 `\n` 时用 `lines()`、否则按字面 `split(separator)` 切项，按首次出现保序去重，输出项以 `\n` join（无尾换行）；`display_count=true` 时首次出现的每项前缀 `"{总出现次数} "`（次数按原始全部项统计）。 |
| `strip:ethernet`、`strip:ipv4`、`strip:ipv6`、`strip:tcp`、`strip:udp` | 无 | 直接按原始字节剥头并返回负载：ethernet 需 ≥14 字节，返回 `[14..]`；ipv4 需 ≥20 字节且首字节高 4 位版本为 4，`IHL=(首字节&0x0f)*4` 且需 `len≥IHL`，返回 `[IHL..]`；ipv6 需 ≥40 字节且版本为 6，返回 `[40..]`；tcp 需 ≥20 字节，`data_offset=(第13字节>>4)*4`，要求 ≥20 且 ≤len，返回 `[data_offset..]`；udp 需 ≥8 字节，返回 `[8..]`。截断或版本/偏移非法报错。 |
| `fork` | `separator`（默认换行） | 引擎级流程控制步骤：在 flow 执行时由引擎拦截，把剩余步骤独立应用到按 `separator` 切出的每个段；作为单个 op 直接调用时为恒等变换，原样返回输入。注册在 `transform` 分类但不出现在 `dpa list` 中。 |

## 13. 逐操作行为边界：analyze 族

范围：`analyze` 分类共 23 个算子（可见口径累计覆盖 193/224，注册表口径 217/225；`extract` 族见第 14 节）。独立参考向量见 `tests/op_golden.rs` 的 `ANALYZE_VECTORS`（77 条，覆盖 23/23）；期望值来自按规格独立编写的 Python 参考实现（标准库 + `cryptography`/`asn1crypto` 解析夹具，部分夹具在脚本内确定性生成后以输入十六进制嵌入向量），而非引擎回环。23 个算子均为内存路径、无流式工厂。若注明“lossy”，表示先按 UTF-8 解码并把非法字节替换为 U+FFFD；`str::lines()` 语义为按 `\n` 或 `\r\n` 分行、不产生末尾空行。JSON 输出均保留对象键插入顺序；`pretty` 指 serde_json 两空格缩进且末尾不加换行（`sm2:parse` 与 `sm2:key:parse` 例外，末尾各有一个 `\n`）。

| 算子 | 参数与默认值 | 输出与边界行为 |
|---|---|---|
| `analyze:file:type` | 无 | 空输入输出 `Unknown (empty input)`（**无**尾换行）。否则按固定顺序检查全部魔数，每个命中各输出一行 `名称\n`，不因首个命中而停止：ELF executable、PE executable (MZ)、Mach-O 32-bit、Mach-O 64-bit、Mach-O fat binary、Java class（后两者对 `CA FE BA BE` 且长度≥8 会同时命中，依次输出两行）、PNG image、JPEG image、GIF image（GIF87a/GIF89a）、BMP image、TIFF image (LE)/(BE)、WebP image、WAV audio、AVI video、MP3 audio（`ID3` 或 `FF Ex`）、Ogg container、FLAC audio、MIDI、PDF document、ZIP archive（`PK\x03\x04`/`PK\x05\x06`/`PK\x07\x08`）、GZIP archive、BZIP2 archive、XZ archive、Zstandard archive、7-Zip archive、RAR archive、SQLite database、OLE2 compound document、Android DEX（`dex\n` 且长度≥8）、WebAssembly binary、UTF-8 BOM、UTF-16 LE BOM、UTF-16 BE BOM。无魔数命中走文本嗅探：全部字节属于 `\t`/`\n`/`\r`/`\x0c`/`0x20..=0x7e` → `Plain text (ASCII)`；否则合法 UTF-8 → `Plain text (UTF-8)`；否则长度≥4 且为偶数时，令 `half=len/2`，若某奇偶位上的 NUL 占比≥80% 且另一侧字节均可打印 → `Plain text (UTF-16 LE)`（奇数位 NUL）或 `Plain text (UTF-16 BE)`（偶数位 NUL）；再否则 `Unknown file type`。文本/未知输出 `"{label} ({newline_style})\n"`；`newline_style`：无 `\n` 且有 `\r` → `CR`；否则 `\r\n` 数>0 且 ≥ `\n` 数一半 → `CRLF`；否则 `LF`。 |
| `analyze:hash` | 无 | 输入 lossy 后 `trim`；若以**小写** `0x` 开头则剥离；再删除全部空白。清理后为空报错。首行 `Length: N hex characters (⌊N/2⌋ bytes)\n`。按清理后的字符数查候选表：8 → `CRC-32, Adler-32, FNV-1a 32`；16 → `MD5, MD4, CRC-64`；32 → `MD5, MD4, RIPEMD-128`；40 → `SHA-1, RIPEMD-160`；48 → `RIPEMD-192`；56 → `SHA-224, SHA3-224, BLAKE2s-224`；64 → `SHA-256, SHA3-256, BLAKE2s-256, BLAKE2b-256, SM3, Keccak-256`；96 → `SHA-384, SHA3-384, BLAKE2b-384`；128 → `SHA-512, SHA3-512, BLAKE2b-512, Keccak-512, Whirlpool`。候选非空输出 `Possible algorithms: 候选以", "连接\n`（不校验字符是否十六进制）；候选为空时：含非十六进制字符输出 `Not a hexadecimal digest; provide a hex-encoded hash.\n`，否则输出 `No known hash algorithm matches N hex chars.\n`。 |
| `entropy` | `scale`（默认 `shannon`；`base10` / `base256`；其它值按 `shannon`） | 按字节频次计算香农熵 `H=-Σ p·log2(p)`（每字节比特）。`base10` 输出 `H/log2(10)`，单位 `decimal digits per byte`；`base256` 输出 `H/8`，单位 `bytes per byte`；默认单位 `bits per byte`。输出 `{:.6} {unit}`，无换行；空输入按所选 scale 输出 `0.000000` 加对应单位。 |
| `freq:distribution` | `show_zero`（默认 `false`）；`show_ascii`（默认 `true`） | 按字节计数，按 count 降序、同 count 按字节升序。`show_ascii=true` 每行 `0x{bb}  {ch:<3}  {count:>6}  {pct:>6.2}%`，`ch`：`0x20` → `sp`，`0x21..=0x7e` → 该 ASCII 字符，其它 → `..`；`show_ascii=false` 每行 `0x{bb}  {count:>6}  {pct:>6.2}%`。`pct=count/len*100`。默认空输入输出空；`show_zero=true` 时列出全部 256 字节，空输入下百分比为 NaN。 |
| `ic` | 无 | 按字节的归一化重合指数：`n<2` 输出 `0.000000`；否则 `Σ c(c-1)/(n(n-1))`，保留 6 位小数，无换行，范围 0..1（不是经典 0..26 标度）。 |
| `distance:hamming` | `separator`（默认 `\n\n`）；`mode`（默认 `bytes`；仅精确 `bits` 走位模式，其它值均按 `bytes`） | 输入 lossy 后按 `separator` 切分，必须恰好 2 段且两段字节长度相等，否则报错。`bits` 模式输出 `Σ popcount(a[i]^b[i])`，否则输出不等字节位置数；十进制文本，无换行。 |
| `distance:levenshtein` | `separator`（默认 `\n\n`）；`algorithm`（小写后默认 `levenshtein`，可选 `damerau` / `lcs`，其它报错）；`insert_cost`、`delete_cost`、`substitute_cost`（trim 后解析 u64，默认 1，非数字报错；`lcs` 忽略代价） | 输入 lossy 后按 `separator` 切分，必须恰好 2 段；按 Unicode 字符（非字节）比较。`levenshtein` 为带权插入/删除/替换 DP；`damerau` 为受限 Damerau（仅相邻换位，换位固定代价 1，需 `a[i]==b[j-1]` 且 `a[i-1]==b[j]`）；`lcs` 输出 `n+m-2*LCS`。十进制文本，无换行。 |
| `similarity:jaccard` | `separator`（默认 `\n\n`） | 输入 lossy 后按 `separator` 切分，必须恰好 2 段；每段按 `lines()` 分行、逐行 `trim` 并过滤空行，各自形成去重集合。两边都为空输出 `1.000000`；否则输出 `交集大小/并集大小` 保留 6 位小数，无换行。 |
| `datetime:parse` | `on_error`（默认 `strict`；可选 `skip`；其它报错） | 输入 lossy 后按 `lines()` 逐行解析。解析顺序：trim 后空行失败；RFC3339；RFC2822；`%Y-%m-%d %H:%M:%S %z`、`%Y/%m/%d %H:%M:%S %z`；无时区按 UTC：`%Y-%m-%d %H:%M:%S%.f`、`%Y/%m/%d %H:%M:%S%.f`、`%Y-%m-%dT%H:%M:%S%.f`、`%Y-%m-%d %H:%M`、`%Y/%m/%d %H:%M`；日期 `%Y-%m-%d`、`%Y/%m/%d`（零点 UTC）；整数秒 epoch（可负）。输出 UTC RFC3339 秒精度（小数截断、`Z` 结尾），行以 `\n` 连接且无尾换行；空输入输出空。`strict` 首行失败即带行号报错；`skip` 跳过坏行并在末尾追加 `\n# [dpa] skipped N invalid line(s)`（若所有行都被跳过，输出以该 `\n` 开头）。 |
| `datetime:translate` | `format`（必填，strftime）；`on_error`（默认 `strict`，可选 `skip`；其它报错） | 逐行按 `datetime:parse` 的规则解析为 UTC 时刻后，用 `format` 格式化（秒精度）；非法格式指令返回错误而非 panic；多行以 `\n` 连接、无尾换行；空输入输出空；`skip` 摘要规则同 `datetime:parse`。 |
| `datetime:delta` | `operation`（默认 `diff`；仅精确 `delta` 走时长偏移，其它值均按 `diff`） | 输入 lossy 后 `lines()` 必须恰好 2 行。`diff`：两行分别解析为时间（同 `datetime:parse` 的格式集合），`secs` 为第二行减第一行的秒数（小数向零截断）；仅 `secs<0` 带 `-` 号；分解 d/h/m/s，人类文本规则：天数>0 输出 `d day(s) h hour(s) m minute(s) s second(s)`，否则小时>0 输出 h/m/s，否则分钟>0 输出 m/s，否则仅 s；数值为 1 时单位用单数；总单位在绝对值为 1 时用 `second`，否则 `seconds`；输出 `{sign}{abs} {total} ({human})`，无换行。`delta`：第二行按“带单位时长”解析——trim，空或仅符号报错；可选前导 `-`（负数）或 `+`；按空白切 token，每个 token 先去掉末尾逗号；数字部分可含 `.`，必须后接单位（数字与单位之间不能有空格），数值须为有限 f64；单位大小写不敏感：`d/day/days`=86400、`h/hr/hrs/hour/hours`=3600、`m/min/mins/minute/minutes`=60、`s/sec/secs/second/seconds`=1，其它报错；每项 `round(v*mult)`（半数远离零），累加使用 i64，中间绝对值>9e18 报溢出，至少一个 token，最后整体 `abs(total)>9_000_000_000` 报溢出；结果加到第一行时间并输出 UTC RFC3339 秒精度（`Z` 结尾），无换行。 |
| `parse:ethernet` | `input_type`（默认 `raw`；`hex` / `auto`；其它值按 `raw`） | 通用输入解码：`hex` 对 lossy trim 后十六进制解码，失败报错；`auto` 对 lossy trim 后仅当非空、长度为偶数且全为 ASCII 十六进制字符时按 hex 解码，否则按原始输入。帧长需≥14 字节，否则报错。紧凑 JSON（无换行），键顺序：`dst_mac`、`src_mac`（小写冒号分隔）、`ethertype`（`0x%04x`）、`ethertype_name`、`payload_bytes`（`len-14`）。`ethertype_name`：`0x0800`=IPv4、`0x0806`=ARP、`0x86dd`=IPv6、`0x8100`=VLAN tag、`0x88cc`=LLDP、`0x88a8`=QinQ、`0x8847`=MPLS unicast、`0x8848`=MPLS multicast，其它 `unknown`。 |
| `parse:ipv4` | `input_type`（同 ethernet） | 帧长需≥20，首字节高 4 位必须为 4，`ihl=(首字节低 4 位)*4` 且需 `len≥ihl`，否则报错。紧凑 JSON 键顺序：`version`、`ihl`、`tos`、`total_length`、`identification`、`flags{reserved,df,mf}`（取自 be16 第 6..8 字节 `frag` 的高 3 位）、`fragment_offset`（`frag & 0x1fff`）、`ttl`、`protocol`（`"名称 (编号)"`）、`header_checksum`（`0x%04x`）、`src`、`dst`（点分十进制）、`options_bytes`（`ihl-20`）、`payload_bytes`（`len-ihl`）。协议名：1 ICMP、2 IGMP、6 TCP、17 UDP、47 GRE、50 ESP、51 AH、58 ICMPv6、89 OSPF、132 SCTP，其它 `unknown`（同样加 ` (编号)`）。 |
| `parse:ipv6` | 无参数（不接收 `input_type`，只读原始字节；传入其它参数被忽略） | 长度需≥40，首 32 位中的版本号必须为 6，否则报错。紧凑 JSON 键顺序：`version`、`traffic_class`、`flow_label`（20 位）、`payload_length`、`next_header`（同 IPv4 协议名映射并加 ` (编号)`）、`hop_limit`、`src`、`dst`、`payload_bytes`（`len-40`）。地址输出小写十六进制、每 16 位一组不补前导零；把**最长**的连续零组（长度≥2）压缩为 `::`，并列时取最靠前的一组；不做 IPv4 内嵌点分格式。 |
| `parse:tcp` | `input_type`（同 ethernet） | 长度需≥20；`data_offset=(第 13 字节>>4)*4`，要求≥20 且 `len≥data_offset`，否则报错。紧凑 JSON 键顺序：`src_port`、`dst_port`、`sequence`、`acknowledgment`、`data_offset`、`flags{ns,cwr,ece,urg,ack,psh,rst,syn,fin}`（`ns=第 13 字节&1`，其余来自第 14 字节高到低位）、`window`、`checksum`（`0x%04x`）、`urgent_pointer`、`options_bytes`（`data_offset-20`）、`payload_bytes`（`len-data_offset`）。 |
| `parse:udp` | `input_type`（同 ethernet） | 长度需≥8，否则报错。紧凑 JSON 键顺序：`src_port`、`dst_port`、`length`（报文字段，不校验与实际长度一致）、`checksum`（`0x%04x`）、`payload_bytes`（`len-8`）。 |
| `parse:tls` | 无参数（只读原始字节） | 循环解析 record：每记录头 5 字节，不足报错；`content_type=字节0`、`version=be16[1..3]`、`record_length=be16[3..5]`，剩余不足 `record_length` 报错。紧凑 JSON 顶层 `{"records":[...],"record_count":N}`。每条 record 键顺序：`content_type`（20 ChangeCipherSpec、21 Alert、22 Handshake、23 ApplicationData、24 Heartbeat、25 EarlyApplicationData、其它 `unknown`）、`content_type_code`、`version`（`0x%04x`）、`record_length`；若 `content_type==22` 且 payload 非空且 handshake 解析成功（payload≥4），追加 `handshake` 对象：`type`（1 ClientHello、2 ServerHello、4 NewSessionTicket、11 Certificate、12 ServerKeyExchange、14 ServerHelloDone、16 ClientKeyExchange、20 Finished、其它 `Unknown`）、`type_code`、`message_length`（3 字节长度，不要求实际 body 足够）。仅 `type==1` 且 body≥34 时追加：`client_version`（`0x%04x`）、`cipher_suites_count`、`compression_methods_count`，若存在完整扩展区则遍历扩展并写入扩展计数（`extensions_count`）；类型 0 扩展解析 SNI（name_type=0 的第一个名字），把 `server_name` 写入对象后再写 `extensions_count`。内部截断/畸形只尽量填字段、不报错。空输入输出 `{"records":[],"record_count":0}`。 |
| `x509` | `raw`（默认 `false`） | 输入先尝试按 PEM 解析（支持任意 PEM 标签，取第一块）否则按 DER。`raw=true` 输出剥离 PEM 后的 DER 十六进制，无换行。否则解析证书输出两空格 pretty JSON（无尾换行），键顺序：`version`（0→`V1`、1→`V2`、其它→`V3`）、`serial`（小写十六进制、无前导零）、`signature_algorithm{oid}`、`issuer`、`validity{not_before,not_after}`（RFC2822，UTC 写作 `+0000`）、`subject`（issuer/subject 按编码顺序输出 RDN，如 `CN=..., O=...`）、`subject_public_key{algorithm_oid, der_hex}`（`der_hex` 是 subjectPublicKey 位串去掉 unused-bits 字节后的原始公钥字节）以及曲线补充字段：EC 公钥追加 `curve_oid`、`curve`（P-256 OID→`nistp256`/256，P-384→`nistp384`/384，secp256k1→`secp256k1`/256，SM2 OID→`sm2`/256）、`bits`，SM2 再追加 `point_valid`；`subject_alt_name`：无 SAN 扩展为 `null`，有则数组，DNS→`DNS:...`、RFC822→`EMAIL:...`、URI→`URI:...`、4 字节 IP→点分 IPv4、16 字节 IP→IPv6 标准字符串，其它类型用 debug 文本。非法证书/私钥输入报错。 |
| `csr:parse` | 无 | 输入先尝试 PEM 解析否则按 DER，解析 PKCS#10。两空格 pretty JSON（无尾换行），键顺序：`subject`（RDN 按编码顺序）、`subject_public_key{algorithm_oid, der_hex}`（`der_hex` 是完整 SPKI DER 的十六进制）、`signature_algorithm`（OID 字符串）；若 `attributes` 非空追加 `attributes`（请求属性 OID 字符串数组）。**不验证** CSR 自签名，也不解析属性内容。非法输入报错。 |
| `ssh:parse` | `input_format`（默认 `auto`；明确值 `rfc4716` / `pkcs8` / `openssh`；其它值按 `auto`） | `auto`：输入 lossy 文本含 `---- BEGIN SSH2 PUBLIC KEY ----` → rfc4716；含 `-----BEGIN PUBLIC KEY-----` 或 `-----BEGIN RSA PUBLIC KEY-----` → pkcs8；否则 openssh。OpenSSH 行：输入须合法 UTF-8，trim 后 `split_whitespace` 取 token（第 1 个 keytype 忽略、第 2 个为 base64、第 3 个为注释，无注释为空串），标准 base64 解码 blob。RFC4716：逐行 trim，`Comment:` 后取出并 trim/去首尾双引号；非空且不以 `----` 开头的行拼接 base64 后解码。二者都解析 SSH blob（u32 大端长度前缀字符串）：首个字符串为 `algorithm`；`ssh-rsa` 读 e、n，`bits` 为 n 的 mpint 有效位数（剥前导 0x00 后扣首字节前导零），`fields{exponent_hex, modulus_hex}`；`ssh-ed25519` 读 32 字节公钥，`bits=256`，`fields{public_key_hex}`；`ecdsa-sha2-*` 读 curve、Q，`bits`：nistp256=256、nistp384=384、nistp521=521、其它 `len(Q)*8`，`fields{curve, point_hex}`；其它算法报错。输出 pretty JSON（无尾换行），键顺序：`algorithm`、`bits`、`fields`、`format`（`OpenSSH (authorized_keys)` 或 `RFC 4716 (SSH2 PUBLIC KEY)`）、`comment`、`fingerprint_sha256`（`SHA256:` + 标准 base64 无 `=` 填充的 SHA256(blob)）、`blob_hex`。PKCS#8 模式：输入须合法 UTF-8；优先按 PEM 解析，其次若 trim 后像全十六进制（长度≥2）则 hex 解码，否则按原始字节；PEM 标签不支持时报错；解析 SPKI DER 后输出 pretty JSON（无尾换行），键顺序：`format`（`PKCS#8 (SubjectPublicKeyInfo)`）、`algorithm_oid`，RSA→`algorithm:"RSA"`、`bits`、`fields{exponent_hex, modulus_hex}`（最小大端）；EC P-256/P-384/secp256k1→`algorithm:"EC"`、`bits`、`fields{curve, point_hex}`（curve 分别 `nistp256`/`nistp384`/`secp256k1`）；SM2→校验点后 `algorithm:"SM2"`、`bits:256`、`fields{curve:"sm2", point_hex}`；其它 OID 报错；最后追加 `subject_public_key_hex`（SPKI BIT STRING 数据部分）。 |
| `asn1:parse` | 无 | 输入判定：把输入按 lossy 文本处理后，若去掉 ASCII 空白后非空且全为十六进制字符，则删除全部空白并十六进制解码（长度奇数或解码失败报 `invalid hex input`）；否则把原始输入字节当 DER。解析起始 TLV（根节点之后的尾随字节被忽略），输出两空格 pretty JSON（无尾换行）。节点键顺序：`tag`、`offset`、`size`（从 tag 到内容末尾的总字节数）、`constructed`、`value`。标签：低 5 位 `0x10`→`SEQUENCE`、`0x11`→`SET`、`tag&0xE0==0xA0`→`ContextSpecific`、`0x01` BOOLEAN、`0x02` INTEGER、`0x03` BIT STRING、`0x04` OCTET STRING、`0x05` NULL、`0x06` OBJECT IDENTIFIER、`0x0A` ENUMERATED、`0x0C` UTF8String、`0x13` PrintableString、`0x14` TeletexString、`0x16` IA5String、`0x17` UTCTime、`0x18` GeneralizedTime、`0x1E` BMPString，其它 `UNKNOWN`。constructed（`tag&0x20`）递归为子节点数组；primitive：BOOLEAN→`{"bool": 首字节非 0}`，NULL→`null`，OID→`{"oid":"点分"}`，INTEGER/ENUMERATED→`{"int_hex":内容hex}`，BIT STRING→`{"unused_bits":首字节,"hex":其余hex}`，OCTET STRING→`{"hex":内容hex}`，文本类→`{"text":lossy}`，其它→`{"hex":内容hex}`。DER 长度只支持短形式与 1..8 字节长形式；indefinite（0x80）、长度字节数>8、越界或截断均报错。 |
| `sm2:parse` | `raw`（默认 `false`） | 输入先剥 PEM 否则按 DER。`raw=true` 输出剥离后的 DER 十六进制，无换行。否则解析 SPKI 并输出两空格 pretty JSON + 末尾 `\n`，键顺序：`algorithm_oid`（此处是 SM2 曲线 OID `1.2.156.10197.1.301`，不是 id-ecPublicKey）、`point_hex`（BIT STRING 公钥点十六进制）、`point_valid`（SM2 验签公钥解析是否成功）、`key_type:"SM2"`。非 SM2 SPKI 或非法输入报错。 |
| `sm2:key:parse` | 无 | 输入按 UTF-8 先尝试 PKCS#8 PEM、SEC1 PEM；否则依次尝试 PKCS#8 DER、SEC1 DER；`format` 记为 `pkcs8` 或 `sec1`。输出两空格 pretty JSON + 末尾 `\n`，键顺序：`format`、`algorithm_oid`（固定 SM2 OID）、`private_key_hex`（32 字节私钥标量十六进制）、`public_key_point`（未压缩 SEC1 点 `04‖x‖y` 十六进制）。非法输入报错。 |

## 14. 逐操作行为边界：extract 族

范围：`extract` 分类共 8 个算子（可见口径累计覆盖 224/224，注册表口径 225/225，含隐藏 `dpa:fork`）。独立参考向量见 `tests/op_golden.rs` 的 `EXTRACT_VECTORS`（48 条，覆盖 8/8）；期望值来自按规格独立编写的 Python 参考实现（标准库 `re` 等），而非引擎回环。8 个算子均为内存路径、无流式工厂。公共后处理：各提取器按出现顺序收集命中项后统一执行 `finish_hits`：`sort`（默认 `false`，按 Rust 字符串字典序）、`unique`（默认 `false`，在排序之后按首次出现保序去重）、`display_total`（默认 `false`，为 `true` 时先输出 `Total found: N\n`，`N` 为去重后的行数）；随后每个命中输出 `"{hit}\n"`，无命中输出空字节串。布尔参数只接受 `true`/`false`/`0`/`1`，其它值报错；三个开关只影响最终输出行，不影响匹配。除非特别说明，文本类提取器先做 lossy UTF-8 解码（非法字节替换为 U+FFFD）。

| 算子 | 参数与默认值 | 输出与边界行为 |
|---|---|---|
| `extract:strings` | `min`（默认 `4`，范围 `1..=100000`，非数字或越界报错）；`display_total` / `sort` / `unique`（默认 `false`） | 直接扫描原始字节：连续的 `0x20..=0x7e` 可打印 ASCII 字节构成一个候选串，控制字节、NUL 与 `>=0x80` 字节都作为分隔；空格与标点算可打印字符，不裁剪；候选长度 `>= min` 才命中（含等号）；按输入顺序收集，无命中为空。 |
| `extract:urls` | `display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上按大小写不敏感正则 `\b(?:[a-z][a-z0-9+.\-]*://\|www\.)[^\s<>"']+` 查找：只匹配 `scheme://...` 或 `www.` 开头且后接至少一个非空白/尖括号/引号字符的片段；不校验 URL 合法性，裸域名（如 `example.com`）不匹配。命中后剥离末尾连续的 `.,;:!?)]}`；协议与域名大小写原样保留。 |
| `extract:emails` | `display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上按正则 `[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}` 查找；本地部分与域名只接受 ASCII 字母数字及所列符号，TLD 为至少 2 个 ASCII 字母；Unicode 文本中夹带的合法邮箱仍会命中，连续 `@@` 不会匹配。命中后剥离末尾连续 `.,;:!?)]}`；不做 RFC 校验。 |
| `extract:ips` | `ipv6`（默认 `false`）；`remove_local`（默认 `false`）；`display_total` / `sort` / `unique`（默认 `false`） | 先按 `\b(?:\d{1,3}\.){3}\d{1,3}\b` 找 IPv4，再校验四段各为 1..3 位十进制数字且数值 `<=255`（允许前导零）；`remove_local=true` 过滤 `10.*`、`172.16..31.*`、`192.168.*`、`127.*`、`169.254.*`。`ipv6=true` 时在全部 IPv4 之后追加 IPv6：先扫 `(?i)\b[0-9a-f:]{3,39}\b`，再扫 `(?i)::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?\|(?:[0-9a-f]{1,4}:){1,6}::`；校验只要求非空、不含 `.`、冒号数 `>=2`、按冒号切分每段为空或 1..4 位十六进制（宽松校验，不限制组数/多个 `::`，兼容 `::1`、`fe80::`）；与完整匹配区间重叠的压缩候选跳过，且不重复加入已命中字符串；`remove_local` 只作用于 IPv4。输出顺序为先 IPv4 后 IPv6，保持出现顺序。 |
| `extract:hashes` | `length`（默认 `0` 全部；仅允许 `0/32/40/56/64/96/128`，其它值报错）；`display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上匹配带词边界的十六进制串：默认按 `128\\|96\\|64\\|56\\|40\\|32` 的长度顺序交替匹配（长摘要优先，不会把 SHA-512 切成多段），指定 `length` 时只匹配该长度；大小写原样保留。每个命中追加算法候选注释 `"{hex} [{候选以 / 连接}]"`（仅按长度推断，信息性、不唯一）：32 `MD5/MD4/RIPEMD-128`；40 `SHA-1/RIPEMD-160`；56 `SHA-224/SHA3-224/BLAKE2s-224`；64 `SHA-256/SHA3-256/BLAKE2s-256/BLAKE2b-256/SM3/Keccak-256`；96 `SHA-384/SHA3-384/BLAKE2b-384`；128 `SHA-512/SHA3-512/BLAKE2b-512/Keccak-512/Whirlpool`；8/16/48 位十六进制串不会被该提取器收集。排序/去重/计数作用于带注释的完整行。 |
| `extract:domains` | `underscore`（默认 `false`）；`filter_ext_tlds`（默认 `true`）；`extra_tld_blacklist`（逗号分隔，逐项去空白并转小写）；`display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上按大小写不敏感正则 `\b(?:label\.)+[a-z]{2,63}\b` 查找，`label` 在 `underscore=false` 时为 `[a-z0-9-]+`，否则 `[a-z0-9_-]+`。`underscore=false` 时，若匹配起点前一个字符是 `.`、`-` 或 `_` 则丢弃该匹配（因此 `_dmarc.example.com` 默认输出空，不会退而抽出 `example.com`）。命中剥离末尾标点后，要求包含至少一个 ASCII 字母，且每个标签为不超过 63 字节的 ASCII 字母数字/连字符（仅 `underscore=true` 允许下划线），标签不得以连字符开头/结尾，关闭下划线选项时也不得以下划线开头/结尾。`filter_ext_tlds=true` 时过滤常见文件扩展名伪 TLD（`js`/`css`/`html`/`py`/`rs`/`json`/`png`/`zip` 等内置列表）及 `extra_tld_blacklist`（最后一段 TLD 转小写后比较）；设为 `false` 只关闭该过滤，标签校验仍生效。输出保留原始大小写，裸 IPv4 因 TLD 非 2+ 字母不会命中。 |
| `extract:mac` | `display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上按大小写不敏感正则 `\b(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}\|[0-9a-f]{2}(?:-[0-9a-f]{2}){5}\|[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\b` 匹配冒号、连字符或 Cisco 点分三种 12 位十六进制写法；剥离末尾标点后，去掉分隔符的十六进制字符必须恰好 12 个，且全部字符相同（全 0 或全 f，大小写不敏感）的占位 MAC 被拒绝；不混用分隔符；输出保留原始大小写与分隔符，不规范化。 |
| `extract:dates` | `display_total` / `sort` / `unique`（默认 `false`） | 在 lossy 文本上按 `\b(?:\d{4}-\d{1,2}-\d{1,2}\|\d{1,2}/\d{1,2}/\d{4}\|\d{1,2}\.\d{1,2}\.\d{4})\b` 匹配日期样式；剥离末尾标点后解析：首段为 4 位时按 `Y-M-D`，斜杠/点分格式一律按 **日在前** `D/M/Y` 解释（没有月在前回退：`08/13/2023` 因月份 13 被拒，`13/08/2023` 通过，`01/02/2024` 解释为 2024-02-01）。校验月份 `1..=12`、日期 `1..=当月天数`，2 月按公历闰年规则（能被 4 整除且不能被 100 整除，或能被 400 整除）；输出保留原始写法（分隔符与单数字月/日不补零）；两位年份与紧凑 8 位数字因词边界/位数不匹配。 |

