# dpa 操作速查

本文件由 `scripts/gen_ops_reference.py` 依据 `dpa list` 与 `dpa ops` 生成，请勿手工编辑。它列出注册表中的全部内置操作；每个标题下的内容就是 `dpa ops <name>` 的原样输出。

共 224 个操作，分属 7 个分类。

用 `dpa op <name>` 可直接运行单个操作，或把它写入 DPA Flow（`.dpaf`）的步骤。在 shell 中运行 `dpa ops <name>` 可查看同样的细节。

| 分类 | 操作数 |
|---|---|
| `analyze` | 23 |
| `codec` | 65 |
| `crypto` | 30 |
| `extract` | 8 |
| `generate` | 12 |
| `hash` | 35 |
| `transform` | 51 |

## analyze (23)

### analyze:file:type

```text
操作: dpa:analyze:file:type
分类: analyze
家族: analyze
动作: file:type
级别: variant
输入: raw
输出: utf8
说明: 通过魔数识别文件类型
参数: 无
```

### analyze:hash

```text
操作: dpa:analyze:hash
分类: analyze
家族: analyze
动作: hash
级别: primary
输入: raw
输出: utf8
说明: 从摘要识别可能的哈希算法
参数: 无
```

### asn1:parse

```text
操作: dpa:asn1:parse
分类: analyze
家族: asn1
动作: parse
级别: primary
输入: utf8
输出: utf8
说明: 解析 DER 编码的 ASN.1 结构（原始 DER 字节或十六进制），输出标签、长度与值的 JSON 树
参数: 无
```

### csr:parse

```text
操作: dpa:csr:parse
分类: analyze
家族: csr
动作: parse
级别: primary
输入: utf8
输出: utf8
说明: 解析 PKCS#10 证书签名请求（PEM 或 DER），输出 JSON 摘要：主题、公钥信息、签名算法 OID 与请求属性 OID
参数: 无
```

### datetime:delta

```text
操作: dpa:datetime:delta
分类: analyze
家族: datetime
动作: delta
级别: primary
输入: utf8
输出: utf8
说明: 两个日期时间行之间的差值（秒 + 可读文本）
参数:
  - operation [可选]操作：diff（两行时间相减，默认）/ delta（第一行时间加第二行时长偏移）
```

### datetime:parse

```text
操作: dpa:datetime:parse
分类: analyze
家族: datetime
动作: parse
级别: primary
输入: utf8
输出: utf8
说明: 解析日期时间字符串（每行一个）并规范为 RFC3339 UTC（仅秒级精度；无时区偏移的输入按 UTC 解释；不支持闰秒）
参数:
  - on_error [可选]无效行的错误处理：fail（默认，整批失败）/ skip（跳过无效行并在末尾附摘要）
```

### datetime:translate

```text
操作: dpa:datetime:translate
分类: analyze
家族: datetime
动作: translate
级别: primary
输入: utf8
输出: utf8
说明: 将日期时间字符串转换为目标 strftime 格式（仅秒级精度；无时区偏移的输入按 UTC 解释；不支持闰秒）
参数:
  - format [必填]目标 strftime 格式，如 %Y-%m-%d（常用指令: %Y %m %d %H %M %S；可自由组合，如 %Y-%m-%d %H:%M:%S）
  - on_error [可选]无效行的错误处理：fail（默认，整批失败）/ skip（跳过无效行并在末尾附摘要）
```

### distance:hamming

```text
操作: dpa:distance:hamming
分类: analyze
家族: distance
动作: hamming
级别: primary
输入: utf8
输出: utf8
说明: 汉明距离：两个字节串的汉明距离（输入 A<sep>B）
参数:
  - separator [可选]Separator between the two inputs, default '\n\n'
  - mode [可选]比较模式：bytes（默认，逐字节）/ bits（逐位汉明距离）
```

### distance:levenshtein

```text
操作: dpa:distance:levenshtein
分类: analyze
家族: distance
动作: levenshtein
级别: primary
输入: utf8
输出: utf8
说明: 编辑距离：两个字符串的编辑距离（输入 A<sep>B），支持 Levenshtein / Damerau-Levenshtein / LCS 算法与可配置代价
参数:
  - separator [可选]Separator between the two inputs, default '\n\n'
  - algorithm [可选]算法：levenshtein（默认）/ damerau（相邻转置）/ lcs（最长公共子序列）
  - insert_cost [可选] (format: number) 每字符插入代价（默认 1；lcs 模式忽略）
  - delete_cost [可选] (format: number) 每字符删除代价（默认 1；lcs 模式忽略）
  - substitute_cost [可选] (format: number) 每字符替换代价（默认 1；lcs 模式忽略）
```

### entropy

```text
操作: dpa:entropy
分类: analyze
家族: analyze
动作: entropy
级别: primary
输入: raw
输出: utf8
说明: 输入字节的香农熵（每字节比特数）
参数:
  - scale [可选]熵标度：shannon（每字节比特数，默认）/ base10（每字节十进制位数）/ base256（每字节字节数）
```

### freq:distribution

```text
操作: dpa:freq:distribution
分类: analyze
家族: freq
动作: distribution
级别: primary
输入: utf8
输出: utf8
说明: 字节频率分布（数量 + 百分比，降序）
参数:
  - show_zero [可选] (format: bool) 是否列出计数为 0 的字节，默认 false
  - show_ascii [可选] (format: bool) 是否显示 ASCII 字符列，默认 true
```

### ic

```text
操作: dpa:ic
分类: analyze
家族: analyze
动作: ic
级别: primary
输入: utf8
输出: utf8
说明: 按字节归一化的重合指数（0-1 标度；Σ n_i*(n_i-1) / (n*(n-1))）
参数: 无
```

### parse:ethernet

```text
操作: dpa:parse:ethernet
分类: analyze
家族: parse
动作: ethernet
级别: primary
输入: utf8
输出: utf8
说明: 解析以太网帧：目的/源 MAC、EtherType、载荷长度
参数:
  - input_type [可选]输入类型：auto / hex / raw（默认 raw）
```

### parse:ipv4

```text
操作: dpa:parse:ipv4
分类: analyze
家族: parse
动作: ipv4
级别: primary
输入: utf8
输出: utf8
说明: 解析 IPv4 数据包头：版本/IHL、TOS、总长度、标识、标志/分片偏移、TTL、协议、校验和、源/目的地址
参数:
  - input_type [可选]输入类型：auto / hex / raw（默认 raw）
```

### parse:ipv6

```text
操作: dpa:parse:ipv6
分类: analyze
家族: parse
动作: ipv6
级别: primary
输入: utf8
输出: utf8
说明: 解析 IPv6 数据包头：版本、流量类别、流标签、载荷长度、下一跳头、跳数上限、源/目的地址
参数: 无
```

### parse:tcp

```text
操作: dpa:parse:tcp
分类: analyze
家族: parse
动作: tcp
级别: primary
输入: utf8
输出: utf8
说明: 解析 TCP 段头：源/目的端口、序号/确认号、数据偏移、标志、窗口、校验和、紧急指针
参数:
  - input_type [可选]输入类型：auto / hex / raw（默认 raw）
```

### parse:tls

```text
操作: dpa:parse:tls
分类: analyze
家族: parse
动作: tls
级别: primary
输入: utf8
输出: utf8
说明: 解析 TLS 记录（单包级）：每条记录的内容类型、版本、记录长度
参数: 无
```

### parse:udp

```text
操作: dpa:parse:udp
分类: analyze
家族: parse
动作: udp
级别: primary
输入: utf8
输出: utf8
说明: 解析 UDP 数据报头：源/目的端口、长度、校验和
参数:
  - input_type [可选]输入类型：auto / hex / raw（默认 raw）
```

### similarity:jaccard

```text
操作: dpa:similarity:jaccard
分类: analyze
家族: similarity
动作: jaccard
级别: primary
输入: utf8
输出: utf8
说明: Jaccard 相似度：两个行集合的 Jaccard 相似度（输入 A<sep>B）
参数:
  - separator [可选]Separator between the two sets, default '\n\n'
```

### sm2:key:parse

```text
操作: dpa:sm2:key:parse
分类: analyze
家族: sm2
动作: key:parse
级别: variant
输入: utf8
输出: utf8
说明: 解析 SM2 私钥（PKCS#8 或 SEC1，PEM 或 DER），输出 JSON 摘要：输入格式、SM2 OID、私钥标量与公钥点
参数: 无
```

### sm2:parse

```text
操作: dpa:sm2:parse
分类: analyze
家族: sm2
动作: parse
级别: primary
输入: utf8
输出: utf8
说明: 解析 SM2 SPKI 公钥（PEM 或 DER），输出 JSON 摘要：SM2 OID、非压缩公钥点与点有效性
参数:
  - raw [可选] (format: bool) 输出原始 DER 公钥的十六进制而非解析后的 JSON 摘要（默认 false）
```

### ssh:parse

```text
操作: dpa:ssh:parse
分类: analyze
家族: ssh
动作: parse
级别: primary
输入: utf8
输出: utf8
说明: 解析公钥：支持 OpenSSH authorized_keys 行、RFC 4716 SSH2 块或 PKCS#8 SPKI（PEM/DER）格式，输出算法、位长、密钥字段及适用时的 SHA256 指纹，以 JSON 摘要呈现
参数:
  - input_format [可选]输入格式：auto（默认，自动识别）/ openssh（authorized_keys 行）/ rfc4716（SSH2 PUBLIC KEY 块）/ pkcs8（PUBLIC KEY PEM 或 DER）
```

### x509

```text
操作: dpa:x509
分类: analyze
家族: analyze
动作: x509
级别: primary
输入: utf8
输出: utf8
说明: 解析 X.509 证书（PEM 或 DER）并输出 JSON 摘要：版本、序列号、签名算法、颁发者、有效期、主题、公钥信息、SAN
参数:
  - raw [可选] (format: bool) 输出原始 DER 证书的十六进制而非解析后的 JSON 摘要（默认 false）
```

## codec (65)

### base32:decode

```text
操作: dpa:base32:decode
分类: codec
家族: base32
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base32 解码（自定义字母表，可忽略非字母表字符，可选严格模式）
参数:
  - alphabet [可选]字母表预设（standard/extended-hex/crockford）或 32/33 字符；支持 A-Z2-7 等范围与 \- 转义（默认 standard）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
  - strict_mode [可选] (format: bool) 启用严格 Base32 规则：拒绝非法尾部长度（模 8 余 1/3/6）与非零尾部位（默认 true）。短别名：--loose（等价于 strict_mode=false）
```

### base32:encode

```text
操作: dpa:base32:encode
分类: codec
家族: base32
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Base32 编码（字母表预设或 32/33 字符，支持范围展开，可带填充）
参数:
  - alphabet [可选]字母表预设（standard/extended-hex/crockford）或 32/33 字符；支持 A-Z2-7 等范围与 \- 转义（默认 standard）
  - pad [可选]填充字符（默认 '='；字母表为 33 字符时忽略）
```

### base45:decode

```text
操作: dpa:base45:decode
分类: codec
家族: base45
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base45 解码（RFC 9285；忽略空白字符）
参数:
  - ignore_non_alphabet [可选] (format: bool) 跳过非 Base45 字母表字符而不报错，默认 false
```

### base45:encode

```text
操作: dpa:base45:encode
分类: codec
家族: base45
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Base45 编码（RFC 9285；用于二维码 / DCC 凭证）
参数: 无
```

### base58:decode

```text
操作: dpa:base58:decode
分类: codec
家族: base58
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base58 解码（自定义字母表，可忽略非字母表字符）
参数:
  - alphabet [可选]字母表预设（bitcoin/ripple）或 58 字符；支持范围写法如 A-Z0-9 与 \- 转义（默认 bitcoin）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
```

### base58:encode

```text
操作: dpa:base58:encode
分类: codec
家族: base58
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Base58 编码（字母表预设 bitcoin/ripple 或 58 字符，支持范围展开）
参数:
  - alphabet [可选]字母表预设（bitcoin/ripple）或 58 字符；支持范围写法如 A-Z0-9 与 \- 转义（默认 bitcoin）
```

### base62:decode

```text
操作: dpa:base62:decode
分类: codec
家族: base62
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base62 解码（自定义字母表，可忽略非字母表字符）
参数:
  - alphabet [可选]字母表预设 standard 或 62 字符；支持 A-Z0-9 等范围展开与 \- 转义（默认 standard）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
```

### base62:encode

```text
操作: dpa:base62:encode
分类: codec
家族: base62
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Base62 编码（字母表预设 standard 或 62 字符，支持范围展开）
参数:
  - alphabet [可选]字母表预设 standard 或 62 字符；支持 A-Z0-9 等范围展开与 \- 转义（默认 standard）
```

### base64:decode

```text
操作: dpa:base64:decode
分类: codec
家族: base64
动作: decode
级别: primary
输入: base64
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base64 解码（自定义字母表，可忽略非字母表字符，可选严格模式）
参数:
  - alphabet [可选]字母表预设（standard/url/url-safe/filename-safe/itoa64/xml/y64/z64/radix64/uuencode/xxencode/binhex/rot13/crypt/atom128/megan35/zong22/hazz15）或 64/65 字符；支持范围写法如 A-Za-z0-9+/ 及 \- 转义（默认 standard）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
  - strict_mode [可选] (format: bool) 启用严格 Base64 规则：拒绝 4n+1 长度以及错位/多余填充（默认 true）。短别名：--loose（等价于 strict_mode=false）
示例：
  echo aGVsbG8= | dpa op base64:decode
```

### base64:encode

```text
操作: dpa:base64:encode
分类: codec
家族: base64
动作: encode
级别: primary
输入: raw
输出: base64
说明: Base64 编码（自定义字母表：预设或 64/65 字符，支持范围展开）
参数:
  - alphabet [可选]字母表预设（standard/url/url-safe/filename-safe/itoa64/xml/y64/z64/radix64/uuencode/xxencode/binhex/rot13/crypt/atom128/megan35/zong22/hazz15）或 64/65 字符；支持范围写法如 A-Za-z0-9+/ 及 \- 转义（默认 standard）
  - pad [可选]填充字符（默认 '='；字母表为 65 字符时忽略）
示例：
  echo hello | dpa op base64:encode
```

### base64:url:decode

```text
操作: dpa:base64:url:decode
分类: codec
家族: base64
动作: url:decode
级别: shortcut
输入: base64
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Base64 URL 安全解码（可自定义字母表，可选忽略非字母表字符，可选严格模式）
参数:
  - alphabet [可选]字母表预设（standard/url/url-safe/filename-safe/itoa64/xml/y64/z64/radix64/uuencode/xxencode/binhex/rot13/crypt/atom128/megan35/zong22/hazz15）或 64/65 字符；支持范围写法如 A-Za-z0-9+/ 及 \- 转义（默认 url）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
  - strict_mode [可选] (format: bool) 启用严格 Base64 规则：拒绝非法尾部长度与错位填充（默认 true）。短别名：--loose（等价于 strict_mode=false）
```

### base64:url:encode

```text
操作: dpa:base64:url:encode
分类: codec
家族: base64
动作: url:encode
级别: shortcut
输入: raw
输出: base64
说明: Base64 URL 安全编码（- 与 _，可带填充）
参数: 无
```

### base85:decode

```text
操作: dpa:base85:decode
分类: codec
家族: base85
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Ascii85 解码（Adobe 字母表，支持 z 压缩与空白）
参数:
  - alphabet [可选]字母表预设 ascii85/z85/rfc1924 或 85 字符；支持 A-Z0-9 等范围展开与 \- 转义（默认 ascii85）
  - ignore_non_alphabet [可选] (format: bool) 忽略字母表之外的字符而非报错（默认 false；空白始终忽略）
```

### base85:encode

```text
操作: dpa:base85:encode
分类: codec
家族: base85
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Ascii85 编码（Adobe 字母表，全零组可选 z 压缩）
参数:
  - alphabet [可选]字母表预设 ascii85/z85/rfc1924 或 85 字符；支持 A-Z0-9 等范围展开与 \- 转义（默认 ascii85）
  - remove_zeros [可选]将全零 4 字节组压缩为 'z'（默认 true）
```

### binary:decode

```text
操作: dpa:binary:decode
分类: codec
家族: binary
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 二进制转字节（每字节 8 位，容忍空白与分隔符）
参数:
  - delimiter [可选]剥离输入分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none；始终容忍空白）
  - ignore_non_alphabet [可选] (format: bool) 忽略 0/1 之外的字符而非报错（默认 false）
```

### binary:encode

```text
操作: dpa:binary:encode
分类: codec
家族: binary
动作: encode
级别: primary
输入: raw
输出: utf8
说明: 字节转二进制（每字节 8 位，可配置分隔符）
参数:
  - delimiter [可选]字节分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none）
```

### brotli:compress

```text
操作: dpa:brotli:compress
分类: codec
家族: brotli
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Brotli 压缩（RFC 7932）
参数:
  - quality [可选]Brotli 质量 0-11（默认：11）
```

### brotli:decompress

```text
操作: dpa:brotli:decompress
分类: codec
家族: brotli
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Brotli 解压（RFC 7932）
参数: 无
```

### bzip2:compress

```text
操作: dpa:bzip2:compress
分类: codec
家族: bzip2
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Bzip2 压缩（libbz2，级别 1-9）
参数:
  - quality [可选]压缩级别（1-9，默认 9）
```

### bzip2:decompress

```text
操作: dpa:bzip2:decompress
分类: codec
家族: bzip2
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Bzip2 解压
参数: 无
```

### charcode:decode

```text
操作: dpa:charcode:decode
分类: codec
家族: charcode
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 码点到 Unicode 字符（十进制/十六进制/八进制/二进制，容忍空白与逗号）
参数:
  - delimiter [可选]剥离输入分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 space；始终容忍空白与逗号）
  - base [可选]输入码点进制：十进制（默认；0x 前缀自动识别）、十六进制、八进制、二进制
```

### charcode:encode

```text
操作: dpa:charcode:encode
分类: codec
家族: charcode
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Unicode 字符转码点（空格分隔十进制）
参数:
  - delimiter [可选]码点分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 space）
  - base [可选]输出进制：十进制（默认）、十六进制（0x 前缀）、八进制或二进制
```

### csv:to-json

```text
操作: dpa:csv:to-json
分类: codec
家族: csv
动作: to-json
级别: primary
输入: utf8
输出: json
说明: 将 CSV（首行为表头）转换为紧凑 JSON 对象数组
参数:
  - delimiter [可选]单元格分隔符（单个字节，默认 ,）
  - format [可选]输出格式：dict（默认）或 array
  - row_delimiter [可选]行分隔符：auto（默认，CRLF 或 LF）、lf 或 crlf
示例：
  (echo a,b; echo 1,2) | dpa op csv:to-json
```

### decimal:decode

```text
操作: dpa:decimal:decode
分类: codec
家族: decimal
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 十进制转字节（空格/逗号分隔，取值 0-255，可配置分隔符）
参数:
  - delimiter [可选]剥离输入分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 space；始终容忍空白）
  - ignore_non_alphabet [可选] (format: bool) 忽略非数字字符而非报错（默认 false）
```

### decimal:encode

```text
操作: dpa:decimal:encode
分类: codec
家族: decimal
动作: encode
级别: primary
输入: raw
输出: utf8
说明: 字节转十进制（可配置分隔符）
参数:
  - delimiter [可选]字节分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 space）
```

### deflate:compress

```text
操作: dpa:deflate:compress
分类: codec
家族: deflate
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 原始 DEFLATE 压缩（RFC 1951，无 zlib/gzip 包装）
参数:
  - level [可选]压缩级别 0-9（默认：6）
```

### deflate:decompress

```text
操作: dpa:deflate:decompress
分类: codec
家族: deflate
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 原始 DEFLATE 解压（RFC 1951，无 zlib/gzip 包装）
参数: 无
```

### ebcdic:decode

```text
操作: dpa:ebcdic:decode
分类: codec
家族: ebcdic
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: EBCDIC 解码（IBM cp037 转 ASCII/Latin-1）
参数: 无
```

### ebcdic:encode

```text
操作: dpa:ebcdic:encode
分类: codec
家族: ebcdic
动作: encode
级别: primary
输入: raw
输出: utf8
说明: EBCDIC 编码（ASCII/Latin-1 转 IBM cp037）
参数: 无
```

### gzip:compress

```text
操作: dpa:gzip:compress
分类: codec
家族: gzip
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: gzip 压缩
参数:
  - level [可选]压缩级别 0-9（默认：6）
  - filename [可选]gzip 头文件名（FNAME），留空则不写文件名字段
  - comment [可选]gzip 头注释（FCOMMENT），留空则不写注释字段
  - timestamp [可选]gzip 头修改时间（Unix 秒），默认不写
  - os [可选]gzip 操作系统字节 0-255（默认 255 未知）
  - fhcrc [可选] (format: bool) 在头部包含文件校验和（FHCRC 标志）
示例：
  压缩并以十六进制查看结果：
```

### gzip:decompress

```text
操作: dpa:gzip:decompress
分类: codec
家族: gzip
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: gzip 解压
参数: 无
```

### hex:decode

```text
操作: dpa:hex:decode
分类: codec
家族: hex
动作: decode
级别: primary
输入: hex
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 十六进制转字节（容忍空白，可配置分隔符）
参数:
  - delimiter [可选]剥离输入分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none；始终容忍空白）
  - ignore_non_alphabet [可选] (format: bool) 丢弃所有非十六进制字符而非报错（默认 false）
示例：
  echo 68656c6c6f | dpa op hex:decode
```

### hex:encode

```text
操作: dpa:hex:encode
分类: codec
家族: hex
动作: encode
级别: primary
输入: raw
输出: hex
输出形态: hex
说明: 字节转 hex（可配置分隔符、大小写与行宽换行）
参数:
  - delimiter [可选]字节分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none）
  - uppercase [可选] (format: bool) 输出大写 hex 数字（默认 false）
  - bytes_per_line [可选]每行字节数（换行）；0 禁用换行，允许 8..=64（默认 0）
示例：
  echo hello | dpa op hex:encode
```

### hexdump:decode

```text
操作: dpa:hexdump:decode
分类: codec
家族: hexdump
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 十六进制转储解码（hexdump -C 行、逗号分隔字节或裸 hex）
参数:
  - delimiter [可选]输入布局：space（默认；带偏移/ASCII 的 hexdump -C 行）、comma（逗号分隔字节，可带 0x）或 none（连续 hex 流）
```

### hexdump:encode

```text
操作: dpa:hexdump:encode
分类: codec
家族: hexdump
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Hexdump 编码（hexdump -C 风格：偏移、十六进制、ASCII）
参数:
  - bytes_per_line [可选]每行字节数，8..=64 且为 8 的倍数（默认 16）
```

### html:decode

```text
操作: dpa:html:decode
分类: codec
家族: html
动作: decode
级别: primary
输入: utf8
输出: utf8
说明: 解码 HTML 实体（常用命名实体 + 数字实体 &#NN; &#xHH;；可切换模式）
参数:
  - mode [可选]实体范围：both（默认）、named（仅命名实体）或 numeric（仅数字实体）
```

### html:encode

```text
操作: dpa:html:encode
分类: codec
家族: html
动作: encode
级别: primary
输入: utf8
输出: utf8
说明: 转义 HTML 特殊字符（& < > \\" '）
参数:
  - encode_all [可选] (format: bool) 将所有非 ASCII 字符编码为十进制数字实体（默认 false）
  - format [可选]实体格式：auto（默认）、named、numeric 或 hex
```

### json:to-csv

```text
操作: dpa:json:to-csv
分类: codec
家族: json
动作: to-csv
级别: primary
输入: json
输出: utf8
说明: 将 JSON 对象数组转换为 CSV（键并集作为表头）
参数:
  - delimiter [可选]单元格分隔符（单个字节，默认 ,）
  - row_delimiter [可选]行分隔符：auto（默认）、lf 或 crlf
  - flatten [可选]将嵌套对象/数组展开为点路径列（true/false，默认 false）
示例：
  echo '[{"a":1,"b":2}]' | dpa op json:to-csv
```

### json:to-xml

```text
操作: dpa:json:to-xml
分类: codec
家族: json
动作: to-xml
级别: primary
输入: json
输出: utf8
说明: JSON 转 XML 文本（键 #text 为文本、@name 为属性、数组重复元素）
参数: 无
```

### json:to-yaml

```text
操作: dpa:json:to-yaml
分类: codec
家族: json
动作: to-yaml
级别: primary
输入: json
输出: utf8
输出形态: yaml
说明: JSON 文档转 YAML 文本
参数: 无
示例：
  echo '{"a":1}' | dpa op json:to-yaml
```

### jwk:to:pem

```text
操作: dpa:jwk:to:pem
分类: codec
家族: jwk
动作: to:pem
级别: shortcut
输入: utf8
输出: utf8
说明: 将 JSON Web Key（JWK，RSA 或 EC 公钥）转换为 PEM 公钥
参数: 无
```

### lzma:compress

```text
操作: dpa:lzma:compress
分类: codec
家族: lzma
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: LZMA / XZ 压缩（格式：xz 或 lzma）
参数:
  - format [可选]容器格式（xz 或 lzma，默认 xz）
```

### lzma:decompress

```text
操作: dpa:lzma:decompress
分类: codec
家族: lzma
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: LZMA / XZ 解压（格式：xz 或 lzma）
参数:
  - format [可选]容器格式（xz 或 lzma，默认 xz）
```

### octal:decode

```text
操作: dpa:octal:decode
分类: codec
家族: octal
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 八进制转字节（每字节 3 位，容忍空白与分隔符）
参数:
  - delimiter [可选]剥离输入分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none；始终容忍空白）
  - ignore_non_alphabet [可选] (format: bool) 忽略 0-7 之外的字符而非报错（默认 false）
```

### octal:encode

```text
操作: dpa:octal:encode
分类: codec
家族: octal
动作: encode
级别: primary
输入: raw
输出: utf8
说明: 字节转八进制（每字节 3 位，可配置分隔符）
参数:
  - delimiter [可选]字节分隔符：none/space/comma/semicolon/colon/newline/crlf（默认 none）
```

### pem

```text
操作: dpa:pem
分类: codec
家族: codec
动作: pem
级别: primary
输入: utf8
输出: utf8
说明: PEM 信封编解码：action=decode 去除 PEM 头并 base64 解码为原始 DER 字节；action=encode 将原始 DER 字节包装为 PEM 块（label 选择类型标签）
参数:
  - action [可选]PEM 操作：decode（默认）/ encode
  - label [可选]PEM 编码时的类型标签（如 PUBLIC KEY / RSA PUBLIC KEY / CERTIFICATE），默认 PUBLIC KEY
```

### pem:to:jwk

```text
操作: dpa:pem:to:jwk
分类: codec
家族: pem
动作: to:jwk
级别: shortcut
输入: utf8
输出: utf8
说明: 将 PEM 公钥（RSA 或 EC）转换为 JSON Web Key（JWK）
参数: 无
```

### pkcs1:to:pkcs8

```text
操作: dpa:pkcs1:to:pkcs8
分类: codec
家族: pkcs1
动作: to:pkcs8
级别: shortcut
输入: utf8
输出: utf8
说明: 将 PKCS#1 RSA PEM 密钥（RSA PRIVATE KEY / RSA PUBLIC KEY）转换为 PKCS#8 PEM（PRIVATE KEY / PUBLIC KEY）
参数: 无
```

### pkcs8:to:pkcs1

```text
操作: dpa:pkcs8:to:pkcs1
分类: codec
家族: pkcs8
动作: to:pkcs1
级别: shortcut
输入: utf8
输出: utf8
说明: 将 PKCS#8 PEM 密钥（PRIVATE KEY / PUBLIC KEY，RSA）转换回 PKCS#1 PEM（RSA PRIVATE KEY / RSA PUBLIC KEY）
参数: 无
```

### pubkey:extract

```text
操作: dpa:pubkey:extract
分类: codec
家族: pubkey
动作: extract
级别: primary
输入: utf8
输出: utf8
说明: 从 X.509 证书或 PKCS#10 CSR 中提取 SubjectPublicKeyInfo，输出为 PEM PUBLIC KEY 块
参数: 无
```

### punycode:decode

```text
操作: dpa:punycode:decode
分类: codec
家族: punycode
动作: decode
级别: primary
输入: utf8
输出: utf8
说明: Punycode 解码（RFC 3492，容忍可选 xn-- 前缀）
参数:
  - use_prefix [可选]要求输入带 xn-- 前缀（严格模式；默认 false）
```

### punycode:encode

```text
操作: dpa:punycode:encode
分类: codec
家族: punycode
动作: encode
级别: primary
输入: utf8
输出: utf8
说明: Punycode 编码（RFC 3492，输入 UTF-8，可选 xn-- 前缀）
参数:
  - use_prefix [可选]添加 xn-- 前缀（默认：false）
```

### qp:decode

```text
操作: dpa:qp:decode
分类: codec
家族: qp
动作: decode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Quoted-printable 解码（RFC 2045，移除软换行）
参数:
  - header_mode [可选] (format: bool) 同时解码 RFC 2047 编码字（=?charset?Q/B?...?=，默认 false）
```

### qp:encode

```text
操作: dpa:qp:encode
分类: codec
家族: qp
动作: encode
级别: primary
输入: raw
输出: utf8
说明: Quoted-printable 编码（RFC 2045，=XX 转义，软换行）
参数:
  - wrap [可选]软换行的行宽；0 表示不换行（默认 76）
  - header_mode [可选] (format: bool) RFC 2047 Q 编码：空格变为 '_'，仅 Q 安全字符直接输出（默认 false）
  - encode_all [可选] (format: bool) 即使非必需也将每个可打印 ASCII 字节做十六进制转义（默认 false）
```

### sm2:pubkey:extract

```text
操作: dpa:sm2:pubkey:extract
分类: codec
家族: sm2
动作: pubkey:extract
级别: shortcut
输入: utf8
输出: utf8
说明: 从私钥提取 SM2 公钥
参数: 无
```

### url:decode

```text
操作: dpa:url:decode
分类: codec
家族: url
动作: decode
级别: primary
输入: utf8
输出: utf8
说明: URL 百分号解码（UTF-8）
参数:
  - use_plus [可选] (format: bool) 将 '+' 解码为空格（application/x-www-form-urlencoded 表单语义，默认 false）
```

### url:encode

```text
操作: dpa:url:encode
分类: codec
家族: url
动作: encode
级别: primary
输入: utf8
输出: utf8
说明: URL 百分号编码（RFC 3986，非保留字符除外）
参数:
  - preserve_unreserved [可选] (format: bool) 保留 RFC 3986 非保留字符 -._~ 不编码（默认 true）
  - use_plus [可选] (format: bool) 将空格编码为 '+' 而非 %20（application/x-www-form-urlencoded；默认 false）
示例：
  echo 'a b&c' | dpa op url:encode
```

### utf16:decode

```text
操作: dpa:utf16:decode
分类: codec
家族: utf16
动作: decode
级别: primary
输入: raw
输出: utf8
说明: UTF-16 字节转 UTF-8（LE/BE，BOM 自动检测）
参数:
  - endian [可选]无 BOM 时的字节序：le/be（默认 le）
  - bom [可选]检测并剥离字节序标记 BOM（默认 true）
```

### utf16:encode

```text
操作: dpa:utf16:encode
分类: codec
家族: utf16
动作: encode
级别: primary
输入: utf8
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: UTF-8 转 UTF-16 字节（LE/BE，可选 BOM）
参数:
  - endian [可选]字节序：le/be（默认 le）
  - bom [可选]写入字节序标记 BOM（默认 false）
```

### utf8:escape

```text
操作: dpa:utf8:escape
分类: codec
家族: utf8
动作: escape
级别: primary
输入: utf8
输出: utf8
说明: 非打印字节百分号转义（%XX；'%' 转义为 '%25'），encode_all 时每个字节都转义；默认保留可打印 ASCII（含空格），与 url:encode 的转义范围不同
参数:
  - encode_all [可选] (format: bool) 将包括可打印 ASCII 在内的每个字节都百分号编码（默认 false）
  - uppercase [可选] (format: bool) 输出大写 hex 数字（默认 true）
```

### utf8:unescape

```text
操作: dpa:utf8:unescape
分类: codec
家族: utf8
动作: unescape
级别: primary
输入: utf8
输出: utf8
说明: 百分号转义（%XX）解码还原原始字节
参数: 无
```

### xml:to-json

```text
操作: dpa:xml:to-json
分类: codec
家族: xml
动作: to-json
级别: primary
输入: utf8
输出: json
输出形态: json
说明: XML 文档转 JSON（属性 @name、文本 #text、重复标签转为数组）
参数: 无
```

### yaml:to-json

```text
操作: dpa:yaml:to-json
分类: codec
家族: yaml
动作: to-json
级别: primary
输入: utf8
输出: json
输出形态: json
说明: YAML 文档转 JSON（解析标量/序列/映射）
参数: 无
示例：
  echo 'a: 1' | dpa op yaml:to-json
```

### zlib:compress

```text
操作: dpa:zlib:compress
分类: codec
家族: zlib
动作: compress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: zlib 压缩
参数:
  - level [可选]压缩级别 0-9（默认：6）
```

### zlib:decompress

```text
操作: dpa:zlib:decompress
分类: codec
家族: zlib
动作: decompress
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: zlib 解压
参数: 无
```

## crypto (30)

### aes:decrypt

```text
操作: dpa:aes:decrypt
分类: crypto
家族: aes
动作: decrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: AES 解密（模式：ecb/cbc/cfb/ofb/ctr/gcm；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；16/24/32 字节对应 AES-128/192/256
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr / gcm，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 16 字节块（gcm 默认 12 字节零 IV）
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式与 gcm 忽略
  - aad [可选] (format: hex-or-utf8) GCM 附加认证数据：'0x..' 按十六进制解析，否则按 UTF-8 字节；可选，默认空
  - tag [可选]GCM 认证标签（16 字节 hex，gcm 解密必需）
  - zero-iv-ok [可选]未提供 iv 时：解密使用 12 字节零 IV 生成的 ct||tag（不安全）。不填则自动拆分 iv||ct||tag
示例：
  用相同密钥/IV 解密十六进制密文：
```

### aes:encrypt

```text
操作: dpa:aes:encrypt
分类: crypto
家族: aes
动作: encrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: AES 加密（模式：ecb/cbc/cfb/ofb/ctr/gcm；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；16/24/32 字节对应 AES-128/192/256
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr / gcm，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 16 字节块（gcm 默认 12 字节零 IV）
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式与 gcm 忽略
  - aad [可选] (format: hex-or-utf8) GCM 附加认证数据：'0x..' 按十六进制解析，否则按 UTF-8 字节；可选，默认空
  - zero-iv-ok [可选]未提供 iv 时：使用 12 字节零 IV（不安全）。默认：随机 12B IV，输出 iv||ct||tag
示例：
  用 16 字节十六进制密钥加密（CBC + 显式 IV）：
```

### blowfish:decrypt

```text
操作: dpa:blowfish:decrypt
分类: crypto
家族: blowfish
动作: decrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Blowfish 解密（模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；4..56 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 8 字节块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### blowfish:encrypt

```text
操作: dpa:blowfish:encrypt
分类: crypto
家族: blowfish
动作: encrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Blowfish 加密（模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；4..56 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 8 字节块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### chacha20

```text
操作: dpa:chacha20
分类: crypto
家族: crypto
动作: chacha20
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: ChaCha20 流加密（对称，再跑一次即解密）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 32 字节
  - nonce [必填] (format: hex-or-utf8) Nonce：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 12 字节
```

### chacha20:decrypt

```text
操作: dpa:chacha20:decrypt
分类: crypto
家族: chacha20
动作: decrypt
级别: primary
说明: ChaCha20 流解密（按对称设计跑两次加密等价于解密）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 32 字节
  - nonce [必填] (format: hex-or-utf8) Nonce：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 12 字节
```

### des3:decrypt

```text
操作: dpa:des3:decrypt
分类: crypto
家族: des3
动作: decrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 3DES-EDE 解密（三密钥；模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 24 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 8 字节块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### des3:encrypt

```text
操作: dpa:des3:encrypt
分类: crypto
家族: des3
动作: encrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 3DES-EDE 加密（三密钥；模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 24 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零 8 字节块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### des:decrypt

```text
操作: dpa:des:decrypt
分类: crypto
家族: des
动作: decrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: DES 解密（模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 8 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### des:encrypt

```text
操作: dpa:des:encrypt
分类: crypto
家族: des
动作: encrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: DES 加密（模式：ecb/cbc/cfb/ofb/ctr；块模式用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 8 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
```

### ecdsa:verify

```text
操作: dpa:ecdsa:verify
分类: crypto
家族: ecdsa
动作: verify
级别: primary
输入: utf8
输出: utf8
说明: 使用 PEM EC 公钥校验输入消息的 ECDSA 签名（DER 或原始 r||s）；输出 true 或 false
参数:
  - key [必填]PEM EC 公钥（PUBLIC KEY，SPKI）
  - digest [可选]哈希：sha256（默认）/ sha384 / sha512
  - signature [必填]签名字节（hex 或 base64）
  - sig_format [可选]签名编码：hex（默认）/ base64
  - sig_type [可选]签名布局：der（默认）/ raw（r||s）
```

### hkdf

```text
操作: dpa:hkdf
分类: crypto
家族: crypto
动作: hkdf
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: HKDF 密钥派生（RFC 5869）
参数:
  - key [可选] (format: hex-or-utf8) 输入密钥材料（IKM）：'0x..' 十六进制或 UTF-8；省略时使用操作输入
  - salt [可选] (format: hex-or-utf8) 盐：'0x..' 十六进制或 UTF-8；空则按 HashLen 取零字节
  - info [可选]上下文/信息字符串（UTF-8）；默认空
  - length [可选]输出密钥材料长度（字节）；默认 32
  - hash [可选]哈希：sha1 / sha256 / sha512；默认 sha256
```

### hmac

```text
操作: dpa:hmac
分类: crypto
家族: crypto
动作: hmac
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: HMAC 摘要（SHA1/SHA256/SHA512）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节
  - algo [可选]摘要算法：sha1 / sha256 / sha512 / sm3 / sha3-256 / sha3-512，默认 sha256
示例：
  使用文本密钥计算 HMAC-SHA256：
```

### pbkdf2

```text
操作: dpa:pbkdf2
分类: crypto
家族: crypto
动作: pbkdf2
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: PBKDF2 密钥派生（HMAC-SHA1/SHA256/SHA512）
参数:
  - key [可选]口令/密码（UTF-8）；省略时使用操作输入
  - salt [可选] (format: hex-or-utf8) 盐：'0x..' 按十六进制解析，否则按 UTF-8；默认空
  - iterations [可选]迭代次数；默认 10000
  - length [可选]派生密钥长度（字节）；默认 32
  - hash [可选]PRF 哈希：sha1 / sha256 / sha512 / sm3 / sha3-256 / sha3-512；默认 sha256
```

### rc4

```text
操作: dpa:rc4
分类: crypto
家族: crypto
动作: rc4
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: RC4 流加密（对称，再跑一次即解密）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节
```

### rc4:decrypt

```text
操作: dpa:rc4:decrypt
分类: crypto
家族: rc4
动作: decrypt
级别: primary
说明: RC4 流解密（按对称设计跑两次加密等价于解密）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节
```

### rsa:verify

```text
操作: dpa:rsa:verify
分类: crypto
家族: rsa
动作: verify
级别: primary
输入: utf8
输出: utf8
说明: 使用 PEM 公钥校验输入消息的 RSA 签名（PKCS#1 v1.5 或 PSS）；输出 true 或 false
参数:
  - key [必填]PEM RSA 公钥（PUBLIC KEY 或 RSA PUBLIC KEY）
  - padding [可选]签名填充：pkcs1v15（默认）/ pss
  - digest [可选]哈希：sha256（默认）/ sha384 / sha512
  - signature [必填]签名字节（hex 或 base64）
  - sig_format [可选]签名编码：hex（默认）/ base64
```

### sm2:verify

```text
操作: dpa:sm2:verify
分类: crypto
家族: sm2
动作: verify
级别: primary
输入: utf8
输出: utf8
说明: 验证 SM2 签名（SM2-with-SM3；默认 distid 1234567812345678）
参数:
  - key [必填]SM2 公钥，PEM 或 DER SPKI 格式
  - digest [可选]待验证的消息摘要（仅支持 sm3）
  - signature [必填]十六进制签名（默认 DER；sig_type=raw 时为 64 字节 r||s）
  - sig_format [可选]签名编码：hex（默认）/ base64
  - sig_type [可选]签名格式：der（默认）/ raw（64 字节 r||s）
  - distid [可选]区分标识（默认 1234567812345678）
```

### sm4:cmac

```text
操作: dpa:sm4:cmac
分类: crypto
家族: sm4
动作: cmac
级别: primary
说明: SM4 CMAC（GM/T 0005-2012，RFC 4493 构造；需密钥）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
```

### sm4:decrypt

```text
操作: dpa:sm4:decrypt
分类: crypto
家族: sm4
动作: decrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SM4 解密（模式：ecb/cbc/cfb/ofb/ctr/gcm；ecb/cbc 用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr / gcm，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
  - aad [可选] (format: hex-or-utf8) 附加认证数据（仅 GCM）
  - tag [可选]认证标签（仅 GCM）
  - zero-iv-ok [可选]未提供 iv 时：解密使用 12 字节零 IV 生成的 ct||tag（不安全）。不填则自动拆分 iv||ct||tag
```

### sm4:encrypt

```text
操作: dpa:sm4:encrypt
分类: crypto
家族: sm4
动作: encrypt
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SM4 加密（模式：ecb/cbc/cfb/ofb/ctr/gcm；ecb/cbc 用 PKCS#7）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - mode [可选]模式：ecb / cbc / cfb / ofb / ctr / gcm，默认 cbc
  - iv [可选] (format: hex-or-utf8) IV/计数器：'0x..' 按十六进制解析，否则按 UTF-8 字节；默认全零块
  - padding [可选]仅 ecb/cbc 的填充：pkcs7 / none，默认 pkcs7；流模式忽略
  - aad [可选] (format: hex-or-utf8) 附加认证数据（仅 GCM）
  - zero-iv-ok [可选]未提供 iv 时：使用 12 字节零 IV（不安全）。默认：随机 12B IV，输出 iv||ct||tag
```

### sm4:mac

```text
操作: dpa:sm4:mac
分类: crypto
家族: sm4
动作: mac
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SM4 MAC（CBC-MAC；需密钥；可选 IV）。安全警告：可变长度消息 + pkcs7 的 CBC-MAC 存在长度扩展/伪造风险，新代码请使用 dpa:sm4:cmac
参数:
  - key [必填] (format: hex-or-utf8) 密钥（16 字节）
  - iv [可选] (format: hex-or-utf8) IV（16 字节，可选）
  - padding [可选]填充模式：zero/pkcs7/none
```

### tea:decrypt

```text
操作: dpa:tea:decrypt
分类: crypto
家族: tea
动作: decrypt
级别: primary
说明: TEA 分组解密（64 位块；填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

### tea:encrypt

```text
操作: dpa:tea:encrypt
分类: crypto
家族: tea
动作: encrypt
级别: primary
说明: TEA 分组加密（64 位块；填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

### xor

```text
操作: dpa:xor
分类: crypto
家族: crypto
动作: xor
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 与密钥循环异或
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节
  - scheme [可选]方案：standard（循环密钥）/ input-delimited（密钥与输入按空白分段，第 i 段用第 i 个密钥）/ input-differential（密钥字节随输入字节更新）/ output-differential（密钥字节随输出字节更新）/ cascade（每字节与下一输入字节异或，末字节与 0 异或），默认 standard
  - null_preserving [可选]为 true 时跳过 0x00 及与当前密钥字节相同的字节（原样保留），默认 false
```

### xor:bruteforce

```text
操作: dpa:xor:bruteforce
分类: crypto
家族: xor
动作: bruteforce
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: XOR 暴力破解（单/双字节密钥，支持已知明文过滤；按文本评分取最优候选）
参数:
  - top [可选]输出候选数量，默认 5
  - sample [可选] (format: hex-or-utf8) 已知明文片段：'0x..' 按十六进制解析，否则按 UTF-8 字节；设置后仅保留与片段前缀匹配的密钥
  - key_length [可选]密钥长度（字节）：1 或 2，默认 1（2 字节暴力破解配合 sample 更快）
  - scheme [可选]解码方案：standard / input-differential / output-differential，默认 standard
  - null_preserving [可选]为 true 时跳过 0x00 及与当前密钥字节相同的字节（原样保留），默认 false
  - sample_offset [可选]已知明文片段与评分窗口在输入中的起始偏移（字节），默认 0
  - print_key [可选] (format: bool) 为 true 时每个候选前输出密钥（0x..），默认 true
  - hex_output [可选] (format: bool) 为 true 时解码结果以十六进制输出而非有损 UTF-8，默认 false
```

### xtea:decrypt

```text
操作: dpa:xtea:decrypt
分类: crypto
家族: xtea
动作: decrypt
级别: primary
说明: XTEA 分组解密（64 位块；填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

### xtea:encrypt

```text
操作: dpa:xtea:encrypt
分类: crypto
家族: xtea
动作: encrypt
级别: primary
说明: XTEA 分组加密（64 位块；填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

### xxtea:decrypt

```text
操作: dpa:xxtea:decrypt
分类: crypto
家族: xxtea
动作: decrypt
级别: primary
说明: XXTEA 分组解密（填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

### xxtea:encrypt

```text
操作: dpa:xxtea:encrypt
分类: crypto
家族: xxtea
动作: encrypt
级别: primary
说明: XXTEA 分组加密（填充：zero/pkcs7/none）
参数:
  - key [必填] (format: hex-or-utf8) 密钥：'0x..' 按十六进制解析，否则按 UTF-8 字节；须为 16 字节
  - padding [可选]填充模式：zero（默认）/ pkcs7 / none
```

## extract (8)

### extract:dates

```text
操作: dpa:extract:dates
分类: extract
家族: extract
动作: dates
级别: primary
输入: utf8
输出: utf8
说明: 提取日期（ISO YYYY-MM-DD 及常见日/月/年格式）
参数:
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:domains

```text
操作: dpa:extract:domains
分类: extract
家族: extract
动作: domains
级别: primary
输入: utf8
输出: utf8
说明: 提取域名（排除纯 IP 地址）
参数:
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
  - underscore [可选] (format: bool) 允许以下划线开头的标签（DMARC/DKIM 记录）
  - filter_ext_tlds [可选] (format: bool) 过滤常见文件扩展名伪 TLD（如 app.js、style.css）：true/false，默认 true
  - extra_tld_blacklist [可选]附加 TLD 黑名单（逗号分隔，忽略大小写）
```

### extract:emails

```text
操作: dpa:extract:emails
分类: extract
家族: extract
动作: emails
级别: primary
输入: utf8
输出: utf8
说明: 提取邮箱地址
参数:
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:hashes

```text
操作: dpa:extract:hashes
分类: extract
家族: extract
动作: hashes
级别: primary
输入: utf8
输出: utf8
说明: 提取哈希摘要（长度档：0/32/40/56/64/96/128；输出附候选算法标注，标注不保证唯一）
参数:
  - length [可选]提取的哈希长度：0（全部）/32/40/56/64/96/128，默认 0
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:ips

```text
操作: dpa:extract:ips
分类: extract
家族: extract
动作: ips
级别: primary
输入: utf8
输出: utf8
说明: 提取 IP 地址（IPv4；可选 IPv6）
参数:
  - ipv6 [可选] (format: bool) 是否同时提取 IPv6 地址：true/false，默认 false
  - remove_local [可选] (format: bool) 排除本地/私有 IPv4 地址：true/false，默认 false
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:mac

```text
操作: dpa:extract:mac
分类: extract
家族: extract
动作: mac
级别: primary
输入: utf8
输出: utf8
说明: 提取 MAC 地址（冒号/连字符/Cisco 点分格式）
参数:
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:strings

```text
操作: dpa:extract:strings
分类: extract
家族: extract
动作: strings
级别: primary
输入: utf8
输出: utf8
说明: 提取可打印 ASCII 字符串（Unix strings 风格）
参数:
  - min [可选]最小字符串长度，默认 4
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

### extract:urls

```text
操作: dpa:extract:urls
分类: extract
家族: extract
动作: urls
级别: primary
输入: utf8
输出: utf8
说明: 提取 URL
参数:
  - display_total [可选] (format: bool) 显示提取到的项目总数：true/false，默认 false
  - sort [可选] (format: bool) 按字母顺序排序结果：true/false，默认 false
  - unique [可选] (format: bool) 去除重复结果：true/false，默认 false
```

## generate (12)

### de:bruijn

```text
操作: dpa:de:bruijn
分类: generate
家族: de
动作: bruijn
级别: primary
输出: utf8
说明: 生成数字 0..k-1 上的 De Bruijn 序列（FKM Lyndon 词构造）
参数:
  - size [可选]字母表大小 k（2-9）
  - order [可选]子串阶数 n（>= 2；k^n <= 50000）
```

### filetime

```text
操作: dpa:filetime
分类: generate
家族: generate
动作: filetime
级别: primary
输出: utf8
说明: 当前 Windows FILETIME（自 1601-01-01 起 100ns 计数；小端 hex）
参数:
  - format [可选]输出格式：hex（小端，默认）/ dec
```

### filetime:from:unix

```text
操作: dpa:filetime:from:unix
分类: generate
家族: filetime
动作: from:unix
级别: variant
输入: utf8
输出: utf8
说明: Unix 时间（s/ms/us）转 Windows FILETIME（自 1601-01-01 起 100ns 计数；小端 hex）
参数:
  - unit [可选]输入单位：s（默认）/ ms / us
  - format [可选]输出格式：hex（小端，默认）/ dec
```

### filetime:to:date

```text
操作: dpa:filetime:to:date
分类: generate
家族: filetime
动作: to:date
级别: shortcut
输入: utf8
输出: utf8
说明: Windows FILETIME（小端 hex '0x..' 或十进制）转 UTC 日期字符串
参数:
  - unit [可选]输入单位：ticks（默认）/ us / ms / s
```

### hotp

```text
操作: dpa:hotp
分类: generate
家族: generate
动作: hotp
级别: primary
输出: utf8
说明: 生成基于 HMAC 的一次性密码（RFC 4226，SHA-1，动态截断）
参数:
  - key [可选]共享密钥（base32，A-Z2-7）；留空则生成随机 20 字节密钥
  - digits [可选]编码长度：6 / 7 / 8（默认 6）
  - counter [可选]计数器值（默认 0）
  - algo [可选]HMAC 算法：sha1（默认）/ sha256 / sha512
```

### prime

```text
操作: dpa:prime
分类: generate
家族: generate
动作: prime
级别: primary
输出: utf8
说明: 生成指定位长的随机可能素数（Miller-Rabin）
参数:
  - bits [可选]位长度（64-4096）
  - grade [可选]加密等级：40 轮（默认 false）
  - rounds [可选]Miller-Rabin 轮数；显式指定时覆盖 grade 默认（默认：grade=true 为 40 轮，否则 24 轮）
  - format [可选]输出格式：decimal（默认）/ hex
```

### random

```text
操作: dpa:random
分类: generate
家族: generate
动作: random
级别: primary
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 生成随机原始字节（不可打印；可管道到 hex/utf8:escape 查看）
参数:
  - bytes [可选]字节数，默认 16
```

### random:hex

```text
操作: dpa:random:hex
分类: generate
家族: random
动作: hex
级别: shortcut
输出: hex
说明: 生成随机字节（hex 字符串）
参数:
  - bytes [可选]字节数，默认 16
示例：
  生成 32 个随机字节的十六进制：
```

### timestamp

```text
操作: dpa:timestamp
分类: generate
家族: generate
动作: timestamp
级别: primary
输出: utf8
说明: 当前 Unix 时间戳（单位：s/ms/us/ns）
参数:
  - unit [可选]s / ms / us / ns；默认 s
```

### timestamp:to:date

```text
操作: dpa:timestamp:to:date
分类: generate
家族: timestamp
动作: to:date
级别: shortcut
输入: utf8
输出: utf8
说明: Unix 时间戳（秒）转 UTC 日期字符串
参数:
  - unit [可选]输入单位：s（默认）/ ms / us / ns
示例：
  将 Unix 时间戳（秒）转换为日期：
```

### totp

```text
操作: dpa:totp
分类: generate
家族: generate
动作: totp
级别: primary
输出: utf8
说明: 生成基于时间的一次性密码（RFC 6238，SHA-1）
参数:
  - key [可选]共享密钥（base32，A-Z2-7）；留空则生成随机 20 字节密钥
  - digits [可选]编码长度：6 / 7 / 8（默认 6）
  - period [可选]时间间隔 T1（秒，默认 30）
  - epoch [可选]时间偏移 T0（Unix 秒，默认 0）
  - time [可选]计算所用 Unix 时间（秒；默认当前时间）
  - algo [可选]HMAC 算法：sha1（默认）/ sha256 / sha512
```

### uuid

```text
操作: dpa:uuid
分类: generate
家族: generate
动作: uuid
级别: primary
输出: utf8
说明: 生成 UUID（RFC 4122；--version 1|3|4|5，默认 4）
参数:
  - version [可选]UUID 版本：1（时间）/ 3（MD5 名称）/ 4（随机，默认）/ 5（SHA-1 名称）
  - namespace [可选]v3/v5 的命名空间 UUID（别名：dns / url / oid / x500）
  - name [可选]v3/v5 的名称
示例：
  生成 v4 UUID：
```

## hash (35)

### adler32

```text
操作: dpa:adler32
分类: hash
家族: hash
动作: adler32
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Adler-32 校验和（RFC 1950；大端 4 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### blake2b:256

```text
操作: dpa:blake2b:256
分类: hash
家族: blake2b
动作: 256
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: BLAKE2b 摘要，256 位输出（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### blake2b:384

```text
操作: dpa:blake2b:384
分类: hash
家族: blake2b
动作: 384
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: BLAKE2b-384 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### blake2b:512

```text
操作: dpa:blake2b:512
分类: hash
家族: blake2b
动作: 512
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: BLAKE2b-512 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### blake2s:256

```text
操作: dpa:blake2s:256
分类: hash
家族: blake2s
动作: 256
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: BLAKE2s-256 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### crc16

```text
操作: dpa:crc16
分类: hash
家族: hash
动作: crc16
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: CRC-16 校验和（变体：arc/modbus/ccitt-false/xmodem/usb/maxim/ccitt-true/kermit/x-25/dnp/buypass/gsm/dect-r/riello/spi-fujitsu/t10-dif/teledisk/genibus/ibm-3740/ibm-sdlc/mcrf4xx/custom；大端 2 字节；hex 请用 dpa:hex:encode）
参数:
  - variant [可选]CRC-16 变体：arc（默认）/ modbus / ccitt-false / xmodem / usb / maxim / ccitt-true / kermit / x-25 / dnp / buypass / gsm / dect-r / riello / spi-fujitsu / t10-dif / teledisk / genibus / ibm-3740 / ibm-sdlc / mcrf4xx / custom
```

### crc32

```text
操作: dpa:crc32
分类: hash
家族: hash
动作: crc32
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: CRC-32 校验和（变体：pkzip/iso-hdlc/bzip2/mpeg-2/posix/xfer/jamcrc/c/d/q/xz/autosar/custom；大端 4 字节；hex 请用 dpa:hex:encode）
参数:
  - variant [可选]CRC-32 变体：pkzip（默认）/ iso-hdlc / bzip2 / mpeg-2 / posix / xfer / jamcrc / c / d / q / xz / autosar / custom
```

### crc32c

```text
操作: dpa:crc32c
分类: hash
家族: hash
动作: crc32c
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: CRC-32C 校验和（变体：castagnoli/iscsi/nvme/custom；大端 4 字节；hex 请用 dpa:hex:encode）
参数:
  - variant [可选]CRC-32C 变体：castagnoli（默认）/ iscsi / nvme / custom
```

### fletcher16

```text
操作: dpa:fletcher16
分类: hash
家族: hash
动作: fletcher16
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Fletcher-16 校验和（大端 2 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### fletcher32

```text
操作: dpa:fletcher32
分类: hash
家族: hash
动作: fletcher32
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Fletcher-32 校验和（大端 4 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### fletcher64

```text
操作: dpa:fletcher64
分类: hash
家族: hash
动作: fletcher64
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Fletcher-64 校验和（小端字累加模 0xFFFFFFFF，8 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### fletcher8

```text
操作: dpa:fletcher8
分类: hash
家族: hash
动作: fletcher8
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Fletcher-8 校验和（半字节累加模 15，1 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### keccak

```text
操作: dpa:keccak
分类: hash
家族: hash
动作: keccak
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Keccak 摘要（变体：224/256/384/512，默认 256；原始字节；hex 请用 dpa:hex:encode）
参数:
  - variant [可选]输出长度：224 / 256 / 384 / 512，默认 256
```

### lm-hash

```text
操作: dpa:lm-hash
分类: hash
家族: hash
动作: lm-hash
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: LM 哈希（大写 14 字节密钥的 DES；原始 16 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### luhn

```text
操作: dpa:luhn
分类: hash
家族: hash
动作: luhn
级别: primary
输入: utf8
输出: utf8
说明: Luhn（模 10）校验：计算校验位、追加校验位或校验号码
参数:
  - mode [可选]模式：check-digit（默认）/ append / verify
```

### md4

```text
操作: dpa:md4
分类: hash
家族: hash
动作: md4
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: MD4 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### md5

```text
操作: dpa:md5
分类: hash
家族: hash
动作: md5
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: MD5 摘要（raw 字节；hex 请用 dpa:hex:encode）
参数: 无
示例：
  计算 MD5 摘要：
```

### nt-hash

```text
操作: dpa:nt-hash
分类: hash
家族: hash
动作: nt-hash
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: NT 哈希（密码 UTF-16LE 的 MD4；原始 16 字节；hex 请用 dpa:hex:encode）
参数: 无
```

### ripemd160

```text
操作: dpa:ripemd160
分类: hash
家族: hash
动作: ripemd160
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: RIPEMD-160 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - size [可选]摘要大小：128 / 160 / 256 / 320（默认 160）
```

### sha1

```text
操作: dpa:sha1
分类: hash
家族: hash
动作: sha1
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA-1 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
```

### sha224

```text
操作: dpa:sha224
分类: hash
家族: hash
动作: sha224
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA-224 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
```

### sha256

```text
操作: dpa:sha256
分类: hash
家族: hash
动作: sha256
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA-256 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
示例：
  计算 SHA-256 摘要（默认输出原始字节；用 --hex 或管道 dpa:hex:encode 查看十六进制）：
```

### sha384

```text
操作: dpa:sha384
分类: hash
家族: hash
动作: sha384
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA-384 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
```

### sha3:224

```text
操作: dpa:sha3:224
分类: hash
家族: sha3
动作: 224
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA3-224 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### sha3:256

```text
操作: dpa:sha3:256
分类: hash
家族: sha3
动作: 256
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA3-256 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### sha3:384

```text
操作: dpa:sha3:384
分类: hash
家族: sha3
动作: 384
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA3-384 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### sha3:512

```text
操作: dpa:sha3:512
分类: hash
家族: sha3
动作: 512
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA3-512 摘要（原始字节；hex 请用 dpa:hex:encode）
参数: 无
```

### sha512

```text
操作: dpa:sha512
分类: hash
家族: hash
动作: sha512
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHA-512 摘要（原始字节；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
```

### shake

```text
操作: dpa:shake
分类: hash
家族: hash
动作: shake
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SHAKE XOF 摘要（变体：128/256，默认 256；原始字节，输出指定长度；hex 请用 dpa:hex:encode）
参数:
  - variant [可选]SHAKE 变体：128 / 256，默认 256
  - length [可选]输出长度（字节），默认 32
```

### sm3

```text
操作: dpa:sm3
分类: hash
家族: hash
动作: sm3
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: SM3 摘要（原始字节；GB/T 32905；hex 请用 dpa:hex:encode）
参数:
  - rounds [可选]摘要迭代次数（对结果重复哈希 N 次，默认 1）
```

### ssdeep

```text
操作: dpa:ssdeep
分类: hash
家族: hash
动作: ssdeep
级别: primary
输入: raw
输出: utf8
说明: ssdeep 模糊哈希（CTPH；文本签名如 3:FJKKIUKact:FHIGi；与 libfuzzy 兼容）
参数: 无
```

### ssdeep:compare

```text
操作: dpa:ssdeep:compare
分类: hash
家族: ssdeep
动作: compare
级别: primary
输入: utf8
输出: utf8
说明: 比较两个 ssdeep 模糊签名，返回 0-100 的相似度分数
参数:
  - delimiter [可选]分隔两个签名的分隔符
```

### whirlpool

```text
操作: dpa:whirlpool
分类: hash
家族: hash
动作: whirlpool
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: Whirlpool 摘要（原始字节，ISO/IEC 10118-3；hex 请用 dpa:hex:encode）
参数: 无
```

### xxhash32

```text
操作: dpa:xxhash32
分类: hash
家族: hash
动作: xxhash32
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: XXHash32 校验和（原始 4 字节，seed 0；hex 请用 dpa:hex:encode）
参数:
  - seed [可选]XXHash32 种子值（默认 0）
```

### xxhash64

```text
操作: dpa:xxhash64
分类: hash
家族: hash
动作: xxhash64
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: XXHash64 校验和（原始 8 字节，seed 0；hex 请用 dpa:hex:encode）
参数:
  - seed [可选]XXHash64 种子值（默认 0）
```

## transform (51)

### atbash

```text
操作: dpa:atbash
分类: transform
家族: transform
动作: atbash
级别: primary
输入: utf8
输出: utf8
说明: Atbash 替换密码（A-Z 映射为 Z-A，a-z 映射为 z-a）
参数: 无
```

### bitwise:and

```text
操作: dpa:bitwise:and
分类: transform
家族: bitwise
动作: and
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位与：每个字节与密钥字节循环相与
参数:
  - key [必填]密钥字节（对输入循环使用）
```

### bitwise:or

```text
操作: dpa:bitwise:or
分类: transform
家族: bitwise
动作: or
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位或：每个字节与密钥字节循环相或
参数:
  - key [必填]密钥字节（对输入循环使用）
```

### bitwise:rotate-left

```text
操作: dpa:bitwise:rotate-left
分类: transform
家族: bitwise
动作: rotate-left
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位循环左移：每个字节循环左移 N 位（1-7）
参数:
  - bits [必填]循环移动位数，1-7
  - carry [可选] (format: bool) 带进位旋转（9 位），默认 false
```

### bitwise:rotate-right

```text
操作: dpa:bitwise:rotate-right
分类: transform
家族: bitwise
动作: rotate-right
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位循环右移：每个字节循环右移 N 位（1-7）
参数:
  - bits [必填]循环移动位数，1-7
  - carry [可选] (format: bool) 带进位旋转（9 位），默认 false
```

### bitwise:shift-left

```text
操作: dpa:bitwise:shift-left
分类: transform
家族: bitwise
动作: shift-left
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位左移：每个字节左移 N 位（1-7，低位补零）
参数:
  - bits [必填]移动位数，1-7
```

### bitwise:shift-right

```text
操作: dpa:bitwise:shift-right
分类: transform
家族: bitwise
动作: shift-right
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位右移：每个字节右移 N 位（1-7，高位补零）
参数:
  - bits [必填]移动位数，1-7
  - mode [可选]移位模式：logical / arithmetic，默认 logical
```

### bitwise:xor

```text
操作: dpa:bitwise:xor
分类: transform
家族: bitwise
动作: xor
级别: shortcut
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位异或：每个字节与密钥字节循环异或；dpa:xor（standard 方案、UTF-8 密钥）的快捷方式
参数:
  - key [必填]密钥字节（对输入循环使用）
```

### byteswap

```text
操作: dpa:byteswap
分类: transform
家族: transform
动作: byteswap
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按宽度字节组交换字节序（2/4/8；尾部字节保持不变）
参数:
  - width [可选]分组宽度（字节）：2/4/8，默认 4
```

### count

```text
操作: dpa:count
分类: transform
家族: transform
动作: count
级别: primary
输入: utf8
输出: utf8
说明: 统计子串出现次数（不重叠）
参数:
  - mode [可选]统计模式：substring（默认）或 lines（类似 wc -l）
  - sub [可选]要统计的子串（字节序列）
示例：
  统计行数（wc -l 风格）：
  dpa op count --mode lines words.txt
```

### dedup

```text
操作: dpa:dedup
分类: transform
家族: transform
动作: dedup
级别: primary
输入: utf8
输出: utf8
说明: 合并连续重复字节（游程去重）
参数: 无
```

### defang:ip

```text
操作: dpa:defang:ip
分类: transform
家族: defang
动作: ip
级别: primary
输入: utf8
输出: utf8
说明: 去毒化 IPv4 地址（点号变为 [.]）
参数: 无
```

### defang:ipv6

```text
操作: dpa:defang:ipv6
分类: transform
家族: defang
动作: ipv6
级别: primary
输入: utf8
输出: utf8
说明: 去毒化 IPv6 地址（冒号变为 [:]）
参数: 无
```

### defang:url

```text
操作: dpa:defang:url
分类: transform
家族: defang
动作: url
级别: primary
输入: utf8
输出: utf8
说明: 去毒化 URL（http 变为 hxxp，点号变为 [.]）
参数:
  - escape_dots [可选]转义点号（默认 true；false 保留点号原样）
  - escape_http [可选]转义 http（默认 true；http/https 变为 hxxp/hxxps）
  - escape_scheme [可选]转义 ://（默认 false；true 将 :// 变为 [://]）
  - process [可选]处理模式：everything（整个输入）/ urls（仅 URL 片段）/ domains（先 URL 再独立域名）
```

### drop:bytes

```text
操作: dpa:drop:bytes
分类: transform
家族: drop
动作: bytes
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 丢弃前 N 字节
参数:
  - n [必填]丢弃的字节数
  - offset [可选]开始丢弃的字节偏移，默认 0
  - per_line [可选] (format: bool) 按行应用，默认 false
```

### filter

```text
操作: dpa:filter
分类: transform
家族: transform
动作: filter
级别: primary
输入: utf8
输出: utf8
说明: 筛选包含子串的行
参数:
  - sub [必填]保留行必须包含的子串
  - regex [可选] (format: bool) 将 sub 视为正则表达式，默认 false
  - invert [可选] (format: bool) 保留不匹配的行，默认 false
```

### head

```text
操作: dpa:head
分类: transform
家族: transform
动作: head
级别: primary
输入: utf8
输出: utf8
说明: 取前 N 行
参数:
  - n [必填]要保留的行数（亦可用 -n / --lines）
```

### json:get

```text
操作: dpa:json:get
分类: transform
家族: json
动作: get
级别: primary
输入: json
输出: utf8
说明: 按路径提取 JSON 字段
参数:
  - path [必填]字段路径，如 a.b[0].c；支持 . 与 [N] 索引
```

### json:minify

```text
操作: dpa:json:minify
分类: transform
家族: json
动作: minify
级别: primary
输入: json
输出: json
输出形态: json
说明: JSON 压缩为单行
参数: 无
```

### json:pretty

```text
操作: dpa:json:pretty
分类: transform
家族: json
动作: pretty
级别: primary
输入: json
输出: json
输出形态: json
说明: JSON 美化（2 空格缩进）
参数:
  - indent [可选]缩进字符串、"tab" 或空格数 0-32（默认两个空格）
示例：
  echo '{"a":1}' | dpa op json:pretty
```

### lower

```text
操作: dpa:lower
分类: transform
家族: transform
动作: lower
级别: primary
输入: utf8
输出: utf8
说明: ASCII 转小写（非 ASCII 字节不变）
参数: 无
```

### not

```text
操作: dpa:not
分类: transform
家族: transform
动作: not
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 按位取反（反转每个字节）
参数: 无
```

### rail-fence:decode

```text
操作: dpa:rail-fence:decode
分类: transform
家族: rail-fence
动作: decode
级别: primary
输入: utf8
输出: utf8
说明: 栅栏密码解码（锯齿形换位）
参数:
  - rails [可选]栅栏行数（默认 3）
  - offset [可选]布局前明文旋转偏移（默认 0）
```

### rail-fence:encode

```text
操作: dpa:rail-fence:encode
分类: transform
家族: rail-fence
动作: encode
级别: primary
输入: utf8
输出: utf8
说明: 栅栏密码编码（锯齿形换位）
参数:
  - rails [可选]栅栏行数（默认 3）
  - offset [可选]布局前明文旋转偏移（默认 0）
```

### regex:match

```text
操作: dpa:regex:match
分类: transform
家族: regex
动作: match
级别: primary
输入: utf8
输出: utf8
说明: 正则匹配，返回全部命中（每行一条）
参数:
  - pattern [可选]正则表达式（Rust 语法）
  - builtin [可选]内置正则模板（ipv4/ipv6/email/url/domain/windows_path/unix_path/mac/uuid/date_ymd/date_dmy/date_mdy/strings）
```

### regex:replace

```text
操作: dpa:regex:replace
分类: transform
家族: regex
动作: replace
级别: primary
输入: utf8
输出: utf8
说明: 正则替换全部命中
参数:
  - pattern [必填]正则表达式（Rust 语法）
  - replacement [必填]替换文本，支持 \ 捕获组
  - builtin [可选]内置正则模板（ipv4/ipv6/email/url/domain/windows_path/unix_path/mac/uuid/date_ymd/date_dmy/date_mdy/strings）
```

### remove:null

```text
操作: dpa:remove:null
分类: transform
家族: remove
动作: null
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 移除输入中的所有 NUL（0x00）字节
参数: 无
```

### replace

```text
操作: dpa:replace
分类: transform
家族: transform
动作: replace
级别: primary
输入: utf8
输出: utf8
说明: 替换子串（UTF-8 字节序列）
参数:
  - from [必填]被替换的内容
  - to [必填]替换成的内容
示例：
  替换每行第一个匹配：
  dpa op replace --pattern foo --replacement bar words.txt
```

### reverse

```text
操作: dpa:reverse
分类: transform
家族: transform
动作: reverse
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 反转字节序列
参数:
  - mode [可选]模式：bytes / chars / lines，默认 bytes
```

### rot13

```text
操作: dpa:rot13
分类: transform
家族: transform
动作: rot13
级别: primary
输入: utf8
输出: utf8
说明: ROT13 凯撒位移（仅 ASCII 字母）
参数:
  - amount [可选]位移量 1-25，默认 13
  - rot_lower [可选] (format: bool) 旋转小写字母，默认 true
  - rot_upper [可选] (format: bool) 旋转大写字母，默认 true
  - rot_numeric [可选] (format: bool) 旋转数字，默认 false
```

### rot13:bruteforce

```text
操作: dpa:rot13:bruteforce
分类: transform
家族: rot13
动作: bruteforce
级别: primary
输入: utf8
输出: utf8
说明: ROT13 暴力破解（全部 25 种凯撒位移；按文本评分取最优候选）
参数:
  - top [可选]输出候选数量，默认 5
  - sample_length [可选]样本长度（字节，默认整个输入）
  - sample_offset [可选]样本偏移（字节，默认 0）
  - known_plaintext [可选]仅保留输出包含该子串的位移
```

### rot47

```text
操作: dpa:rot47
分类: transform
家族: transform
动作: rot47
级别: primary
输入: utf8
输出: utf8
说明: ROT47 位移（ASCII 33..126）
参数:
  - amount [可选]位移量，默认 47
```

### sets:difference

```text
操作: dpa:sets:difference
分类: transform
家族: sets
动作: difference
级别: primary
输入: utf8
输出: utf8
说明: 差集：集合 A 减集合 B（输入 A<sep>B）
参数:
  - separator [可选]Separator between the two sets, default '\n\n'
  - item_separator [可选]集合内项目分隔符，默认 '\n'
```

### sets:intersection

```text
操作: dpa:sets:intersection
分类: transform
家族: sets
动作: intersection
级别: primary
输入: utf8
输出: utf8
说明: 交集：两个行集合取交集（输入 A<sep>B）
参数:
  - separator [可选]Separator between the two sets, default '\n\n'
  - item_separator [可选]集合内项目分隔符，默认 '\n'
```

### sets:union

```text
操作: dpa:sets:union
分类: transform
家族: sets
动作: union
级别: primary
输入: utf8
输出: utf8
说明: 并集：两个行集合取并集（输入 A<sep>B，行按原顺序保留）
参数:
  - separator [可选]Separator between the two sets, default '\n\n'
  - item_separator [可选]集合内项目分隔符，默认 '\n'
```

### sort

```text
操作: dpa:sort
分类: transform
家族: transform
动作: sort
级别: primary
输入: utf8
输出: utf8
说明: 按行字母序排序（alpha，默认）；numeric / ip / length / 原始字节序（bytes）通过 --type 选择
参数:
  - type [可选]排序类型：alpha（默认）/ numeric / ip / length / bytes
示例：
  按行字母序排序：
  dpa op sort words.txt
  按数值排序：
  dpa op sort --type numeric numbers.txt
```

### split

```text
操作: dpa:split
分类: transform
家族: transform
动作: split
级别: primary
输入: utf8
输出: utf8
说明: 按分隔符拆分输入（每段一行）
参数:
  - delimiter [必填]要拆分到的分隔符字符串
  - join [可选]拆分段之间的连接符，默认 '\n'
```

### strip:ethernet

```text
操作: dpa:strip:ethernet
分类: transform
家族: strip
动作: ethernet
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 剥离以太网头，保留载荷
参数: 无
```

### strip:ipv4

```text
操作: dpa:strip:ipv4
分类: transform
家族: strip
动作: ipv4
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 剥离 IPv4 头，保留载荷
参数: 无
```

### strip:ipv6

```text
操作: dpa:strip:ipv6
分类: transform
家族: strip
动作: ipv6
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 剥离 IPv6 头，保留载荷
参数: 无
```

### strip:tcp

```text
操作: dpa:strip:tcp
分类: transform
家族: strip
动作: tcp
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 剥离 TCP 头，保留载荷
参数: 无
```

### strip:udp

```text
操作: dpa:strip:udp
分类: transform
家族: strip
动作: udp
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 剥离 UDP 头，保留载荷
参数: 无
```

### substitute

```text
操作: dpa:substitute
分类: transform
家族: transform
动作: substitute
级别: primary
输入: utf8
输出: utf8
说明: 按位置对应关系替换字节（明文字母表/密文字母表；支持 a-z 范围与换行、制表、反斜杠、十六进制转义）
参数:
  - from [必填]要被替换的字节（支持范围与转义，如 a-zA-Z）
  - to [必填]替换成的字节，与 from 按位置对应
  - ignore_case [可选] (format: bool) 忽略大小写映射并保留输入大小写，默认 false
```

### swapcase

```text
操作: dpa:swapcase
分类: transform
家族: transform
动作: swapcase
级别: primary
输入: utf8
输出: utf8
说明: 交换 ASCII 字母大小写（a-z <=> A-Z；其它字节不变）
参数: 无
```

### tail

```text
操作: dpa:tail
分类: transform
家族: transform
动作: tail
级别: primary
输入: utf8
输出: utf8
说明: 取最后 N 行
参数:
  - n [必填]要保留的行数（亦可用 -n / --lines）
```

### take:bytes

```text
操作: dpa:take:bytes
分类: transform
家族: take
动作: bytes
级别: primary
输入: raw
输出: raw
输出为原始二进制（不可打印）；可管道到 hex:encode / utf8:escape 查看。
说明: 取前 N 字节
参数:
  - n [必填]保留的字节数
  - start [可选]开始截取的字节偏移，默认 0
  - per_line [可选] (format: bool) 按行应用，默认 false
```

### trim

```text
操作: dpa:trim
分类: transform
家族: transform
动作: trim
级别: primary
输入: utf8
输出: utf8
说明: 去除首尾空白字节
参数: 无
```

### unique

```text
操作: dpa:unique
分类: transform
家族: transform
动作: unique
级别: primary
输入: utf8
输出: utf8
说明: 字节去重，保留首次出现顺序
参数:
  - separator [可选]行/项目去重的项目分隔符，默认空（字节级）
  - display_count [可选] (format: bool) 为每个唯一项前置出现次数，默认 false
示例：
  去除相邻重复行：
  dpa op unique words.txt
```

### upper

```text
操作: dpa:upper
分类: transform
家族: transform
动作: upper
级别: primary
输入: utf8
输出: utf8
说明: ASCII 转大写（非 ASCII 字节不变）
参数:
  - mode [可选]模式：all / words / sentences / paragraphs，默认 all
```

### vigenere:decode

```text
操作: dpa:vigenere:decode
分类: transform
家族: vigenere
动作: decode
级别: primary
输入: utf8
输出: utf8
说明: 维吉尼亚密码解码（ASCII 字母，密钥循环）
参数:
  - key [必填]密钥词（仅 ASCII 字母）
```

### vigenere:encode

```text
操作: dpa:vigenere:encode
分类: transform
家族: vigenere
动作: encode
级别: primary
输入: utf8
输出: utf8
说明: 维吉尼亚密码编码（ASCII 字母，密钥循环）
参数:
  - key [必填]密钥词（仅 ASCII 字母）
```
