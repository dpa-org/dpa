# 模糊测试

属性测试随源码运行，仅依赖 stable Rust 工具链，覆盖下列解析与编解码面。

## 背景

`dpa` 在多个位置消费不可信字节：YAML flow 文件、codec 解码路径、ASN.1 / X.509 /
JSON / regex 解析器以及密码学原语。构建、测试与发布门禁只使用 stable，不引入 nightly 依赖。

## 现有覆盖

| 面 | 工具 | 断言内容 |
| --- | --- | --- |
| codec 编解码 | `proptest`（`tests/proptest_parsers.rs`） | hex、base32/45/58/62/64/64url/85、pem、qp、url 满足 `decode(encode(x)) == x` |
| crypto | `proptest`（`tests/proptest_parsers.rs`） | xor 对合、AES-CTR / ChaCha20 / RC4 往返、hash 长度不变量、HMAC 确定性 |
| 解析器 | `proptest`（`tests/proptest_parsers.rs`） | ASN.1、X.509、JSON、PKCS#1<->PKCS#8、regex 对任意字节"绝不 panic" |
| 已知向量 | 普通测试（`tests/proptest_parsers.rs`） | FIPS 180-4 SHA-256、RFC 4231 HMAC-SHA256、NIST SP 800-38A CTR-AES128 |

## 明确不做的事

- build / test / clippy / fmt 门禁不引入 nightly 工具链。
- 库内不放模糊循环：harness（若添加）一律放在 `src/` 之外。
