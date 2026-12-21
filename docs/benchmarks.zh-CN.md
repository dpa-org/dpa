# 性能基线

若干代表性操作的单次实测数据（测试环境：Windows 11，x86_64）。用于发现性能回归的
基线，不是正式基准套件：每个数字是一次 `dpa op` 调用的墙钟时间，包含进程启动与
32 MiB 输入文件的磁盘读写。

| 操作 | 输入 | 耗时 | 吞吐 |
|---|---|---|---|
| `dpa:sha256` | 32 MiB 随机数据 | 94 ms | 约 340 MB/s |
| `dpa:hex:encode` | 32 MiB 随机数据 | 176 ms | 约 182 MB/s |
| `dpa:base64:encode` | 32 MiB 随机数据 | 107 ms | 约 299 MB/s |
| `dpa:gzip:compress` | 32 MiB 随机数据 | 761 ms | 约 42 MB/s |
| `dpa:aes:encrypt`（`--mode ctr`，128 位密钥，显式 IV） | 32 MiB 随机数据 | 105 ms | 约 305 MB/s |
| `dpa:xor`（`--key 0x2a`） | 32 MiB 随机数据 | 106 ms | 约 302 MB/s |

复现方式（PowerShell，在仓库根目录）：

```powershell
# 把 32 MiB 随机字节写入临时文件，然后例如：
.\target\release\dpa.exe op sha256 <输入文件> -o <输出文件>
```

说明：

- 数据测于 `1.0.0-rc3` 一线（release 配置：`opt-level = 3`、thin LTO、
  `codegen-units = 1`、strip），单次运行、页缓存已热。数字按数量级基线看待。
- 未在此记录内存峰值；流式管线把内存限制在一个数据块加必要的缓冲步骤内
  （见 README「流式执行」）。
- 某操作的实现发生变化时，重新测量并更新本文。