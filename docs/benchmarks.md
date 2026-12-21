# Performance baseline

Indicative single-run numbers for representative operations, measured on the
test machine (Windows 11, x86_64). They are a baseline for spotting
regressions, not a formal benchmark suite: each number is wall-clock time of one
`dpa op` invocation including process start-up and file I/O on a 32 MiB input.

| Operation | Input | Time | Throughput |
|---|---|---|---|
| `dpa:sha256` | 32 MiB random | 94 ms | ~340 MB/s |
| `dpa:hex:encode` | 32 MiB random | 176 ms | ~182 MB/s |
| `dpa:base64:encode` | 32 MiB random | 107 ms | ~299 MB/s |
| `dpa:gzip:compress` | 32 MiB random | 761 ms | ~42 MB/s |
| `dpa:aes:encrypt` (`--mode ctr`, 128-bit key, explicit IV) | 32 MiB random | 105 ms | ~305 MB/s |
| `dpa:xor` (`--key 0x2a`) | 32 MiB random | 106 ms | ~302 MB/s |

Reproduce (PowerShell, from the repository root):

```powershell
# 32 MiB of random bytes written to a temporary file, then e.g.:
.\target\release\dpa.exe op sha256 <input> -o <output>
```

Notes:

- Measured on the `1.0.0-rc3` line (release profile: `opt-level = 3`, thin LTO,
  `codegen-units = 1`, stripped), single run, warm page cache. Treat the numbers
  as order-of-magnitude baselines.
- Peak memory is not reported here; the streaming pipeline bounds memory by one
  chunk plus any buffering steps (see README, "流式执行").
- Re-measure and update this file when an operation's implementation changes.