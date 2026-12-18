# Benchmark Protocol — PQC-CLM-RFC-0001 (Paper 1)

All published benchmark tables MUST report the following fields without omitting failed runs or warmup discards:

| Field | Requirement |
| --- | --- |
| CPU | Exact model string, ISA, core count, and frequency lock status |
| OS | Kernel/OS release and architecture |
| Build | Toolchain pin, optimization profile, and binary `SHA-512` digest |
| Sample size (`n`) | Exact iteration count after fixed warmup |
| Latency (`p50`, `p99.9`) | Reported in integer nanoseconds or microseconds |
| Memory pages | Resident set pages and peak stack depth |
| Allocations | Hot-path heap allocation count (`0.000 allocs/op` `[TARGET]`) |
| Network | Strictly air-gapped / zero network access for offline replay (`<= 5.0 s` `[TARGET]`) |

## Honesty Rule

Any figure not yet backed by a sealed benchmark run MUST carry `[TARGET]` and MUST NOT be labeled `VERIFIED` or `MEASURED` (`0xE605`).

## Local Reference Microbenchmark Note (Retracted From Replay Claim)

An earlier local `#[test]` microbenchmark (`HEADER_CODEC_MICROBENCH_ONLY`) measured only an L1-resident 192-byte header encode/decode plus 64-byte `SHA-512` chain loop with zero disk I/O, zero `ML-DSA-87` verification, zero `AES-256-GMAC` verification, and coarse 24 MHz clock quantization (`41.67 ns` step). It **does not** satisfy this protocol and **must not** be cited as evidence for the `<= 5.0 s` offline annual replay `[TARGET]`, the `<= 64` trap ceiling `[TARGET]`, or external lab timings. All protocol-compliant replay benchmarks remain unmeasured pending follow-on qualification.
