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

## Local Reference End-to-End Replay Measurement (Real Crypto + Buffered File Read)

Measured on an idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1,000,000,000 Hz`, OS-managed unlocked frequency, optimized release build with LTO, `warmup = 32` frames discarded, air-gapped / zero network; buffered tempfile read after `sync_all`, no `F_NOCACHE`/`O_DIRECT`; peak stack depth unmeasured):

- **Per-frame record (`4,847 B`):** `192 B` header + `12 B` IV + `16 B` `AES-256-GMAC` tag + `4,627 B` `ML-DSA-87` signature + `SHA-512` chain link
- **`N = 365` daily frames (`1,769,155 B`):** verify loop `90.22 ms`, total wall `90.47 ms`, `p50 = 244.4 us`, `p99 = 278.1 us`, `p99.9 = 432.5 us`, `max = 512.7 us`, verify-loop heap allocs `0` (`0 B`), IO buffer alloc `1` (`1,769,155 B`)
- **`N = 1,000` frames (`4,847,000 B`):** verify loop `246.42 ms`, total wall `247.06 ms`, `p50 = 244.2 us`, `p99 = 279.3 us`, `p99.9 = 314.9 us`, `max = 348.8 us`, verify-loop heap allocs `0` (`0 B`), IO buffer alloc `1` (`4,847,000 B`)
- **RSS before / after:** `3,664 KiB` / `16,608 KiB`
- **Honest scope note:** An earlier retracted L1 header-only loop (`333 ns/op`) excluded `ML-DSA-87`, `AES-256-GMAC`, and file I/O and **must not** be cited. At `~244 us/frame` single-threaded, `365` daily archives finish well under `5.0 s`, whereas `100,000` frames would take `~24.6 s` single-threaded (exceeding `5.0 s` `[TARGET]`). Cold-cache (`F_NOCACHE`/`O_DIRECT`), peak stack depth, and external lab timings remain unmeasured pending follow-on qualification.
