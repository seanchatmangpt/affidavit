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

## Local Reference Replay Measurement (Standalone Header Chain + Buffered File Read)

Measured on an idle Apple M3 Max (`Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, OS-managed unlocked frequency, `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, `release (lto=true, codegen-units=1, panic=abort, strip=true)`, `warmup = 32` frames discarded, air-gapped / zero network; buffered tempfile read after `sync_all`, no `F_NOCACHE`/`O_DIRECT`; peak stack depth unmeasured):

- **Binary `SHA-512` (untruncated):** `0e5a16636a5544ad30302254603737e9ccee7cc1abef1d18919c68b9770c26074c5a54e06c22ce9341261f88f5ad2764791f4d76dcc7f09371c018ac694bba73`
- **Scope (explicit):** Standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` chain + `192 B` `AoQ1` header (`4,847 B`/record, `0 B` payload). Excludes `768 B` `PccfV2`, `4,800 B` `AOD2` footer/slab, `SignedErl`, key rotation, and EU/NATO hybrid `SLH-DSA-SHA2-256s` companion signature.
- **`N = 365` daily frames (`1,769,155 B`):** `io_write_us = 15441`, `io_read_us = 301`, `verify_loop_us = 89741`, `total_wall_us = 90043`, `frame_min_ns = 243875`, `frame_mean_ns = 245839`, `frame_p50_ns = 245583`, `frame_p95_ns = 248975`, `frame_p99_ns = 254027`, `frame_p999_ns = 261302`, `frame_max_ns = 262333`, `io_allocs = 1` (`1769155 B`), `loop_allocs = 0`, `loop_deallocs = 0`, `rss_after_case_kib = 7040`
- **`N = 1,000` frames (`4,847,000 B`):** `io_write_us = 7092`, `io_read_us = 620`, `verify_loop_us = 247347`, `total_wall_us = 247968`, `frame_min_ns = 243708`, `frame_mean_ns = 247315`, `frame_p50_ns = 245875`, `frame_p95_ns = 256041`, `frame_p99_ns = 266426`, `frame_p999_ns = 319298`, `frame_max_ns = 367708`, `io_allocs = 1` (`4847000 B`), `loop_allocs = 0`, `loop_deallocs = 0`, `rss_after_case_kib = 16592`
- **RSS attribution:** `rss_before_kib = 3664` -> `7040` (`+3,376 KiB` after `N = 365` archive + IO buffer) -> `16592` (`+9,552 KiB` after `N = 1,000` archive + IO buffer). Both jumps match test-harness buffers retained by the system allocator outside the `0`-alloc verify loop.
- **Honest scope note:** An earlier retracted L1 header-only loop (`333 ns/op`) excluded `ML-DSA-87`, `AES-256-GMAC`, and file I/O and **must not** be cited. At `247315 ns/frame` mean single-threaded, `365` standalone warm-cache header frames take `90043 us`, whereas `100,000` frames would take `~24.7 s` single-threaded (exceeding the `5.0 s` `[TARGET]`). Cold-cache (`F_NOCACHE`/`O_DIRECT`), full `PccfV2`/`AOD2`/`SLH-DSA` layers, peak stack depth, and external lab timings remain unmeasured pending follow-on qualification.

## Honesty Rule

Any figure not yet backed by a sealed benchmark run stays provisional with the target tag and cannot be treated as verified (`0xE605`).
