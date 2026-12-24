# Edge & Network SRE Brief: `2027-03-15` ECDSA P-256 CA Distrust & Profile `0.20.3` Edge Quarantine

**Audience:** Edge, CDN, Ingress, and Network SRE Teams  
**Track / Standing:** `PAPER_FIRST_PRIVATE_IMPL` · `PARTIAL_ALIVE` (`ga_eligible = false`, `foss_steward_exemption_claimed = false`)  
**Refusal Signal:** `0xEB0A` (`EB0AEdgeTransportViolation`, provisional pending `GENESIS.ttl` ratification)

---

## 1. Executive Summary & Cutover Deadline

On **`2027-03-15`** (`CA-P256-DISTRUST`), public-edge **`ECDSA P-256` CA roots** are rejected at the Affidavit transport admission boundary (`0xEB0A`). To prevent browser/client distrust outages and keep civilian web TLS isolated from internal cryptographic payloads, Affidavit places all public-edge TLS termination inside a quarantined **`0.20.3` edge boundary** (`affidavit-transport-gate`):

- **Allowed edge TLS stacks:** **`OpenSSL >= 3.5.6`** (LTS) or **`4.0.x` / `4.1.x`**.
- **Rejected branches & stacks (`0xEB0A`):** **`OpenSSL 3.6.x`** (`edge_tls_reject_branches = ["3.6"]`), any OpenSSL `< 3.5.6`, pre-release tags (e.g., `-rc1`), `LibreSSL`, `BoringSSL`, `wolfSSL`, and CLI/library version mismatches.
- **Strict perimeter quarantine:** Civilian web TLS (`X25519MLKEM768`) **MUST terminate at the external edge proxy BEFORE internal `AoQ1 v4` frames and Apache Arrow Blackboard slabs**.

---

## 2. Architecture Boundary: Edge TLS vs. Internal `AoQ1 v4` / Arrow Slabs

Civilian web TLS (`X25519MLKEM768`) is explicitly excluded from `affidavit-core` and confined to the external edge proxy. Internal service-to-service transport uses `192 B` `AoQ1 v4` frame prefixes (max `65,536 B` unpadded payload) and `64 B`-aligned Arrow Blackboard slabs (`FLAG_ARROW_SLAB`; unaligned slabs fail with `0xEB10`).

| Boundary / Layer | Required Posture | Rejection Signal |
| --- | --- | --- |
| Public-edge CA root (on/after `2027-03-15`) | Admitted post-cutoff CA only (`ECDSA P-384` / `secp384r1` / `ES384`, `ML-DSA-87`, `ML-DSA-65`, `SLH-DSA-SHA2-256s`, `RSA-3072`, `RSA-4096`, `Ed25519`, `Ed448`) | `0xEB0A` (`P-256`, `prime256`, `secp256r1`, `ES256`, `1.2.840.10045.3.1.7`, `ecdsaWithSHA256`, unknown, or empty); `0xE88B` for malformed `YYYY-MM-DD` |
| Public-edge TLS binary/library | `OpenSSL >= 3.5.6` LTS, `4.0.x`, or `4.1.x`; exact match between CLI and `(Library: ...)` string | `0xEB0A` (`3.6.x`, `< 3.5.6`, `LibreSSL`, pre-releases, multiline strings, mismatch) |
| Edge-to-internal handoff | `outer_tls_terminated == true`; internal cipher in positive allowlist (`AES-256-GCM` or `AES-256-GMAC`) | `0xEB0A` if outer TLS not terminated, cipher empty, or non-allowlisted cipher (e.g., `TLS_AES_128_GCM_SHA256`) |
| Internal IPC / wire boundary | `AoQ1 v4` (`192 B` prefix) + `64 B`-aligned Arrow Blackboard slab (`FLAG_ARROW_SLAB`) | `0xEB10` on misaligned slab (`!= 64 B`) or missing `FLAG_ARROW_SLAB` |

---

## 3. Operational Traps for Edge & Build Hosts

### A. The macOS `/usr/bin/openssl` (`LibreSSL 3.3.6`) Trap

On macOS developer and build/bastion hosts, `/usr/bin/openssl` is **`LibreSSL 3.3.6`**—not OpenSSL. Running unpinned `openssl` from default `PATH` silently invokes `LibreSSL 3.3.6`, which lacks OpenSSL 3.5 LTS posture and immediately triggers **`0xEB0A`** in `check_openssl_version_str` (verified by red-witness `RW-AFF-24`).

- **Mitigation:** Never invoke `/usr/bin/openssl` or rely on bare `openssl` on `PATH`. Pin explicit prefixes such as `/opt/homebrew/opt/openssl@3.5/bin/openssl` (OpenSSL `3.5.9` on local reference hosts) or `/opt/homebrew/opt/openssl@4/bin/openssl` (`4.1.0`), or your Linux distro's verified OpenSSL `>= 3.5.6` LTS package.

### B. The Symlink-Name Trap

Filename and symlink basenames lie in two distinct ways across edge hosts and verification gates:

1. **Binary & `PATH` symlink indirection:** Package managers (such as Homebrew's `/opt/homebrew/opt/openssl@3.5/bin/openssl` -> Cellar target) and host `/usr/local/bin/openssl` shims use symlinks named `openssl`. A binary named `openssl` can point to `LibreSSL 3.3.6`, a disallowed `3.6.x` build, or dynamically link a mismatched `libssl`/`libcrypto` (`(Library: ...)`). `affi-v26-12-18 selftest` therefore calls `canonicalize()` (`openssl_resolved`), clears the environment (`LC_ALL=C`), and checks both the CLI header and `(Library: ...)` version tuple against `>= 3.5.6` / non-`3.6`.
2. **Non-dereferencing filesystem scans:** Directory artifact scanners (`affidavit-cli` legacy scan `0xEB0D`) inspect entry names without following symlinks (`!is_symlink()`). A benign symlink name hides a disallowed target version from filename checks, while a symlink bearing a retired legacy name triggers `0xEB0D` even if its target is inert. Always verify resolved paths and live `version` output—never trust the symlink name.

---

## 4. Honest Scope & Measured Reference Envelope

### Implementation Scope Disclosure

- `affidavit-transport-gate` is a **declarative policy-predicate crate** (`check_openssl_version`, `check_openssl_version_str`, `check_edge_ca_root`, `check_edge_isolation`) with zero live TLS 1.3 or X.509 network I/O inside the crate.
- `affi-v26-12-18 selftest` probes the pinned local `openssl` CLI binary and explicitly reports `linked_runtime_tls=not-checked`; live proxy termination, CA chain rotation, and `X25519MLKEM768` handshake enforcement must be configured and verified directly in your edge proxy (NGINX/Envoy/HAProxy/ingress).

### Internal Verification Performance (Measured vs. `[TARGET]`)

Once traffic passes edge termination into internal `AoQ1 v4` frames, standalone header-chain verification has been measured locally (Apple M3 Max, `Darwin 27.2.0 arm64`, `16` cores, `cntfrq_el0 = 1000000000 Hz`, unlocked frequency, `rustc 1.99.0-nightly (3d6c19bb9 2026-08-11)`, release `lto=true, codegen-units=1, panic=abort, strip=true`, `warmup = 32`, air-gapped buffered tempfile read after `sync_all`, standalone `ML-DSA-87` + `AES-256-GMAC` + `SHA-512` + `192 B` `AoQ1` header at `4,847 B`/record, `0 B` payload):

| Metric / Case | Measured Value | Scope / Status |
| --- | --- | --- |
| `N = 365` standalone header frames (`1,769,155 B`) | `90043 us` total wall; `245583 ns` p50; `261302 ns` p99.9; `0` loop allocs (`io_allocs = 1`, `7040 KiB` RSS) | Measured (`papers/pqc-clm-rfc-0001/benchmark_protocol.md`) |
| `N = 1,000` standalone header frames (`4,847,000 B`) | `247968 us` total wall; `245875 ns` p50; `319298 ns` p99.9; `0` loop allocs (`io_allocs = 1`, `16592 KiB` RSS) | Measured (`papers/pqc-clm-rfc-0001/benchmark_protocol.md`) |
| Edge `X25519MLKEM768` CPS / proxy TLS latency | Unmeasured `[TARGET]` | Not yet benchmarked (`0xE605`) |
| Offline annual chain replay (`<= 5.0 s`) & full `PccfV2`/`AOD2`/`SLH-DSA` | Unmeasured `[TARGET]` | Provisional (`0xE605`; `100,000` single-threaded standalone headers extrapolate to `~24.7 s`) |

---

## 5. SRE Action Checklist Before `2027-03-15`

1. **Audit edge CA roots:** Inventory all public-edge leaf/intermediate/root chains; schedule replacement of any `ECDSA P-256` (`secp256r1` / `prime256v1` / `ES256`) CA roots before `2027-03-15`.
2. **Pin OpenSSL LTS on edge nodes & CI:** Enforce `OpenSSL >= 3.5.6` (or `4.0`/`4.1`); explicitly block `3.6.x` and `/usr/bin/openssl` (`LibreSSL 3.3.6`).
3. **Verify symlink targets, not names:** Resolve canonical binary paths (`realpath` / `canonicalize`) and validate both CLI and `(Library: ...)` version strings before admitting a host.
4. **Enforce edge termination fence:** Configure external edge proxies to terminate `X25519MLKEM768` TLS 1.3 and pass only allowlisted `AES-256-GCM` / `AES-256-GMAC` internal channels into `AoQ1 v4` and `64 B`-aligned Arrow Blackboard consumers.
5. **Wire `0xEB0A` alerts:** Treat any `0xEB0A` refusal from `affi-v26-12-18 selftest` or `affidavit-transport-gate` as a hard deployment blocker.
