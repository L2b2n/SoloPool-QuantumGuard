# Measured benchmark results

Only measured numbers are published here. Each run lists its machine; numbers from
different machines are not comparable. Run 2 (Phase 4) supersedes Run 1.

## Run 2 – 2026-12-07, same cloud VM as Run 1 (library 0.4.0)

| | |
|---|---|
| CPU | Intel Xeon @ 2.10 GHz (virtualised, **2 vCPU**), SHA-NI |
| OS / compiler | Linux 6.18, GCC 13.3, `-O3` |
| Comparison libs | libsecp256k1 0.2.0 (Ubuntu package) for ECDSA and BIP-340 Schnorr |
| Command | `benchmarks/run_compare.sh <build> 20 0`, repeated 3×; table shows the median of the 3 runs |
| Method | each algorithm in its own process (peak RSS per algorithm); verify 2,000 iterations per run |
| SQG signing | signer API: cached top tree + 2 threads (`threads = 0` → all cores). SLH-DSA rows: plain single-thread FIPS 205 signing with the same SHA-256 code |

| Algorithm | pk B | sig B | keygen ms | sign ms | verify ms (median) | verify ms (min–max of runs) | verify/s | sign CPU util | peak RSS KiB | tx vB* | tx/block* |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **SQG-256-L1** | 32 | 3,888 | 107.2 | 90.5 | 0.059 | 0.057–0.090 | 16,892 | 1.76 | 4,280 | 1,118 | 894 |
| **SQG-256-L1C** | 32 | 3,184 | 52.4 | 121.2 | 0.038 | 0.035–0.057 | 26,178 | 1.80 | 5,432 | 942 | 1,061 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 26.3 | 227.1 | 0.208 | 0.183–0.228 | 4,810 | 1.00 | 3,464 | 2,110 | 474 |
| SLH-DSA-SHA2-128f | 32 | 17,088 | 0.38 | 10.9 | 0.593 | 0.572–0.614 | 1,687 | 1.00 | 3,464 | 4,418 | 226 |
| ECDSA secp256k1 | 33 | 70 (DER) | 0.023 | 0.030 | 0.042 | 0.042–0.062 | 23,585 | 0.99 | 4,144 | 140 | 7,130 |
| Schnorr BIP-340 | 32 | 64 | 0.030 | 0.037 | 0.063 | 0.043–0.063 | 15,949 | 1.00 | 4,304 | 154 | 6,494 |

ECDSA/Schnorr verify times include parsing the public key (and DER signature). "sign CPU util" = CPU time / wall time while signing (≈ number of busy cores).

\* Size model, not measured: 1 input / 2 outputs at current SegWit weights. SQG/SLH-DSA: P2TR-like outputs, signature + public key in the witness. ECDSA: P2WPKH. Schnorr: P2TR key path.

### Observations (Run 2)
- **Verification per signature is in the same range as today's Bitcoin signatures** on this machine: L1C 0.035–0.057 ms, L1 0.057–0.090 ms vs. ECDSA 0.042–0.062 ms and Schnorr 0.043–0.063 ms. The VM is noisy; differences within this range are not significant.
- The real cost is size: an L1C transaction is ~6.7× larger than a Schnorr transaction (942 vs 154 vB).
- **Signing got ~3× faster than in Run 1** (L1: 297 → 90 ms; L1C: 254 → 121 ms) through (1) caching the top-layer tree in the signer, (2) interleaving two SHA-256 computations on SHA-NI and (3) using both cores. All three produce bit-identical signatures (checked against NIST and SQG vectors).
- With caching but one thread (from `sqg benchmark --threads 2`): L1 125 ms, L1C 133 ms.
- SLH-DSA-128f signs fastest but has the largest signatures and slowest verification.

### Not measured
- ML-DSA-44/65 and XMSS: building liboqs was not possible in this environment, so no ML-DSA/XMSS numbers are published. `benchmarks/compare.cpp` is prepared to add them.
- Real ARM64 hardware: the ARMv8 SHA-2 backend was verified for correctness under QEMU emulation (all NIST and SQG vectors pass), but emulated timings are meaningless and are not reported.
- Machines with more cores: signing uses all cores, so desktops should be faster; not measured here.

---

## Run 1 – 2026-12-07, cloud VM (x86-64), library 0.3.0 (superseded)

| | |
|---|---|
| CPU | Intel Xeon @ 2.10 GHz (virtualised, 2 vCPU, model not exposed), SHA-NI + AVX2 |
| OS / compiler | Linux 6.18, GCC 13.3, `-O3` (CMake Release) |
| Build | `sqg` 0.3.0, single thread |
| Command | `sqg benchmark --iterations 20` / `--iterations 5 --portable` |
| Statistic | median; verify uses 100× more iterations than sign |

### SHA-NI backend

| Algorithm | pk B | sig B | keygen ms | sign ms | verify ms | verify/s | tx vB* | tx/block* |
|---|---|---|---|---|---|---|---|---|
| **SQG-256-L1** | 32 | 3,888 | 122.6 | 297.1 | **0.069** | **14,572** | 1,118 | 894 |
| **SQG-256-L1C** | 32 | 3,184 | 61.7 | 253.5 | **0.049** | **20,537** | 942 | 1,061 |
| SLH-DSA-SHA2-128s | 32 | 7,856 | 33.0 | 244.4 | 0.227 | 4,412 | 2,110 | 474 |
| SLH-DSA-SHA2-128f | 32 | 17,088 | 0.47 | 12.2 | 0.682 | 1,466 | 4,418 | 226 |

### Portable C++ backend (same machine, no SHA instructions)

| Algorithm | keygen ms | sign ms | verify ms | verify/s |
|---|---|---|---|---|
| SQG-256-L1 | 440.7 | 1,066.2 | 0.222 | 4,507 |
| SQG-256-L1C | 192.4 | 785.0 | 0.161 | 6,220 |
| SLH-DSA-SHA2-128s | 160.3 | 857.5 | 0.749 | 1,335 |
| SLH-DSA-SHA2-128f | 1.5 | 40.7 | 2.161 | 463 |

Peak RSS of the benchmark process: ~4.5 MiB.

\* Estimate, not measured: 1 input / 2 outputs, current SegWit weight, signature + public key in the witness. Schnorr (P2TR) for comparison: ~154 vB, ~6,500 tx/block.

### Observations
- Verification: L1 is 3.3× and L1C 4.6× faster than SLH-DSA-128s with the same code and hash backend. A block full of L1 transactions (~894 inputs) verifies in ~62 ms on one core.
- SHA-NI speeds everything up by ~3.2–3.6×.
- **Weak point:** signing takes ~0.25–0.3 s single-threaded, and L1 key generation ~0.12 s. Acceptable for desktop wallets, slow for hardware wallets. Multi-threaded signing and multi-buffer hashing are planned (Phase 4).

### Not yet measured
- ARM64 (the portable backend compiles there; ARMv8 SHA-2 instructions are not yet implemented).
- ECDSA, Schnorr (libsecp256k1), ML-DSA-44/65 (liboqs), XMSS: need external libraries; planned for Phase 4 so that all numbers come from one harness on one machine.
