# Guide for independent reviewers (Phase 7)

Thank you for looking at SQG-256. This project is **experimental** and asks for scrutiny before
anyone relies on it. This guide lists what we claim, where the evidence lives, and where we
most need review.

## 1. Claims to check

| # | Claim | Evidence | How to reproduce |
|---|---|---|---|
| C1 | The core algorithms are FIPS 205 (SLH-DSA, SHA-2 category 1), unmodified | 132/132 NIST ACVP vectors (C++ and Python), single- and multi-threaded, SHA-NI, ARMv8 (QEMU) and portable backends | `ctest --test-dir build`; `python3 tests/kat/check_acvp.py <ACVP json-files>` |
| C2 | L1 and L1C have ≥ 128-bit classical forgery bounds at q_s = 2^20 / 2^10 | `research/paramcalc.py` (reproduces published SPHINCS+ levels) | `python3 research/paramcalc.py` |
| C3 | The SQG profile (KDF, context, envelope) is implemented identically in C++ and Python | 38 SQG vectors (8 positive, 30 negative) | `python3 tests/kat/gen_vectors.py --check`; `ctest -R kat_sqg` |
| C4 | Caching, interleaving and threads do not change output | bit-identity tests against all vectors | `ctest -R "unit|kat"` |
| C5 | The Bitcoin patch is a soft fork, disabled outside regtest | patch + DESIGN.md §2, §4 | read `adapters/bitcoin-core/patches/0001-sqg-p2mr-regtest.patch` |
| C6 | The patch accepts valid and rejects the tested invalid SQG spends in mempool and blocks | functional test log | `adapters/bitcoin-core/README.md` |
| C7 | The wallet adapter matches BIP-341 / BIP-360 | 102 vector checks | `python3 adapters/bitcoin-core/python/test_bip_vectors.py` |
| C8 | Performance numbers | `benchmarks/RESULTS.md`, raw CSV | `sqg benchmark`; `benchmarks/run_compare.sh` |

## 2. Highest-priority review questions
1. **Parameter security.** Is the interleaved target-subset resilience bound (WHITEPAPER §3.3) correctly applied to `(h, d, a, k) = (22, 2, 14, 10)` and `(10, 1, 16, 9)`? Do d = 1 / small h introduce effects not covered by the SPHINCS+ proof (e.g. multi-target behaviour across the 2^10 leaves of L1C)?
2. **Budget semantics.** Is gradual degradation past q_s correctly characterised? Is 2^10 a sensible budget for single-use Bitcoin addresses?
3. **Profile.** Any weakness in HKDF seed derivation, the context-string format, or omitting the network from the consensus context?
4. **C++ implementation.** Memory safety, constant-time behaviour, threading (`src/signature/slh.cpp`, `src/hash/sha256.cpp`, `src/sqg_capi.cpp`), and the SHA-NI / ARMv8 code paths.
5. **Bitcoin patch.** Soft-fork safety of redefining OP_SUCCESS `0xde` together with the 4,096-byte element exception; the P2MR implementation versus BIP-360; sighash with `key_version = 1`; validation-weight accounting; policy changes; interaction with the script cache.
6. **BIP-360 depth-0 rule.** Should P2MR proposals reconsider anyone-can-spend at depth 0?

## 3. Out of scope / known open items
See WHITEPAPER §10 and docs/THREAT_MODEL.md (status O/P): strict 128-bit PQ (L5), SUF-CMA,
physical side channels, hardware wallets, PSBT, ML-DSA/XMSS measurements, BCH/BSV ports.

## 4. Environment used for the published results
Ubuntu 24.04, GCC 13.3, Clang 18 (fuzzing), 2-vCPU Intel Xeon @ 2.1 GHz (SHA-NI, virtualised),
Bitcoin Core v32.1 (`f0de87f0`), libsecp256k1 0.2.0 (Ubuntu package), QEMU user mode for ARM64.

## 5. Reporting
Security issues: privately via GitHub Security Advisories (see SECURITY.md). Everything else:
GitHub issues. Please state version, parameter set and reproduction steps.
