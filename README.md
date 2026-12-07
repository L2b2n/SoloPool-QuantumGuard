# SoloPool QuantumGuard – SQG-256 (Experimental)

*Protect the Chain. Preserve the Hash. Prepare for Quantum.*

> ⚠️ **EXPERIMENTAL RESEARCH SOFTWARE.** Not independently reviewed. Never activate on mainnet. Never use with real funds.

SQG-256 is a stateless, hash-based (SHA-256) signature scheme profile for UTXO blockchains such as Bitcoin. It is **not** a new coin and does **not** change SHA-256d mining.

## Idea
SLH-DSA (FIPS 205) is built for up to 2^64 signatures per key. A Bitcoin address signs only a handful. SQG-256 runs the **unmodified FIPS 205 algorithms** with Bitcoin-specific parameters that bound the signatures per key, plus its own key derivation and chain-specific domain separation.

Measured on a 2-vCPU cloud VM with SHA-NI (median of 3 runs, see [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md)):

| | Signature | Public key | Sign | Verify | Budget |
|---|---|---|---|---|---|
| **SQG-256-L1** (reusable addresses, pool payouts) | 3,888 B | 32 B | 90 ms | 0.059 ms | 2^20 signatures |
| **SQG-256-L1C** (normal wallet addresses) | 3,184 B | 32 B | 121 ms | 0.038 ms | 2^10 signatures |
| SLH-DSA-SHA2-128s (NIST standard) | 7,856 B | 32 B | 227 ms | 0.208 ms | 2^64 |
| Schnorr BIP-340 (today, not quantum-safe) | 64 B | 32 B | 0.037 ms | 0.063 ms | unlimited |
| ECDSA secp256k1 (today, not quantum-safe) | ~71 B | 33 B | 0.030 ms | 0.042 ms | unlimited |

Verification is in the same range as today's Bitcoin signatures; the cost is size. Measured on regtest with a patched Bitcoin Core: a 1-in/1-out SQG-256-L1C spend from a P2MR output is **909 vB** vs **111 vB** for a Schnorr key-path spend (8.2×).

## Assurance so far
- C++ library passes **all 132 NIST ACVP SLH-DSA-SHA2-128s/f vectors** (keyGen, sigGen, sigVer; pure + internal) with the SHA-NI, ARMv8 (under QEMU) and portable backends, single- and multi-threaded.
- C++ and the independent Python reference produce **bit-identical** SQG-256 keys and signatures (38 SQG vectors incl. 30 negative cases).
- Unit, property and API-misuse tests (169 checks), clean under ASan + UBSan and ThreadSanitizer.
- Fuzzing: the structured fuzzer mutated valid signatures/keys/messages/contexts 7.1 million times with no wrong acceptance; the raw-input fuzzer ran 100+ million inputs. Fuzzing found one real undefined-behaviour bug (untrusted byte → C++ enum), now fixed.
- **No independent cryptographic review yet.**

## Quick start
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure

./build/sqg selftest
./build/sqg keygen --params L1C --out wallet.key --pub wallet.pub   # key file mode 0600, never printed
./build/sqg sign   --key wallet.key --msg tx.bin --ctx bitcoin/regtest/tx --out tx.sig
./build/sqg verify --pub wallet.pub --sig tx.sig --msg tx.bin --ctx bitcoin/regtest/tx
./build/sqg benchmark

# comparison with ECDSA/Schnorr (needs libsecp256k1-dev)
cmake -S . -B build -DSQG_BUILD_COMPARISON=ON && cmake --build build && benchmarks/run_compare.sh build
```
C API: [`include/sqg/sqg.h`](include/sqg/sqg.h) (example: [`examples/sign_verify.c`](examples/sign_verify.c))

## Credit and related work
The core idea, lowering the SPHINCS+ signature bound for Bitcoin, comes from **Mikhail Kudinov and Jonas Nick** (Blockstream Research): *Hash-based Signature Schemes for Bitcoin*, IACR ePrint 2025/2203, and their bitcoindev thread of December 2025. Their optimised variants are about 20 % smaller than SQG-256 at the same signature budget. SQG-256 deliberately keeps the FIPS 205 algorithms unmodified, and contributes an independent implementation, two Bitcoin profiles, a Bitcoin Core regtest integration and measurements. The output type is BIP-360 (draft) by Hunter Beast, Ethan Heilman and Isabel Foxen Duke. See WHITEPAPER §2.

## Documents
| Document | Content |
|---|---|
| [WHITEPAPER.md](WHITEPAPER.md) | design, security argument, quantum analysis, measured performance, limitations |
| [specifications/SQG-256-SPEC.md](specifications/SQG-256-SPEC.md) | normative specification (+ Python reference) |
| [adapters/bitcoin-core/DESIGN.md](adapters/bitcoin-core/DESIGN.md) | Bitcoin integration, soft-fork analysis, regtest results |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | threat model with mitigation status |
| [docs/REVIEW_GUIDE.md](docs/REVIEW_GUIDE.md) | claims, evidence and open questions for independent reviewers |
| [benchmarks/RESULTS.md](benchmarks/RESULTS.md) | measured results only |
| [research/PHASE1_FEASIBILITY.md](research/PHASE1_FEASIBILITY.md) | Phase 1 study (German) |

## Repository map
| Path | Content |
|---|---|
| `src/hash` | SHA-256: portable, x86-64 SHA-NI, ARMv8 SHA-2 (runtime dispatch, 2-way interleaving) |
| `src/crypto` | HMAC, HKDF, MGF1 |
| `src/signature` | FIPS 205 core: WOTS+, XMSS/Merkle, hypertree, FORS, parameter sets |
| `src/security` | zeroization, constant-time compare, OS CSPRNG |
| `src/sqg_capi.cpp` | C API, SQG profile, verify-after-sign, multi-threaded signer |
| `benchmarks/` | measured results, comparison harness (ECDSA/Schnorr via libsecp256k1) |
| `adapters/bitcoin-core/` | Bitcoin Core patch (P2MR + OP_CHECKSIGSQG, regtest only), Python wallet adapter (address/tree/sighash/signing logic), functional test |
| `docs/` | threat model, review guide |
| `examples/` | C API example |
| `cli/` | `sqg` tool |
| `specifications/` | formal spec + executable Python reference |
| `research/` | Phase 1 feasibility study, parameter search scripts |
| `test-vectors/` | NIST and SQG known-answer tests |
| `fuzzing/` | libFuzzer harnesses |

## Status
- [x] Phase 1 – Research & feasibility
- [x] Phase 2 – Formal specification, Python reference, test vectors
- [x] Phase 3 – C++20 library, C API, `sqg` CLI (x86-64 SHA-NI + portable)
- [x] Phase 4 – 3× faster signing (cache, interleaved SHA, threads), ARMv8 SHA backend, ECDSA/Schnorr comparison, TSan, 7 M fuzz cases. Open: ML-DSA/XMSS numbers, real ARM hardware
- [x] Phase 5 – Bitcoin Core v32.1 regtest integration: BIP-360-draft P2MR + `OP_CHECKSIGSQG` soft-fork patch, P2TR hidden fallback leaf, wallet adapter validated against BIP-341/360 vectors, functional test with real `bitcoind` ([adapters/bitcoin-core](adapters/bitcoin-core/))
- [x] Phase 6 – Whitepaper ([WHITEPAPER.md](WHITEPAPER.md))
- [x] Phase 7 – Review package: threat model, review guide, reproducible evidence. **Independent review itself: not yet done — reviewers welcome.**

## Support the project

Bitcoin donations: **`bc1qh53dqakz39m2n3fd0fxlruh34lek7qp8qn5kyk`**

## License
MIT. Third-party test vectors: see [test-vectors/README.md](test-vectors/README.md).
