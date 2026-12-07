# SQG-256: A Bitcoin-Profiled Stateless Hash-Based Signature Scheme

**SoloPool QuantumGuard — Whitepaper, version 1 (draft, December 2026)**

*Protect the Chain. Preserve the Hash. Prepare for Quantum.*

> **Status: experimental research. No independent cryptographic review has taken place.**
> Nothing in this document is a security guarantee. Do not use SQG-256 with real funds or on any mainnet.

Every statement in this paper is labelled as one of:
**[P]** proven in the cited literature, or verified by test vectors in this repository;
**[M]** measured on the hardware stated in §11;
**[A]** an assumption;
**[O]** an open question.

---

## Abstract

SQG-256 is a profile of the stateless hash-based signature scheme SLH-DSA (FIPS 205, SHA-2 instantiation, security category 1) for UTXO blockchains with SHA-256 proof of work. It runs the FIPS 205 algorithms unmodified. What it adds is a Bitcoin-specific choice of parameters that bounds the number of signatures per key (2^20 for the standard set *L1*, 2^10 for the compact set *L1C*), a seed-based key derivation, and a domain-separation profile. With these choices, signatures shrink from 7,856 bytes (SLH-DSA-SHA2-128s) to 3,888 / 3,184 bytes, and verification becomes 3.5–5.5× cheaper, while the security argument of SLH-DSA carries over parameter by parameter [P][M]. Keys are 32 bytes. Because the scheme is stateless, a restored wallet backup cannot cause catastrophic key reuse; exceeding the signature budget degrades security gradually [P].

The idea of lowering the SPHINCS+ signature bound for Bitcoin, and a detailed parameter analysis including further optimisations, was published by Kudinov and Nick [17, 18]. SQG-256 is **not a new scheme**: it is an independent, FIPS-205-compatible instantiation of that idea, with an implementation, a test suite and a Bitcoin Core integration.

We provide a C++20 library with a stable C API, a command-line tool, a Python reference implementation, and a soft-fork patch for Bitcoin Core v32.1. The patch adds an `OP_CHECKSIGSQG` opcode (an OP_SUCCESSx byte) to tapscript and validates BIP-360-draft Pay-to-Merkle-Root outputs. It was tested on regtest. On a 2-vCPU cloud VM, verifying one SQG-256-L1C signature takes 0.035–0.057 ms, in the same range as ECDSA and Schnorr verification with libsecp256k1 [M]. The cost is size: a one-input, one-output SQG transaction is 909 vB, against 111 vB for a Schnorr key-path spend [M].

---

## 1. Motivation

Bitcoin's signatures (ECDSA and BIP-340 Schnorr over secp256k1) rely on the hardness of the elliptic-curve discrete logarithm problem. Shor's algorithm solves that problem in polynomial time on a sufficiently large fault-tolerant quantum computer [P]. Bitcoin's proof of work (SHA-256d) faces only Grover's quadratic speed-up, which is not considered a practical threat to mining [A].

Hash-based signatures are the most conservative post-quantum option: their security rests only on properties of the hash function [P]. Their drawback is size. The NIST standard SLH-DSA is designed for up to 2^64 signatures per key, a requirement that drives its signature size [P]. A Bitcoin key usually signs once or a handful of times. SQG-256 asks how much of that cost can be recovered by matching the parameters to this usage profile, without inventing new cryptography.

Design goals, in order: (1) no new cryptographic assumptions beyond FIPS 205; (2) fast verification, because every full node verifies every signature (denial-of-service surface); (3) small public keys and signatures; (4) safety under wallet-backup restoration; (5) no change to mining.

**What SQG-256 does not attempt.** It does not invent a hash function or a new signature primitive, and it does not claim the idea of a reduced signature bound (credit: [17, 18]). A Phase-1 study (`research/PHASE1_FEASIBILITY.md`) concluded that a fundamentally new hash-based construction beating the known size/speed trade-offs cannot be justified [A]. The contribution lies in parameter selection, profile, engineering and integration.

## 2. Background and related work

| Scheme | State | Signature (128-bit class) | Remark |
|---|---|---|---|
| Lamport (1979) | one-time | ~8–16 KB | one signature per key |
| WOTS / WOTS+ (Hülsing 2013) | one-time | ~0.5–2 KB | reuse breaks security |
| XMSS (RFC 8391), LMS (RFC 8554), SP 800-208 | stateful | ~2.5 KB | losing state (e.g. restoring a backup) can reuse one-time keys and enable forgery |
| SPHINCS+ / SLH-DSA (FIPS 205) | stateless | 7,856 B (128s), 17,088 B (128f) | up to 2^64 signatures per key |
| Kudinov & Nick, *Hash-based Signature Schemes for Bitcoin* [17, 18] | stateless (SPHINCS+ variants) | ≈ 4,036 B at 2^40, ≈ 3,440 B at 2^30, ≈ 3,128 B at 2^20 signatures, with optimisations (SPHINCS+C, TL-WOTS-TW, PORS+FP) | the direct predecessor of SQG-256's approach; smaller than SQG at equal budget (values as reported in [18]) |
| SHRINCS (cited on bitcoindev [18]) | stateful | ≈ 324 B (as reported in [18]) | much smaller, but requires state management [O] |
| ML-DSA (FIPS 204) | stateless | 2,420 B + 1,312 B public key | lattice assumption, not hash-based |

**Relation to Kudinov & Nick [17, 18].** They proposed lowering the SPHINCS+ bound for Bitcoin and analysed parameter sets with additional optimisations. At 2^20 signatures their optimised variant is about 3,128 bytes, against 3,888 bytes for SQG-256-L1: theirs is roughly 20 % smaller. SQG-256 makes a different trade-off. It keeps the FIPS 205 algorithms **unmodified**, so that audited SLH-DSA implementations, hardware and the NIST test vectors apply directly, and only the parameters change. Adopting their optimisations is an open option [O]. SQG's contribution is engineering and evidence: a tested library, two Bitcoin profiles, a soft-fork patch for Bitcoin Core with regtest results, and measurements. The two-level design (L1 for reusable addresses, L1C for few signatures) also matches a suggestion by G. Maxwell in the same thread [18].

## 3. Mathematical foundations

### 3.1 Notation
`n` is the security parameter in bytes (n = 16). `H_msg`, `PRF`, `PRF_msg`, `F`, `H`, `T_ℓ` are the FIPS 205 functions. `h` is the total hypertree height, `d` the number of layers, `h' = h/d`, `a` the FORS tree height, `k` the number of FORS trees, and `w = 2^lg_w` the Winternitz parameter. `q_s` is the number of signatures made with one key.

### 3.2 Building blocks [P]
- **WOTS+**: `len = len1 + len2` hash chains of length `w − 1`. A signature reveals intermediate chain values. The checksum ensures that no other message digit vector dominates the signed one.
- **XMSS / hypertree**: Merkle trees of WOTS+ public keys, stacked in `d` layers. Each layer certifies the root of the layer below.
- **FORS**: `k` Merkle trees of `2^a` secret values each. A message digest selects one leaf per tree, and the signature reveals those leaves plus their authentication paths. FORS is a few-time signature: security degrades with the number of messages signed under the same FORS instance.
- **Tweakable hashes**: every call binds the public seed and a 32-byte address (ADRS). This defeats multi-target attacks across positions and keys.

### 3.3 Security reduction
The SPHINCS+ framework has a tight security proof in the quantum random oracle model. A gap in the original proof was found and closed by Hülsing and Kudinov (2022) [P]. A forger's success probability is bounded by a sum of terms: the PRF security of `PRF` and `PRF_msg`, the (multi-target) security properties of the tweakable hash functions, and the *interleaved target-subset resilience* of `H_msg`. Only the last term depends on `(h, a, k, q_s)` in a way SQG changes. For a random `H_msg` it is bounded by

```
Pr[forgery] ≤ Σ_{γ≥1} Binom(q_s, 2^{-h})[γ] · (1 − (1 − 2^{-a})^γ)^k
```

where γ is the number of signatures that landed on the same hypertree leaf, i.e. on the same FORS instance [P]. The other terms depend only on `n` and the hash function and are identical to SLH-DSA-SHA2-128s/f [P].

`research/paramcalc.py` evaluates this bound. It reproduces the published SPHINCS+ levels closely: 133.7 bits for 128s, 131.4 for 128f, 193.9 for 192s and 256.0 for 256s at q_s = 2^64. That agreement validates the implementation of the bound, not the bound itself [P].

## 4. Algorithm specification

The normative specification is `specifications/SQG-256-SPEC.md`. The executable reference is `specifications/reference/sqg_ref.py`.

### 4.1 Parameter sets

| | n | h | d | h' | a | k | w | len | m | q_s |
|---|---|---|---|---|---|---|---|---|---|---|
| **SQG-256-L1** (id 0x01) | 16 | 22 | 2 | 11 | 14 | 10 | 16 | 35 | 22 | 2^20 |
| **SQG-256-L1C** (id 0x02) | 16 | 10 | 1 | 10 | 16 | 9 | 16 | 35 | 20 | 2^10 |
| SLH-DSA-SHA2-128s (ref.) | 16 | 63 | 7 | 9 | 12 | 14 | 16 | 35 | 30 | 2^64 |

| | Public key | Secret key | Signature |
|---|---|---|---|
| L1 | 32 B | 64 B | 3,888 B = 16·(1 + 10·15 + 22 + 2·35) |
| L1C | 32 B | 64 B | 3,184 B = 16·(1 + 9·17 + 10 + 35) |

**Selection procedure.** We searched exhaustively over `h, d, a, k` and `lg_w ∈ {4, 8}` for the smallest signature meeting three conditions: a forgery bound ≥ 128 bits at the target q_s, at most 3·10^6 hash calls to sign, and at most about 3,000 hash calls to verify. Scripts: `research/paramcalc.py`, `verifycap.py`, `compact_search.py`.

**Rejected alternative.** A w = 64 variant of L1 would be 3,728 bytes. But FIPS 205 `base_2b` requires `8n` to be divisible by `lg_w`, and 128 is not divisible by 6. Supporting it would need a non-standard padding rule. The chosen w = 16 set is 160 bytes larger, needs roughly 4× fewer verification hashes, and stays algorithm-compatible with FIPS 205 [P].

### 4.2 Hash functions
These are exactly the FIPS 205 §11.2.1 SHA-256 constructions. `PRF`, `F`, `H` and `T` are `Trunc_16(SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ ·))`. `PRF_msg` is HMAC-SHA-256. `H_msg` is MGF1-SHA-256 over `R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M)`. No new hash function is introduced [P].

### 4.3 Key generation
```
seed ≥ 32 secret bytes (OS CSPRNG, or a hardened BIP-32 node)
(SK.seed, SK.prf, PK.seed) = HKDF-SHA-256(seed, salt="SQG-256/v1/keygen",
                                          info = 0x01 ‖ set_id ‖ "SK.seed|SK.prf|PK.seed", 48 bytes)
PK.root = root of the top XMSS tree (FIPS 205 slh_keygen_internal)
PK = PK.seed ‖ PK.root          SK = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root
```
Including `set_id` in `info` means one seed never yields related keys under two parameter sets.

### 4.4 Signature generation
```
ctx  = "SQG" ‖ 0x01 ‖ set_id ‖ app_ctx                 (|ctx| ≤ 255)
M'   = 0x00 ‖ |ctx| ‖ ctx ‖ M                          (FIPS 205 pure mode)
SIG  = slh_sign_internal(M', SK, addrnd ← CSPRNG(16))  (hedged)
require slh_verify_internal(M', SIG, PK)               (verify-after-sign, fault countermeasure)
```
**Implementation note.** The top-layer tree is identical for every signature of a key and consists only of public values, so implementations may cache it. Independent hashes may run interleaved or in parallel threads. Output is bit-identical; the test suite checks this against all vectors [P].

### 4.5 Signature verification
Lengths are checked first. Then the FIPS 205 `slh_verify_internal` algorithm runs on `M'`. Verification is deterministic, involves no secrets, and has a bounded cost (§9.3).

### 4.6 Usage budget [P]
| Signatures per key | L1 bound (bits) | L1C bound (bits) |
|---|---|---|
| 2^6 | — | 143.1 |
| 2^8 | — | 137.4 |
| 2^10 | — | **129.6** |
| 2^12 | — | 119.2 |
| 2^16 | 142.5 | 89.3 |
| 2^20 | **131.5** | — |
| 2^24 | 111.8 | — |
| 2^30 | 59.9 | — |

Wallets SHOULD rotate L1 keys after 2^16 signatures and L1C keys after 2^8, and MUST NOT exceed 2^20 / 2^10. Unlike stateful schemes, exceeding the budget lowers the bound gradually. It does not hand the key to an attacker after a single reuse.

## 5. Security model

**Goal.** Existential unforgeability under chosen-message attack (EUF-CMA) for up to q_s signatures per key, at NIST category 1 [A, inherited from FIPS 205].

**Adversary.** Classical or quantum. It sees all public keys and signatures and can request signatures on chosen messages, within the budget. It cannot read secret memory.

**Proven or verified [P]**
- The algorithms are FIPS 205 (the C++ and Python code pass all 132 NIST ACVP SLH-DSA-SHA2-128s/f vectors).
- The security proof of SPHINCS+/SLH-DSA applies with the SQG parameters, and the parameter-dependent term is as in §4.6.
- C++ and Python produce bit-identical SQG keys and signatures (38 SQG vectors including 30 negative cases).

**Assumed [A]**
- SHA-256, truncated to 128 bits, satisfies the FIPS 205 assumptions (PRF, multi-target second-preimage and related properties).
- HKDF-SHA-256 is a secure KDF for the seed derivation.
- The OS CSPRNG is sound for key generation. Signing degrades gracefully if it is not: hedged → deterministic.

**Not claimed [O]**
- Strong unforgeability (SUF-CMA), i.e. non-malleability of signatures.
- Security of the Bitcoin integration beyond the regtest tests (§8).
- An independent re-derivation of the bound in §3.3.

## 6. Quantum attack analysis

| Attack | Effect on SQG-256-L1 / L1C |
|---|---|
| **Shor** | Not applicable. No algebraic structure (no groups, lattices or factoring) [P]. |
| **Grover preimage search** on 128-bit hash outputs | ~2^64 quantum hash evaluations without depth limits. NIST rates this as category 1, comparable to AES-128 key search, because Grover parallelises poorly [A]. |
| **Quantum collision search** (BHT) | ~2^{n·8/3} ≈ 2^43 queries for a generic 128-bit collision, but with ~2^43 quantum memory, which is regarded as impractical. More importantly, SPHINCS+ security does not rest on collision resistance of `F/H/T`: the proof uses (multi-target) second-preimage-type properties [P]. |
| **Grover on the FORS/hypertree term** | Searching for a message whose digest hits revealed FORS leaves gains at most a square root: about 2^65.7 for L1 at q_s = 2^20, the same order as SLH-DSA-128 [A]. |
| **Multi-target attacks** across many keys | Mitigated by per-key `PK.seed` and per-position ADRS (tweakable hashes) [P]. |

**Strict 128-bit post-quantum security** against unbounded-depth Grover requires n = 32. A reserved `L5` set would have ~16 KB signatures. It is not yet specified, because FIPS 205 uses SHA-512 for some functions at categories 3/5 after attacks on the SHA-256 instantiation at those levels (Perlner, Kelsey, Cooper 2022) [O].

## 7. Implementation

- **C++20 library**, stable C API (`include/sqg/sqg.h`), MIT licence, no third-party dependencies. SHA-256 has three backends: portable C++, x86-64 SHA-NI, and ARMv8 SHA-2 (runtime-dispatched, with 2-way interleaving for independent hashes). Multi-threaded signing uses a cached top tree.
- **Security engineering**: length checks before any hashing; constant-time root comparison; zeroization of secrets (`sqg_secure_erase`, zeroizing buffers); OS CSPRNG (getrandom / getentropy / BCryptGenRandom); verify-after-sign; key files created with mode 0600 and never printed by the CLI.
- **Testing**: NIST ACVP vectors (132); SQG vectors (38); 169 unit, property and API-misuse checks; AddressSanitizer, UBSan and ThreadSanitizer clean; libFuzzer with more than 7 million structured mutations of valid signatures, keys, messages and contexts (no wrong acceptance) plus more than 100 million raw inputs. Fuzzing found one undefined-behaviour bug (an untrusted byte converted to a C++ enum), now fixed (`SECURITY.md`).
- **Platforms**: x86-64 (measured), ARM64 (all vectors pass under QEMU; not benchmarked on hardware), Windows/macOS via CI configuration (not executed in this work).

## 8. Blockchain integration

Details are in `adapters/bitcoin-core/DESIGN.md`.

**Output types.**
1. **P2MR** (BIP-360 draft, witness v2, `bc1z…`): a script tree only, with no key path. Its leaf is
   `0x21 ‖ set_id ‖ pk ‖ OP_CHECKSIGSQG`. Once the soft fork is active, this output is quantum-resistant.
2. **P2TR with a hidden SQG leaf**: usable today. It becomes quantum-safe only after a separate soft fork disables key-path spends.

Whether PQ signatures should arrive as a new tapscript operation or as a new output type is being debated on the bitcoindev list [19]. The patch supports both placements: the SQG leaf inside P2TR (tapscript operation) and inside P2MR (output type without key path).

**`OP_CHECKSIGSQG`** uses the OP_SUCCESSx byte `0xde` (provisional) and mirrors BIP-342 `OP_CHECKSIG`. It signs the BIP-342 signature message with `key_version = 0x01` under the SQG context `"bitcoin/tapscript"`. Scripts containing the opcode may carry initial stack elements up to 4,096 bytes. **Why an opcode and not a new key type:** raising the 520-byte element limit for ordinary scripts would be a hard fork. Scripts containing OP_SUCCESSx are unconditionally valid today, so assigning meaning to one is a soft fork [P].

**Consensus changes (soft fork):** P2MR validation; `OP_CHECKSIGSQG`; the larger element limit in scripts using it. **Not changed:** SHA-256d proof of work, block header, nonce, difficulty, ASICs, Stratum V1/V2, `getblocktemplate`, `submitblock`. Paying a coinbase to an SQG address only requires pool software to parse the new address [P: regtest test].

**Regtest results (Bitcoin Core v32.1 + patch) [P][M].**
- Coinbases paid directly to P2MR and P2TR-fallback addresses, both via `generatetoaddress` and via `submitblock`.
- Valid SQG spends accepted by mempool and block.
- Eight invalid variants rejected by both: a modified signature, a truncated signature, a key_version-0 message, another chain's context, a signature for another transaction, a non-committed leaf, the OP_RETURN leaf, and a wrong control-block parity bit.
- Bitcoin Core's `feature_taproot.py`, `feature_block.py`, mempool and RPC tests pass with the patch.

**Findings.**
1. BIP-360 makes a depth-0 (single-leaf) P2MR anyone-can-spend. The test demonstrates spending one without a signature, so the adapter always builds at least two leaves.
2. P2MR outputs are unprotected before activation.
3. P2TR SQG-leaf spends are valid in blocks but non-standard under current mempool policy.

**Migration.** Existing coins move with an ordinary transaction. Coins whose public keys are already exposed (P2PK, reused addresses, P2TR) remain vulnerable until moved [P].

## 9. Performance analysis

### 9.1 Library [M] (2-vCPU Intel Xeon @ 2.1 GHz VM, SHA-NI, GCC 13.3, median of 3 runs)
| Algorithm | pk B | sig B | Keygen ms | Sign ms | Verify ms (range) |
|---|---|---|---|---|---|
| **SQG-256-L1** | 32 | 3,888 | 107 | 90.5 | 0.057–0.090 |
| **SQG-256-L1C** | 32 | 3,184 | 52 | 121.2 | 0.035–0.057 |
| SLH-DSA-SHA2-128s (same code, 1 thread) | 32 | 7,856 | 26 | 227.1 | 0.183–0.228 |
| SLH-DSA-SHA2-128f (same code, 1 thread) | 32 | 17,088 | 0.4 | 10.9 | 0.572–0.614 |
| ECDSA secp256k1 (libsecp256k1 0.2.0) | 33 | ~71 | 0.023 | 0.030 | 0.042–0.062 |
| Schnorr BIP-340 (libsecp256k1 0.2.0) | 32 | 64 | 0.030 | 0.037 | 0.043–0.063 |

SQG signing uses a cached top tree and 2 threads. Single-threaded with the cache, signing takes 125 ms (L1) and 133 ms (L1C). ML-DSA and XMSS were not measured: the comparison library could not be built in the measurement environment [O].

### 9.2 Bitcoin [M] (regtest, `decoderawtransaction`)
| Transaction | vsize |
|---|---|
| P2TR key path (Schnorr), 1 in / 1 out | 111 vB |
| **P2MR + SQG-256-L1C**, 1 in / 1 out | **909 vB** |
| P2TR SQG-256-L1 fallback leaf, 1 in / 1 out | 1,085 vB |
| P2MR + SQG-256-L1C, 20 in / 1 out | 17,164 vB (≈ 858 vB per input) |

A full block of SQG-256-L1C spends would hold about 8× fewer inputs than one of Schnorr key-path spends. Block validation of a 20-input SQG transaction took 0.56–0.64 ms in the patched node (bench log; parallel script checks), i.e. ~0.03 ms per input [M].

### 9.3 Verification cost bound [P]
The count of tweakable-hash calls in verification depends on the message. It was measured at 700–820 for L1 and 420–495 for L1C in samples. The worst case is bounded by `k(a+1) + 1 + d·(len·(w−1) + 1 + h')`: **1,225 for L1 and 690 for L1C**, plus one H_msg. That is the figure that matters for denial-of-service accounting.

## 10. Known limitations

1. **Size.** 3.2–3.9 KB signatures; transactions about 8× larger than Schnorr. Optimised SPHINCS+ variants [17] are about 20 % smaller at the same budget but modify the FIPS 205 algorithms. Inherent to hash-based signatures. Mitigations (a witness discount, aggregation) are consensus questions [O].
2. **Signing speed.** 0.1–0.3 s on desktop CPUs; key generation 0.05–0.11 s. Likely too slow for many hardware wallets today [M][O].
3. **Signature budget.** Wallets must count signatures per key. The library does not.
4. **Category 1 only.** Strict 128-bit post-quantum security (L5) is not specified [O].
5. **No independent review** of the parameters, code or Bitcoin patch. Opcode `0xde` and key_version 0x01 are provisional.
6. **Not measured:** ML-DSA/XMSS comparison, ARM64 hardware, Windows/macOS execution.
7. **Bitcoin:** P2TR fallback spends are non-standard; PSBT fields undefined; ports to BCH/BSV/DigiByte not implemented.
8. **Side channels:** no power or EM analysis; constant-time behaviour was not verified with tools.

## 11. Comparison with existing algorithms

| | SQG-256-L1C | SQG-256-L1 | SLH-DSA-128s | XMSS / LMS | ML-DSA-44 | Schnorr |
|---|---|---|---|---|---|---|
| Assumption | hash | hash | hash | hash | lattice | ECDLP (broken by Shor) |
| State | none | none | none | **required** | none | none |
| Signatures / key | 2^10 | 2^20 | 2^64 | fixed by tree | unlimited | unlimited |
| Public key | 32 B | 32 B | 32 B | ~32–64 B | 1,312 B | 32 B |
| Signature | 3,184 B | 3,888 B | 7,856 B | ~2.5 KB | 2,420 B | 64 B |
| Signature + public key on chain | 3,216 B | 3,920 B | 7,888 B | ~2.5 KB | 3,732 B | 64 B (key in output) |
| Verify (this VM) | 0.04–0.06 ms | 0.06–0.09 ms | 0.18–0.23 ms | not measured | not measured | 0.04–0.06 ms |
| Standardised | profile of FIPS 205 | profile of FIPS 205 | FIPS 205 | SP 800-208 | FIPS 204 | BIP-340 |

Sizes for XMSS/LMS and ML-DSA come from their standards. Their timings were not measured here.

## 12. Reproducibility
Every number in this paper can be regenerated: `research/*.py` (bounds), `ctest` (vectors and tests), `sqg benchmark` and `benchmarks/run_compare.sh` (§9.1), and `adapters/bitcoin-core/functional/feature_sqg_p2mr.py` (§8, §9.2). Raw data: `benchmarks/run2_raw.csv`, `adapters/bitcoin-core/results/`.

## References
1. NIST. *FIPS 205: Stateless Hash-Based Digital Signature Standard.* 2024.
2. NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard.* 2024.
3. NIST. *SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes.* 2020.
4. D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld, P. Schwabe. *The SPHINCS+ Signature Framework.* ACM CCS 2019.
5. A. Hülsing, M. Kudinov. *Recovering the Tight Security Proof of SPHINCS+.* ASIACRYPT 2022.
6. A. Hülsing. *W-OTS+ – Shorter Signatures for Hash-Based Signature Schemes.* AFRICACRYPT 2013.
7. L. Lamport. *Constructing Digital Signatures from a One-Way Function.* SRI, 1979.
8. R. Merkle. *A Certified Digital Signature.* CRYPTO 1989.
9. RFC 8391 (XMSS), RFC 8554 (LMS), RFC 5869 (HKDF), RFC 8017 (MGF1).
10. L. Castelnovi, A. Martinelli, T. Prest. *Grafting Trees: a Fault Attack against the SPHINCS Framework.* PQCrypto 2018.
11. R. Perlner, J. Kelsey, D. Cooper. *Breaking Category Five SPHINCS+ with SHA-256.* PQCrypto 2022.
12. P. Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* 1994/1997.
13. L. Grover. *A Fast Quantum Mechanical Algorithm for Database Search.* STOC 1996.
14. G. Brassard, P. Høyer, A. Tapp. *Quantum Cryptanalysis of Hash and Claw-Free Functions.* LATIN 1998.
15. BIP-340 (Schnorr), BIP-341 (Taproot), BIP-342 (Tapscript), BIP-350 (Bech32m), BIP-360 (draft, Pay-to-Merkle-Root).
16. NIST ACVP-Server SLH-DSA test vectors, github.com/usnistgov/ACVP-Server.
17. M. Kudinov, J. Nick. *Hash-based Signature Schemes for Bitcoin.* IACR ePrint 2025/2203. Scripts: github.com/BlockstreamResearch/SPHINCS-Parameters.
18. M. Kudinov, J. Nick et al. *Hash-Based Signatures for Bitcoin's Post-Quantum Future.* Bitcoin Development Mailing List, thread started 8 Dec 2025 (replies by G. Maxwell, conduition, O. Osuntokun, J. Nick and others).
19. A. Poinsot et al. *In defense of a PQ output type.* Bitcoin Development Mailing List, April 2026.
