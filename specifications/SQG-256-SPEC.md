# SQG-256 Specification, Version 1 (Draft)

| | |
|---|---|
| Status | **EXPERIMENTAL DRAFT – not reviewed. Never use with real funds or on mainnet.** |
| Version | 1 (`SQG_VERSION = 0x01`) |
| Parameter sets | `SQG-256-L1` standard (set id `0x01`), `SQG-256-L1C` compact (set id `0x02`). `L5` reserved. |
| Reference code | `specifications/reference/sqg_ref.py` (normative where this text is ambiguous) |
| Test vectors | `test-vectors/sqg256_l1_v1.json`, `test-vectors/sqg256_l1c_v1.json` |

Key words MUST, SHOULD, MAY are used as in RFC 2119.

---

## 1. Design summary

SQG-256 is **SLH-DSA (FIPS 205), SHA-2 instantiation, security category 1, with a Bitcoin-specific parameter set and usage profile.** It uses the FIPS 205 algorithms *without modification*; only the parameters, the key-derivation profile and the context-string format are new.

| Component | Origin |
|---|---|
| WOTS+, XMSS, hypertree, FORS, ADRS, tweakable hashes F/H/T, PRF, PRF_msg, H_msg | FIPS 205, unchanged |
| SHA-256-based instantiation (category 1) | FIPS 205 §11.2.1, unchanged |
| Pure-mode message encoding `0x00 ‖ len(ctx) ‖ ctx ‖ M` | FIPS 205 Alg. 22/24, unchanged |
| Parameter sets `L1` (q_s = 2^20) and `L1C` (q_s = 2^10) | **new in SQG-256** |
| Context-string profile `"SQG" ‖ version ‖ set_id ‖ app_ctx` | **new in SQG-256** |
| HKDF-SHA-256 seed-to-key derivation | **new in SQG-256** (uses RFC 5869) |
| Usage budget and rotation rules | **new in SQG-256** |
| Serialization envelope | **new in SQG-256** |

Prior work: reduced signature bounds for Bitcoin were proposed by Kudinov and Nick (IACR ePrint 2025/2203), including smaller, optimised SPHINCS+ variants. SQG-256 keeps FIPS 205 unmodified (see WHITEPAPER §2).

Rationale: implementations can reuse audited SLH-DSA code paths, and correctness of the shared code is checked against the NIST ACVP vectors (132/132 SLH-DSA-SHA2-128s/f keyGen/sigGen/sigVer cases pass with the reference code).

## 2. Parameter set SQG-256-L1

| Symbol | Value | Meaning |
|---|---|---|
| n | 16 | hash output / security parameter (bytes) |
| h | 22 | total hypertree height |
| d | 2 | hypertree layers |
| h' | 11 | height of each XMSS tree |
| a | 14 | FORS tree height (t = 2^14 leaves) |
| k | 10 | number of FORS trees |
| lg_w | 4 | Winternitz parameter w = 16 |
| len | 35 | WOTS+ chains (len1 = 32, len2 = 3) |
| m | 22 | H_msg output bytes (18 md + 2 idx_tree + 2 idx_leaf) |
| q_s | 2^20 | design signature budget per key |

| Object | Size (bytes) |
|---|---|
| Public key `PK.seed ‖ PK.root` | **32** |
| Secret key `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` | 64 |
| Signature `R ‖ SIG_FORS ‖ SIG_HT` | **3,888** = 16·(1 + 10·15 + 22 + 2·35) |

Comparison (same code, same hash): SLH-DSA-SHA2-128s signature 7,856 B; SLH-DSA-SHA2-128f 17,088 B.

### 2.0 Compact profile SQG-256-L1C (set id 0x02)

For addresses used only a few times (the normal case for HD wallets: one receive, one spend).

| n | h | d | h' | a | k | lg_w | len | m | q_s |
|---|---|---|---|---|---|---|---|---|---|
| 16 | 10 | 1 | 10 | 16 | 9 | 4 | 35 | 20 (18 md + 0 idx_tree + 2 idx_leaf) | 2^10 |

| Object | Size (bytes) |
|---|---|
| Public key | 32 |
| Secret key | 64 |
| Signature | **3,184** = 16·(1 + 9·17 + 10 + 1·35) |

With d = 1, `idx_tree` is always 0 (zero bytes of digest), consistent with FIPS 205 `ceil(0/8) = 0`.

**Profile selection rule (wallet):** single-use or few-use addresses (receive/change) SHOULD use `L1C`; long-lived reusable addresses (pool payout, donation, exchange deposit) MUST use `L1`.

### 2.1 Choice of w = 16 (design decision)
Phase 1 favoured w = 64 (3,728 B). Implementing it showed that FIPS 205 `base_2b` requires 8n to be a multiple of lg_w; 128 is not a multiple of 6, so w = 64 would need a non-standard padding rule and a deviation from FIPS 205. The best w = 16 set under the same signing budget is only 160 B (4 %) larger but needs ~4× fewer hash calls to verify and stays bit-compatible with FIPS 205 algorithms. **w = 16 was therefore chosen.**

### 2.2 Computational cost (counted tweakable-hash calls in the reference code; one SHA-256 compression each, plus a few multi-block T/H_msg calls)

| Operation | L1 (counted) | L1C (counted) | SLH-DSA-128s (analytic) |
|---|---|---|---|
| Key generation | 1,079,295 | 539,647 | ~287,700 |
| Sign | 2,487,218 | 1,719,976 | ~2,186,000 |
| Verify (samples, message-dependent) | **700–820** | **420–495** | ~2,090 |
| Verify, worst-case bound | 1,225 | 690 | — |

Verification is ~2.5–3× (L1) and ~4.5× (L1C) cheaper than SLH-DSA-128s (sampled hash counts), which directly reduces the denial-of-service surface for full nodes. Key generation is ~4× more expensive (one-time per key). Wall-clock benchmarks are deferred to Phase 4; no timing claims are made here.

## 3. Hash functions
Exactly FIPS 205 §11.2.1 (category 1), with `ADRSc` the 22-byte compressed address:

```
PRF(PK.seed, SK.seed, ADRS)      = Trunc_n(SHA-256(PK.seed ‖ 0^{64-n} ‖ ADRSc ‖ SK.seed))
F/H/T_l(PK.seed, ADRS, M)        = Trunc_n(SHA-256(PK.seed ‖ 0^{64-n} ‖ ADRSc ‖ M))
PRF_msg(SK.prf, opt_rand, M)     = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand ‖ M))
H_msg(R, PK.seed, PK.root, M)    = MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), m)
```
No new hash function is introduced. SHA-256d proof-of-work is unrelated and unchanged.

## 4. Core algorithms
`slh_keygen_internal`, `slh_sign_internal`, `slh_verify_internal` and all sub-algorithms are FIPS 205 Algorithms 1–20 instantiated with §2. The message digest is split as:
```
md       = digest[0:18]                     (first k·a = 140 bits used by base_2b)
idx_tree = toInt(digest[18:20]) mod 2^11
idx_leaf = toInt(digest[20:22]) mod 2^11
```

## 5. Key derivation (SQG profile)
```
seed      : ≥ 32 bytes of secret, uniformly random key material
info      = 0x01 (version) ‖ 0x01 (set_id) ‖ "SK.seed|SK.prf|PK.seed"
OKM       = HKDF-SHA-256(IKM = seed, salt = "SQG-256/v1/keygen", info, L = 3n)
SK.seed   = OKM[0:n],  SK.prf = OKM[n:2n],  PK.seed = OKM[2n:3n]
(SK, PK)  = slh_keygen_internal(SK.seed, SK.prf, PK.seed)
```
- `GenerateKeyPair()` = derivation from 32 bytes of OS CSPRNG output.
- Because `set_id` and version are in `info`, one seed never yields the same key under two parameter sets.
- **Wallet backups:** SQG-256 is stateless. Restoring a seed reproduces the key exactly; no state can be lost. The only accounting concern is the usage budget (§8).
- Bitcoin wallets SHOULD obtain `seed` from a hardened BIP-32 node (64 bytes: private key ‖ chain code). The derivation path is not yet assigned and is specified in the Bitcoin adapter document (Phase 5).

## 6. Domain separation (SQG profile)
All signing uses FIPS 205 *pure* mode with context string
```
ctx = "SQG" ‖ 0x01 (version) ‖ set_id ‖ app_ctx          |ctx| ≤ 255  ⇒  |app_ctx| ≤ 250
M'  = 0x00 ‖ |ctx| ‖ ctx ‖ M                               (FIPS 205)
```
`app_ctx` identifies chain and purpose. **Phase 5 decision:** Bitcoin consensus (OP_CHECKSIGSQG) uses
`app_ctx = "bitcoin/tapscript"`, signing the BIP-342 message with key_version 0x01; consensus code
does not know the network name, and cross-network replay is impossible anyway. Forks that share
UTXOs MUST use their own context. See adapters/bitcoin-core/DESIGN.md. Earlier provisional values (superseded for consensus use):

| Use | app_ctx |
|---|---|
| Bitcoin mainnet transaction input | `bitcoin/main/tx` |
| Bitcoin regtest | `bitcoin/regtest/tx` |
| Bitcoin Cash | `bitcoincash/main/tx` |
| DigiByte (SHA-256) | `digibyte/main/tx` |
| Off-chain message signing | `<chain>/<network>/msg` |

Distinct chain tags give **cross-chain replay protection** for keys reused across Bitcoin forks, which classic ECDSA/Schnorr sighashes do not provide by themselves.

## 7. Signing
```
sqg_sign(SK, M, app_ctx):
    addrnd ← CSPRNG(n)                 # hedged mode, MUST be default
    SIG    ← slh_sign_internal(M', SK, addrnd)
    REQUIRE slh_verify_internal(M', SIG, PK)   # verify-after-sign, see §9.4
    return SIG
```
Deterministic signing (`addrnd` absent ⇒ `opt_rand = PK.seed`) MAY be used for test vectors only.

**Implementation note (non-normative).** The top-layer XMSS tree (layer d−1, tree 0) is the same for every signature of a key and consists only of WOTS+ public keys and Merkle nodes, i.e. values that signatures reveal anyway. An implementation MAY cache it, MAY compute independent hashes in parallel or interleaved, and MAY use several threads. None of this changes the output: signatures MUST be bit-identical to the algorithm above (the reference implementation checks this against all test vectors).

## 8. Usage budget
Security of the FORS few-time layer depends on the number of signatures q made with one key (generic forgery bound, see `research/paramcalc.py`):

| Signatures per key | 2^16 | 2^20 | 2^22 | 2^24 | 2^26 | 2^30 |
|---|---|---|---|---|---|---|
| Bound (bits) | 142.5 | **131.5** | 123.2 | 111.8 | 96.9 | 59.9 |

L1C (q_s = 2^10):

| Signatures per key | 2^6 | 2^8 | 2^10 | 2^11 | 2^12 | 2^14 | 2^16 |
|---|---|---|---|---|---|---|---|
| Bound (bits) | 143.1 | 137.4 | **129.6** | 124.8 | 119.2 | 105.5 | 89.3 |

- L1: wallets MUST NOT exceed 2^20 signatures per key and SHOULD rotate keys after 2^16.
- L1C: wallets MUST NOT exceed 2^10 signatures per key and SHOULD rotate keys after 2^8.
- In Bitcoin, addresses are normally single-use, so typical usage is ≪ 2^10 signatures per key.
- Exceeding the budget degrades security gradually; it does not cause immediate key compromise (unlike state loss in XMSS/LMS).

## 9. Security considerations

### 9.1 What is proven / derived
- The SPHINCS+/SLH-DSA security reduction is generic in the parameters. Under the same assumptions as FIPS 205 (PRF security of SHA-256-based PRF, multi-target security of the tweakable hash functions, interleaved target-subset resilience of H_msg), the success probability of a forger is bounded by the sum of the component terms. The parameter-dependent FORS/hypertree term is computed in §8.
- The other terms depend only on n = 16 and are identical to SLH-DSA-SHA2-128s/f.

### 9.2 Assumptions (not proven here)
- SHA-256 behaves as required by the FIPS 205 assumptions when truncated to 128 bits.
- The generic bound formula in `paramcalc.py` closely reproduces the published SPHINCS+ security levels (within a few bits for 128s/128f/192s/256s); an independent recomputation is required before any production claim.

### 9.3 Quantum security level
L1 targets **NIST category 1** (comparable to AES-128 key search). Against Grover the generic preimage cost is ~2^64 quantum hash evaluations without depth limits. A strict 128-bit post-quantum target requires n = 32 (planned `L5`, ~16 KB signatures). Shor's algorithm does not apply: no number-theoretic structure is used.

### 9.4 Implementation attacks
- **Fault attacks** on SPHINCS+-style signing can leak WOTS secrets via a faulty intermediate signature ("grafting trees"). Mitigation: verify-after-sign (§7) — cheap because verify is only ~685 hash calls — plus hedged randomness.
- **Timing:** FIPS 205 control flow depends only on public values (the digest-derived FORS/tree indices are revealed by the signature anyway); implementations MUST use constant-time comparison for root checks and MUST zeroize SK material (`SecureErase`).
- **RNG failure:** with hedged mode a broken RNG degrades to deterministic SLH-DSA (still secure). Key generation, however, requires a good RNG or a properly derived seed.

### 9.5 Malleability
Signature encodings have no redundant bits a third party could alter without forging. Strong unforgeability (SUF-CMA) of SLH-DSA is not claimed here and is listed as an open question. For SegWit-style transactions, witness malleability does not change txids.

### 9.6 Denial of service
Verification cost depends on the message only through the WOTS+ digit values and is bounded by k(a+1)+1+d·(len·(w−1)+1+h') tweakable-hash calls (L1: 1,225; L1C: 690) plus one H_msg; measured samples: L1 700–820, L1C 420–495. Length checks MUST happen before any hashing. Consensus integration MUST assign a weight / sigop cost (Phase 5).

## 10. API mapping (C API, `include/sqg/sqg.h`)

| API | Specification |
|---|---|
| `sqg_generate_keypair` | §5 with CSPRNG seed |
| `sqg_derive_keypair` | §5 |
| `sqg_derive_public_key` | returns SK[2n:4n]; MUST recompute PK.root and compare in constant time |
| `sqg_sign` / `sqg_verify` | §6, §7 |
| `sqg_validate_public_key` | length = 32 (all 32-byte strings are structurally valid) |
| `sqg_validate_signature` | length = 3,888 (all such strings are structurally valid) |
| `sqg_serialize` / `sqg_deserialize` | §11 |
| `sqg_get_algorithm_version` | 0x01 |
| `sqg_secure_erase` | zeroization not removable by the compiler |

## 11. Serialization envelope (library / wallet level, not consensus)
```
envelope = version (1 byte = 0x01) ‖ set_id (1 byte) ‖ object_type (1 byte) ‖ raw
object_type: 0x01 public key, 0x02 signature, 0x03 secret key
```
Deserializers MUST reject unknown version, set_id, type, or a raw length that differs from §2. Consensus encodings (witness, scriptPubKey) use raw bytes; the parameter set is implied by the script/witness version (Phase 5).

## 12. Open questions
1. Independent review of the security bound for the L1 parameters.
2. Specify `L5` (n = 32): FIPS 205 uses SHA-512 for H/T/H_msg at categories 3/5; decide whether to follow it or justify pure SHA-256.
3. SUF-CMA status.
4. BIP-32 derivation path and address format (Phase 5).
5. Whether WOTS+C/FORS+C-style compression is worth a deviation from FIPS 205.
6. Hardware-wallet feasibility: key generation needs ~1.08 M (L1) / ~0.58 M (L1C) hash calls.

## References
- NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024.
- D. J. Bernstein, A. Hülsing et al., *SPHINCS+ Submission to the NIST PQC Project*, Round 3.
- A. Hülsing, *W-OTS+ – Shorter Signatures for Hash-Based Signature Schemes*, AFRICACRYPT 2013.
- L. Castelnovi, A. Martinelli, T. Prest, *Grafting Trees: a Fault Attack against the SPHINCS framework*, PQCrypto 2018.
- H. Krawczyk, P. Eronen, RFC 5869 (HKDF).
- NIST ACVP-Server SLH-DSA test vectors (github.com/usnistgov/ACVP-Server).
