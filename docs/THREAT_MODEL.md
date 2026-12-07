# SQG-256 threat model

Scope: the SQG-256 library (C API, CLI), the SQG profile, and the experimental Bitcoin Core
regtest patch. Status labels: **M** = mitigated (how), **P** = partially mitigated,
**O** = open / out of scope.

## Assets
Secret keys (SK.seed, SK.prf), seeds, signing randomness, and consensus correctness: no
invalid spend accepted, no valid spend rejected, no chain split.

## Adversaries
1. Remote attacker who sees all public keys, signatures and transactions and can submit arbitrary transactions and blocks.
2. Quantum-capable attacker (Shor, Grover, BHT).
3. Local attacker on the signing machine: timing, cache, power/EM, fault injection.
4. Malicious or buggy peer software (consensus divergence).

## Threats

| # | Threat | Status | Mitigation / note |
|---|---|---|---|
| T1 | **Shor's algorithm** | M | No algebraic structure; only hash functions. ECDSA/Schnorr keys elsewhere in the wallet stay vulnerable. |
| T2 | **Grover preimage search** | P | n = 16: category 1 (~2^64 quantum evaluations, depth-limited). Strict 128-bit PQ needs n = 32 (L5, not specified). |
| T3 | **Quantum / classical collisions** | M | SPHINCS+ security does not rest on collision resistance of F/H/T; H_msg is randomised by R. |
| T4 | **Classical brute force** | M | ≥ 128-bit classical bound at the design budget (WHITEPAPER §4.6). |
| T5 | **Signature forgery via FORS reuse** | P | Bounded by q_s. The library does not count signatures; wallets must (rotate L1 at 2^16, L1C at 2^8). |
| T6 | **Key reuse across parameter sets** | M | set_id in the HKDF info; set_id in the signing context. |
| T7 | **Wallet backup restore** | M | Stateless: no one-time-key reuse. Only the budget count may be lost, and its effect is gradual. |
| T8 | **Replay across chains / applications** | M | Context string: "bitcoin/tapscript" for Bitcoin consensus; forks must use their own. Tested on regtest. |
| T9 | **Replay across transactions / inputs** | M | BIP-342 message commits to the transaction, input index, amounts, scripts and tapleaf hash. Tested. |
| T10 | **Cross-scheme confusion (Schnorr vs SQG)** | M | key_version 0x01 in the BIP-342 message. Tested. |
| T11 | **Timing side channels** | P | Control flow depends only on public values (digest indices are revealed by the signature anyway); root comparison is constant-time. Not verified with tools such as dudect or ctgrind. |
| T12 | **Power / EM / cache attacks on signing** | O | Not analysed. Relevant for hardware wallets. |
| T13 | **Fault injection while signing** (grafting trees) | P | Verify-after-sign (`SQG_ERR_FAULT_DETECTED`) and hedged randomness. Not tested against real fault injection. |
| T14 | **Bad randomness** | P | Signing: hedged, degrading to deterministic SLH-DSA (still secure). Key generation: requires a good CSPRNG or seed; OS RNG failure returns `SQG_ERR_RNG_FAILURE`. |
| T15 | **Memory disclosure of secrets** | P | Zeroization of buffers and the signer copy. No `mlock`; swap and core dumps are not prevented. |
| T16 | **Malformed / manipulated input** (DoS, memory safety) | M | Length checks before hashing; ASan/UBSan clean; >100 M raw and >7 M structured fuzz cases; found and fixed one UB bug. |
| T17 | **Manipulated signatures accepted** | M | No wrong acceptance in tests or fuzzing; NIST negative vectors pass. |
| T18 | **Verification DoS** | M | Worst case 1,225 (L1) / 690 (L1C) hash calls; ~0.03–0.09 ms measured; BIP-342 validation-weight budget charged. |
| T19 | **Consensus bugs in the patch** | P | Regtest functional test (valid and 8 invalid variants checked against both mempool and block); Bitcoin Core taproot/block/mempool/RPC tests pass. No review, no differential fuzzing against a second implementation. |
| T20 | **Soft-fork activation risks** | O | Pre-activation P2MR outputs are anyone-can-spend (demonstrated). Disabled outside regtest in the patch. |
| T21 | **BIP-360 depth-0 footgun** | M (adapter) | Single-leaf P2MR is anyone-can-spend (demonstrated); `sqg_btc` always builds ≥ 2 leaves. Other wallets must do the same. |
| T22 | **P2TR key-path exposure** | O | P2TR outputs with an SQG fallback leaf remain Shor-vulnerable until key paths are disabled by a separate soft fork. |
| T23 | **Supply chain** | P | No runtime dependencies; vectors from NIST/BIPs committed with their source. Releases are not signed yet. |
| T24 | **CLI leaks secrets** | M | Never prints secret keys; key file created with O_EXCL and mode 0600 (POSIX). Windows ACLs not restricted (O). |
