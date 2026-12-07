# Security Policy

SQG-256 is **experimental** and has **not** undergone independent cryptographic review.

- Do not use it to protect real funds or on any mainnet.
- No security claim beyond what is derived in `research/` and (later) `specifications/` is made.
- A 256-bit hash function alone does not prove 128-bit security of the full scheme.

## Reporting
Please report suspected vulnerabilities privately via GitHub Security Advisories of this repository rather than public issues. Include parameter set, inputs and steps to reproduce.

## Known limitations (Phase 5)
- Per-key signature budgets: L1 2^20 (rotate after 2^16), L1C 2^10 (rotate after 2^8). The library does not count signatures; the wallet must.
- Signatures are ~60× (L1: 3,888 B vs 64 B) larger than Schnorr, reducing transactions per block.
- L1 offers NIST category 1 (≈ AES-128) quantum resistance, not 128-bit against unlimited-depth Grover.
- Signing is not hardened against power/EM side channels or fault injection beyond verify-after-sign and hedged randomness.
- On Windows the CLI writes key files without restricting ACLs (POSIX: mode 0600).
- The ARMv8 SHA-2 backend is verified only under QEMU emulation, not on real ARM hardware.
- The signer object keeps a copy of the secret key in memory for its lifetime (zeroized on destroy); it does not lock memory against swapping.

- Bitcoin Core patch: regtest only, unreviewed; opcode byte 0xde and key_version 0x01 are provisional and may collide with future proposals.
- BIP-360 (draft) makes depth-0 P2MR trees anyone-can-spend; the adapter always builds two leaves, other wallets must too.
- P2MR outputs are unprotected before the soft fork activates; P2TR outputs with an SQG fallback leaf stay quantum-vulnerable through the key path until a separate soft fork disables it.

## Findings log
| Date | Source | Finding | Status |
|---|---|---|---|
| 2026-12-07 | libFuzzer (`fuzz_verify`) + UBSan | Untrusted envelope byte converted to a C++ enum outside its range (undefined behaviour) in `sqg_deserialize` | Fixed: integer range check before conversion; enums widened to int32 |
