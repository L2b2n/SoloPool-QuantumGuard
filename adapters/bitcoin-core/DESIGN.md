# SQG-256 in Bitcoin – integration design (Phase 5)

Status: **EXPERIMENTAL. Regtest only. Not a BIP. Never activate on mainnet, never use real funds.**
Base: Bitcoin Core **v32.1** (`f0de87f0`) + `patches/0001-sqg-p2mr-regtest.patch`.

## 1. Summary

SQG-256 does not define a new output type. It plugs a hash-based signature check into the
existing Taproot script system:

| Piece | Source | Status |
|---|---|---|
| Output type **P2MR** (`OP_2 <32-byte Merkle root>`, `bcrt1z…`) | BIP-360 (draft, merged in the BIPs repo) | implemented in the patch following the draft |
| Script tree, leaf hashes, control blocks | BIP-341 (P2MR: no internal key) | unchanged |
| Script rules | BIP-342 tapscript | unchanged except the new opcode |
| **`OP_CHECKSIGSQG`** on OP_SUCCESSx byte `0xde` | **new (SQG)** | provisional opcode value |
| Signature message | BIP-342 message with **`key_version = 0x01`** | **new (SQG)** |
| Signature scheme | SQG-256 L1 / L1C (FIPS 205 algorithms, SQG parameters) | this repository |

The same leaf can sit in today's **P2TR** outputs as a hidden quantum fallback next to a normal Schnorr key path.

## 2. Leaf script and witness

```
leaf script : 0x21 <set_id (1 byte) || SQG public key (32 bytes)> 0xde      (35 bytes)
witness     : <SQG signature [|| hash_type]>  <leaf script>  <control block>
```

`OP_CHECKSIGSQG` semantics (tapscript only, mirrors BIP-342 `OP_CHECKSIG`):

1. Needs 2 stack items: `sig` (second from top) and `pubkey` (top).
2. If `sig` is non-empty, subtract 50 from the validation-weight budget (as for Schnorr).
3. Empty `pubkey` → fail. `pubkey` of 33 bytes with a known set id (0x01 L1, 0x02 L1C) → verify; other sizes/ids → **success** (upgradable key types, like BIP-342), unless the policy flag `DISCOURAGE_UPGRADABLE_PUBKEYTYPE` is set.
4. `sig` length must be exactly the set's signature size (DEFAULT hash type) or size + 1 (explicit hash type ≠ 0x00).
5. Message = BIP-342 signature message (`ext_flag = 1`, tapleaf hash, **`key_version = 0x01`**, codesep position). Verified with SQG context `"bitcoin/tapscript"`.
6. Empty `sig` → push false. Non-empty invalid `sig` → **script fails** (no malleable false).
7. Push true.

### Why an OP_SUCCESSx opcode and not a new public-key type in OP_CHECKSIG?
BIP-342 already lets `OP_CHECKSIG` accept unknown key sizes. But tapscript limits witness
stack elements to **520 bytes**, and SQG signatures are 3,184 / 3,888 bytes. Raising that limit
for ordinary scripts would make previously invalid transactions valid: a **hard fork**.
Scripts containing an OP_SUCCESSx byte are *unconditionally valid* today, and the size limit is
checked only after the OP_SUCCESS scan. Giving `0xde` a meaning, and allowing initial stack
elements up to 4,096 bytes **only in scripts that contain it**, therefore only restricts what is
valid: a **soft fork**.

### Why `key_version = 0x01`?
The BIP-342 message commits to a key version. Using 0x01 guarantees that no SQG signature
message can ever equal a Schnorr (key_version 0) message for the same transaction; the
functional test checks that a signature over the key_version-0 message is rejected.

### Why the context `"bitcoin/tapscript"` and not per network?
Consensus code validates scripts without knowing the network name. Cross-*network* replay is
impossible anyway (different UTXO sets). Cross-*chain* replay matters for forks that share
UTXOs (e.g. BCH, BSV): a fork MUST use its own context (`"bitcoincash/tapscript"`, …).
The test shows that a signature made with another chain's context is rejected.
(This replaces the provisional `bitcoin/<network>/tx` table in SQG-256-SPEC.md §6.)

## 3. Output types

| | P2TR + SQG fallback leaf | P2MR (BIP-360 draft) + SQG leaf |
|---|---|---|
| Usable today | yes (normal Taproot) | only after a soft fork |
| Normal spend | Schnorr key path, 1 in/1 out: **111 vB** (measured) | SQG leaf only |
| SQG spend, 1 in/1 out (measured) | L1 leaf: **1,085 vB** | L1C leaf: **909 vB** |
| Quantum-safe | **no**, until key-path spending of such outputs is disabled by a later soft fork (Shor can derive the tweaked key) | **yes**, once active (no public key on chain until spent) |
| Fallback spend | SQG-256-L1 leaf | SQG-256-L1C / L1 leaf |

### BIP-360 footgun: depth-0 trees are anyone-can-spend
BIP-360 says a leaf at depth 0 succeeds without executing its script. A wallet that builds a
P2MR with a single SQG leaf **gives the coins to anyone**. The functional test demonstrates
this on regtest. `sqg_btc.sqg_p2mr_output()` therefore always adds a second leaf
(`OP_RETURN` by default), putting the SQG leaf at depth 1 (control block 33 bytes).

## 4. What needs a consensus change (soft fork)

| Change | Kind |
|---|---|
| P2MR validation for witness v2 (BIP-360) | soft fork (v2 outputs are anyone-can-spend today) |
| `OP_CHECKSIGSQG` semantics on `0xde` | soft fork (OP_SUCCESSx today) |
| 4,096-byte initial stack elements in scripts with `0xde` | soft fork (same reason) |
| Disabling P2TR key paths (quantum emergency) | soft fork, separate decision, not implemented |
| Separate witness discount for PQ signatures | soft fork, not implemented (open question) |

Activation in the patch: buried deployment `sqg`. **Mainnet, testnet3, testnet4 and signet:
height = never (INT_MAX).** Regtest: also off by default (so existing Bitcoin Core tests and
OP_SUCCESS semantics are unchanged); enable with `-testactivationheight=sqg@N`.

## 5. Mining and pools (SoloPool)

Unchanged: SHA-256d proof of work, block header, nonce, difficulty, ASICs, Stratum V1/V2
message formats, `submitblock`.

A coinbase output is just a `scriptPubKey`. Paying the coinbase to an SQG address needs:
- the pool/miner software to **parse the `bc1z…`/`bcrt1z…` address** (bech32m, witness v2) or take the raw `scriptPubKey`;
- nothing else: Stratum V1 `coinb1/coinb2` and Stratum V2 coinbase outputs carry the script bytes opaquely; `getblocktemplate` leaves the coinbase to the pool.

The functional test mines coinbases to P2MR and P2TR-fallback addresses with
`generatetoaddress` **and** with a hand-built block via `submitblock`, and later spends them
with SQG signatures.

Before activation, coins on P2MR addresses are **not protected** (anyone-can-spend under old
rules); the test demonstrates this. Pools must not pay to P2MR before activation.

## 6. Mempool policy

Two policy changes in the patch:
- With the deployment active, `P2MR | SQG` are added to the mempool script flags.
- `AreInputsStandard` no longer rejects witness-v2 32-byte inputs up front ("witness program
  is undefined"); script validation still rejects them while the deployment is inactive.

Measured on regtest:
- P2MR spends with SQG signatures are **accepted by the mempool** and relayed normally.
- P2TR script-path spends with SQG signatures are **non-standard** (`bad-witness-nonstandard`:
  `IsWitnessStandard` limits tapscript stack items to 80 bytes) but **valid in blocks**.
  Relaying them would need a further policy change; left open on purpose.

## 7. Denial of service

- Signature size is checked before any hashing; verification cost is fixed
  (worst case L1C 690, L1 1,225 tweakable-hash calls; typically 420–495 / 700–820), comparable in time to a Schnorr check
  (benchmarks/RESULTS.md). Each SQG check consumes 50 units of the BIP-342 budget, which
  grows by ~3,200–3,900 per signature, so the per-byte validation cost stays lower than for
  Schnorr-heavy scripts.
- Measured on the 2-vCPU VM (bench log of the patched node, transaction not pre-validated by
  the mempool): a 20-input SQG-256-L1C transaction verified in **0.56–0.64 ms, i.e. ~0.03 ms per
  input** (Bitcoin Core checks inputs in parallel).

## 8. Wallets

- Hardware/software wallets need: SQG key derivation from the seed (spec §5), P2MR/P2TR tree
  building (`sqg_btc.py`), the BIP-342 message with key_version 1, and SQG signing
  (C API; ~0.1–0.3 s on a desktop CPU, too slow for many hardware wallets today).
- PSBT fields for SQG keys/signatures are not defined yet (open).
- Address reuse: L1C allows 2^10 signatures per key, L1 2^20; wallets must count.

## 9. Migration of existing UTXOs
Existing coins move by an ordinary transaction to a P2MR/SQG address (after activation) or
to a P2TR output with an SQG fallback leaf (possible today). Coins whose public keys are
already exposed (reused addresses, P2PK, P2TR) stay vulnerable until moved.

## 10. Portability (BCH, BSV, DigiByte SHA-256, other forks)
Same building blocks; each chain needs its own context string, opcode/activation decision and
its own script system adaptation (BCH/BSV have no Taproot; they would need a different output
template, e.g. a new opcode in their script language). Not implemented.

## 11. Test results (regtest, Bitcoin Core v32.1 + patch)

`functional/feature_sqg_p2mr.py`, all steps passing:

| Check | Result |
|---|---|
| Coinbase to P2MR / P2TR-fallback via `generatetoaddress` and via `submitblock` | accepted |
| P2MR spend with garbage witness **before** activation | accepted (anyone-can-spend: not protected yet) |
| Valid SQG-256-L1C spend after activation | accepted by mempool and block |
| 1-bit modified signature | rejected: `Invalid SQG-256 signature` (mempool and block) |
| Truncated signature | rejected: `Invalid SQG-256 signature size` |
| Signature over the Schnorr (key_version 0) message | rejected: `Invalid SQG-256 signature` |
| Signature with another chain's context | rejected: `Invalid SQG-256 signature` |
| Signature for a different transaction | rejected: `Invalid SQG-256 signature` |
| Spending via the OP_RETURN leaf | rejected (`Push value size limit exceeded`: that leaf has no OP_CHECKSIGSQG, so the 520-byte limit applies) |
| Leaf not committed in the tree | rejected: `Witness program hash mismatch` |
| P2MR control block with parity bit 0 | rejected: `P2MR control block parity bit must be 1` |
| Single-leaf (depth 0) P2MR spent without signature | **accepted** (BIP-360 rule; wallet footgun) |
| P2TR hidden SQG-256-L1 leaf | valid in block; mempool: `bad-witness-nonstandard` |
| P2TR Schnorr key path | accepted |

Measured sizes (`decoderawtransaction`):

| Transaction | size B | vsize vB | weight |
|---|---|---|---|
| P2TR key path (Schnorr), 1 in / 1 out | 162 | 111 | 444 |
| P2MR + SQG-256-L1C, 1 in / 1 out | 3,354 | 909 | 3,636 |
| P2TR fallback leaf + SQG-256-L1, 1 in / 1 out | 4,058 | 1,085 | 4,340 |
| P2MR + SQG-256-L1C, 20 in / 1 out | 66,035 | 17,164 | 68,654 |

Regression check with the patch applied (deployment off by default): Bitcoin Core functional
tests `feature_taproot.py`, `feature_block.py`, `mempool_accept.py`, `mempool_accept_wtxid.py`,
`rpc_blockchain.py` (v1 + v2 transport) all pass.
