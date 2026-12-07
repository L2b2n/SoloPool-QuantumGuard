#!/usr/bin/env python3
# Copyright (c) 2026 SoloPool QuantumGuard contributors
# Distributed under the MIT software license.
"""EXPERIMENTAL: SQG-256 (OP_CHECKSIGSQG) in BIP-360-draft P2MR and BIP-341 P2TR outputs on regtest.

Requires a bitcoind built from Bitcoin Core v32.1 + adapters/bitcoin-core/patches/*.patch and
the environment variables
    SQG_ADAPTER_PATH = <repo>/adapters/bitcoin-core/python   (sqg_btc.py)
    SQG_LIB          = path to libsqg.so (cmake -DSQG_BUILD_SHARED=ON)

What is checked against the real node (consensus via blocks, policy via mempool):
  1. Coinbase outputs pay directly to SQG P2MR / P2TR-fallback addresses (generatetoaddress
     and a hand-built block via submitblock; SHA-256d PoW and block header unchanged).
  2. Before activation P2MR outputs are anyone-can-spend (soft-fork semantics).
  3. After activation valid SQG spends are accepted (mempool + block), and invalid ones are
     rejected: modified signature, Schnorr-style sighash (key_version 0), wrong context,
     signature for another transaction, truncated signature, OP_RETURN leaf, wrong leaf.
  4. The BIP-360 depth-0 footgun: a single-leaf P2MR is spendable without any signature.
  5. P2TR quantum fallback: the SQG leaf and the normal Schnorr key path both work.
  6. Measured sizes and block validation time for a transaction with many SQG inputs.
"""
import os
import sys
import time
from decimal import Decimal

from test_framework.blocktools import create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey, generate_privkey, sign_schnorr
from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal

sys.path.insert(0, os.environ["SQG_ADAPTER_PATH"])
import sqg_btc as q  # noqa: E402

ACTIVATION = 300
COIN = 100_000_000
FEE = 20_000


class SQGP2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=sqg@{ACTIVATION}", "-debug=bench"]]

    def skip_test_if_missing_module(self):
        if "SQG_LIB" not in os.environ:
            raise self.skipTest("SQG_LIB not set")

    # ------------------------------------------------------------------ helpers
    def anyone_descriptor(self):
        return self.nodes[0].getdescriptorinfo("raw(51)")["descriptor"]  # OP_TRUE output

    def coinbase_utxo(self, blockhash, spk: bytes):
        blk = self.nodes[0].getblock(blockhash, 2)
        cb = blk["tx"][0]
        for n, o in enumerate(cb["vout"]):
            if o["scriptPubKey"]["hex"] == spk.hex():
                return bytes.fromhex(cb["txid"])[::-1], n, int(Decimal(str(o["value"])) * COIN)
        raise AssertionError("output not found in coinbase")

    def spend_tx(self, utxo, dest_spk: bytes | None = None):
        # Default destination: a P2MR output (witness v2 outputs are standard to create, BIP 350).
        txid, n, value = utxo
        return q.Tx(2, [q.TxIn(txid, n, 0xFFFFFFFD)], [q.TxOut(value - FEE, dest_spk or self.dest_spk)])

    def mempool_ok(self, tx):
        return self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]

    def block_accepts(self, tx):
        """Consensus check: try to mine the tx directly (bypasses mempool policy)."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        try:
            self.generateblock(node, self.anyone_descriptor(), [tx.serialize().hex()], sync_fun=self.no_op)
            return True, ""
        except JSONRPCException as e:  # block rejected by consensus validation
            assert_equal(node.getbestblockhash(), tip)
            return False, e.error["message"]

    def sign_sqg(self, tx, spent, leaf, set_id, sk, ctx=q.SQG_BITCOIN_CONTEXT, key_version=q.SQG_KEY_VERSION):
        msg = q.sighash(tx, spent, 0, ext_flag=1, leaf_hash=q.tapleaf_hash(leaf), key_version=key_version)
        return self.sqg.sign(set_id, sk, msg, ctx)

    # ------------------------------------------------------------------ test
    def run_test(self):
        node = self.nodes[0]
        self.sqg = q.SQG(os.environ["SQG_LIB"])
        anyone = self.anyone_descriptor()
        anyone_spk = bytes.fromhex("51")

        pk_c, sk_c = self.sqg.derive_keypair(q.SET_L1C, b"\x11" * 32)
        pk_s, sk_s = self.sqg.derive_keypair(q.SET_L1, b"\x22" * 32)
        p2mr = q.sqg_p2mr_output(q.SET_L1C, pk_c)
        leaf_c = q.sqg_leaf_script(q.SET_L1C, pk_c)
        schnorr_priv = generate_privkey()
        internal_key = compute_xonly_pubkey(schnorr_priv)[0]
        p2tr = q.sqg_p2tr_fallback_output(internal_key, q.SET_L1, pk_s)
        leaf_s = q.sqg_leaf_script(q.SET_L1, pk_s)
        self.dest_spk = p2mr.script_pubkey
        self.log.info(f"SQG P2MR address (L1C): {p2mr.address('bcrt')}")
        self.log.info(f"P2TR with hidden SQG fallback (L1): {p2tr.address('bcrt')}")

        self.log.info("1. Coinbase pays directly to quantum-resistant addresses")
        b_p2mr = self.generatetoaddress(node, 1, p2mr.address("bcrt"))[0]
        b_p2tr = self.generatetoaddress(node, 1, p2tr.address("bcrt"))[0]
        b_p2tr_key = self.generatetoaddress(node, 1, p2tr.address("bcrt"))[0]
        b_pre = self.generatetoaddress(node, 1, p2mr.address("bcrt"))[0]  # for the pre-activation demo
        # Hand-built block via submitblock (what a pool does): coinbase output = P2MR, PoW unchanged.
        height = node.getblockcount()
        cb = create_coinbase(height + 1, script_pubkey=p2mr.script_pubkey)
        blk = create_block(int(node.getbestblockhash(), 16), cb, ntime=node.getblock(node.getbestblockhash())["time"] + 1)
        blk.solve()
        assert_equal(node.submitblock(blk.serialize().hex()), None)
        b_submit = node.getbestblockhash()
        assert_equal(node.getblock(b_submit)["height"], height + 1)
        # Single-leaf (depth 0) P2MR, which BIP-360 makes anyone-can-spend: wallet misuse demo.
        bad_tree = q.p2mr_output({"script": leaf_c})
        b_bad = self.generatetoaddress(node, 1, bad_tree.address("bcrt"))[0]
        self.generatetodescriptor(node, 110, anyone)

        u_p2mr = self.coinbase_utxo(b_p2mr, p2mr.script_pubkey)
        u_p2tr = self.coinbase_utxo(b_p2tr, p2tr.script_pubkey)
        u_p2tr_key = self.coinbase_utxo(b_p2tr_key, p2tr.script_pubkey)
        u_pre = self.coinbase_utxo(b_pre, p2mr.script_pubkey)
        u_submit = self.coinbase_utxo(b_submit, p2mr.script_pubkey)
        u_bad = self.coinbase_utxo(b_bad, bad_tree.script_pubkey)

        info = node.getdeploymentinfo()["deployments"]["sqg"]
        assert_equal(info["active"], False)
        assert_equal(info["height"], ACTIVATION)

        self.log.info("2. Before activation: P2MR outputs are anyone-can-spend (not protected yet!)")
        tx = self.spend_tx(u_pre)
        tx.vin[0].witness = [b"\x00" * 10, leaf_c, p2mr.control_block(leaf_c)]  # garbage signature
        assert not self.mempool_ok(tx)["allowed"]  # policy refuses upgradable witness programs
        ok, err = self.block_accepts(tx)
        assert ok, err

        self.log.info(f"Mining to activation height {ACTIVATION}")
        self.generatetodescriptor(node, ACTIVATION - node.getblockcount() - 1, anyone)
        assert_equal(node.getdeploymentinfo()["deployments"]["sqg"]["active"], True)

        self.log.info("3a. Valid SQG-256-L1C spend from P2MR (mempool + block)")
        spent = [q.TxOut(u_p2mr[2], p2mr.script_pubkey)]
        tx = self.spend_tx(u_p2mr)
        t0 = time.time()
        sig = self.sign_sqg(tx, spent, leaf_c, q.SET_L1C, sk_c)
        self.log.info(f"   signing took {time.time() - t0:.3f}s (ctypes, all cores)")
        good_witness = q.sqg_witness(sig, leaf_c, p2mr.control_block(leaf_c))

        self.log.info("3b. Invalid variants are rejected by mempool AND by block validation")
        def variant(witness, name, expect_reason=None):
            t = self.spend_tx(u_p2mr)
            t.vin[0].witness = witness
            r = self.mempool_ok(t)
            assert not r["allowed"], name
            ok, err = self.block_accepts(t)
            assert not ok, name
            self.log.info(f"   rejected: {name:42s} mempool: {r.get('reject-reason', '')} | block: {err}")
            if expect_reason:
                assert expect_reason in r.get("reject-reason", ""), r
        flipped = bytearray(sig); flipped[100] ^= 1
        variant([bytes(flipped), leaf_c, p2mr.control_block(leaf_c)], "modified signature (1 bit)", "Invalid SQG-256 signature")
        variant([sig[:-1], leaf_c, p2mr.control_block(leaf_c)], "truncated signature", "signature size")
        sig_kv0 = self.sign_sqg(tx, spent, leaf_c, q.SET_L1C, sk_c, key_version=0)
        variant([sig_kv0, leaf_c, p2mr.control_block(leaf_c)], "Schnorr-style sighash (key_version 0)", "Invalid SQG-256 signature")
        sig_ctx = self.sign_sqg(tx, spent, leaf_c, q.SET_L1C, sk_c, ctx=b"bitcoincash/tapscript")
        variant([sig_ctx, leaf_c, p2mr.control_block(leaf_c)], "other chain context (replay protection)", "Invalid SQG-256 signature")
        other = self.spend_tx(u_p2mr, bytes.fromhex("6a"))  # different outputs
        sig_other = self.sign_sqg(other, spent, leaf_c, q.SET_L1C, sk_c)
        variant([sig_other, leaf_c, p2mr.control_block(leaf_c)], "signature for another transaction", "Invalid SQG-256 signature")
        variant([sig, q.UNSPENDABLE_LEAF, p2mr.control_block(q.UNSPENDABLE_LEAF)], "OP_RETURN leaf")
        variant([sig, leaf_s, p2mr.control_block(leaf_c)], "leaf not committed in the tree", "Witness program hash mismatch")
        bad_cb = bytearray(p2mr.control_block(leaf_c)); bad_cb[0] = 0xC0
        variant([sig, leaf_c, bytes(bad_cb)], "control block parity bit 0", "parity")

        tx.vin[0].witness = good_witness
        r = self.mempool_ok(tx)
        self.log.info(f"   mempool result for valid spend: {r}")
        assert r["allowed"], r
        txid = node.sendrawtransaction(tx.serialize().hex())
        self.generatetodescriptor(node, 1, anyone)
        assert_equal(node.getrawtransaction(txid, True, node.getbestblockhash())["confirmations"], 1)
        dec = node.decoderawtransaction(tx.serialize().hex())
        self.log.info(f"   P2MR/L1C spend confirmed: size={dec['size']} B, vsize={dec['vsize']} vB, weight={dec['weight']}")
        self.measured = {"P2MR + SQG-256-L1C, 1 in / 1 out": (dec["size"], dec["vsize"], dec["weight"])}

        self.log.info("3c. Coinbase from submitblock is spendable with SQG as well")
        spent2 = [q.TxOut(u_submit[2], p2mr.script_pubkey)]
        tx2 = self.spend_tx(u_submit)
        tx2.vin[0].witness = q.sqg_witness(self.sign_sqg(tx2, spent2, leaf_c, q.SET_L1C, sk_c), leaf_c, p2mr.control_block(leaf_c))
        ok, err = self.block_accepts(tx2)
        assert ok, err

        self.log.info("4. BIP-360 footgun: single-leaf P2MR is spendable WITHOUT a signature")
        tx = self.spend_tx(u_bad)
        tx.vin[0].witness = [leaf_c, bad_tree.control_block(leaf_c)]
        ok, err = self.block_accepts(tx)
        assert ok, err
        self.log.info("   confirmed: depth-0 P2MR spent with no signature -> sqg_btc always builds >= 2 leaves")

        self.log.info("5a. P2TR quantum fallback: spend through the hidden SQG-256-L1 leaf")
        spent = [q.TxOut(u_p2tr[2], p2tr.script_pubkey)]
        tx = self.spend_tx(u_p2tr)
        tx.vin[0].witness = q.sqg_witness(self.sign_sqg(tx, spent, leaf_s, q.SET_L1, sk_s), leaf_s, p2tr.control_block(leaf_s))
        r = self.mempool_ok(tx)
        self.log.info(f"   mempool (standardness) for P2TR SQG leaf: {r.get('allowed')} {r.get('reject-reason', '')}")
        ok, err = self.block_accepts(tx)
        assert ok, err
        dec = node.decoderawtransaction(tx.serialize().hex())
        self.measured["P2TR fallback + SQG-256-L1, 1 in / 1 out"] = (dec["size"], dec["vsize"], dec["weight"])

        self.log.info("5b. Same address type, normal Schnorr key-path spend (today's cost)")
        spent = [q.TxOut(u_p2tr_key[2], p2tr.script_pubkey)]
        tx = self.spend_tx(u_p2tr_key)
        tweak = q.tagged_hash("TapTweak", internal_key + p2tr.merkle_root)
        from test_framework.key import tweak_add_privkey
        tweaked = tweak_add_privkey(schnorr_priv, tweak)
        tx.vin[0].witness = [sign_schnorr(tweaked, q.sighash(tx, spent, 0))]
        assert self.mempool_ok(tx)["allowed"]
        node.sendrawtransaction(tx.serialize().hex())
        dec = node.decoderawtransaction(tx.serialize().hex())
        self.measured["P2TR key path (Schnorr), 1 in / 1 out"] = (dec["size"], dec["vsize"], dec["weight"])
        self.generatetodescriptor(node, 1, anyone)

        self.log.info("6. Block with one transaction spending 20 SQG-256-L1C P2MR inputs")
        n_in = 20
        funding_cb = self.coinbase_utxo(self.generatetodescriptor(node, 1, anyone)[0], anyone_spk)
        self.generatetodescriptor(node, 100, anyone)
        per = (funding_cb[2] - FEE) // n_in
        fund = q.Tx(2, [q.TxIn(funding_cb[0], funding_cb[1], 0xFFFFFFFD)], [q.TxOut(per, p2mr.script_pubkey) for _ in range(n_in)])
        ok, err = self.block_accepts(fund)  # spends a bare OP_TRUE output: consensus-valid, not standard
        assert ok, err
        tid = bytes.fromhex(fund.txid())[::-1]
        big = q.Tx(2, [q.TxIn(tid, i, 0xFFFFFFFD) for i in range(n_in)], [q.TxOut(per * n_in - 10 * FEE, self.dest_spk)])
        spent = [q.TxOut(per, p2mr.script_pubkey)] * n_in
        t0 = time.time()
        for i in range(n_in):
            msg = q.sighash(big, spent, i, ext_flag=1, leaf_hash=q.tapleaf_hash(leaf_c), key_version=q.SQG_KEY_VERSION)
            big.vin[i].witness = q.sqg_witness(self.sqg.sign(q.SET_L1C, sk_c, msg), leaf_c, p2mr.control_block(leaf_c))
        self.log.info(f"   signed {n_in} inputs in {time.time() - t0:.2f}s")
        dec = node.decoderawtransaction(big.serialize().hex())
        self.measured[f"P2MR + SQG-256-L1C, {n_in} in / 1 out"] = (dec["size"], dec["vsize"], dec["weight"])
        # Mine directly (never seen by the mempool), so the script cache cannot skip verification.
        n_before = len([l for l in open(node.debug_log_path).read().splitlines() if " - Verify " in l])
        ok, err = self.block_accepts(big)
        assert ok, err
        verify_lines = [l for l in open(node.debug_log_path).read().splitlines() if " - Verify " in l][n_before:]
        for l in verify_lines:
            self.log.info(f"   node bench log: {l.split('[bench]', 1)[-1].strip()}")

        self.log.info("Measured transaction sizes (decoderawtransaction):")
        for k, (size, vsize, weight) in self.measured.items():
            self.log.info(f"   {k:45s} size={size:6d} B  vsize={vsize:6d} vB  weight={weight:6d}")


if __name__ == "__main__":
    SQGP2MRTest(__file__).main()
