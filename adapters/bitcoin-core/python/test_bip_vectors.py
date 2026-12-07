#!/usr/bin/env python3
"""Validates sqg_btc.py against the official BIP-341 and BIP-360 (draft) test vectors.
Usage: python3 test_bip_vectors.py [vector dir] (default: ../../../test-vectors/bitcoin)"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sqg_btc as b  # noqa: E402

VEC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "..", "test-vectors", "bitcoin")
ok = fail = 0


def check(cond, what):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        print("FAIL:", what)


def conv_tree(t):
    if t is None:
        return None
    if isinstance(t, dict):
        return {"script": bytes.fromhex(t["script"]), "leafVersion": t["leafVersion"]}
    return [conv_tree(x) for x in t]


def parse_tx(raw: bytes) -> b.Tx:
    p = 0

    def rd(n):
        nonlocal p
        v = raw[p:p + n]
        p += n
        return v

    def cs():
        f = rd(1)[0]
        return f if f < 0xFD else struct.unpack("<" + {0xFD: "H", 0xFE: "I", 0xFF: "Q"}[f], rd({0xFD: 2, 0xFE: 4, 0xFF: 8}[f]))[0]
    ver = struct.unpack("<i", rd(4))[0]
    vin = []
    for _ in range(cs()):
        txid, vout = rd(32), struct.unpack("<I", rd(4))[0]
        rd(cs())
        vin.append(b.TxIn(txid, vout, struct.unpack("<I", rd(4))[0]))
    vout = []
    for _ in range(cs()):
        val = struct.unpack("<q", rd(8))[0]
        vout.append(b.TxOut(val, rd(cs())))
    return b.Tx(ver, vin, vout, struct.unpack("<I", rd(4))[0])


# ---------------------------------------------------------------- BIP-341: scriptPubKey construction
d = json.load(open(os.path.join(VEC, "bip341_wallet_test_vectors.json")))
for i, v in enumerate(d["scriptPubKey"]):
    g, e, im = v["given"], v["expected"], v["intermediary"]
    out = b.p2tr_output(bytes.fromhex(g["internalPubkey"]), conv_tree(g["scriptTree"]))
    check(out.output_key.hex() == im["tweakedPubkey"], f"bip341 spk {i} tweaked key")
    check(out.script_pubkey.hex() == e["scriptPubKey"], f"bip341 spk {i} scriptPubKey")
    check(b.segwit_address("bc", 1, out.output_key) == e["bip350Address"], f"bip341 spk {i} address")
    if im.get("merkleRoot"):
        check(out.merkle_root.hex() == im["merkleRoot"], f"bip341 spk {i} merkle root")
    for j, cb in enumerate(e.get("scriptPathControlBlocks", [])):
        leaf = out.leaves[j][0] if g["scriptTree"] is not None else None
        # BIP-341 lists control blocks in leaf-id order
        leaf_scripts = []

        def walk(t):
            if isinstance(t, dict):
                leaf_scripts.append((t["id"], bytes.fromhex(t["script"])))
            elif t:
                for x in t:
                    walk(x)
        walk(g["scriptTree"])
        sc = dict(leaf_scripts)[j]
        check(out.control_block(sc).hex() == cb, f"bip341 spk {i} control block {j}")
    ver, prog = b.decode_segwit_address("bc", e["bip350Address"])
    check(ver == 1 and prog == out.output_key, f"bip341 spk {i} address decode")

# ---------------------------------------------------------------- BIP-341: signature messages
for k in d["keyPathSpending"]:
    tx = parse_tx(bytes.fromhex(k["given"]["rawUnsignedTx"]))
    spent = [b.TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in k["given"]["utxosSpent"]]
    for s in k["inputSpending"]:
        idx, ht = s["given"]["txinIndex"], s["given"]["hashType"]
        msg = b.sig_msg(tx, spent, idx, ht)
        check((b"\x00" + msg).hex() == s["intermediary"]["sigMsg"], f"bip341 sigMsg input {idx} ht {ht}")  # vectors include epoch 0x00
        check(b.sighash(tx, spent, idx, ht).hex() == s["intermediary"]["sigHash"], f"bip341 sigHash input {idx}")

# ---------------------------------------------------------------- BIP-360 (draft): P2MR construction
p = json.load(open(os.path.join(VEC, "bip360_p2mr_construction.json")))["test_vectors"]
for v in p:
    g, e = v["given"], v["expected"]
    if "error" in e:
        if g.get("scriptTree") is None:
            try:
                b.p2mr_output(None)
                check(False, v["id"] + " should raise")
            except ValueError:
                check(True, v["id"])
        continue
    out = b.p2mr_output(conv_tree(g["scriptTree"]))
    check(out.script_pubkey.hex() == e["scriptPubKey"], v["id"] + " scriptPubKey")
    check(b.segwit_address("bc", 2, out.merkle_root) == e["bip350Address"], v["id"] + " address")
    if "intermediary" in v and v["intermediary"].get("merkleRoot"):
        check(out.merkle_root.hex() == v["intermediary"]["merkleRoot"], v["id"] + " merkle root")
    ids = []

    def walk(t):
        if isinstance(t, dict):
            ids.append((t["id"], bytes.fromhex(t["script"]), t["leafVersion"]))
        else:
            for x in t:
                walk(x)
    walk(g["scriptTree"])
    ids.sort()
    for (lid, sc, lv), cb in zip(ids, e["scriptPathControlBlocks"]):
        # duplicate leaves share a script; compare by matching path instead of script lookup
        cands = [bytes([v_ | 1]) + path for s_, v_, path in out.leaves if s_ == sc and v_ == lv]
        check(bytes.fromhex(cb) in cands, f"{v['id']} control block leaf {lid}")

# ---------------------------------------------------------------- SQG-specific sanity
leaf = b.sqg_leaf_script(b.SET_L1C, bytes(range(32)))
check(len(leaf) == 35 and leaf[0] == 33 and leaf[1] == 2 and leaf[-1] == b.OP_CHECKSIGSQG, "sqg leaf layout")
o = b.sqg_p2mr_output(b.SET_L1C, bytes(range(32)))
cb = o.control_block(leaf)
check(len(cb) == 33 and cb[0] == 0xC1, "sqg p2mr control block has depth 1 (never depth 0)")
check(b.decode_segwit_address("bcrt", o.address("bcrt")) == (2, o.merkle_root), "bcrt1z round trip")

print(f"BIP vector checks: ok={ok} fail={fail}")
sys.exit(1 if fail else 0)
