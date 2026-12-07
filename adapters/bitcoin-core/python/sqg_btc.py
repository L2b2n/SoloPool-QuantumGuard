#!/usr/bin/env python3
"""SQG-256 Bitcoin adapter (wallet side). EXPERIMENTAL - regtest only - never real funds.

Builds quantum-resistant outputs and spends for the experimental Bitcoin Core patch
(adapters/bitcoin-core/patches/):

  * P2MR output (BIP-360 draft, witness v2, script-tree only) whose leaves include
        <set_id || sqg_pubkey (33 bytes)> OP_CHECKSIGSQG
  * P2TR output (BIP-341) with the same SQG leaf as a hidden quantum fallback next to a
    normal Schnorr key path.

Also: bech32m (BIP-350), tagged hashes / Merkle trees (BIP-341), the BIP-341/342 signature
message with a configurable key_version (SQG uses 0x01), and SQG signing through the
library's C API (ctypes). Validated against the official BIP-341 and BIP-360 vectors by
tests/test_bip_vectors.py.
SPDX-License-Identifier: MIT
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import struct
from dataclasses import dataclass, field

# ----------------------------------------------------------------------------- constants
OP_CHECKSIGSQG = 0xDE          # provisional OP_SUCCESSx byte (see DESIGN.md)
TAPSCRIPT_LEAF = 0xC0
SQG_KEY_VERSION = 0x01         # BIP-342 key_version committed by OP_CHECKSIGSQG
SQG_BITCOIN_CONTEXT = b"bitcoin/tapscript"
SET_L1, SET_L1C = 0x01, 0x02
SIGHASH_DEFAULT = 0x00
UNSPENDABLE_LEAF = bytes([0x6A])  # OP_RETURN: second leaf so the SQG leaf is never at depth 0

# ----------------------------------------------------------------------------- hashing


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_string(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def tapleaf_hash(script: bytes, leaf_version: int = TAPSCRIPT_LEAF) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_string(script))


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


# ----------------------------------------------------------------------------- script trees
# A tree is either a leaf dict {"script": bytes, "leafVersion": int} or a 2-element list.

def tree_info(tree):
    """Returns (root, [(leaf_script, leaf_version, path_bytes)]) like BIP-341 taproot_tree_helper."""
    if isinstance(tree, dict):
        h = tapleaf_hash(tree["script"], tree.get("leafVersion", TAPSCRIPT_LEAF))
        return h, [(tree["script"], tree.get("leafVersion", TAPSCRIPT_LEAF), b"")]
    if not isinstance(tree, (list, tuple)) or len(tree) != 2:
        raise ValueError("script tree nodes must be leaves or pairs")
    hl, ll = tree_info(tree[0])
    hr, lr = tree_info(tree[1])
    leaves = [(s, v, p + hr) for s, v, p in ll] + [(s, v, p + hl) for s, v, p in lr]
    return tapbranch_hash(hl, hr), leaves


def sqg_leaf_script(set_id: int, pubkey: bytes) -> bytes:
    if len(pubkey) != 32:
        raise ValueError("SQG public key must be 32 bytes")
    return bytes([33]) + bytes([set_id]) + pubkey + bytes([OP_CHECKSIGSQG])


# ----------------------------------------------------------------------------- bech32m (BIP-350)
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            return None
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    elif not pad and (bits >= frombits or ((acc << (tobits - bits)) & maxv)):
        return None
    return ret


def segwit_address(hrp: str, witver: int, program: bytes) -> str:
    if witver == 0:
        raise ValueError("v0 uses bech32, not bech32m")
    data = [witver] + _convertbits(program, 8, 5)
    poly = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ _BECH32M_CONST
    checksum = [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + checksum)


def decode_segwit_address(hrp: str, addr: str):
    addr_l = addr.lower()
    if addr_l != addr and addr.upper() != addr:
        raise ValueError("mixed case")
    pos = addr_l.rfind("1")
    if addr_l[:pos] != hrp or pos + 7 > len(addr_l) or len(addr_l) > 90:
        raise ValueError("bad hrp/length")
    data = [_CHARSET.find(c) for c in addr_l[pos + 1:]]
    if -1 in data or _polymod(_hrp_expand(hrp) + data) != _BECH32M_CONST:
        raise ValueError("bad checksum (bech32m required)")
    prog = _convertbits(data[1:-6], 5, 8, False)
    if prog is None or not 2 <= len(prog) <= 40 or data[0] == 0:
        raise ValueError("bad program")
    return data[0], bytes(prog)


# ----------------------------------------------------------------------------- P2MR (BIP-360 draft)
@dataclass
class P2MROutput:
    merkle_root: bytes
    leaves: list  # (script, leaf_version, path)

    @property
    def script_pubkey(self) -> bytes:
        return bytes([0x52, 0x20]) + self.merkle_root  # OP_2 PUSH32

    def address(self, hrp: str = "bcrt") -> str:
        return segwit_address(hrp, 2, self.merkle_root)

    def control_block(self, leaf_script: bytes) -> bytes:
        for s, v, path in self.leaves:
            if s == leaf_script:
                return bytes([v | 1]) + path  # parity bit always 1 in P2MR
        raise KeyError("leaf not in tree")


def p2mr_output(tree) -> P2MROutput:
    if tree is None:
        raise ValueError("P2MR requires a script tree with at least one leaf")
    root, leaves = tree_info(tree)
    return P2MROutput(root, leaves)


def sqg_p2mr_output(set_id: int, pubkey: bytes, extra_leaf: bytes = UNSPENDABLE_LEAF) -> P2MROutput:
    """SQG P2MR with two leaves, so the SQG leaf is at depth 1 (depth-0 P2MR is anyone-can-spend)."""
    return p2mr_output([{"script": sqg_leaf_script(set_id, pubkey)}, {"script": extra_leaf}])


# ----------------------------------------------------------------------------- libsecp256k1 (P2TR tweak)
class _Secp:
    def __init__(self):
        path = ctypes.util.find_library("secp256k1")
        if not path:
            raise OSError("libsecp256k1 not found (needed for P2TR only)")
        lib = ctypes.CDLL(path)
        lib.secp256k1_context_create.restype = ctypes.c_void_p
        lib.secp256k1_context_create.argtypes = [ctypes.c_uint]
        for fn in ("secp256k1_xonly_pubkey_parse", "secp256k1_xonly_pubkey_tweak_add",
                   "secp256k1_xonly_pubkey_from_pubkey", "secp256k1_xonly_pubkey_serialize"):
            getattr(lib, fn).restype = ctypes.c_int
        self.lib = lib
        self.ctx = ctypes.c_void_p(lib.secp256k1_context_create(1))

    def tweak(self, internal_xonly: bytes, tweak: bytes):
        """Returns (output_xonly, parity) for Q = P + tweak*G."""
        L, c = self.lib, self.ctx
        xo = ctypes.create_string_buffer(64)
        if not L.secp256k1_xonly_pubkey_parse(c, xo, internal_xonly):
            raise ValueError("invalid internal key")
        full = ctypes.create_string_buffer(64)
        if not L.secp256k1_xonly_pubkey_tweak_add(c, full, xo, tweak):
            raise ValueError("tweak failed")
        out_xo = ctypes.create_string_buffer(64)
        parity = ctypes.c_int()
        L.secp256k1_xonly_pubkey_from_pubkey(c, out_xo, ctypes.byref(parity), full)
        ser = ctypes.create_string_buffer(32)
        L.secp256k1_xonly_pubkey_serialize(c, ser, out_xo)
        return ser.raw, parity.value


_secp = None


@dataclass
class P2TROutput:
    internal_key: bytes
    output_key: bytes
    parity: int
    merkle_root: bytes | None
    leaves: list = field(default_factory=list)

    @property
    def script_pubkey(self) -> bytes:
        return bytes([0x51, 0x20]) + self.output_key

    def address(self, hrp: str = "bcrt") -> str:
        return segwit_address(hrp, 1, self.output_key)

    def control_block(self, leaf_script: bytes) -> bytes:
        for s, v, path in self.leaves:
            if s == leaf_script:
                return bytes([v | self.parity]) + self.internal_key + path
        raise KeyError("leaf not in tree")


def p2tr_output(internal_key: bytes, tree=None) -> P2TROutput:
    global _secp
    _secp = _secp or _Secp()
    root, leaves = tree_info(tree) if tree is not None else (None, [])
    t = tagged_hash("TapTweak", internal_key + (root or b""))
    q, parity = _secp.tweak(internal_key, t)
    return P2TROutput(internal_key, q, parity, root, leaves)


def sqg_p2tr_fallback_output(internal_key: bytes, set_id: int, pubkey: bytes) -> P2TROutput:
    """Today's Taproot output with a hidden SQG leaf (quantum emergency path)."""
    return p2tr_output(internal_key, {"script": sqg_leaf_script(set_id, pubkey)})


# ----------------------------------------------------------------------------- transactions + sighash
@dataclass
class TxIn:
    txid: bytes          # 32 bytes, internal byte order
    vout: int
    sequence: int = 0xFFFFFFFD
    witness: list = field(default_factory=list)


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes


@dataclass
class Tx:
    version: int
    vin: list
    vout: list
    locktime: int = 0

    def serialize(self, with_witness: bool = True) -> bytes:
        w = with_witness and any(i.witness for i in self.vin)
        out = struct.pack("<i", self.version) + (b"\x00\x01" if w else b"")
        out += compact_size(len(self.vin))
        for i in self.vin:
            out += i.txid + struct.pack("<I", i.vout) + b"\x00" + struct.pack("<I", i.sequence)
        out += compact_size(len(self.vout))
        for o in self.vout:
            out += struct.pack("<q", o.value) + ser_string(o.script_pubkey)
        if w:
            for i in self.vin:
                out += compact_size(len(i.witness)) + b"".join(ser_string(x) for x in i.witness)
        return out + struct.pack("<I", self.locktime)

    def txid(self) -> str:
        return sha256(sha256(self.serialize(False)))[::-1].hex()

    def weight(self) -> int:
        return len(self.serialize(False)) * 3 + len(self.serialize(True))

    def vsize(self) -> int:
        return (self.weight() + 3) // 4


def sig_msg(tx: Tx, spent: list, in_pos: int, hash_type: int = SIGHASH_DEFAULT, *, ext_flag: int = 0,
            leaf_hash: bytes | None = None, key_version: int = 0, codesep_pos: int = 0xFFFFFFFF,
            annex: bytes | None = None) -> bytes:
    """BIP-341 SigMsg(hash_type, ext_flag) plus the BIP-342 extension when ext_flag == 1."""
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    anyone = hash_type & 0x80
    if hash_type not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        raise ValueError("invalid hash_type")
    if out_type == SIGHASH_SINGLE and in_pos >= len(tx.vout):
        raise ValueError("SIGHASH_SINGLE without matching output")
    m = bytes([hash_type]) + struct.pack("<i", tx.version) + struct.pack("<I", tx.locktime)
    if not anyone:
        m += sha256(b"".join(i.txid + struct.pack("<I", i.vout) for i in tx.vin))
        m += sha256(b"".join(struct.pack("<q", o.value) for o in spent))
        m += sha256(b"".join(ser_string(o.script_pubkey) for o in spent))
        m += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))
    if out_type == SIGHASH_ALL:
        m += sha256(b"".join(struct.pack("<q", o.value) + ser_string(o.script_pubkey) for o in tx.vout))
    spend_type = ext_flag * 2 + (1 if annex is not None else 0)
    m += bytes([spend_type])
    if anyone:
        i = tx.vin[in_pos]
        m += i.txid + struct.pack("<I", i.vout) + struct.pack("<q", spent[in_pos].value)
        m += ser_string(spent[in_pos].script_pubkey) + struct.pack("<I", i.sequence)
    else:
        m += struct.pack("<I", in_pos)
    if annex is not None:
        m += sha256(ser_string(annex))
    if out_type == SIGHASH_SINGLE:
        o = tx.vout[in_pos]
        m += sha256(struct.pack("<q", o.value) + ser_string(o.script_pubkey))
    if ext_flag == 1:
        m += leaf_hash + bytes([key_version]) + struct.pack("<I", codesep_pos)
    return m


SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE = 1, 2, 3


def sighash(tx: Tx, spent: list, in_pos: int, hash_type: int = SIGHASH_DEFAULT, **kw) -> bytes:
    return tagged_hash("TapSighash", b"\x00" + sig_msg(tx, spent, in_pos, hash_type, **kw))


def sqg_sighash(tx: Tx, spent: list, in_pos: int, leaf_script: bytes, hash_type: int = SIGHASH_DEFAULT) -> bytes:
    """Message signed by OP_CHECKSIGSQG: BIP-342 signature message with key_version 0x01."""
    return sighash(tx, spent, in_pos, hash_type, ext_flag=1, leaf_hash=tapleaf_hash(leaf_script),
                   key_version=SQG_KEY_VERSION)


# ----------------------------------------------------------------------------- SQG library (ctypes)
class SQG:
    """Thin ctypes wrapper around the SQG-256 C API (libsqg.so built with -DSQG_BUILD_SHARED=ON)."""

    def __init__(self, path: str | None = None):
        path = path or os.environ.get("SQG_LIB") or ctypes.util.find_library("sqg")
        if not path:
            raise OSError("set SQG_LIB to the path of libsqg.so")
        L = ctypes.CDLL(path)
        sz = ctypes.c_size_t
        u8p = ctypes.c_char_p
        L.sqg_signature_size.restype = sz
        L.sqg_signature_size.argtypes = [ctypes.c_int]
        L.sqg_derive_keypair.argtypes = [ctypes.c_int, u8p, sz, ctypes.c_void_p, sz, ctypes.c_void_p, sz]
        L.sqg_signer_create.argtypes = [ctypes.c_int, u8p, sz, ctypes.c_uint, ctypes.POINTER(ctypes.c_void_p)]
        L.sqg_signer_sign.argtypes = [ctypes.c_void_p, u8p, sz, u8p, sz, ctypes.c_void_p, sz]
        L.sqg_signer_destroy.argtypes = [ctypes.c_void_p]
        L.sqg_verify.argtypes = [ctypes.c_int, u8p, sz, u8p, sz, u8p, sz, u8p, sz]
        self.L = L

    def derive_keypair(self, set_id: int, seed: bytes):
        pk = ctypes.create_string_buffer(32)
        sk = ctypes.create_string_buffer(64)
        if self.L.sqg_derive_keypair(set_id, seed, len(seed), pk, 32, sk, 64) != 0:
            raise RuntimeError("sqg_derive_keypair failed")
        return pk.raw, sk.raw

    def sign(self, set_id: int, sk: bytes, msg: bytes, ctx: bytes = SQG_BITCOIN_CONTEXT, threads: int = 0) -> bytes:
        h = ctypes.c_void_p()
        if self.L.sqg_signer_create(set_id, sk, len(sk), threads, ctypes.byref(h)) != 0:
            raise RuntimeError("sqg_signer_create failed")
        n = self.L.sqg_signature_size(set_id)
        sig = ctypes.create_string_buffer(n)
        try:
            if self.L.sqg_signer_sign(h, msg, len(msg), ctx, len(ctx), sig, n) != 0:
                raise RuntimeError("sqg_signer_sign failed")
        finally:
            self.L.sqg_signer_destroy(h)
        return sig.raw

    def verify(self, set_id: int, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = SQG_BITCOIN_CONTEXT) -> bool:
        return self.L.sqg_verify(set_id, pk, len(pk), msg, len(msg), ctx, len(ctx), sig, len(sig)) == 0


def sqg_witness(signature: bytes, leaf_script: bytes, control_block: bytes, hash_type: int = SIGHASH_DEFAULT) -> list:
    sig = signature if hash_type == SIGHASH_DEFAULT else signature + bytes([hash_type])
    return [sig, leaf_script, control_block]
