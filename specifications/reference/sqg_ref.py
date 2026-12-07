#!/usr/bin/env python3
"""SQG-256 executable reference implementation (specification companion).

EXPERIMENTAL - not reviewed - never use with real funds.
SPDX-License-Identifier: MIT

This is a direct, readable transcription of the FIPS 205 (SLH-DSA) algorithms,
SHA-2 instantiation for security category 1 (all hashing via SHA-256),
parameterised so that both the standard SLH-DSA-SHA2-128{s,f} sets and the
SQG-256 parameter sets run through the *same* code. Agreement with the NIST
ACVP vectors for the standard sets is the evidence that the code is a faithful
FIPS 205 implementation; SQG-256 then differs only in parameters and in the
key-derivation / domain-separation profile defined in SQG-256-SPEC.md.

Clarity over speed: it is not constant-time and not optimised.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass


# --------------------------------------------------------------------------
# Parameter sets
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Params:
    name: str
    n: int
    h: int
    d: int
    a: int
    k: int
    lg_w: int
    set_id: int = 0  # SQG parameter-set identifier (0 = not an SQG set)

    @property
    def hp(self) -> int:
        return self.h // self.d

    @property
    def w(self) -> int:
        return 1 << self.lg_w

    @property
    def len1(self) -> int:
        return -(-8 * self.n // self.lg_w)

    @property
    def len2(self) -> int:
        # floor(log2(len1*(w-1)) / lg_w) + 1, computed exactly with integers
        x = self.len1 * (self.w - 1)
        return (x.bit_length() - 1) // self.lg_w + 1

    @property
    def wots_len(self) -> int:
        return self.len1 + self.len2

    @property
    def md_bytes(self) -> int:
        return -(-self.k * self.a // 8)

    @property
    def tree_bytes(self) -> int:
        return -(-(self.h - self.hp) // 8)

    @property
    def leaf_bytes(self) -> int:
        return -(-self.hp // 8)

    @property
    def m(self) -> int:
        return self.md_bytes + self.tree_bytes + self.leaf_bytes

    @property
    def pk_bytes(self) -> int:
        return 2 * self.n

    @property
    def sk_bytes(self) -> int:
        return 4 * self.n

    @property
    def sig_bytes(self) -> int:
        n = self.n
        return n * (1 + self.k * (self.a + 1) + self.h + self.d * self.wots_len)


SLH_DSA_SHA2_128S = Params("SLH-DSA-SHA2-128s", 16, 63, 7, 12, 14, 4)
SLH_DSA_SHA2_128F = Params("SLH-DSA-SHA2-128f", 16, 66, 22, 6, 33, 4)
SQG256_L1 = Params("SQG-256-L1", 16, 22, 2, 14, 10, 4, set_id=0x01)    # standard, q_s = 2^20
SQG256_L1C = Params("SQG-256-L1C", 16, 10, 1, 16, 9, 4, set_id=0x02)   # compact,  q_s = 2^10

PARAMS = {p.name: p for p in (SLH_DSA_SHA2_128S, SLH_DSA_SHA2_128F, SQG256_L1, SQG256_L1C)}
SQG_SETS = {p.set_id: p for p in (SQG256_L1, SQG256_L1C)}

# ADRS types (FIPS 205 Table 1)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


# --------------------------------------------------------------------------
# Address (FIPS 205 Sec. 4.2), 32 bytes
# --------------------------------------------------------------------------
class ADRS:
    __slots__ = ("b",)

    def __init__(self, b: bytes | None = None):
        self.b = bytearray(b if b is not None else 32)

    def copy(self) -> "ADRS":
        return ADRS(bytes(self.b))

    def _set(self, off: int, ln: int, v: int) -> None:
        self.b[off:off + ln] = v.to_bytes(ln, "big")

    def set_layer(self, v): self._set(0, 4, v)
    def set_tree(self, v): self._set(4, 12, v)
    def set_type_and_clear(self, t):
        self._set(16, 4, t)
        self.b[20:32] = bytes(12)
    def set_keypair(self, v): self._set(20, 4, v)
    def set_chain(self, v): self._set(24, 4, v)
    def set_tree_height(self, v): self._set(24, 4, v)
    def set_hash(self, v): self._set(28, 4, v)
    def set_tree_index(self, v): self._set(28, 4, v)
    def get_keypair(self): return int.from_bytes(self.b[20:24], "big")
    def get_tree_index(self): return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        # ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]  (22 bytes)
        b = self.b
        return bytes(b[3:4] + b[8:16] + b[19:20] + b[20:32])


# --------------------------------------------------------------------------
# Hash functions - SHA-2, security category 1 (FIPS 205 Sec. 11.2.1)
# --------------------------------------------------------------------------
def mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = b""
    c = 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


class Hashes:
    def __init__(self, p: Params, pk_seed: bytes):
        self.p = p
        self.pk_seed = pk_seed
        # SHA-256(PK.seed || toByte(0, 64-n) || ...): first block is fixed,
        # so its compression is computed once (standard optimisation).
        self._base = hashlib.sha256(pk_seed + bytes(64 - p.n))

    def _t(self, adrs: ADRS, msg: bytes) -> bytes:
        h = self._base.copy()
        h.update(adrs.compressed())
        h.update(msg)
        return h.digest()[: self.p.n]

    F = H = T = _t

    def prf(self, sk_seed: bytes, adrs: ADRS) -> bytes:
        return self._t(adrs, sk_seed)

    def prf_msg(self, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
        return hmac.new(sk_prf, opt_rand + m, hashlib.sha256).digest()[: self.p.n]

    def h_msg(self, r: bytes, pk_root: bytes, m: bytes) -> bytes:
        inner = hashlib.sha256(r + self.pk_seed + pk_root + m).digest()
        return mgf1_sha256(r + self.pk_seed + inner, self.p.m)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    i = bits = total = 0
    out = []
    mask = (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


# --------------------------------------------------------------------------
# WOTS+ (FIPS 205 Sec. 5)
# --------------------------------------------------------------------------
def chain(hs: Hashes, x: bytes, i: int, s: int, adrs: ADRS) -> bytes:
    for j in range(i, i + s):
        adrs.set_hash(j)
        x = hs.F(adrs, x)
    return x


def wots_msg_digits(p: Params, m: bytes) -> list[int]:
    msg = base_2b(m, p.lg_w, p.len1)
    csum = sum(p.w - 1 - v for v in msg)
    csum <<= (8 - ((p.len2 * p.lg_w) % 8)) % 8
    csum_bytes = csum.to_bytes(-(-p.len2 * p.lg_w // 8), "big")
    return msg + base_2b(csum_bytes, p.lg_w, p.len2)


def wots_pkgen(hs: Hashes, sk_seed: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.get_keypair())
    tmp = []
    for i in range(p.wots_len):
        sk_adrs.set_chain(i)
        sk = hs.prf(sk_seed, sk_adrs)
        adrs.set_chain(i)
        tmp.append(chain(hs, sk, 0, p.w - 1, adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.get_keypair())
    return hs.T(pk_adrs, b"".join(tmp))


def wots_sign(hs: Hashes, m: bytes, sk_seed: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    digits = wots_msg_digits(p, m)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.get_keypair())
    sig = []
    for i, v in enumerate(digits):
        sk_adrs.set_chain(i)
        sk = hs.prf(sk_seed, sk_adrs)
        adrs.set_chain(i)
        sig.append(chain(hs, sk, 0, v, adrs))
    return b"".join(sig)


def wots_pk_from_sig(hs: Hashes, sig: bytes, m: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    n = p.n
    digits = wots_msg_digits(p, m)
    tmp = []
    for i, v in enumerate(digits):
        adrs.set_chain(i)
        tmp.append(chain(hs, sig[i * n:(i + 1) * n], v, p.w - 1 - v, adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.get_keypair())
    return hs.T(pk_adrs, b"".join(tmp))


# --------------------------------------------------------------------------
# XMSS (FIPS 205 Sec. 6). The tree is built bottom-up once per call; this
# yields exactly the nodes of the recursive xmss_node() definition.
# --------------------------------------------------------------------------
def xmss_tree(hs: Hashes, sk_seed: bytes, adrs: ADRS) -> list[list[bytes]]:
    p = hs.p
    leaves = []
    for i in range(1 << p.hp):
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(i)
        leaves.append(wots_pkgen(hs, sk_seed, adrs))
    levels = [leaves]
    for z in range(1, p.hp + 1):
        prev = levels[-1]
        cur = []
        for i in range(len(prev) // 2):
            adrs.set_type_and_clear(TREE)
            adrs.set_tree_height(z)
            adrs.set_tree_index(i)
            cur.append(hs.H(adrs, prev[2 * i] + prev[2 * i + 1]))
        levels.append(cur)
    return levels


def xmss_sign(hs: Hashes, m: bytes, sk_seed: bytes, idx: int, adrs: ADRS) -> bytes:
    p = hs.p
    levels = xmss_tree(hs, sk_seed, adrs)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(p.hp))
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    return wots_sign(hs, m, sk_seed, adrs) + auth


def xmss_pk_from_sig(hs: Hashes, idx: int, sig: bytes, m: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    n = p.n
    wlen = p.wots_len * n
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    node = wots_pk_from_sig(hs, sig[:wlen], m, adrs)
    auth = sig[wlen:]
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(p.hp):
        adrs.set_tree_height(k + 1)
        a_k = auth[k * n:(k + 1) * n]
        if (idx >> k) & 1 == 0:
            adrs.set_tree_index(adrs.get_tree_index() // 2)
            node = hs.H(adrs, node + a_k)
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
            node = hs.H(adrs, a_k + node)
    return node


# --------------------------------------------------------------------------
# Hypertree (FIPS 205 Sec. 7)
# --------------------------------------------------------------------------
def ht_sign(hs: Hashes, m: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    p = hs.p
    adrs = ADRS()
    adrs.set_tree(idx_tree)
    sig_tmp = xmss_sign(hs, m, sk_seed, idx_leaf, adrs)
    out = [sig_tmp]
    root = xmss_pk_from_sig(hs, idx_leaf, sig_tmp, m, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree & ((1 << p.hp) - 1)
        idx_tree >>= p.hp
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        sig_tmp = xmss_sign(hs, root, sk_seed, idx_leaf, adrs)
        out.append(sig_tmp)
        if j < p.d - 1:
            root = xmss_pk_from_sig(hs, idx_leaf, sig_tmp, root, adrs)
    return b"".join(out)


def ht_verify(hs: Hashes, m: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    p = hs.p
    xl = (p.wots_len + p.hp) * p.n
    adrs = ADRS()
    adrs.set_tree(idx_tree)
    node = xmss_pk_from_sig(hs, idx_leaf, sig[:xl], m, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree & ((1 << p.hp) - 1)
        idx_tree >>= p.hp
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        node = xmss_pk_from_sig(hs, idx_leaf, sig[j * xl:(j + 1) * xl], node, adrs)
    return hmac.compare_digest(node, pk_root)


# --------------------------------------------------------------------------
# FORS (FIPS 205 Sec. 8)
# --------------------------------------------------------------------------
def fors_sk(hs: Hashes, sk_seed: bytes, adrs: ADRS, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_keypair(adrs.get_keypair())
    sk_adrs.set_tree_index(idx)
    return hs.prf(sk_seed, sk_adrs)


def fors_sign(hs: Hashes, md: bytes, sk_seed: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    t = 1 << p.a
    indices = base_2b(md, p.a, p.k)
    out = []
    for i, ix in enumerate(indices):
        out.append(fors_sk(hs, sk_seed, adrs, i * t + ix))
        # Build tree i bottom-up (equivalent to recursive fors_node()).
        level = []
        for j in range(t):
            sk = fors_sk(hs, sk_seed, adrs, i * t + j)
            adrs.set_tree_height(0)
            adrs.set_tree_index(i * t + j)
            level.append(hs.F(adrs, sk))
        for z in range(p.a):
            out.append(level[(ix >> z) ^ 1])
            nxt = []
            base = i * (t >> (z + 1))
            for j in range(len(level) // 2):
                adrs.set_tree_height(z + 1)
                adrs.set_tree_index(base + j)
                nxt.append(hs.H(adrs, level[2 * j] + level[2 * j + 1]))
            level = nxt
    return b"".join(out)


def fors_pk_from_sig(hs: Hashes, sig: bytes, md: bytes, adrs: ADRS) -> bytes:
    p = hs.p
    n = p.n
    t = 1 << p.a
    indices = base_2b(md, p.a, p.k)
    roots = []
    for i, ix in enumerate(indices):
        off = i * (p.a + 1) * n
        sk = sig[off:off + n]
        adrs.set_tree_height(0)
        adrs.set_tree_index(i * t + ix)
        node = hs.F(adrs, sk)
        for j in range(p.a):
            a_j = sig[off + (j + 1) * n:off + (j + 2) * n]
            adrs.set_tree_height(j + 1)
            if (ix >> j) & 1 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node = hs.H(adrs, node + a_j)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node = hs.H(adrs, a_j + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_keypair(adrs.get_keypair())
    return hs.T(pk_adrs, b"".join(roots))


# --------------------------------------------------------------------------
# SLH-DSA internal functions (FIPS 205 Sec. 9)
# --------------------------------------------------------------------------
def _split_digest(p: Params, digest: bytes):
    md = digest[: p.md_bytes]
    o = p.md_bytes
    idx_tree = int.from_bytes(digest[o:o + p.tree_bytes], "big") % (1 << (p.h - p.hp))
    o += p.tree_bytes
    idx_leaf = int.from_bytes(digest[o:o + p.leaf_bytes], "big") % (1 << p.hp)
    return md, idx_tree, idx_leaf


def keygen_internal(p: Params, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes):
    for x in (sk_seed, sk_prf, pk_seed):
        if len(x) != p.n:
            raise ValueError("seed length")
    hs = Hashes(p, pk_seed)
    adrs = ADRS()
    adrs.set_layer(p.d - 1)
    pk_root = xmss_tree(hs, sk_seed, adrs)[-1][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def sign_internal(p: Params, m: bytes, sk: bytes, addrnd: bytes | None) -> bytes:
    n = p.n
    if len(sk) != p.sk_bytes:
        raise ValueError("secret key length")
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * n:(i + 1) * n] for i in range(4))
    hs = Hashes(p, pk_seed)
    opt_rand = addrnd if addrnd is not None else pk_seed
    r = hs.prf_msg(sk_prf, opt_rand, m)
    md, idx_tree, idx_leaf = _split_digest(p, hs.h_msg(r, pk_root, m))
    adrs = ADRS()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    sig_fors = fors_sign(hs, md, sk_seed, adrs)
    pk_fors = fors_pk_from_sig(hs, sig_fors, md, adrs)
    sig_ht = ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)
    return r + sig_fors + sig_ht


def verify_internal(p: Params, m: bytes, sig: bytes, pk: bytes) -> bool:
    n = p.n
    if len(sig) != p.sig_bytes or len(pk) != p.pk_bytes:
        return False
    pk_seed, pk_root = pk[:n], pk[n:]
    hs = Hashes(p, pk_seed)
    r = sig[:n]
    fl = p.k * (p.a + 1) * n
    sig_fors, sig_ht = sig[n:n + fl], sig[n + fl:]
    md, idx_tree, idx_leaf = _split_digest(p, hs.h_msg(r, pk_root, m))
    adrs = ADRS()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    pk_fors = fors_pk_from_sig(hs, sig_fors, md, adrs)
    return ht_verify(hs, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


# --------------------------------------------------------------------------
# FIPS 205 external "pure" interface (Alg. 22 / 24)
# --------------------------------------------------------------------------
def _pure_message(ctx: bytes, m: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("context too long")
    return b"\x00" + bytes([len(ctx)]) + ctx + m


def slh_sign(p, m, ctx, sk, addrnd=None):
    return sign_internal(p, _pure_message(ctx, m), sk, addrnd)


def slh_verify(p, m, sig, ctx, pk):
    if len(ctx) > 255:
        return False
    return verify_internal(p, _pure_message(ctx, m), sig, pk)


# --------------------------------------------------------------------------
# SQG-256 profile (SQG-256-SPEC.md Sec. 5-7)
# --------------------------------------------------------------------------
SQG_VERSION = 0x01
SQG_KDF_SALT = b"SQG-256/v1/keygen"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, c = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        out += t
        c += 1
    return out[:length]


def sqg_derive_keypair(p: Params, seed: bytes):
    """Deterministic key pair from >= 32 bytes of secret seed material."""
    if p.set_id == 0:
        raise ValueError("not an SQG parameter set")
    if len(seed) < 32:
        raise ValueError("seed must be >= 32 bytes")
    info = bytes([SQG_VERSION, p.set_id]) + b"SK.seed|SK.prf|PK.seed"
    okm = hkdf_sha256(seed, SQG_KDF_SALT, info, 3 * p.n)
    n = p.n
    return keygen_internal(p, okm[:n], okm[n:2 * n], okm[2 * n:])


def sqg_generate_keypair(p: Params):
    return sqg_derive_keypair(p, os.urandom(32))


def sqg_context(p: Params, app_ctx: bytes) -> bytes:
    """SQG context string: 'SQG' || version || set_id || app_ctx."""
    ctx = b"SQG" + bytes([SQG_VERSION, p.set_id]) + app_ctx
    if len(ctx) > 255:
        raise ValueError("application context too long")
    return ctx


def sqg_sign(p: Params, sk: bytes, msg: bytes, app_ctx: bytes, addrnd: bytes | None = None) -> bytes:
    """Hedged by default: fresh n-byte randomness unless addrnd is given."""
    if addrnd is None:
        addrnd = os.urandom(p.n)
    return slh_sign(p, msg, sqg_context(p, app_ctx), sk, addrnd)


def sqg_verify(p: Params, pk: bytes, msg: bytes, app_ctx: bytes, sig: bytes) -> bool:
    try:
        ctx = sqg_context(p, app_ctx)
    except ValueError:
        return False
    return slh_verify(p, msg, sig, ctx, pk)
