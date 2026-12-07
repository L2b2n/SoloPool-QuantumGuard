#!/usr/bin/env python3
"""SQG-256 Phase 1 parameter calculator.

Computes signature size, public-key size, approximate hash-call counts and the
FORS/hypertree forgery bound for SPHINCS+/SLH-DSA-style parameter sets, with a
configurable maximum number of signatures per key (q_s).

The security formula is the generic bound used in the SPHINCS+ submission
(Sec. "Security evaluation"/parameter selection): an adversary who sees q_s
signatures wins if, for a fresh message, all k FORS leaves it selects were
already revealed for the same hypertree leaf:

    Pr = sum_{g>=1} Binom(q_s, 2^-h)[g] * (1 - (1 - 1/t)^g)^k

This is the *structural* (few-time) bound only. The overall classical bit
security is min(-log2 Pr, 8n). It does NOT replace a full security proof.

No numbers here are benchmarks; hash counts are analytic estimates.
"""
import math
import itertools
import sys


def wots_len(n, lg_w):
    w = 1 << lg_w
    len1 = math.ceil(8 * n / lg_w)
    len2 = math.floor(math.log2(len1 * (w - 1)) / lg_w) + 1
    return len1 + len2


def sig_size(n, h, d, a, k, lg_w):
    # R + FORS (k * (sk + auth path a)) + d * (WOTS sig + xmss auth path h/d)
    return n * (1 + k * (a + 1) + h + d * wots_len(n, lg_w))


def pk_size(n):
    return 2 * n


def log2_forgery(q_log2, h, a, k):
    """log2 of the forgery probability Pr (negative number)."""
    t = 2.0 ** a
    p = 2.0 ** (-h)
    lam = (2.0 ** q_log2) * p  # mean signatures per hypertree leaf
    q = 2.0 ** q_log2
    # Sum over gamma using log-space binomial pmf.
    gmax = int(max(60, lam * 8 + 60))
    logs = []
    lp = math.log(p)
    l1p = math.log1p(-p)
    # log C(q, g) accumulated incrementally; lgamma(2^64) differences lose all
    # precision in double arithmetic, so never subtract two huge lgamma values.
    log_binom = 0.0
    for g in range(1, gmax + 1):
        if g > q:
            break
        log_binom += math.log(q - g + 1) - math.log(g)
        log_pmf = log_binom + g * lp + (q - g) * l1p
        # (1 - (1-1/t)^g)^k
        inner = -math.expm1(g * math.log1p(-1.0 / t))
        logs.append(log_pmf + k * math.log(inner))
    m = max(logs)
    s = m + math.log(sum(math.exp(x - m) for x in logs))
    return s / math.log(2)


def costs(n, h, d, a, k, lg_w):
    """Approximate number of hash-function calls (F/H/T counted as 1 each)."""
    w = 1 << lg_w
    L = wots_len(n, lg_w)
    hp = h // d
    leaves = 1 << hp
    # WOTS keygen per leaf: L*(w-1) chain hashes + L PRF + 1 compress
    wots_leaf = L * (w - 1) + L + 1
    xmss_tree = leaves * wots_leaf + (leaves - 1)
    fors_tree = (1 << a) * 2 + ((1 << a) - 1)  # PRF+F per leaf + inner nodes
    keygen = xmss_tree  # top tree only
    sign = d * xmss_tree + k * fors_tree + 2
    # verify: FORS k*(1 + a) + 1 compress; per layer avg L*(w-1)/2 + 1 + hp
    verify = k * (1 + a) + 1 + d * (L * (w - 1) / 2 + 1 + hp) + 2
    return keygen, sign, verify


REFERENCE = [
    # name, n, h, d, a, k, lg_w, expected sig bytes (FIPS 205 Table 2)
    ("SLH-DSA-128s", 16, 63, 7, 12, 14, 4, 7856),
    ("SLH-DSA-128f", 16, 66, 22, 6, 33, 4, 17088),
    ("SLH-DSA-192s", 24, 63, 7, 14, 17, 4, 16224),
    ("SLH-DSA-256s", 32, 64, 8, 14, 22, 4, 29792),
]


def validate():
    ok = True
    for name, n, h, d, a, k, lw, exp in REFERENCE:
        s = sig_size(n, h, d, a, k, lw)
        sec = -log2_forgery(64, h, a, k)
        print(f"{name:14s} sig={s:6d} (expected {exp:6d}) {'OK' if s == exp else 'MISMATCH'}"
              f"  forgery-bound@2^64 sigs = {sec:6.1f} bit")
        ok &= s == exp
    return ok


def search(n, q_log2, target_bits, max_sign_hashes):
    best = []
    for h in range(max(q_log2 - 8, 8), 70):
        for d in range(1, h + 1):
            if h % d:
                continue
            if h // d > 16:  # keep per-layer trees small enough to sign
                continue
            for lw in (2, 4, 6, 8):
                for a in range(4, 21):
                    for k in range(4, 60):
                        kg, sg, vf = costs(n, h, d, a, k, lw)
                        if sg > max_sign_hashes:
                            continue
                        size = sig_size(n, h, d, a, k, lw)
                        if best and size > best[-1][0] and len(best) >= 5:
                            continue
                        sec = -log2_forgery(q_log2, h, a, k)
                        if sec < target_bits:
                            continue
                        best.append((size, h, d, a, k, lw, sec, kg, sg, vf))
                        best.sort()
                        best = best[:5]
                        break  # larger k only grows size for this (h,d,lw,a)
    return best


def btc_vbytes(sig, pk, n_in=1, n_out=2):
    # Rough segwit-style weight: base non-witness ~ 10.5 vB overhead,
    # 41 vB per input outpoint/sequence, 43 vB per P2TR-like output (34B script),
    # witness bytes counted at 1/4 (current discount, no new discount assumed).
    base = 10.5 + 41 * n_in + 43 * n_out
    witness = n_in * (sig + pk + 3)  # + small length prefixes
    return base + witness / 4


if __name__ == "__main__":
    print("== Validation against FIPS 205 ==")
    if not validate():
        sys.exit("size formula mismatch")
    print()
    max_sign = int(sys.argv[1]) if len(sys.argv) > 1 else 3_000_000
    for n, target in ((16, 128), (24, 192), (32, 256)):
        for qlog in (10, 20, 30, 40, 64):
            res = search(n, qlog, target, max_sign)
            if not res:
                print(f"n={n} q_s=2^{qlog}: none within sign budget")
                continue
            size, h, d, a, k, lw, sec, kg, sg, vf = res[0]
            print(f"n={n:2d} target={target} q_s=2^{qlog:2d}: sig={size:6d}B pk={pk_size(n)}B "
                  f"h={h} d={d} a={a} k={k} w=2^{lw} sec={sec:5.1f} "
                  f"hashes keygen={kg:,} sign={sg:,} verify={int(vf):,} "
                  f"tx(1in/2out)={btc_vbytes(size, pk_size(n)):.0f} vB")
