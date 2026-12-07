// SPDX-License-Identifier: MIT
#include "signature/slh.hpp"

#include <algorithm>
#include <cstring>
#include <thread>
#include <utility>
#include <vector>

#include "crypto/kdf.hpp"
#include "hash/sha256.hpp"
#include "security/secure.hpp"

namespace sqg::sig {

const Params *params_by_set_id(uint8_t set_id) noexcept {
    switch (set_id) {
        case 0x01: return &kSqgL1;
        case 0x02: return &kSqgL1C;
        default: return nullptr;
    }
}

namespace {

using security::secure_erase;

enum : uint32_t { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

// ---------------------------------------------------------------- ADRS (FIPS 205 4.2)
struct Adrs {
    uint8_t b[32] = {0};
    void set32(int off, uint32_t v) { hash::store_be32(b + off, v); }
    uint32_t get32(int off) const {
        return (uint32_t(b[off]) << 24) | (uint32_t(b[off + 1]) << 16) | (uint32_t(b[off + 2]) << 8) | b[off + 3];
    }
    void set_layer(uint32_t v) { set32(0, v); }
    void set_tree(uint64_t v) { std::memset(b + 4, 0, 4); hash::store_be64(b + 8, v); }
    void set_type_and_clear(uint32_t t) { set32(16, t); std::memset(b + 20, 0, 12); }
    void set_keypair(uint32_t v) { set32(20, v); }
    uint32_t keypair() const { return get32(20); }
    void set_chain(uint32_t v) { set32(24, v); }
    void set_tree_height(uint32_t v) { set32(24, v); }
    void set_hash(uint32_t v) { set32(28, v); }
    void set_tree_index(uint32_t v) { set32(28, v); }
    uint32_t tree_index() const { return get32(28); }
    // ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]  (22 bytes)
    void compressed(uint8_t out[22]) const {
        out[0] = b[3];
        std::memcpy(out + 1, b + 8, 8);
        out[9] = b[19];
        std::memcpy(out + 10, b + 20, 12);
    }
};

// ---------------------------------------------------------------- hash context
struct Ctx {
    const Params &p;
    uint8_t pk_seed[kMaxN];
    uint32_t mid[8];  // SHA-256 state after PK.seed || 0^(64-n)

    Ctx(const Params &params, const uint8_t *seed) : p(params) {
        std::memcpy(pk_seed, seed, p.n);
        uint8_t block[64] = {0};
        std::memcpy(block, seed, p.n);
        std::memcpy(mid, hash::kInit, sizeof mid);
        hash::compress(mid, block, 1);
    }
};

// F / H / T_l / PRF: Trunc_n(SHA-256(PK.seed || 0^(64-n) || ADRSc || in))
void thash(const Ctx &c, const Adrs &adrs, const uint8_t *in, size_t inlen, uint8_t *out) noexcept {
    const uint32_t n = c.p.n;
    if (22 + inlen <= 55) {  // single final block (covers F and H for n = 16)
        uint8_t blk[64] = {0};
        adrs.compressed(blk);
        std::memcpy(blk + 22, in, inlen);
        blk[22 + inlen] = 0x80;
        hash::store_be64(blk + 56, uint64_t(64 + 22 + inlen) * 8);
        uint32_t st[8];
        std::memcpy(st, c.mid, sizeof st);
        hash::compress(st, blk, 1);
        uint8_t full[32];
        for (int i = 0; i < 8; ++i) hash::store_be32(full + 4 * i, st[i]);
        std::memcpy(out, full, n);
        return;
    }
    uint8_t adrsc[22];
    adrs.compressed(adrsc);
    hash::Sha256 h(c.mid, 64);
    h.update(adrsc, 22);
    h.update(in, inlen);
    uint8_t full[32];
    h.final(full);
    std::memcpy(out, full, n);
}

inline void prf(const Ctx &c, const uint8_t *sk_seed, const Adrs &adrs, uint8_t *out) noexcept {
    thash(c, adrs, sk_seed, c.p.n, out);
}

// Two independent tweakable hashes of equal input length. Uses the interleaved
// two-block SHA-256 path when both fit one final block (F, H, PRF for n = 16).
void thash_x2(const Ctx &c, const Adrs &aa, const uint8_t *ina, uint8_t *outa, const Adrs &ab,
              const uint8_t *inb, uint8_t *outb, size_t inlen) noexcept {
    if (22 + inlen > 55) {
        thash(c, aa, ina, inlen, outa);
        thash(c, ab, inb, inlen, outb);
        return;
    }
    uint8_t ba[64] = {0}, bb[64] = {0};
    aa.compressed(ba);
    ab.compressed(bb);
    std::memcpy(ba + 22, ina, inlen);
    std::memcpy(bb + 22, inb, inlen);
    ba[22 + inlen] = bb[22 + inlen] = 0x80;
    hash::store_be64(ba + 56, uint64_t(64 + 22 + inlen) * 8);
    hash::store_be64(bb + 56, uint64_t(64 + 22 + inlen) * 8);
    uint32_t sa[8], sb[8];
    std::memcpy(sa, c.mid, sizeof sa);
    std::memcpy(sb, c.mid, sizeof sb);
    hash::compress2(sa, ba, sb, bb);
    uint8_t fa[32], fb[32];
    for (int i = 0; i < 8; ++i) { hash::store_be32(fa + 4 * i, sa[i]); hash::store_be32(fb + 4 * i, sb[i]); }
    std::memcpy(outa, fa, c.p.n);
    std::memcpy(outb, fb, c.p.n);
}

void base_2b(const uint8_t *x, uint32_t b, uint32_t out_len, uint32_t *out) noexcept {
    uint32_t in = 0, bits = 0;
    uint64_t total = 0;
    for (uint32_t o = 0; o < out_len; ++o) {
        while (bits < b) { total = (total << 8) | x[in++]; bits += 8; }
        bits -= b;
        out[o] = uint32_t((total >> bits) & ((1u << b) - 1));
    }
}

// ---------------------------------------------------------------- WOTS+ (FIPS 205 5)
void chain(const Ctx &c, uint8_t *x, uint32_t i, uint32_t s, Adrs &adrs) noexcept {
    for (uint32_t j = i; j < i + s; ++j) {
        adrs.set_hash(j);
        thash(c, adrs, x, c.p.n, x);
    }
}

// Two chains advanced in lock-step (identical results to two chain() calls).
void chain_x2(const Ctx &c, uint8_t *xa, uint32_t ia, uint32_t sa, Adrs &aa, uint8_t *xb, uint32_t ib, uint32_t sb,
              Adrs &ab) noexcept {
    const uint32_t common = sa < sb ? sa : sb;
    for (uint32_t j = 0; j < common; ++j) {
        aa.set_hash(ia + j);
        ab.set_hash(ib + j);
        thash_x2(c, aa, xa, xa, ab, xb, xb, c.p.n);
    }
    chain(c, xa, ia + common, sa - common, aa);
    chain(c, xb, ib + common, sb - common, ab);
}

void wots_digits(const Params &p, const uint8_t *m, uint32_t *digits) noexcept {
    base_2b(m, p.lg_w, p.len1(), digits);
    uint32_t csum = 0;
    for (uint32_t i = 0; i < p.len1(); ++i) csum += p.w() - 1 - digits[i];
    csum <<= (8 - ((p.len2() * p.lg_w) % 8)) % 8;
    const uint32_t cb = (p.len2() * p.lg_w + 7) / 8;
    uint8_t buf[4];
    for (uint32_t i = 0; i < cb; ++i) buf[i] = uint8_t(csum >> (8 * (cb - 1 - i)));
    base_2b(buf, p.lg_w, p.len2(), digits + p.len1());
}

// Runs chains over all len positions: chain i starts at start[i] and makes steps[i] steps.
// If gen_sk, x[i] is first set to the WOTS+ secret PRF(SK.seed, ADRS_prf(i)).
void wots_chains(const Ctx &c, const uint8_t *sk_seed, const Adrs &adrs, bool gen_sk, const uint32_t *start,
                 const uint32_t *steps, uint8_t *x) noexcept {
    const Params &p = c.p;
    const uint32_t n = p.n, len = p.len();
    Adrs ska = adrs, skb = adrs;
    ska.set_type_and_clear(WOTS_PRF);
    ska.set_keypair(adrs.keypair());
    skb = ska;
    Adrs aa = adrs, ab = adrs;
    uint32_t i = 0;
    for (; i + 1 < len; i += 2) {
        if (gen_sk) {
            ska.set_chain(i);
            skb.set_chain(i + 1);
            thash_x2(c, ska, sk_seed, x + i * n, skb, sk_seed, x + (i + 1) * n, n);
        }
        aa.set_chain(i);
        ab.set_chain(i + 1);
        chain_x2(c, x + i * n, start[i], steps[i], aa, x + (i + 1) * n, start[i + 1], steps[i + 1], ab);
    }
    if (i < len) {
        if (gen_sk) {
            ska.set_chain(i);
            prf(c, sk_seed, ska, x + i * n);
        }
        aa.set_chain(i);
        chain(c, x + i * n, start[i], steps[i], aa);
    }
}

void wots_pk_compress(const Ctx &c, const Adrs &adrs, const uint8_t *tmp, uint8_t *out) noexcept {
    Adrs pk_adrs = adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_keypair(adrs.keypair());
    thash(c, pk_adrs, tmp, c.p.len() * c.p.n, out);
}

void wots_pkgen(const Ctx &c, const uint8_t *sk_seed, Adrs &adrs, uint8_t *out) noexcept {
    const Params &p = c.p;
    uint8_t tmp[kMaxLen * kMaxN];
    uint32_t start[kMaxLen], steps[kMaxLen];
    for (uint32_t i = 0; i < p.len(); ++i) { start[i] = 0; steps[i] = p.w() - 1; }
    wots_chains(c, sk_seed, adrs, true, start, steps, tmp);
    wots_pk_compress(c, adrs, tmp, out);
}

void wots_sign(const Ctx &c, const uint8_t *m, const uint8_t *sk_seed, Adrs &adrs, uint8_t *sig) noexcept {
    const Params &p = c.p;
    uint32_t digits[kMaxLen], start[kMaxLen] = {0};
    wots_digits(p, m, digits);
    wots_chains(c, sk_seed, adrs, true, start, digits, sig);
}

void wots_pk_from_sig(const Ctx &c, const uint8_t *sig, const uint8_t *m, Adrs &adrs, uint8_t *out) noexcept {
    const Params &p = c.p;
    uint32_t digits[kMaxLen], steps[kMaxLen];
    wots_digits(p, m, digits);
    for (uint32_t i = 0; i < p.len(); ++i) steps[i] = p.w() - 1 - digits[i];
    uint8_t tmp[kMaxLen * kMaxN];
    std::memcpy(tmp, sig, p.len() * p.n);
    wots_chains(c, nullptr, adrs, false, digits, steps, tmp);
    wots_pk_compress(c, adrs, tmp, out);
}

// ---------------------------------------------------------------- parallel helper
// Runs fn(worker, begin, end) over [0, count). If a thread cannot be created, its
// range runs on the calling thread. Results never depend on the number of threads.
template <class F>
void parallel_for(uint32_t count, unsigned threads, const F &fn) {
    if (count == 0) return;
    unsigned t = threads < 1 ? 1 : threads;
    if (t > count) t = count;
    const uint32_t chunk = (count + t - 1) / t;
    std::vector<std::thread> pool;
    std::vector<std::pair<uint32_t, uint32_t>> fallback;
    try { pool.reserve(t); } catch (...) { t = 1; }
    for (unsigned i = 1; i < t; ++i) {
        const uint32_t b = i * chunk, e = std::min(count, b + chunk);
        if (b >= e) break;
        try {
            pool.emplace_back([&fn, i, b, e] { fn(i, b, e); });
        } catch (...) {
            fallback.emplace_back(b, e);
        }
    }
    fn(0u, 0u, std::min(count, chunk));
    for (auto &[b, e] : fallback) fn(0u, b, e);
    for (auto &th : pool) th.join();
}

// ---------------------------------------------------------------- XMSS (FIPS 205 6)
size_t level_offset(uint32_t hp, uint32_t z) {
    size_t o = 0;
    for (uint32_t i = 0; i < z; ++i) o += size_t(1) << (hp - i);
    return o;
}

// Computes every node of one XMSS tree (identical to the recursive xmss_node()).
// `base` carries layer and tree address. Leaves are computed in parallel.
void build_xmss_levels(const Ctx &c, const uint8_t *sk_seed, const Adrs &base, unsigned threads,
                       std::vector<uint8_t> &nodes) {
    const Params &p = c.p;
    const uint32_t n = p.n, hp = p.hp(), leaves = 1u << hp;
    nodes.assign(((size_t(2) << hp) - 1) * n, 0);
    parallel_for(leaves, threads, [&](unsigned, uint32_t b, uint32_t e) {
        Adrs adrs = base;
        for (uint32_t i = b; i < e; ++i) {
            adrs.set_type_and_clear(WOTS_HASH);
            adrs.set_keypair(i);
            wots_pkgen(c, sk_seed, adrs, &nodes[size_t(i) * n]);
        }
    });
    Adrs aa = base, ab = base;
    aa.set_type_and_clear(TREE);
    ab.set_type_and_clear(TREE);
    size_t prev = 0, cur = leaves;
    for (uint32_t z = 1; z <= hp; ++z) {
        const uint32_t cnt = leaves >> z;
        aa.set_tree_height(z);
        ab.set_tree_height(z);
        uint32_t i = 0;
        for (; i + 1 < cnt; i += 2) {
            aa.set_tree_index(i);
            ab.set_tree_index(i + 1);
            thash_x2(c, aa, &nodes[(prev + 2 * size_t(i)) * n], &nodes[(cur + i) * n], ab,
                     &nodes[(prev + 2 * size_t(i) + 2) * n], &nodes[(cur + i + 1) * n], 2 * n);
        }
        if (i < cnt) {
            aa.set_tree_index(i);
            thash(c, aa, &nodes[(prev + 2 * size_t(i)) * n], 2 * n, &nodes[(cur + i) * n]);
        }
        prev = cur;
        cur += cnt;
    }
}

void auth_from_levels(const Params &p, const std::vector<uint8_t> &nodes, uint32_t idx, uint8_t *auth) {
    for (uint32_t z = 0; z < p.hp(); ++z)
        std::memcpy(auth + z * p.n, &nodes[(level_offset(p.hp(), z) + ((idx >> z) ^ 1)) * p.n], p.n);
}

void xmss_sign(const Ctx &c, const uint8_t *m, const uint8_t *sk_seed, uint32_t idx, Adrs &adrs, uint8_t *sig,
               unsigned threads, const TopTree *cached) {
    const Params &p = c.p;
    uint8_t *auth = sig + p.len() * p.n;
    if (cached) {
        auth_from_levels(p, cached->nodes, idx, auth);
    } else {
        std::vector<uint8_t> nodes;
        build_xmss_levels(c, sk_seed, adrs, threads, nodes);
        auth_from_levels(p, nodes, idx, auth);
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    wots_sign(c, m, sk_seed, adrs, sig);
}

void xmss_pk_from_sig(const Ctx &c, uint32_t idx, const uint8_t *sig, const uint8_t *m, Adrs &adrs, uint8_t *out) noexcept {
    const Params &p = c.p;
    const uint32_t n = p.n;
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    uint8_t node[kMaxN], buf[2 * kMaxN];
    wots_pk_from_sig(c, sig, m, adrs, node);
    const uint8_t *auth = sig + p.len() * n;
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    for (uint32_t k = 0; k < p.hp(); ++k) {
        adrs.set_tree_height(k + 1);
        if (((idx >> k) & 1) == 0) {
            adrs.set_tree_index(adrs.tree_index() / 2);
            std::memcpy(buf, node, n);
            std::memcpy(buf + n, auth + k * n, n);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            std::memcpy(buf, auth + k * n, n);
            std::memcpy(buf + n, node, n);
        }
        thash(c, adrs, buf, 2 * n, node);
    }
    std::memcpy(out, node, n);
}

// ---------------------------------------------------------------- Hypertree (FIPS 205 7)
void ht_sign(const Ctx &c, const uint8_t *m, const uint8_t *sk_seed, uint64_t idx_tree, uint32_t idx_leaf, uint8_t *sig,
             const SignOptions &opt) {
    const Params &p = c.p;
    const uint32_t xl = p.xmss_bytes();
    Adrs adrs;
    adrs.set_tree(idx_tree);
    xmss_sign(c, m, sk_seed, idx_leaf, adrs, sig, opt.threads, p.d == 1 ? opt.top : nullptr);
    uint8_t root[kMaxN];
    xmss_pk_from_sig(c, idx_leaf, sig, m, adrs, root);
    for (uint32_t j = 1; j < p.d; ++j) {
        idx_leaf = uint32_t(idx_tree & ((1ull << p.hp()) - 1));
        idx_tree >>= p.hp();
        adrs.set_layer(j);
        adrs.set_tree(idx_tree);
        uint8_t *s = sig + j * xl;
        xmss_sign(c, root, sk_seed, idx_leaf, adrs, s, opt.threads, j == p.d - 1 ? opt.top : nullptr);
        if (j < p.d - 1) {
            uint8_t next[kMaxN];
            xmss_pk_from_sig(c, idx_leaf, s, root, adrs, next);
            std::memcpy(root, next, p.n);
        }
    }
}

bool ht_verify(const Ctx &c, const uint8_t *m, const uint8_t *sig, uint64_t idx_tree, uint32_t idx_leaf, const uint8_t *pk_root) noexcept {
    const Params &p = c.p;
    const uint32_t xl = p.xmss_bytes();
    Adrs adrs;
    adrs.set_tree(idx_tree);
    uint8_t node[kMaxN], next[kMaxN];
    xmss_pk_from_sig(c, idx_leaf, sig, m, adrs, node);
    for (uint32_t j = 1; j < p.d; ++j) {
        idx_leaf = uint32_t(idx_tree & ((1ull << p.hp()) - 1));
        idx_tree >>= p.hp();
        adrs.set_layer(j);
        adrs.set_tree(idx_tree);
        xmss_pk_from_sig(c, idx_leaf, sig + j * xl, node, adrs, next);
        std::memcpy(node, next, p.n);
    }
    return security::ct_equal(node, pk_root, p.n);
}

// ---------------------------------------------------------------- FORS (FIPS 205 8)
void fors_sk(const Ctx &c, const uint8_t *sk_seed, const Adrs &adrs, uint32_t idx, uint8_t *out) noexcept {
    Adrs sk_adrs = adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_keypair(adrs.keypair());
    sk_adrs.set_tree_index(idx);
    prf(c, sk_seed, sk_adrs, out);
}

// One FORS tree: all t leaves (in parallel) then the internal levels (pairs, parallel when large).
// nodes must hold t*n bytes; writes the secret leaf value and the authentication path to s.
void fors_tree_sign(const Ctx &c, const uint8_t *sk_seed, const Adrs &base, uint32_t i, uint32_t ix, unsigned threads,
                    std::vector<uint8_t> &nodes, uint8_t *s) {
    const Params &p = c.p;
    const uint32_t n = p.n, t = 1u << p.a;
    fors_sk(c, sk_seed, base, i * t + ix, s);
    parallel_for(t / 2, threads, [&](unsigned, uint32_t b, uint32_t e) {
        Adrs pa = base, pb = base, fa = base, fb = base;
        pa.set_type_and_clear(FORS_PRF);
        pa.set_keypair(base.keypair());
        pb = pa;
        uint8_t ska[kMaxN], skb[kMaxN];
        for (uint32_t q = b; q < e; ++q) {
            const uint32_t j = 2 * q;
            pa.set_tree_index(i * t + j);
            pb.set_tree_index(i * t + j + 1);
            thash_x2(c, pa, sk_seed, ska, pb, sk_seed, skb, n);  // PRF
            fa.set_tree_height(0);
            fb.set_tree_height(0);
            fa.set_tree_index(i * t + j);
            fb.set_tree_index(i * t + j + 1);
            thash_x2(c, fa, ska, &nodes[size_t(j) * n], fb, skb, &nodes[size_t(j + 1) * n], n);  // F
        }
        secure_erase(ska, sizeof ska);
        secure_erase(skb, sizeof skb);
    });
    for (uint32_t z = 0; z < p.a; ++z) {
        std::memcpy(s + (z + 1) * n, &nodes[size_t((ix >> z) ^ 1) * n], n);
        const uint32_t cnt = t >> (z + 1), b0 = i * cnt;
        // Serial: computed in place (output j, j+1 is written only after inputs 2j..2j+3 were
        // read, and earlier outputs never overlap unread inputs). Parallel: workers would race on
        // in-place writes, so large levels use a separate output buffer.
        const bool par = cnt >= 2048 && threads > 1;
        std::vector<uint8_t> tmp;
        uint8_t *dst = &nodes[0];
        if (par) {
            tmp.resize(size_t(cnt) * n);
            dst = tmp.data();
        }
        auto work = [&](unsigned, uint32_t b, uint32_t e) {
            Adrs ha = base, hb = base;
            ha.set_tree_height(z + 1);
            hb.set_tree_height(z + 1);
            uint32_t j = b;
            for (; j + 1 < e; j += 2) {
                ha.set_tree_index(b0 + j);
                hb.set_tree_index(b0 + j + 1);
                thash_x2(c, ha, &nodes[size_t(2 * j) * n], dst + size_t(j) * n, hb, &nodes[size_t(2 * j + 2) * n],
                         dst + size_t(j + 1) * n, 2 * n);
            }
            if (j < e) {
                ha.set_tree_index(b0 + j);
                thash(c, ha, &nodes[size_t(2 * j) * n], 2 * n, dst + size_t(j) * n);
            }
        };
        if (par) {
            parallel_for(cnt, threads, work);
            std::memcpy(nodes.data(), tmp.data(), tmp.size());
        } else {
            work(0, 0, cnt);
        }
    }
}

void fors_sign(const Ctx &c, const uint8_t *md, const uint8_t *sk_seed, const Adrs &base, uint8_t *sig,
               unsigned threads) {
    const Params &p = c.p;
    const uint32_t n = p.n;
    uint32_t indices[64];
    base_2b(md, p.a, p.k, indices);
    std::vector<uint8_t> nodes((size_t(1) << p.a) * n);
    for (uint32_t i = 0; i < p.k; ++i)
        fors_tree_sign(c, sk_seed, base, i, indices[i], threads, nodes, sig + size_t(i) * (p.a + 1) * n);
}

// Root of FORS tree i from its signature part (leaf value + auth path).
void fors_root(const Ctx &c, const uint8_t *s, uint32_t i, uint32_t ix, Adrs &adrs, uint8_t *node) noexcept {
    const Params &p = c.p;
    const uint32_t n = p.n, t = 1u << p.a;
    uint8_t buf[2 * kMaxN];
    adrs.set_tree_height(0);
    adrs.set_tree_index(i * t + ix);
    thash(c, adrs, s, n, node);
    for (uint32_t j = 0; j < p.a; ++j) {
        const uint8_t *a_j = s + (j + 1) * n;
        adrs.set_tree_height(j + 1);
        if (((ix >> j) & 1) == 0) {
            adrs.set_tree_index(adrs.tree_index() / 2);
            std::memcpy(buf, node, n);
            std::memcpy(buf + n, a_j, n);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            std::memcpy(buf, a_j, n);
            std::memcpy(buf + n, node, n);
        }
        thash(c, adrs, buf, 2 * n, node);
    }
}

// Two FORS roots in lock-step (same results as two fors_root calls).
void fors_root_x2(const Ctx &c, const uint8_t *sa, uint32_t ia, uint32_t xa, const uint8_t *sb, uint32_t ib,
                  uint32_t xb, const Adrs &base, uint8_t *na, uint8_t *nb) noexcept {
    const Params &p = c.p;
    const uint32_t n = p.n, t = 1u << p.a;
    Adrs aa = base, ab = base;
    uint8_t bufa[2 * kMaxN], bufb[2 * kMaxN];
    aa.set_tree_height(0);
    ab.set_tree_height(0);
    aa.set_tree_index(ia * t + xa);
    ab.set_tree_index(ib * t + xb);
    thash_x2(c, aa, sa, na, ab, sb, nb, n);
    for (uint32_t j = 0; j < p.a; ++j) {
        aa.set_tree_height(j + 1);
        ab.set_tree_height(j + 1);
        aa.set_tree_index(aa.tree_index() >> 1);
        ab.set_tree_index(ab.tree_index() >> 1);
        const uint8_t *aj = sa + (j + 1) * n, *bj = sb + (j + 1) * n;
        if (((xa >> j) & 1) == 0) { std::memcpy(bufa, na, n); std::memcpy(bufa + n, aj, n); }
        else { std::memcpy(bufa, aj, n); std::memcpy(bufa + n, na, n); }
        if (((xb >> j) & 1) == 0) { std::memcpy(bufb, nb, n); std::memcpy(bufb + n, bj, n); }
        else { std::memcpy(bufb, bj, n); std::memcpy(bufb + n, nb, n); }
        thash_x2(c, aa, bufa, na, ab, bufb, nb, 2 * n);
    }
}

void fors_pk_from_sig(const Ctx &c, const uint8_t *sig, const uint8_t *md, Adrs &adrs, uint8_t *out) noexcept {
    const Params &p = c.p;
    const uint32_t n = p.n;
    uint32_t indices[64];
    base_2b(md, p.a, p.k, indices);
    uint8_t roots[64 * kMaxN];
    const size_t part = size_t(p.a + 1) * n;
    uint32_t i = 0;
    for (; i + 1 < p.k; i += 2)
        fors_root_x2(c, sig + i * part, i, indices[i], sig + (i + 1) * part, i + 1, indices[i + 1], adrs,
                     roots + i * n, roots + (i + 1) * n);
    if (i < p.k) {
        Adrs a = adrs;
        fors_root(c, sig + i * part, i, indices[i], a, roots + i * n);
    }
    Adrs pk_adrs = adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_keypair(adrs.keypair());
    thash(c, pk_adrs, roots, p.k * n, out);
}

// ---------------------------------------------------------------- message hashing
void h_msg(const Params &p, const uint8_t *r, const uint8_t *pk_seed, const uint8_t *pk_root,
           const uint8_t *m, size_t mlen, uint8_t *digest) noexcept {
    uint8_t inner[32];
    hash::Sha256 h;
    h.update(r, p.n);
    h.update(pk_seed, p.n);
    h.update(pk_root, p.n);
    h.update(m, mlen);
    h.final(inner);
    uint8_t seed[2 * kMaxN + 32];
    std::memcpy(seed, r, p.n);
    std::memcpy(seed + p.n, pk_seed, p.n);
    std::memcpy(seed + 2 * p.n, inner, 32);
    crypto::mgf1_sha256(seed, 2 * p.n + 32, digest, p.m());
}

void split_digest(const Params &p, const uint8_t *digest, uint64_t &idx_tree, uint32_t &idx_leaf) noexcept {
    uint64_t t = 0;
    for (uint32_t i = 0; i < p.tree_bytes(); ++i) t = (t << 8) | digest[p.md_bytes() + i];
    const uint32_t tbits = p.h - p.hp();
    idx_tree = tbits >= 64 ? t : (t & ((1ull << tbits) - 1));
    uint32_t l = 0;
    for (uint32_t i = 0; i < p.leaf_bytes(); ++i) l = (l << 8) | digest[p.md_bytes() + p.tree_bytes() + i];
    idx_leaf = l & ((1u << p.hp()) - 1);
}

bool params_supported(const Params &p) noexcept {
    return p.n == kMaxN && p.len() <= kMaxLen && p.hp() <= kMaxHp && p.a <= kMaxA && p.k <= 64 &&
           p.h - p.hp() <= 64 && (8 * p.n) % p.lg_w == 0;
}

bool build_pure_message(const uint8_t *ctx, size_t ctx_len, const uint8_t *msg, size_t msg_len,
                        std::vector<uint8_t> &out) {
    if (ctx_len > 255 || (ctx_len && !ctx) || (msg_len && !msg)) return false;
    out.resize(2 + ctx_len + msg_len);
    out[0] = 0;
    out[1] = uint8_t(ctx_len);
    if (ctx_len) std::memcpy(out.data() + 2, ctx, ctx_len);
    if (msg_len) std::memcpy(out.data() + 2 + ctx_len, msg, msg_len);
    return true;
}

}  // namespace

unsigned default_threads() noexcept {
    const unsigned hc = std::thread::hardware_concurrency();
    return hc == 0 ? 1 : (hc > 64 ? 64 : hc);
}

bool build_top_tree(const Params &p, const uint8_t *sk, unsigned threads, TopTree &out) noexcept {
    if (!params_supported(p) || !sk) return false;
    try {
        const uint32_t n = p.n;
        Ctx c(p, sk + 2 * n);
        Adrs adrs;
        adrs.set_layer(p.d - 1);
        build_xmss_levels(c, sk, adrs, threads, out.nodes);
        const uint8_t *root = &out.nodes[level_offset(p.hp(), p.hp()) * n];
        if (!security::ct_equal(root, sk + 3 * n, n)) {  // key inconsistent: refuse to cache
            out.nodes.clear();
            return false;
        }
        out.p = &p;
        std::memcpy(out.pk_seed, sk + 2 * n, n);
        std::memcpy(out.root, root, n);
        return true;
    } catch (...) {
        out.nodes.clear();
        return false;
    }
}

bool slh_keygen_internal(const Params &p, const uint8_t *sk_seed, const uint8_t *sk_prf,
                         const uint8_t *pk_seed, uint8_t *sk, uint8_t *pk, unsigned threads) noexcept {
    if (!params_supported(p) || !sk_seed || !sk_prf || !pk_seed || !sk || !pk) return false;
    try {
        Ctx c(p, pk_seed);
        Adrs adrs;
        adrs.set_layer(p.d - 1);
        uint8_t root[kMaxN];
        std::vector<uint8_t> nodes;
        build_xmss_levels(c, sk_seed, adrs, threads, nodes);
        std::memcpy(root, &nodes[level_offset(p.hp(), p.hp()) * p.n], p.n);
        std::memmove(sk, sk_seed, p.n);
        std::memmove(sk + p.n, sk_prf, p.n);
        std::memmove(sk + 2 * p.n, pk_seed, p.n);
        std::memcpy(sk + 3 * p.n, root, p.n);
        std::memcpy(pk, pk_seed, p.n);
        std::memcpy(pk + p.n, root, p.n);
        return true;
    } catch (...) {
        return false;
    }
}

bool slh_sign_internal(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                       const uint8_t *addrnd, uint8_t *sig, const SignOptions &opt_in) noexcept {
    if (!params_supported(p) || !sk || !sig || (msg_len && !msg)) return false;
    try {
        const uint32_t n = p.n;
        const uint8_t *sk_seed = sk, *sk_prf = sk + n, *pk_seed = sk + 2 * n, *pk_root = sk + 3 * n;
        Ctx c(p, pk_seed);
        SignOptions opt = opt_in;
        if (opt.top && (opt.top->p != &p || opt.top->nodes.empty() ||
                        std::memcmp(opt.top->pk_seed, pk_seed, n) != 0 || std::memcmp(opt.top->root, pk_root, n) != 0))
            opt.top = nullptr;  // cache belongs to another key: ignore it, recompute
        const uint8_t *opt_rand = addrnd ? addrnd : pk_seed;
        uint8_t full[32];
        const uint8_t *parts[] = {opt_rand, msg};
        const size_t lens[] = {n, msg_len};
        crypto::hmac_sha256(sk_prf, n, parts, lens, 2, full);  // PRF_msg
        std::memcpy(sig, full, n);
        uint8_t digest[64];
        h_msg(p, sig, pk_seed, pk_root, msg, msg_len, digest);
        uint64_t idx_tree;
        uint32_t idx_leaf;
        split_digest(p, digest, idx_tree, idx_leaf);
        Adrs adrs;
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_keypair(idx_leaf);
        uint8_t *sig_fors = sig + n;
        fors_sign(c, digest, sk_seed, adrs, sig_fors, opt.threads);
        uint8_t pk_fors[kMaxN];
        fors_pk_from_sig(c, sig_fors, digest, adrs, pk_fors);
        ht_sign(c, pk_fors, sk_seed, idx_tree, idx_leaf, sig_fors + p.fors_bytes(), opt);
        return true;
    } catch (...) {
        secure_erase(sig, p.sig_bytes());
        return false;
    }
}

bool slh_verify_internal(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                         size_t sig_len, const uint8_t *pk, size_t pk_len) noexcept {
    // Length checks first: no hashing on malformed input (DoS hygiene).
    if (!params_supported(p) || !sig || !pk || sig_len != p.sig_bytes() || pk_len != p.pk_bytes() ||
        (msg_len && !msg))
        return false;
    const uint32_t n = p.n;
    const uint8_t *pk_seed = pk, *pk_root = pk + n;
    Ctx c(p, pk_seed);
    uint8_t digest[64];
    h_msg(p, sig, pk_seed, pk_root, msg, msg_len, digest);
    uint64_t idx_tree;
    uint32_t idx_leaf;
    split_digest(p, digest, idx_tree, idx_leaf);
    Adrs adrs;
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    uint8_t pk_fors[kMaxN];
    fors_pk_from_sig(c, sig + n, digest, adrs, pk_fors);
    return ht_verify(c, pk_fors, sig + n + p.fors_bytes(), idx_tree, idx_leaf, pk_root);
}

bool slh_sign(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
              const uint8_t *sk, const uint8_t *addrnd, uint8_t *sig, const SignOptions &opt) noexcept {
    try {
        std::vector<uint8_t> mp;
        if (!build_pure_message(ctx, ctx_len, msg, msg_len, mp)) return false;
        return slh_sign_internal(p, mp.data(), mp.size(), sk, addrnd, sig, opt);
    } catch (...) {
        return false;
    }
}

bool slh_verify(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len,
                const uint8_t *ctx, size_t ctx_len, const uint8_t *pk, size_t pk_len) noexcept {
    try {
        std::vector<uint8_t> mp;
        if (!build_pure_message(ctx, ctx_len, msg, msg_len, mp)) return false;
        return slh_verify_internal(p, mp.data(), mp.size(), sig, sig_len, pk, pk_len);
    } catch (...) {
        return false;
    }
}

}  // namespace sqg::sig
