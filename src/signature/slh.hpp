// SPDX-License-Identifier: MIT
// FIPS 205 (SLH-DSA) internal algorithms, SHA-2 category-1 instantiation,
// parameterised by sig::Params. Mirrors specifications/reference/sqg_ref.py.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include "signature/params.hpp"

namespace sqg::sig {

// Precomputed top-layer XMSS tree (layer d-1, tree 0). It is identical for every
// signature made with one key, contains only public values (WOTS+ public keys and
// Merkle nodes) and can always be recomputed from the secret key. Caching it removes
// one full tree computation from every signature. Output is bit-identical.
struct TopTree {
    const Params *p = nullptr;
    uint8_t pk_seed[kMaxN] = {0};
    uint8_t root[kMaxN] = {0};
    std::vector<uint8_t> nodes;  // all levels, leaves first
};

struct SignOptions {
    unsigned threads = 1;           // worker threads for tree building (results do not depend on it)
    const TopTree *top = nullptr;   // optional cache, must belong to the same key
};

unsigned default_threads() noexcept;

// Builds the top tree for `sk`. Returns false on allocation failure or bad params.
bool build_top_tree(const Params &p, const uint8_t *sk, unsigned threads, TopTree &out) noexcept;

// FIPS 205 Alg. 18. sk/pk buffers: p.sk_bytes() / p.pk_bytes().
bool slh_keygen_internal(const Params &p, const uint8_t *sk_seed, const uint8_t *sk_prf,
                         const uint8_t *pk_seed, uint8_t *sk, uint8_t *pk, unsigned threads = 1) noexcept;

// FIPS 205 Alg. 19. addrnd == nullptr selects deterministic signing (opt_rand = PK.seed).
bool slh_sign_internal(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sk,
                       const uint8_t *addrnd, uint8_t *sig, const SignOptions &opt = {}) noexcept;

// FIPS 205 Alg. 20. Returns false for any malformed or invalid input.
bool slh_verify_internal(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                         size_t sig_len, const uint8_t *pk, size_t pk_len) noexcept;

// FIPS 205 Alg. 22 / 24 (pure mode, context string <= 255 bytes).
bool slh_sign(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
              size_t ctx_len, const uint8_t *sk, const uint8_t *addrnd, uint8_t *sig,
              const SignOptions &opt = {}) noexcept;
bool slh_verify(const Params &p, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                size_t sig_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *pk,
                size_t pk_len) noexcept;

}  // namespace sqg::sig
