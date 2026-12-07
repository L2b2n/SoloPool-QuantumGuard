// SPDX-License-Identifier: MIT
// C API (include/sqg/sqg.h) implementing the SQG-256 profile (spec sections 5-11).
#include "sqg/sqg.h"

#include <cstring>

#include "crypto/kdf.hpp"
#include "hash/sha256.hpp"
#include "security/secure.hpp"
#include "signature/slh.hpp"

using namespace sqg;

namespace {

const sig::Params *lookup(sqg_paramset p) {
    const int v = static_cast<int>(p);
    return (v >= 0 && v <= 0xff) ? sig::params_by_set_id(uint8_t(v)) : nullptr;
}

constexpr char kKdfSalt[] = "SQG-256/v1/keygen";
constexpr char kKdfLabel[] = "SK.seed|SK.prf|PK.seed";

// ctx = "SQG" || version || set_id || app_ctx   (spec section 6)
bool build_ctx(const sig::Params &p, const uint8_t *app, size_t app_len, uint8_t out[255], size_t &out_len) {
    if (app_len > SQG_MAX_APP_CONTEXT || (app_len && !app)) return false;
    out[0] = 'S'; out[1] = 'Q'; out[2] = 'G';
    out[3] = SQG_ALGORITHM_VERSION;
    out[4] = p.set_id;
    if (app_len) std::memcpy(out + 5, app, app_len);
    out_len = 5 + app_len;
    return true;
}

// Takes an int so that untrusted bytes are range-checked before any enum conversion.
size_t object_size(const sig::Params &p, int t) {
    switch (t) {
        case SQG_OBJECT_PUBLIC_KEY: return p.pk_bytes();
        case SQG_OBJECT_SIGNATURE: return p.sig_bytes();
        case SQG_OBJECT_SECRET_KEY: return p.sk_bytes();
        default: return 0;
    }
}

}  // namespace

extern "C" {

size_t sqg_public_key_size(sqg_paramset p) { auto *q = lookup(p); return q ? q->pk_bytes() : 0; }
size_t sqg_secret_key_size(sqg_paramset p) { auto *q = lookup(p); return q ? q->sk_bytes() : 0; }
size_t sqg_signature_size(sqg_paramset p) { auto *q = lookup(p); return q ? q->sig_bytes() : 0; }
unsigned sqg_signature_budget_log2(sqg_paramset p) { auto *q = lookup(p); return q ? q->qs_log2 : 0; }

sqg_status sqg_derive_keypair(sqg_paramset ps, const uint8_t *seed, size_t seed_len,
                              uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    const sig::Params *p = lookup(ps);
    if (!p || !seed || seed_len < 32 || !pk || !sk) return SQG_ERR_INVALID_ARGUMENT;
    if (pk_len < p->pk_bytes() || sk_len < p->sk_bytes()) return SQG_ERR_BUFFER_TOO_SMALL;
    uint8_t info[2 + sizeof kKdfLabel - 1];
    info[0] = SQG_ALGORITHM_VERSION;
    info[1] = p->set_id;
    std::memcpy(info + 2, kKdfLabel, sizeof kKdfLabel - 1);
    uint8_t okm[3 * sig::kMaxN];
    if (!crypto::hkdf_sha256(seed, seed_len, reinterpret_cast<const uint8_t *>(kKdfSalt), sizeof kKdfSalt - 1,
                             info, sizeof info, okm, 3 * p->n))
        return SQG_ERR_INTERNAL;
    const bool ok = sig::slh_keygen_internal(*p, okm, okm + p->n, okm + 2 * p->n, sk, pk);
    security::secure_erase(okm, sizeof okm);
    if (!ok) {
        security::secure_erase(sk, p->sk_bytes());
        return SQG_ERR_INTERNAL;
    }
    return SQG_OK;
}

sqg_status sqg_generate_keypair(sqg_paramset p, uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len) {
    uint8_t seed[32];
    if (!security::os_random(seed, sizeof seed)) return SQG_ERR_RNG_FAILURE;
    sqg_status s = sqg_derive_keypair(p, seed, sizeof seed, pk, pk_len, sk, sk_len);
    security::secure_erase(seed, sizeof seed);
    return s;
}

sqg_status sqg_derive_public_key(sqg_paramset ps, const uint8_t *sk, size_t sk_len, uint8_t *pk, size_t pk_len) {
    const sig::Params *p = lookup(ps);
    if (!p || !sk || !pk) return SQG_ERR_INVALID_ARGUMENT;
    if (sk_len != p->sk_bytes()) return SQG_ERR_INVALID_SECRET_KEY;
    if (pk_len < p->pk_bytes()) return SQG_ERR_BUFFER_TOO_SMALL;
    security::SecretBytes sk2(p->sk_bytes());
    uint8_t pk2[2 * sig::kMaxN];
    const uint32_t n = p->n;
    if (!sig::slh_keygen_internal(*p, sk, sk + n, sk + 2 * n, sk2.data(), pk2)) return SQG_ERR_INTERNAL;
    if (!security::ct_equal(pk2 + n, sk + 3 * n, n)) return SQG_ERR_INVALID_SECRET_KEY;
    std::memcpy(pk, pk2, p->pk_bytes());
    return SQG_OK;
}

}  // extern "C"

namespace {
sqg_status sign_impl(const sig::Params *p, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                     const uint8_t *app_ctx, size_t app_ctx_len, const uint8_t *addrnd, size_t addrnd_len,
                     uint8_t *sig, size_t sig_len, const sig::SignOptions &opt) {
    if (!p || !sk || !sig || (msg_len && !msg)) return SQG_ERR_INVALID_ARGUMENT;
    if (sk_len != p->sk_bytes()) return SQG_ERR_INVALID_SECRET_KEY;
    if (sig_len < p->sig_bytes()) return SQG_ERR_BUFFER_TOO_SMALL;
    if (addrnd && addrnd_len != p->n) return SQG_ERR_INVALID_ARGUMENT;
    uint8_t ctx[255];
    size_t ctx_len;
    if (!build_ctx(*p, app_ctx, app_ctx_len, ctx, ctx_len)) return SQG_ERR_INVALID_ARGUMENT;
    if (!sig::slh_sign(*p, msg, msg_len, ctx, ctx_len, sk, addrnd, sig, opt)) {
        security::secure_erase(sig, p->sig_bytes());
        return SQG_ERR_INTERNAL;
    }
    // Verify-after-sign: never release a signature produced under a fault (spec 9.4).
    const uint8_t *pk = sk + 2 * p->n;  // PK.seed || PK.root
    if (!sig::slh_verify(*p, msg, msg_len, sig, p->sig_bytes(), ctx, ctx_len, pk, p->pk_bytes())) {
        security::secure_erase(sig, p->sig_bytes());
        return SQG_ERR_FAULT_DETECTED;
    }
    return SQG_OK;
}
}  // namespace

struct sqg_signer {
    const sig::Params *p = nullptr;
    security::SecretBytes sk;
    sig::TopTree top;
    unsigned threads = 1;
    explicit sqg_signer(size_t n) : sk(n) {}
};

extern "C" {

sqg_status sqg_sign_ex(sqg_paramset ps, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                       const uint8_t *app_ctx, size_t app_ctx_len, const uint8_t *addrnd, size_t addrnd_len,
                       uint8_t *sig, size_t sig_len) {
    return sign_impl(lookup(ps), sk, sk_len, msg, msg_len, app_ctx, app_ctx_len, addrnd, addrnd_len, sig, sig_len,
                     sig::SignOptions{});
}

sqg_status sqg_signer_create(sqg_paramset ps, const uint8_t *sk, size_t sk_len, unsigned threads, sqg_signer **out) {
    const sig::Params *p = lookup(ps);
    if (!p || !sk || !out) return SQG_ERR_INVALID_ARGUMENT;
    *out = nullptr;
    if (sk_len != p->sk_bytes()) return SQG_ERR_INVALID_SECRET_KEY;
    sqg_signer *s = nullptr;
    try {
        s = new sqg_signer(sk_len);
    } catch (...) {
        return SQG_ERR_INTERNAL;
    }
    s->p = p;
    s->threads = threads ? threads : sig::default_threads();
    std::memcpy(s->sk.data(), sk, sk_len);
    if (!sig::build_top_tree(*p, s->sk.data(), s->threads, s->top)) {
        delete s;  // SecretBytes zeroizes
        return SQG_ERR_INVALID_SECRET_KEY;
    }
    *out = s;
    return SQG_OK;
}

sqg_status sqg_signer_sign_ex(sqg_signer *s, const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx,
                              size_t app_ctx_len, const uint8_t *addrnd, size_t addrnd_len, uint8_t *sig,
                              size_t sig_len) {
    if (!s) return SQG_ERR_INVALID_ARGUMENT;
    sig::SignOptions opt;
    opt.threads = s->threads;
    opt.top = &s->top;
    return sign_impl(s->p, s->sk.data(), s->sk.size(), msg, msg_len, app_ctx, app_ctx_len, addrnd, addrnd_len, sig,
                     sig_len, opt);
}

sqg_status sqg_signer_sign(sqg_signer *s, const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx,
                           size_t app_ctx_len, uint8_t *sig, size_t sig_len) {
    if (!s) return SQG_ERR_INVALID_ARGUMENT;
    uint8_t addrnd[sig::kMaxN];
    if (!security::os_random(addrnd, s->p->n)) return SQG_ERR_RNG_FAILURE;
    sqg_status st = sqg_signer_sign_ex(s, msg, msg_len, app_ctx, app_ctx_len, addrnd, s->p->n, sig, sig_len);
    security::secure_erase(addrnd, sizeof addrnd);
    return st;
}

void sqg_signer_destroy(sqg_signer *s) { delete s; }

sqg_status sqg_sign(sqg_paramset ps, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                    const uint8_t *app_ctx, size_t app_ctx_len, uint8_t *sig, size_t sig_len) {
    const sig::Params *p = lookup(ps);
    if (!p) return SQG_ERR_INVALID_ARGUMENT;
    uint8_t addrnd[sig::kMaxN];
    if (!security::os_random(addrnd, p->n)) return SQG_ERR_RNG_FAILURE;
    sqg_status s = sqg_sign_ex(ps, sk, sk_len, msg, msg_len, app_ctx, app_ctx_len, addrnd, p->n, sig, sig_len);
    security::secure_erase(addrnd, sizeof addrnd);
    return s;
}

sqg_status sqg_verify(sqg_paramset ps, const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len,
                      const uint8_t *app_ctx, size_t app_ctx_len, const uint8_t *sig, size_t sig_len) {
    const sig::Params *p = lookup(ps);
    if (!p || (msg_len && !msg)) return SQG_ERR_INVALID_ARGUMENT;
    if (!pk || pk_len != p->pk_bytes()) return SQG_ERR_INVALID_PUBLIC_KEY;
    if (!sig || sig_len != p->sig_bytes()) return SQG_ERR_INVALID_SIGNATURE;
    uint8_t ctx[255];
    size_t ctx_len;
    if (!build_ctx(*p, app_ctx, app_ctx_len, ctx, ctx_len)) return SQG_ERR_INVALID_ARGUMENT;
    return sig::slh_verify(*p, msg, msg_len, sig, sig_len, ctx, ctx_len, pk, pk_len) ? SQG_OK : SQG_ERR_VERIFY_FAILED;
}

sqg_status sqg_validate_public_key(sqg_paramset ps, const uint8_t *pk, size_t pk_len) {
    const sig::Params *p = lookup(ps);
    if (!p) return SQG_ERR_INVALID_ARGUMENT;
    return (pk && pk_len == p->pk_bytes()) ? SQG_OK : SQG_ERR_INVALID_PUBLIC_KEY;
}

sqg_status sqg_validate_signature(sqg_paramset ps, const uint8_t *sig, size_t sig_len) {
    const sig::Params *p = lookup(ps);
    if (!p) return SQG_ERR_INVALID_ARGUMENT;
    return (sig && sig_len == p->sig_bytes()) ? SQG_OK : SQG_ERR_INVALID_SIGNATURE;
}

sqg_status sqg_serialize(sqg_paramset ps, sqg_object_type t, const uint8_t *raw, size_t raw_len,
                         uint8_t *out, size_t out_cap, size_t *out_len) {
    const sig::Params *p = lookup(ps);
    if (!p || !raw || !out || !out_len) return SQG_ERR_INVALID_ARGUMENT;
    const size_t want = object_size(*p, static_cast<int>(t));
    if (!want || raw_len != want) return SQG_ERR_INVALID_ARGUMENT;
    if (out_cap < 3 + raw_len) return SQG_ERR_BUFFER_TOO_SMALL;
    out[0] = SQG_ALGORITHM_VERSION;
    out[1] = p->set_id;
    out[2] = uint8_t(t);
    std::memmove(out + 3, raw, raw_len);
    *out_len = 3 + raw_len;
    return SQG_OK;
}

sqg_status sqg_deserialize(const uint8_t *in, size_t in_len, sqg_paramset *ps, sqg_object_type *t,
                           const uint8_t **raw, size_t *raw_len) {
    if (!in || !ps || !t || !raw || !raw_len || in_len < 3) return SQG_ERR_INVALID_ARGUMENT;
    if (in[0] != SQG_ALGORITHM_VERSION) return SQG_ERR_UNSUPPORTED_VERSION;
    const sig::Params *p = sig::params_by_set_id(in[1]);
    if (!p) return SQG_ERR_UNSUPPORTED_VERSION;
    const size_t want = object_size(*p, in[2]);
    if (!want || in_len - 3 != want) return SQG_ERR_INVALID_ARGUMENT;
    *ps = sqg_paramset(in[1]);
    *t = sqg_object_type(in[2]);
    *raw = in + 3;
    *raw_len = want;
    return SQG_OK;
}

uint32_t sqg_get_algorithm_version(void) { return SQG_ALGORITHM_VERSION; }

const char *sqg_paramset_name(sqg_paramset ps) {
    const sig::Params *p = lookup(ps);
    return p ? p->name : "unknown";
}

const char *sqg_hash_backend(void) { return hash::backend_name(); }

void sqg_secure_erase(void *buf, size_t len) { security::secure_erase(buf, len); }

const char *sqg_status_string(sqg_status s) {
    switch (s) {
        case SQG_OK: return "ok";
        case SQG_ERR_INVALID_ARGUMENT: return "invalid argument";
        case SQG_ERR_BUFFER_TOO_SMALL: return "buffer too small";
        case SQG_ERR_INVALID_PUBLIC_KEY: return "invalid public key";
        case SQG_ERR_INVALID_SIGNATURE: return "invalid signature encoding";
        case SQG_ERR_VERIFY_FAILED: return "signature verification failed";
        case SQG_ERR_RNG_FAILURE: return "random number generator failure";
        case SQG_ERR_UNSUPPORTED_VERSION: return "unsupported version or parameter set";
        case SQG_ERR_SIGNATURE_LIMIT: return "signature budget exhausted";
        case SQG_ERR_INVALID_SECRET_KEY: return "invalid secret key";
        case SQG_ERR_FAULT_DETECTED: return "fault detected (verify-after-sign failed)";
        case SQG_ERR_INTERNAL: return "internal error";
        default: break;
    }
    return "unknown status";
}

}  // extern "C"
