/*
 * SoloPool QuantumGuard (SQG-256) - stable C API
 * EXPERIMENTAL: not reviewed. Do not use on mainnet or with real funds.
 * Specification: specifications/SQG-256-SPEC.md
 * SPDX-License-Identifier: MIT
 */
#ifndef SQG_SQG_H
#define SQG_SQG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SQG_API_VERSION 0x00000400u /* 0.4.0 */
#define SQG_ALGORITHM_VERSION 0x01u /* SQG-256 v1 */
#define SQG_MAX_APP_CONTEXT 250u

/* Parameter set identifiers (SQG-256-SPEC.md section 2). */
typedef enum sqg_paramset {
    SQG_PARAMS_L1 = 0x01,  /* standard: pk 32 B, sig 3888 B, q_s = 2^20 */
    SQG_PARAMS_L1C = 0x02, /* compact:  pk 32 B, sig 3184 B, q_s = 2^10 */
    /* 0x05 reserved for L5 (n = 32), not yet specified */
    SQG_PARAMS_FORCE_INT32_ = 0x7fffffff /* ABI: any int value is representable; not a set */
} sqg_paramset;

typedef enum sqg_object_type {
    SQG_OBJECT_PUBLIC_KEY = 0x01,
    SQG_OBJECT_SIGNATURE = 0x02,
    SQG_OBJECT_SECRET_KEY = 0x03,
    SQG_OBJECT_FORCE_INT32_ = 0x7fffffff
} sqg_object_type;

typedef enum sqg_status {
    SQG_OK = 0,
    SQG_ERR_INVALID_ARGUMENT = -1,
    SQG_ERR_BUFFER_TOO_SMALL = -2,
    SQG_ERR_INVALID_PUBLIC_KEY = -3,
    SQG_ERR_INVALID_SIGNATURE = -4,
    SQG_ERR_VERIFY_FAILED = -5,
    SQG_ERR_RNG_FAILURE = -6,
    SQG_ERR_UNSUPPORTED_VERSION = -7,
    SQG_ERR_SIGNATURE_LIMIT = -8, /* reserved for wallet-level usage accounting */
    SQG_ERR_INVALID_SECRET_KEY = -9,
    SQG_ERR_FAULT_DETECTED = -10, /* verify-after-sign failed; signature discarded */
    SQG_ERR_INTERNAL = -100,
    SQG_STATUS_FORCE_INT32_ = 0x7fffffff
} sqg_status;

/* Sizes in bytes; 0 for unknown parameter sets. */
size_t sqg_public_key_size(sqg_paramset p);
size_t sqg_secret_key_size(sqg_paramset p);
size_t sqg_signature_size(sqg_paramset p);
/* Design signature budget per key as log2 (20 for L1, 10 for L1C); 0 if unknown. */
unsigned sqg_signature_budget_log2(sqg_paramset p);

/* GenerateKeyPair: from 32 bytes of OS CSPRNG output. */
sqg_status sqg_generate_keypair(sqg_paramset p, uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len);

/* Deterministic derivation (spec section 5). seed_len >= 32.
 * Same seed + parameter set => same key pair; different sets => unrelated keys. */
sqg_status sqg_derive_keypair(sqg_paramset p, const uint8_t *seed, size_t seed_len,
                              uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len);

/* DerivePublicKey: recomputes PK.root from the secret key and checks it against
 * the copy stored inside sk (detects corrupted keys). Costs one key generation. */
sqg_status sqg_derive_public_key(sqg_paramset p, const uint8_t *sk, size_t sk_len, uint8_t *pk, size_t pk_len);

/* Sign with hedged randomness from the OS CSPRNG, followed by verify-after-sign.
 * app_ctx: application/chain context, e.g. "bitcoin/regtest/tx", at most 250 bytes. */
sqg_status sqg_sign(sqg_paramset p, const uint8_t *sk, size_t sk_len,
                    const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx, size_t app_ctx_len,
                    uint8_t *sig, size_t sig_len);

/* As sqg_sign, but with caller-supplied randomness (16 bytes), e.g. from a hardware
 * wallet RNG or for test vectors. addrnd == NULL selects deterministic signing,
 * which is intended for testing only. */
sqg_status sqg_sign_ex(sqg_paramset p, const uint8_t *sk, size_t sk_len,
                       const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx, size_t app_ctx_len,
                       const uint8_t *addrnd, size_t addrnd_len, uint8_t *sig, size_t sig_len);

/* ---- Fast repeated signing -------------------------------------------------
 * A signer keeps a private copy of the secret key plus the precomputed top-layer
 * Merkle tree (public data, recomputable from the key) and may use several threads.
 * Signatures are bit-identical to sqg_sign_ex for the same inputs.
 * Creation costs about one key generation. threads = 0 selects all CPU cores.
 * sqg_sign / sqg_sign_ex above are single-threaded and keep no state. */
typedef struct sqg_signer sqg_signer;
sqg_status sqg_signer_create(sqg_paramset p, const uint8_t *sk, size_t sk_len, unsigned threads, sqg_signer **out);
sqg_status sqg_signer_sign(sqg_signer *s, const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx,
                           size_t app_ctx_len, uint8_t *sig, size_t sig_len);
sqg_status sqg_signer_sign_ex(sqg_signer *s, const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx,
                              size_t app_ctx_len, const uint8_t *addrnd, size_t addrnd_len, uint8_t *sig,
                              size_t sig_len);
/* Zeroizes the secret key copy and frees the signer. NULL is ignored. */
void sqg_signer_destroy(sqg_signer *s);

/* Returns SQG_OK only for a valid signature. Never reads beyond the given lengths. */
sqg_status sqg_verify(sqg_paramset p, const uint8_t *pk, size_t pk_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *app_ctx, size_t app_ctx_len,
                      const uint8_t *sig, size_t sig_len);

/* Structural validation only. Every byte string of the right length is a
 * structurally valid encoding (spec section 10); validity needs sqg_verify. */
sqg_status sqg_validate_public_key(sqg_paramset p, const uint8_t *pk, size_t pk_len);
sqg_status sqg_validate_signature(sqg_paramset p, const uint8_t *sig, size_t sig_len);

/* Envelope (spec section 11): version | set_id | object_type | raw. */
sqg_status sqg_serialize(sqg_paramset p, sqg_object_type t, const uint8_t *raw, size_t raw_len,
                         uint8_t *out, size_t out_cap, size_t *out_len);
/* On success *raw points into `in` (no copy). */
sqg_status sqg_deserialize(const uint8_t *in, size_t in_len, sqg_paramset *p, sqg_object_type *t,
                           const uint8_t **raw, size_t *raw_len);

uint32_t sqg_get_algorithm_version(void);
const char *sqg_status_string(sqg_status s);
const char *sqg_paramset_name(sqg_paramset p);
/* Active SHA-256 backend, e.g. "x86-64 SHA-NI" or "portable C++". */
const char *sqg_hash_backend(void);

/* SecureErase: zeroization that the compiler may not optimize away. */
void sqg_secure_erase(void *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* SQG_SQG_H */
