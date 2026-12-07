// SPDX-License-Identifier: MIT
#include "crypto/kdf.hpp"

#include <cstring>

#include "hash/sha256.hpp"
#include "security/secure.hpp"

namespace sqg::crypto {

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *const *parts, const size_t *part_lens, size_t nparts,
                 uint8_t out[32]) noexcept {
    uint8_t k0[64] = {0};
    if (key_len > 64) hash::sha256(key, key_len, k0);
    else if (key_len) std::memcpy(k0, key, key_len);
    uint8_t pad[64];
    for (int i = 0; i < 64; ++i) pad[i] = k0[i] ^ 0x36;
    hash::Sha256 inner;
    inner.update(pad, 64);
    for (size_t i = 0; i < nparts; ++i) inner.update(parts[i], part_lens[i]);
    uint8_t ih[32];
    inner.final(ih);
    for (int i = 0; i < 64; ++i) pad[i] = k0[i] ^ 0x5c;
    hash::Sha256 outer;
    outer.update(pad, 64);
    outer.update(ih, 32);
    outer.final(out);
    security::secure_erase(k0, sizeof k0);
    security::secure_erase(pad, sizeof pad);
    security::secure_erase(ih, sizeof ih);
}

bool hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len) noexcept {
    if (out_len > 255 * 32) return false;
    uint8_t prk[32];
    const uint8_t *p1[] = {ikm};
    const size_t l1[] = {ikm_len};
    hmac_sha256(salt, salt_len, p1, l1, 1, prk);
    uint8_t t[32];
    size_t tlen = 0, done = 0;
    for (uint8_t c = 1; done < out_len; ++c) {
        const uint8_t *p[] = {t, info, &c};
        const size_t l[] = {tlen, info_len, 1};
        hmac_sha256(prk, 32, p, l, 3, t);
        tlen = 32;
        size_t take = out_len - done < 32 ? out_len - done : 32;
        std::memcpy(out + done, t, take);
        done += take;
    }
    security::secure_erase(prk, sizeof prk);
    security::secure_erase(t, sizeof t);
    return true;
}

void mgf1_sha256(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) noexcept {
    uint8_t block[32], ctr[4];
    for (uint32_t c = 0, done = 0; done < out_len; ++c) {
        hash::store_be32(ctr, c);
        hash::Sha256 h;
        h.update(seed, seed_len);
        h.update(ctr, 4);
        h.final(block);
        size_t take = out_len - done < 32 ? out_len - done : 32;
        std::memcpy(out + done, block, take);
        done += uint32_t(take);
    }
}

}  // namespace sqg::crypto
