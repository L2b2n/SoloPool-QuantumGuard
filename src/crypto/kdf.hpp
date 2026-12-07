// SPDX-License-Identifier: MIT
// HMAC-SHA-256 (RFC 2104), HKDF-SHA-256 (RFC 5869), MGF1-SHA-256 (RFC 8017).
#pragma once
#include <cstddef>
#include <cstdint>

namespace sqg::crypto {

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *const *parts, const size_t *part_lens, size_t nparts,
                 uint8_t out[32]) noexcept;

// out_len <= 255*32
bool hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len) noexcept;

void mgf1_sha256(const uint8_t *seed, size_t seed_len, uint8_t *out, size_t out_len) noexcept;

}  // namespace sqg::crypto
