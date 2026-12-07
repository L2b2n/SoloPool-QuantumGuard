// SPDX-License-Identifier: MIT
// SHA-256 (FIPS 180-4) with runtime-dispatched compression:
// portable C++ everywhere; Intel SHA extensions (SHA-NI) on x86-64 and ARMv8
// SHA-2 instructions on AArch64 when the CPU reports them.
#pragma once
#include <cstddef>
#include <cstdint>

namespace sqg::hash {

// Compress `nblocks` 64-byte blocks into `state` (8 words, host order).
void compress(uint32_t state[8], const uint8_t *blocks, size_t nblocks) noexcept;
// Two independent single-block compressions (interleaved on SHA-NI hardware).
void compress2(uint32_t sa[8], const uint8_t *ba, uint32_t sb[8], const uint8_t *bb) noexcept;
void compress_portable(uint32_t state[8], const uint8_t *blocks, size_t nblocks) noexcept;
bool shani_available() noexcept;  // true if a hardware SHA-256 backend is available
const char *backend_name() noexcept;
// Testing hook: force the portable backend (false) or auto-select (true).
void set_hw_acceleration(bool enabled) noexcept;

inline constexpr uint32_t kInit[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

class Sha256 {
public:
    Sha256() noexcept { reset(); }
    // Resume from a midstate after `bytes_done` bytes (multiple of 64).
    Sha256(const uint32_t mid[8], uint64_t bytes_done) noexcept;
    void reset() noexcept;
    void update(const uint8_t *data, size_t len) noexcept;
    void final(uint8_t out[32]) noexcept;
    ~Sha256();

private:
    uint32_t h_[8];
    uint8_t buf_[64];
    size_t buflen_;
    uint64_t total_;
};

void sha256(const uint8_t *data, size_t len, uint8_t out[32]) noexcept;

inline void store_be32(uint8_t *p, uint32_t v) noexcept {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
inline void store_be64(uint8_t *p, uint64_t v) noexcept {
    store_be32(p, uint32_t(v >> 32)); store_be32(p + 4, uint32_t(v));
}

}  // namespace sqg::hash
