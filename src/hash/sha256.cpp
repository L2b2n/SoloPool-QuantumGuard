// SPDX-License-Identifier: MIT
#include "hash/sha256.hpp"

#include <atomic>
#include <cstring>

#include "security/secure.hpp"

#if defined(__aarch64__) || defined(_M_ARM64)
#define SQG_ARM64 1
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#elif defined(_WIN32)
#include <windows.h>
#endif
#if defined(__clang__)
#define SQG_ARM_SHA_TARGET __attribute__((target("sha2")))
#elif defined(__GNUC__)
#define SQG_ARM_SHA_TARGET __attribute__((target("+crypto")))
#else
#define SQG_ARM_SHA_TARGET
#endif
#endif

#if defined(__x86_64__) || defined(_M_X64)
#define SQG_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace sqg::hash {
namespace {

constexpr uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t load_be32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

#ifdef SQG_X86
#if !defined(_MSC_VER)
__attribute__((target("sha,sse4.1,ssse3")))
#endif
void compress_shani(uint32_t state[8], const uint8_t *data, size_t nblocks) noexcept {
    const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    __m128i tmp = _mm_loadu_si128(reinterpret_cast<const __m128i *>(&state[0]));
    __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(&state[4]));
    tmp = _mm_shuffle_epi32(tmp, 0xB1);          // CDAB
    s1 = _mm_shuffle_epi32(s1, 0x1B);            // EFGH
    __m128i s0 = _mm_alignr_epi8(tmp, s1, 8);    // ABEF
    s1 = _mm_blend_epi16(s1, tmp, 0xF0);         // CDGH

    while (nblocks--) {
        const __m128i abef = s0, cdgh = s1;
        __m128i w[4];
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 16
#endif
        for (int g = 0; g < 16; ++g) {
            if (g < 4)
                w[g] = _mm_shuffle_epi8(
                    _mm_loadu_si128(reinterpret_cast<const __m128i *>(data + 16 * g)), MASK);
            __m128i msg = _mm_add_epi32(w[g & 3],
                                        _mm_loadu_si128(reinterpret_cast<const __m128i *>(&K[4 * g])));
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            if (g >= 3 && g <= 14) {
                __m128i t = _mm_alignr_epi8(w[g & 3], w[(g - 1) & 3], 4);
                w[(g + 1) & 3] = _mm_sha256msg2_epu32(_mm_add_epi32(w[(g + 1) & 3], t), w[g & 3]);
            }
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            if (g >= 1 && g <= 12) w[(g - 1) & 3] = _mm_sha256msg1_epu32(w[(g - 1) & 3], w[g & 3]);
        }
        s0 = _mm_add_epi32(s0, abef);
        s1 = _mm_add_epi32(s1, cdgh);
        data += 64;
    }
    tmp = _mm_shuffle_epi32(s0, 0x1B);           // FEBA
    s1 = _mm_shuffle_epi32(s1, 0xB1);            // DCHG
    s0 = _mm_blend_epi16(tmp, s1, 0xF0);         // DCBA
    s1 = _mm_alignr_epi8(s1, tmp, 8);            // HGFE
    _mm_storeu_si128(reinterpret_cast<__m128i *>(&state[0]), s0);
    _mm_storeu_si128(reinterpret_cast<__m128i *>(&state[4]), s1);
}

// Two independent single-block compressions, interleaved instruction by instruction.
// SHA-NI round instructions have multi-cycle latency; two streams keep the unit busy.
#if !defined(_MSC_VER)
__attribute__((target("sha,sse4.1,ssse3")))
#endif
void compress_shani_x2(uint32_t sa[8], const uint8_t *da, uint32_t sb[8], const uint8_t *db) noexcept {
    const __m128i MASK = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    uint32_t *st[2] = {sa, sb};
    const uint8_t *dt[2] = {da, db};
    __m128i s0[2], s1[2], save0[2], save1[2], w[2][4];
    for (int x = 0; x < 2; ++x) {
        __m128i tmp = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(&st[x][0])), 0xB1);
        __m128i t1 = _mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i *>(&st[x][4])), 0x1B);
        s0[x] = _mm_alignr_epi8(tmp, t1, 8);
        s1[x] = _mm_blend_epi16(t1, tmp, 0xF0);
        save0[x] = s0[x];
        save1[x] = s1[x];
    }
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 16
#endif
    for (int g = 0; g < 16; ++g) {
        __m128i msg[2];
        const __m128i k = _mm_loadu_si128(reinterpret_cast<const __m128i *>(&K[4 * g]));
        for (int x = 0; x < 2; ++x) {
            if (g < 4)
                w[x][g] = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i *>(dt[x] + 16 * g)), MASK);
            msg[x] = _mm_add_epi32(w[x][g & 3], k);
        }
        for (int x = 0; x < 2; ++x) s1[x] = _mm_sha256rnds2_epu32(s1[x], s0[x], msg[x]);
        if (g >= 3 && g <= 14)
            for (int x = 0; x < 2; ++x) {
                __m128i t = _mm_alignr_epi8(w[x][g & 3], w[x][(g - 1) & 3], 4);
                w[x][(g + 1) & 3] = _mm_sha256msg2_epu32(_mm_add_epi32(w[x][(g + 1) & 3], t), w[x][g & 3]);
            }
        for (int x = 0; x < 2; ++x) msg[x] = _mm_shuffle_epi32(msg[x], 0x0E);
        for (int x = 0; x < 2; ++x) s0[x] = _mm_sha256rnds2_epu32(s0[x], s1[x], msg[x]);
        if (g >= 1 && g <= 12)
            for (int x = 0; x < 2; ++x) w[x][(g - 1) & 3] = _mm_sha256msg1_epu32(w[x][(g - 1) & 3], w[x][g & 3]);
    }
    for (int x = 0; x < 2; ++x) {
        __m128i a = _mm_add_epi32(s0[x], save0[x]), b = _mm_add_epi32(s1[x], save1[x]);
        __m128i tmp = _mm_shuffle_epi32(a, 0x1B);
        b = _mm_shuffle_epi32(b, 0xB1);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(&st[x][0]), _mm_blend_epi16(tmp, b, 0xF0));
        _mm_storeu_si128(reinterpret_cast<__m128i *>(&st[x][4]), _mm_alignr_epi8(b, tmp, 8));
    }
}

bool detect_shani() noexcept {
#if defined(_MSC_VER)
    int r[4];
    __cpuid(r, 0);
    if (r[0] < 7) return false;
    __cpuidex(r, 7, 0);
    bool sha = (r[1] >> 29) & 1;
    __cpuid(r, 1);
    bool sse41 = (r[2] >> 19) & 1, ssse3 = (r[2] >> 9) & 1;
    return sha && sse41 && ssse3;
#else
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return false;
    const bool sse41 = (c >> 19) & 1, ssse3 = (c >> 9) & 1;
    if (__get_cpuid_max(0, nullptr) < 7) return false;
    __cpuid_count(7, 0, a, b, c, d);
    return sse41 && ssse3 && ((b >> 29) & 1);
#endif
}
#elif defined(SQG_ARM64)
// ARMv8 Cryptography Extensions (SHA256H/SHA256H2/SHA256SU0/SHA256SU1).
// One 4-round group per iteration; message schedule updated for groups 0..11.
template <int X>
SQG_ARM_SHA_TARGET inline void arm_rounds(uint32x4_t (&s0)[X], uint32x4_t (&s1)[X], uint32x4_t (&m)[X][4]) noexcept {
    for (int g = 0; g < 16; ++g) {
        const uint32x4_t k = vld1q_u32(&K[4 * g]);
        uint32x4_t tmp[X], save[X];
        for (int x = 0; x < X; ++x) {
            tmp[x] = vaddq_u32(m[x][g & 3], k);
            if (g < 12) m[x][g & 3] = vsha256su0q_u32(m[x][g & 3], m[x][(g + 1) & 3]);
            save[x] = s0[x];
        }
        for (int x = 0; x < X; ++x) s0[x] = vsha256hq_u32(s0[x], s1[x], tmp[x]);
        for (int x = 0; x < X; ++x) s1[x] = vsha256h2q_u32(s1[x], save[x], tmp[x]);
        if (g < 12)
            for (int x = 0; x < X; ++x) m[x][g & 3] = vsha256su1q_u32(m[x][g & 3], m[x][(g + 2) & 3], m[x][(g + 3) & 3]);
    }
}

SQG_ARM_SHA_TARGET inline uint32x4_t arm_load_be(const uint8_t *p) noexcept {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
}

SQG_ARM_SHA_TARGET void compress_armv8(uint32_t state[8], const uint8_t *data, size_t nblocks) noexcept {
    uint32x4_t s0[1] = {vld1q_u32(&state[0])}, s1[1] = {vld1q_u32(&state[4])};
    while (nblocks--) {
        const uint32x4_t a = s0[0], b = s1[0];
        uint32x4_t m[1][4] = {{arm_load_be(data), arm_load_be(data + 16), arm_load_be(data + 32), arm_load_be(data + 48)}};
        arm_rounds<1>(s0, s1, m);
        s0[0] = vaddq_u32(s0[0], a);
        s1[0] = vaddq_u32(s1[0], b);
        data += 64;
    }
    vst1q_u32(&state[0], s0[0]);
    vst1q_u32(&state[4], s1[0]);
}

SQG_ARM_SHA_TARGET void compress_armv8_x2(uint32_t sa[8], const uint8_t *da, uint32_t sb[8], const uint8_t *db) noexcept {
    uint32x4_t s0[2] = {vld1q_u32(&sa[0]), vld1q_u32(&sb[0])}, s1[2] = {vld1q_u32(&sa[4]), vld1q_u32(&sb[4])};
    const uint32x4_t a0 = s0[0], a1 = s1[0], b0 = s0[1], b1 = s1[1];
    uint32x4_t m[2][4] = {{arm_load_be(da), arm_load_be(da + 16), arm_load_be(da + 32), arm_load_be(da + 48)},
                          {arm_load_be(db), arm_load_be(db + 16), arm_load_be(db + 32), arm_load_be(db + 48)}};
    arm_rounds<2>(s0, s1, m);
    vst1q_u32(&sa[0], vaddq_u32(s0[0], a0));
    vst1q_u32(&sa[4], vaddq_u32(s1[0], a1));
    vst1q_u32(&sb[0], vaddq_u32(s0[1], b0));
    vst1q_u32(&sb[4], vaddq_u32(s1[1], b1));
}

bool detect_shani() noexcept {
#if defined(__APPLE__)
    return true;  // all Apple ARM64 CPUs implement the SHA-2 instructions
#elif defined(__linux__)
    return (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#elif defined(_WIN32)
    return IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0;
#else
    return false;
#endif
}
#else
bool detect_shani() noexcept { return false; }
#endif

const bool g_has_shani = detect_shani();
std::atomic<bool> g_use_hw{true};

}  // namespace

void compress_portable(uint32_t state[8], const uint8_t *p, size_t nblocks) noexcept {
    uint32_t w[64];
    while (nblocks--) {
        for (int i = 0; i < 16; ++i) w[i] = load_be32(p + 4 * i);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        p += 64;
    }
}

bool shani_available() noexcept { return g_has_shani; }

void set_hw_acceleration(bool enabled) noexcept { g_use_hw.store(enabled, std::memory_order_relaxed); }

const char *backend_name() noexcept {
    if (!(g_has_shani && g_use_hw.load(std::memory_order_relaxed))) return "portable C++";
#if defined(SQG_ARM64)
    return "ARMv8 SHA-2 extensions";
#else
    return "x86-64 SHA-NI";
#endif
}

void compress(uint32_t state[8], const uint8_t *blocks, size_t nblocks) noexcept {
#if defined(SQG_X86)
    if (g_has_shani && g_use_hw.load(std::memory_order_relaxed)) {
        compress_shani(state, blocks, nblocks);
        return;
    }
#elif defined(SQG_ARM64)
    if (g_has_shani && g_use_hw.load(std::memory_order_relaxed)) {
        compress_armv8(state, blocks, nblocks);
        return;
    }
#endif
    compress_portable(state, blocks, nblocks);
}

void compress2(uint32_t sa[8], const uint8_t *ba, uint32_t sb[8], const uint8_t *bb) noexcept {
#if defined(SQG_X86)
    if (g_has_shani && g_use_hw.load(std::memory_order_relaxed)) {
        compress_shani_x2(sa, ba, sb, bb);
        return;
    }
#elif defined(SQG_ARM64)
    if (g_has_shani && g_use_hw.load(std::memory_order_relaxed)) {
        compress_armv8_x2(sa, ba, sb, bb);
        return;
    }
#endif
    compress(sa, ba, 1);
    compress(sb, bb, 1);
}

Sha256::Sha256(const uint32_t mid[8], uint64_t bytes_done) noexcept : buflen_(0), total_(bytes_done) {
    std::memcpy(h_, mid, sizeof h_);
}

void Sha256::reset() noexcept {
    std::memcpy(h_, kInit, sizeof h_);
    buflen_ = 0;
    total_ = 0;
}

void Sha256::update(const uint8_t *data, size_t len) noexcept {
    if (!len) return;
    total_ += len;
    if (buflen_) {
        size_t take = 64 - buflen_ < len ? 64 - buflen_ : len;
        std::memcpy(buf_ + buflen_, data, take);
        buflen_ += take; data += take; len -= take;
        if (buflen_ == 64) { compress(h_, buf_, 1); buflen_ = 0; }
    }
    if (len >= 64) {
        size_t nb = len / 64;
        compress(h_, data, nb);
        data += nb * 64; len -= nb * 64;
    }
    if (len) { std::memcpy(buf_, data, len); buflen_ = len; }
}

void Sha256::final(uint8_t out[32]) noexcept {
    const uint64_t bits = total_ * 8;
    buf_[buflen_++] = 0x80;
    if (buflen_ > 56) {
        std::memset(buf_ + buflen_, 0, 64 - buflen_);
        compress(h_, buf_, 1);
        buflen_ = 0;
    }
    std::memset(buf_ + buflen_, 0, 56 - buflen_);
    store_be64(buf_ + 56, bits);
    compress(h_, buf_, 1);
    for (int i = 0; i < 8; ++i) store_be32(out + 4 * i, h_[i]);
}

Sha256::~Sha256() { security::secure_erase(this, sizeof *this); }

void sha256(const uint8_t *data, size_t len, uint8_t out[32]) noexcept {
    Sha256 h;
    h.update(data, len);
    h.final(out);
}

}  // namespace sqg::hash
