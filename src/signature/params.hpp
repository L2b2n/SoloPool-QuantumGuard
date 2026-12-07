// SPDX-License-Identifier: MIT
// Parameter sets. All use the FIPS 205 SHA-2 category-1 instantiation (n = 16).
#pragma once
#include <cstdint>

namespace sqg::sig {

struct Params {
    const char *name;
    uint8_t set_id;  // SQG set id; 0 for plain SLH-DSA sets (used only for KATs/benchmarks)
    uint32_t n, h, d, a, k, lg_w;
    uint32_t qs_log2;  // design signature budget per key (log2)

    constexpr uint32_t hp() const { return h / d; }
    constexpr uint32_t w() const { return 1u << lg_w; }
    constexpr uint32_t len1() const { return (8 * n + lg_w - 1) / lg_w; }
    constexpr uint32_t len2() const {
        uint32_t x = len1() * (w() - 1), lg = 0;
        while (x >>= 1) ++lg;  // floor(log2(len1*(w-1)))
        return lg / lg_w + 1;
    }
    constexpr uint32_t len() const { return len1() + len2(); }
    constexpr uint32_t md_bytes() const { return (k * a + 7) / 8; }
    constexpr uint32_t tree_bytes() const { return (h - hp() + 7) / 8; }
    constexpr uint32_t leaf_bytes() const { return (hp() + 7) / 8; }
    constexpr uint32_t m() const { return md_bytes() + tree_bytes() + leaf_bytes(); }
    constexpr uint32_t pk_bytes() const { return 2 * n; }
    constexpr uint32_t sk_bytes() const { return 4 * n; }
    constexpr uint32_t fors_bytes() const { return k * (a + 1) * n; }
    constexpr uint32_t xmss_bytes() const { return (len() + hp()) * n; }
    constexpr uint32_t sig_bytes() const { return n * (1 + k * (a + 1) + h + d * len()); }
};

inline constexpr Params kSlhDsaSha2_128s{"SLH-DSA-SHA2-128s", 0x00, 16, 63, 7, 12, 14, 4, 64};
inline constexpr Params kSlhDsaSha2_128f{"SLH-DSA-SHA2-128f", 0x00, 16, 66, 22, 6, 33, 4, 64};
inline constexpr Params kSqgL1{"SQG-256-L1", 0x01, 16, 22, 2, 14, 10, 4, 20};
inline constexpr Params kSqgL1C{"SQG-256-L1C", 0x02, 16, 10, 1, 16, 9, 4, 10};

static_assert(kSlhDsaSha2_128s.sig_bytes() == 7856, "FIPS 205 Table 2");
static_assert(kSlhDsaSha2_128f.sig_bytes() == 17088, "FIPS 205 Table 2");
static_assert(kSlhDsaSha2_128s.m() == 30 && kSlhDsaSha2_128f.m() == 34, "FIPS 205 Table 2");
static_assert(kSqgL1.sig_bytes() == 3888 && kSqgL1.len() == 35 && kSqgL1.m() == 22, "SQG spec 2");
static_assert(kSqgL1C.sig_bytes() == 3184 && kSqgL1C.m() == 20, "SQG spec 2.0");

// Implementation limits (all supported sets satisfy them).
inline constexpr uint32_t kMaxN = 16;
inline constexpr uint32_t kMaxLen = 35;
inline constexpr uint32_t kMaxHp = 16;
inline constexpr uint32_t kMaxA = 20;

const Params *params_by_set_id(uint8_t set_id) noexcept;

}  // namespace sqg::sig
