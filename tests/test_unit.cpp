// SPDX-License-Identifier: MIT
// Unit, property and API-misuse tests.
#include <cstdio>
#include <algorithm>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "crypto/kdf.hpp"
#include "hash/sha256.hpp"
#include "security/secure.hpp"
#include "sqg/sqg.h"

using Bytes = std::vector<uint8_t>;
static int g_fail = 0, g_ok = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (cond) ++g_ok;                                                        \
        else { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } \
    } while (0)

static std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
static Bytes str(const char *s) { return Bytes(s, s + std::strlen(s)); }

static void test_sha256() {
    uint8_t h[32];
    sqg::hash::sha256(nullptr, 0, h);
    CHECK(hex(h, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Bytes abc = str("abc");
    sqg::hash::sha256(abc.data(), 3, h);
    CHECK(hex(h, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    Bytes m = str("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    sqg::hash::sha256(m.data(), m.size(), h);
    CHECK(hex(h, 32) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    Bytes million(1000000, 'a');
    sqg::hash::sha256(million.data(), million.size(), h);
    CHECK(hex(h, 32) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    // Hardware and portable backends must agree for all lengths / split points.
    std::mt19937 rng(7);
    for (size_t len = 0; len < 300; ++len) {
        Bytes d(len);
        for (auto &x : d) x = uint8_t(rng());
        uint8_t a[32], b[32];
        sqg::hash::set_hw_acceleration(true);
        sqg::hash::Sha256 s1;
        size_t cut = len ? rng() % len : 0;
        s1.update(d.data(), cut);
        s1.update(d.data() + cut, len - cut);
        s1.final(a);
        sqg::hash::set_hw_acceleration(false);
        sqg::hash::sha256(d.data(), len, b);
        if (std::memcmp(a, b, 32) != 0) { CHECK(false); break; }
    }
    sqg::hash::set_hw_acceleration(true);
    // compress2 must equal two single compressions on both backends.
    for (int it = 0; it < 200; ++it) {
        uint8_t ba[64], bb[64];
        uint32_t sa[8], sb[8], ra[8], rb[8];
        for (auto &x : ba) x = uint8_t(rng());
        for (auto &x : bb) x = uint8_t(rng());
        for (int i = 0; i < 8; ++i) { sa[i] = ra[i] = uint32_t(rng()); sb[i] = rb[i] = uint32_t(rng()); }
        sqg::hash::set_hw_acceleration(it % 2 == 0);
        sqg::hash::compress2(sa, ba, sb, bb);
        sqg::hash::compress_portable(ra, ba, 1);
        sqg::hash::compress_portable(rb, bb, 1);
        if (std::memcmp(sa, ra, 32) || std::memcmp(sb, rb, 32)) { CHECK(false); break; }
    }
    sqg::hash::set_hw_acceleration(true);
    ++g_ok;
}

static void test_kdf() {
    // RFC 4231 test case 2
    Bytes key = str("Jefe"), data = str("what do ya want for nothing?");
    const uint8_t *parts[] = {data.data()};
    const size_t lens[] = {data.size()};
    uint8_t mac[32];
    sqg::crypto::hmac_sha256(key.data(), key.size(), parts, lens, 1, mac);
    CHECK(hex(mac, 32) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    // RFC 5869 test case 1
    Bytes ikm(22, 0x0b), salt, info;
    for (int i = 0; i <= 0x0c; ++i) salt.push_back(uint8_t(i));
    for (int i = 0xf0; i <= 0xf9; ++i) info.push_back(uint8_t(i));
    uint8_t okm[42];
    CHECK(sqg::crypto::hkdf_sha256(ikm.data(), ikm.size(), salt.data(), salt.size(), info.data(), info.size(), okm, 42));
    CHECK(hex(okm, 42) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

static void test_security_helpers() {
    uint8_t a[16], b[16];
    std::memset(a, 1, 16);
    std::memset(b, 1, 16);
    CHECK(sqg::security::ct_equal(a, b, 16));
    b[15] ^= 0x80;
    CHECK(!sqg::security::ct_equal(a, b, 16));
    sqg_secure_erase(a, 16);
    bool zero = true;
    for (uint8_t x : a) zero &= x == 0;
    CHECK(zero);
    uint8_t r1[32], r2[32];
    CHECK(sqg::security::os_random(r1, 32) && sqg::security::os_random(r2, 32));
    CHECK(std::memcmp(r1, r2, 32) != 0);
}

static void test_api(sqg_paramset ps) {
    const size_t pkl = sqg_public_key_size(ps), skl = sqg_secret_key_size(ps), sgl = sqg_signature_size(ps);
    CHECK(pkl == 32 && skl == 64);
    CHECK(sgl == (ps == SQG_PARAMS_L1 ? 3888u : 3184u));
    Bytes pk(pkl), sk(skl), sig(sgl);
    Bytes seed(32, 0x42), msg = str("transaction sighash"), ctx = str("bitcoin/regtest/tx");

    // Deterministic derivation and set separation.
    Bytes pk2(pkl), sk2(skl);
    CHECK(sqg_derive_keypair(ps, seed.data(), 32, pk.data(), pkl, sk.data(), skl) == SQG_OK);
    CHECK(sqg_derive_keypair(ps, seed.data(), 32, pk2.data(), pkl, sk2.data(), skl) == SQG_OK);
    CHECK(pk == pk2 && sk == sk2);
    sqg_paramset other = ps == SQG_PARAMS_L1 ? SQG_PARAMS_L1C : SQG_PARAMS_L1;
    CHECK(sqg_derive_keypair(other, seed.data(), 32, pk2.data(), pkl, sk2.data(), skl) == SQG_OK);
    CHECK(pk != pk2);
    CHECK(sqg_derive_keypair(ps, seed.data(), 31, pk.data(), pkl, sk.data(), skl) == SQG_ERR_INVALID_ARGUMENT);
    CHECK(sqg_derive_keypair(ps, seed.data(), 32, pk.data(), pkl, sk.data(), skl) == SQG_OK);

    // Public key derivation and corruption detection.
    CHECK(sqg_derive_public_key(ps, sk.data(), skl, pk2.data(), pkl) == SQG_OK && pk2 == pk);
    Bytes bad = sk;
    bad[63] ^= 1;
    CHECK(sqg_derive_public_key(ps, bad.data(), skl, pk2.data(), pkl) == SQG_ERR_INVALID_SECRET_KEY);

    // Sign / verify round trip (hedged), signatures differ between calls.
    Bytes sig2(sgl);
    CHECK(sqg_sign(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_OK);
    CHECK(sqg_sign(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl) == SQG_OK);
    CHECK(sig != sig2);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_OK);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl) == SQG_OK);

    // Wrong context / message / parameter set / lengths.
    Bytes ctx2 = str("bitcoincash/main/tx");
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx2.data(), ctx2.size(), sig.data(), sgl) == SQG_ERR_VERIFY_FAILED);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size() - 1, ctx.data(), ctx.size(), sig.data(), sgl) == SQG_ERR_VERIFY_FAILED);
    CHECK(sqg_verify(other, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_ERR_INVALID_SIGNATURE);
    CHECK(sqg_verify(ps, pk.data(), pkl - 1, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_ERR_INVALID_PUBLIC_KEY);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl - 1) == SQG_ERR_INVALID_SIGNATURE);
    CHECK(sqg_verify(ps, nullptr, pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_ERR_INVALID_PUBLIC_KEY);
    CHECK(sqg_verify(ps, pk.data(), pkl, nullptr, 5, ctx.data(), ctx.size(), sig.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
    Bytes longctx(251, 'x');
    CHECK(sqg_sign(ps, sk.data(), skl, msg.data(), msg.size(), longctx.data(), 251, sig2.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), longctx.data(), 251, sig.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
    CHECK(sqg_sign(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl - 1) == SQG_ERR_BUFFER_TOO_SMALL);
    CHECK(sqg_sign(ps, sk.data(), skl - 1, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl) == SQG_ERR_INVALID_SECRET_KEY);
    CHECK(sqg_sign(sqg_paramset(0x7f), sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
    Bytes rnd(15, 1);
    CHECK(sqg_sign_ex(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), rnd.data(), 15, sig2.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
    // Empty message and empty context are legal.
    CHECK(sqg_sign(ps, sk.data(), skl, nullptr, 0, nullptr, 0, sig2.data(), sgl) == SQG_OK);
    CHECK(sqg_verify(ps, pk.data(), pkl, nullptr, 0, nullptr, 0, sig2.data(), sgl) == SQG_OK);

    // Property: random single-bit flips anywhere in the signature are rejected.
    std::mt19937 rng(ps);
    int accepted = 0;
    for (int i = 0; i < 300; ++i) {
        Bytes s = sig;
        size_t bit = rng() % (sgl * 8);
        s[bit / 8] ^= uint8_t(1u << (bit % 8));
        accepted += sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), s.data(), sgl) == SQG_OK;
    }
    CHECK(accepted == 0);
    // Property: random signatures are rejected.
    for (int i = 0; i < 50; ++i) {
        for (auto &x : sig2) x = uint8_t(rng());
        accepted += sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig2.data(), sgl) == SQG_OK;
    }
    CHECK(accepted == 0);

    // Serialization round trip and rejection.
    Bytes env(3 + sgl);
    size_t envlen = 0;
    CHECK(sqg_serialize(ps, SQG_OBJECT_SIGNATURE, sig.data(), sgl, env.data(), env.size(), &envlen) == SQG_OK);
    sqg_paramset ps2;
    sqg_object_type t;
    const uint8_t *raw;
    size_t rawlen;
    CHECK(sqg_deserialize(env.data(), envlen, &ps2, &t, &raw, &rawlen) == SQG_OK);
    CHECK(ps2 == ps && t == SQG_OBJECT_SIGNATURE && rawlen == sgl && std::memcmp(raw, sig.data(), sgl) == 0);
    CHECK(sqg_deserialize(env.data(), envlen - 1, &ps2, &t, &raw, &rawlen) == SQG_ERR_INVALID_ARGUMENT);
    env[0] = 2;
    CHECK(sqg_deserialize(env.data(), envlen, &ps2, &t, &raw, &rawlen) == SQG_ERR_UNSUPPORTED_VERSION);
    env[0] = 1; env[1] = 0x7f;
    CHECK(sqg_deserialize(env.data(), envlen, &ps2, &t, &raw, &rawlen) == SQG_ERR_UNSUPPORTED_VERSION);
    env[1] = uint8_t(ps); env[2] = 9;
    CHECK(sqg_deserialize(env.data(), envlen, &ps2, &t, &raw, &rawlen) == SQG_ERR_INVALID_ARGUMENT);
    CHECK(sqg_serialize(ps, SQG_OBJECT_PUBLIC_KEY, pk.data(), pkl, env.data(), 34, &envlen) == SQG_ERR_BUFFER_TOO_SMALL);
    CHECK(sqg_serialize(ps, SQG_OBJECT_PUBLIC_KEY, pk.data(), pkl - 1, env.data(), env.size(), &envlen) == SQG_ERR_INVALID_ARGUMENT);

    CHECK(sqg_validate_public_key(ps, pk.data(), pkl) == SQG_OK);
    CHECK(sqg_validate_signature(ps, sig.data(), sgl) == SQG_OK);
    CHECK(sqg_validate_signature(ps, sig.data(), sgl + 1) == SQG_ERR_INVALID_SIGNATURE);

    // Signer (cached top tree + threads) must be bit-identical to the stateless path.
    {
        Bytes r16(16, 0x33), ref(sgl), out(sgl);
        CHECK(sqg_sign_ex(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), r16.data(), 16,
                          ref.data(), sgl) == SQG_OK);
        for (unsigned th : {1u, 2u, 3u, 7u, 0u}) {
            sqg_signer *sg = nullptr;
            CHECK(sqg_signer_create(ps, sk.data(), skl, th, &sg) == SQG_OK && sg);
            std::fill(out.begin(), out.end(), 0);
            CHECK(sqg_signer_sign_ex(sg, msg.data(), msg.size(), ctx.data(), ctx.size(), r16.data(), 16, out.data(),
                                     sgl) == SQG_OK);
            CHECK(out == ref);
            CHECK(sqg_signer_sign(sg, msg.data(), msg.size(), ctx.data(), ctx.size(), out.data(), sgl) == SQG_OK);
            CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), out.data(), sgl) == SQG_OK);
            sqg_signer_destroy(sg);
        }
        sqg_signer *sg = nullptr;
        Bytes badsk = sk;
        badsk[0] ^= 1;  // SK.seed corrupted -> recomputed root mismatches stored PK.root
        CHECK(sqg_signer_create(ps, badsk.data(), skl, 2, &sg) == SQG_ERR_INVALID_SECRET_KEY && sg == nullptr);
        CHECK(sqg_signer_create(ps, sk.data(), skl - 1, 2, &sg) == SQG_ERR_INVALID_SECRET_KEY);
        CHECK(sqg_signer_sign(nullptr, msg.data(), msg.size(), nullptr, 0, out.data(), sgl) == SQG_ERR_INVALID_ARGUMENT);
        sqg_signer_destroy(nullptr);
    }

    // Fresh random key pair works too.
    CHECK(sqg_generate_keypair(ps, pk.data(), pkl, sk.data(), skl) == SQG_OK);
    CHECK(sqg_sign(ps, sk.data(), skl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_OK);
    CHECK(sqg_verify(ps, pk.data(), pkl, msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sgl) == SQG_OK);
}

int main() {
    std::printf("SHA-256 backend: %s\n", sqg_hash_backend());
    test_sha256();
    test_kdf();
    test_security_helpers();
    test_api(SQG_PARAMS_L1);
    test_api(SQG_PARAMS_L1C);
    CHECK(sqg_get_algorithm_version() == 1);
    CHECK(std::string(sqg_paramset_name(SQG_PARAMS_L1C)) == "SQG-256-L1C");
    std::printf("unit tests: ok=%d fail=%d\n", g_ok, g_fail);
    return g_fail ? 1 : 0;
}
