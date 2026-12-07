// SPDX-License-Identifier: MIT
// Comparison benchmark. One algorithm per process (so peak RSS is per algorithm):
//   sqg_compare --alg <name> [--iterations N] [--threads N]
// Prints one CSV line:
//   alg,pk_B,sk_B,sig_B,keygen_ms,sign_ms,verify_ms,sign_per_s,verify_per_s,sign_cpu_util,peak_rss_KiB,tx_vB,tx_per_block
// Algorithms: SQG-256-L1, SQG-256-L1C (signer API: cached top tree + threads),
// SLH-DSA-SHA2-128s/128f (this library, same SHA-256 backend),
// ECDSA-secp256k1, Schnorr-BIP340 (libsecp256k1, if built with SQG_WITH_SECP256K1).
// Only measured values are printed; tx_vB is a size model (see RESULTS.md), not a measurement.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include <sys/resource.h>

#include "signature/slh.hpp"
#include "sqg/sqg.h"

#ifdef SQG_WITH_SECP256K1
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#endif

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;

static double cpu_s() {
    rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return double(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) + double(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) * 1e-6;
}
static long rss_kib() {
    rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;
}

struct M { double med_ms; double util; };
static M run(int iters, const std::function<void()> &f) {
    std::vector<double> t;
    const double c0 = cpu_s();
    const auto w0 = Clock::now();
    for (int i = 0; i < iters; ++i) {
        auto a = Clock::now();
        f();
        t.push_back(std::chrono::duration<double, std::milli>(Clock::now() - a).count());
    }
    const double wall = std::chrono::duration<double>(Clock::now() - w0).count();
    std::sort(t.begin(), t.end());
    return {t[t.size() / 2], wall > 0 ? (cpu_s() - c0) / wall : 0};
}

[[noreturn]] static void fail(const char *m) { std::fprintf(stderr, "compare: %s\n", m); std::exit(1); }

// Size model for 1-input / 2-output transactions (vbytes).
static double vb_p2tr_like(double witness_bytes) { return 10.5 + 41 + 2 * 43 + witness_bytes / 4.0; }

int main(int argc, char **argv) {
    std::string alg;
    int iters = 20;
    unsigned threads = 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!std::strcmp(argv[i], "--alg")) alg = argv[i + 1];
        else if (!std::strcmp(argv[i], "--iterations")) iters = std::max(1, std::atoi(argv[i + 1]));
        else if (!std::strcmp(argv[i], "--threads")) threads = unsigned(std::atoi(argv[i + 1]));
    }
    const int viters = iters * 100;
    Bytes msg(32, 0xab);
    const char *ctx = "bitcoin/regtest/tx";
    const auto *ctxb = reinterpret_cast<const uint8_t *>(ctx);
    const size_t ctxl = std::strlen(ctx);
    bool ok = true;
    M kg{}, sg{}, vf{};
    size_t pkB = 0, skB = 0, sigB = 0;
    double vb = 0;

    if (alg == "SQG-256-L1" || alg == "SQG-256-L1C") {
        const sqg_paramset ps = alg == "SQG-256-L1" ? SQG_PARAMS_L1 : SQG_PARAMS_L1C;
        pkB = sqg_public_key_size(ps); skB = sqg_secret_key_size(ps); sigB = sqg_signature_size(ps);
        Bytes pk(pkB), sk(skB), sig(sigB);
        kg = run(std::max(1, iters / 2), [&] { ok &= sqg_generate_keypair(ps, pk.data(), pkB, sk.data(), skB) == SQG_OK; });
        sqg_signer *s = nullptr;
        if (sqg_signer_create(ps, sk.data(), skB, threads, &s) != SQG_OK) fail("signer");
        sg = run(iters, [&] { ok &= sqg_signer_sign(s, msg.data(), 32, ctxb, ctxl, sig.data(), sigB) == SQG_OK; });
        vf = run(viters, [&] { ok &= sqg_verify(ps, pk.data(), pkB, msg.data(), 32, ctxb, ctxl, sig.data(), sigB) == SQG_OK; });
        sqg_signer_destroy(s);
        vb = vb_p2tr_like(double(sigB + pkB + 3));
    } else if (alg == "SLH-DSA-SHA2-128s" || alg == "SLH-DSA-SHA2-128f") {
        const auto &p = alg == "SLH-DSA-SHA2-128s" ? sqg::sig::kSlhDsaSha2_128s : sqg::sig::kSlhDsaSha2_128f;
        pkB = p.pk_bytes(); skB = p.sk_bytes(); sigB = p.sig_bytes();
        Bytes seed(48, 7), pk(pkB), sk(skB), sig(sigB);
        kg = run(std::max(1, iters / 2), [&] { ok &= sqg::sig::slh_keygen_internal(p, seed.data(), seed.data() + 16, seed.data() + 32, sk.data(), pk.data()); });
        // Plain FIPS 205 signing (no SQG cache/threads), as a standard implementation would do.
        sg = run(iters, [&] { ok &= sqg::sig::slh_sign(p, msg.data(), 32, ctxb, ctxl, sk.data(), seed.data(), sig.data()); });
        vf = run(viters, [&] { ok &= sqg::sig::slh_verify(p, msg.data(), 32, sig.data(), sigB, ctxb, ctxl, pk.data(), pkB); });
        vb = vb_p2tr_like(double(sigB + pkB + 3));
#ifdef SQG_WITH_SECP256K1
    } else if (alg == "ECDSA-secp256k1" || alg == "Schnorr-BIP340") {
        secp256k1_context *c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        uint8_t sk[32], aux[32] = {0};
        std::memset(sk, 0x42, 32);
        if (!secp256k1_ec_seckey_verify(c, sk)) fail("seckey");
        skB = 32;
        if (alg == "ECDSA-secp256k1") {
            secp256k1_pubkey pub;
            secp256k1_ecdsa_signature sig;
            uint8_t pkser[33], der[72];
            size_t pl = 33, dl = 72;
            kg = run(iters, [&] { ok &= secp256k1_ec_pubkey_create(c, &pub, sk) == 1; });
            secp256k1_ec_pubkey_serialize(c, pkser, &pl, &pub, SECP256K1_EC_COMPRESSED);
            sg = run(iters * 50, [&] { ok &= secp256k1_ecdsa_sign(c, &sig, msg.data(), sk, nullptr, nullptr) == 1; });
            secp256k1_ecdsa_signature_serialize_der(c, der, &dl, &sig);
            vf = run(viters, [&] {
                secp256k1_pubkey p2;
                secp256k1_ecdsa_signature s2;
                ok &= secp256k1_ec_pubkey_parse(c, &p2, pkser, pl) == 1;
                ok &= secp256k1_ecdsa_signature_parse_der(c, &s2, der, dl) == 1;
                ok &= secp256k1_ecdsa_verify(c, &s2, msg.data(), &p2) == 1;
            });
            pkB = pl;
            sigB = dl;  // DER length of this signature (71-72 typical)
            // P2WPKH: outputs 31 vB each, witness = items count + sig+hashtype + pubkey
            vb = 10.5 + 41 + 2 * 31 + (1 + 1 + double(dl) + 1 + 1 + double(pl)) / 4.0;
        } else {
            secp256k1_keypair kp;
            secp256k1_xonly_pubkey xpk;
            uint8_t sig[64], xser[32];
            kg = run(iters, [&] { ok &= secp256k1_keypair_create(c, &kp, sk) == 1; });
            if (!secp256k1_keypair_xonly_pub(c, &xpk, nullptr, &kp)) fail("xonly");
            secp256k1_xonly_pubkey_serialize(c, xser, &xpk);
            sg = run(iters * 50, [&] { ok &= secp256k1_schnorrsig_sign32(c, sig, msg.data(), &kp, aux) == 1; });
            vf = run(viters, [&] {
                secp256k1_xonly_pubkey p2;
                ok &= secp256k1_xonly_pubkey_parse(c, &p2, xser) == 1;
                ok &= secp256k1_schnorrsig_verify(c, sig, msg.data(), 32, &p2) == 1;
            });
            pkB = 32;
            sigB = 64;
            vb = vb_p2tr_like(1 + 1 + 64);  // key-path spend: pubkey is in the output, not the witness
        }
        secp256k1_context_destroy(c);
#endif
    } else {
        fail("unknown or unavailable --alg");
    }
    if (!ok) fail("self-check failed during benchmark");
    std::printf("%s,%zu,%zu,%zu,%.4f,%.4f,%.4f,%.1f,%.0f,%.2f,%ld,%.0f,%.0f\n", alg.c_str(), pkB, skB, sigB, kg.med_ms,
                sg.med_ms, vf.med_ms, 1000.0 / sg.med_ms, 1000.0 / vf.med_ms, sg.util, rss_kib(), vb, 1e6 / vb);
    return 0;
}
