// SPDX-License-Identifier: MIT
// Known-answer tests: NIST ACVP SLH-DSA (core) and SQG-256 v1 (full C API profile).
// Usage: test_kat <file.kat> [--portable]
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "hash/sha256.hpp"
#include "signature/slh.hpp"
#include "sqg/sqg.h"

using Bytes = std::vector<uint8_t>;

static Bytes unhex(const std::string &s) {
    Bytes b(s.size() / 2);
    for (size_t i = 0; i < b.size(); ++i) b[i] = uint8_t(std::stoi(s.substr(2 * i, 2), nullptr, 16));
    return b;
}

static const sqg::sig::Params *nist_params(const std::string &name) {
    if (name == "SLH-DSA-SHA2-128s") return &sqg::sig::kSlhDsaSha2_128s;
    if (name == "SLH-DSA-SHA2-128f") return &sqg::sig::kSlhDsaSha2_128f;
    return nullptr;
}

static sqg_paramset sqg_set(const std::string &name) {
    return name == "SQG-256-L1C" ? SQG_PARAMS_L1C : SQG_PARAMS_L1;
}

int main(int argc, char **argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: test_kat <file.kat> [--portable]\n"); return 2; }
    unsigned threads = 1;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--portable") == 0) sqg::hash::set_hw_acceleration(false);
        if (std::strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads = unsigned(std::atoi(argv[++i]));
    }
    sqg::sig::SignOptions opt;
    opt.threads = threads;
    std::printf("threads: %u\n", threads);
    std::printf("SHA-256 backend: %s\n", sqg::hash::backend_name());
    std::ifstream in(argv[1]);
    if (!in) { std::fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }
    std::map<std::string, int> ok, fail;
    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (line.empty() || line[0] == '#') continue;
        std::istringstream ss(line);
        std::string op, set, tok;
        ss >> op >> set;
        std::string iface;
        std::map<std::string, Bytes> f;
        while (ss >> tok) {
            auto eq = tok.find('=');
            if (eq == std::string::npos) { iface = tok; continue; }
            f[tok.substr(0, eq)] = unhex(tok.substr(eq + 1));
        }
        bool good = false;
        if (op == "keygen") {
            auto *p = nist_params(set);
            Bytes sk(p->sk_bytes()), pk(p->pk_bytes());
            good = sqg::sig::slh_keygen_internal(*p, f["skSeed"].data(), f["skPrf"].data(), f["pkSeed"].data(),
                                                 sk.data(), pk.data(), threads) && sk == f["sk"] && pk == f["pk"];
        } else if (op == "siggen") {
            auto *p = nist_params(set);
            Bytes sig(p->sig_bytes());
            const uint8_t *rnd = f["rnd"].empty() ? nullptr : f["rnd"].data();
            bool r = iface == "internal"
                         ? sqg::sig::slh_sign_internal(*p, f["msg"].data(), f["msg"].size(), f["sk"].data(), rnd, sig.data(), opt)
                         : sqg::sig::slh_sign(*p, f["msg"].data(), f["msg"].size(), f["ctx"].data(), f["ctx"].size(),
                                              f["sk"].data(), rnd, sig.data(), opt);
            uint8_t h[32];
            sqg::hash::sha256(sig.data(), sig.size(), h);
            good = r && Bytes(h, h + 32) == f["sighash"];
        } else if (op == "sigver") {
            auto *p = nist_params(set);
            bool r = iface == "internal"
                         ? sqg::sig::slh_verify_internal(*p, f["msg"].data(), f["msg"].size(), f["sig"].data(),
                                                         f["sig"].size(), f["pk"].data(), f["pk"].size())
                         : sqg::sig::slh_verify(*p, f["msg"].data(), f["msg"].size(), f["sig"].data(), f["sig"].size(),
                                                f["ctx"].data(), f["ctx"].size(), f["pk"].data(), f["pk"].size());
            good = r == (f["expect"][0] == 1);
        } else if (op == "sqgsign") {
            sqg_paramset ps = sqg_set(set);
            Bytes pk(sqg_public_key_size(ps)), sk(sqg_secret_key_size(ps)), sig(sqg_signature_size(ps));
            good = sqg_derive_keypair(ps, f["seed"].data(), f["seed"].size(), pk.data(), pk.size(), sk.data(),
                                      sk.size()) == SQG_OK &&
                   pk == f["pk"] && sk == f["sk"] &&
                   sqg_sign_ex(ps, sk.data(), sk.size(), f["msg"].data(), f["msg"].size(), f["ctx"].data(),
                               f["ctx"].size(), f["rnd"].data(), f["rnd"].size(), sig.data(), sig.size()) == SQG_OK &&
                   sig == f["sig"] &&
                   sqg_verify(ps, pk.data(), pk.size(), f["msg"].data(), f["msg"].size(), f["ctx"].data(),
                              f["ctx"].size(), sig.data(), sig.size()) == SQG_OK;
        } else if (op == "sqgverify") {
            sqg_paramset ps = sqg_set(set);
            sqg_status s = sqg_verify(ps, f["pk"].data(), f["pk"].size(), f["msg"].data(), f["msg"].size(),
                                      f["ctx"].data(), f["ctx"].size(), f["sig"].data(), f["sig"].size());
            good = (s == SQG_OK) == (f["expect"][0] == 1);
        } else {
            std::fprintf(stderr, "line %d: unknown op %s\n", lineno, op.c_str());
        }
        (good ? ok : fail)[op]++;
        if (!good) std::printf("FAIL line %d: %s %s %s\n", lineno, op.c_str(), set.c_str(), iface.c_str());
    }
    int total_fail = 0;
    for (auto &[op, c] : ok) std::printf("%-10s ok=%d fail=%d\n", op.c_str(), c, fail[op]);
    for (auto &[op, c] : fail) total_fail += c;
    std::printf("%s\n", total_fail ? "KAT FAILED" : "ALL KAT PASSED");
    return total_fail ? 1 : 0;
}
