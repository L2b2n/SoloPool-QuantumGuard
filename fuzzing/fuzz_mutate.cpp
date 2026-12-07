// SPDX-License-Identifier: MIT
// Structured libFuzzer harness: starts from a VALID (pk, msg, sig) triple and applies
// fuzzer-chosen byte patches to signature, public key, message and context.
// Invariant: verification succeeds iff all inputs are unchanged.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "sqg/sqg.h"

namespace {
struct Fixture {
    sqg_paramset ps;
    std::vector<uint8_t> pk, sk, sig, msg, ctx;
};
Fixture g_fx[2];

void make(Fixture &f, sqg_paramset ps) {
    f.ps = ps;
    f.pk.resize(sqg_public_key_size(ps));
    f.sk.resize(sqg_secret_key_size(ps));
    f.sig.resize(sqg_signature_size(ps));
    f.msg.assign(32, 0x5a);
    const char *c = "bitcoin/regtest/tx";
    f.ctx.assign(c, c + std::strlen(c));
    std::vector<uint8_t> seed(32, 0x11);
    if (sqg_derive_keypair(ps, seed.data(), 32, f.pk.data(), f.pk.size(), f.sk.data(), f.sk.size()) != SQG_OK ||
        sqg_sign(ps, f.sk.data(), f.sk.size(), f.msg.data(), f.msg.size(), f.ctx.data(), f.ctx.size(), f.sig.data(),
                 f.sig.size()) != SQG_OK)
        std::abort();
}
}  // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    make(g_fx[0], SQG_PARAMS_L1);
    make(g_fx[1], SQG_PARAMS_L1C);
    return 0;
}

// Input: [set:1] then repeated patches of 4 bytes: [target:1][offset:2][xor:1].
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    const Fixture &f = g_fx[data[0] & 1];
    std::vector<uint8_t> pk = f.pk, sig = f.sig, msg = f.msg, ctx = f.ctx;
    for (size_t i = 1; i + 4 <= size; i += 4) {
        std::vector<uint8_t> *tgt[] = {&sig, &sig, &sig, &pk, &msg, &ctx};
        std::vector<uint8_t> &t = *tgt[data[i] % 6];
        if (data[i] % 6 >= 4 && (data[i] & 0x80)) {  // occasionally change lengths of msg/ctx
            if (data[i] & 0x40) { if (!t.empty()) t.pop_back(); }
            else t.push_back(data[i + 3]);
            continue;
        }
        if (t.empty()) continue;
        size_t off = (size_t(data[i + 1]) << 8 | data[i + 2]) % t.size();
        if (data[i + 3]) { t[off] ^= data[i + 3]; }
    }
    // Decide by comparison only (a push followed by a pop is not a change).
    const bool changed = pk != f.pk || sig != f.sig || msg != f.msg || ctx != f.ctx;
    const sqg_status s = sqg_verify(f.ps, pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(),
                                    sig.data(), sig.size());
    if (changed ? s == SQG_OK : s != SQG_OK) std::abort();  // forgery accepted or valid rejected
    return 0;
}
