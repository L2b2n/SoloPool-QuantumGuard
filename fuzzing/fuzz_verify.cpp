// SPDX-License-Identifier: MIT
// libFuzzer harness: arbitrary input must never crash verify or deserialize,
// and must never be accepted as a valid signature.
#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "sqg/sqg.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    const sqg_paramset ps = (data[0] & 1) ? SQG_PARAMS_L1 : SQG_PARAMS_L1C;
    const size_t pkl = sqg_public_key_size(ps), sgl = sqg_signature_size(ps);
    const uint8_t ctxlen = data[1];
    data += 2;
    size -= 2;
    const uint8_t *ctx = data;
    size_t c = ctxlen < size ? ctxlen : size;
    data += c;
    size -= c;
    // Arbitrary-length pk/sig/msg slices (lengths often wrong on purpose).
    size_t pl = size < pkl ? size : pkl;
    const uint8_t *pk = data;
    data += pl;
    size -= pl;
    size_t sl = size < sgl ? size : sgl;
    const uint8_t *sig = data;
    data += sl;
    size -= sl;
    if (sqg_verify(ps, pk, pl, data, size, ctx, c, sig, sl) == SQG_OK) std::abort();
    sqg_paramset p2;
    sqg_object_type t;
    const uint8_t *raw;
    size_t rawlen;
    (void)sqg_deserialize(pk, pl + sl, &p2, &t, &raw, &rawlen);
    return 0;
}
