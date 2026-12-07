/* Minimal C API example: derive a key, sign, verify, and show a rejected forgery.
 * EXPERIMENTAL - never use with real funds.  SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <string.h>

#include <sqg/sqg.h>

int main(void) {
    const sqg_paramset ps = SQG_PARAMS_L1C;
    uint8_t seed[32], pk[32], sk[64], sig[3184];
    const uint8_t msg[] = "example transaction sighash";
    const uint8_t ctx[] = "bitcoin/regtest/example";
    memset(seed, 0x42, sizeof seed); /* demo only: real seeds come from a CSPRNG / wallet seed */

    if (sqg_derive_keypair(ps, seed, sizeof seed, pk, sizeof pk, sk, sizeof sk) != SQG_OK) return 1;
    sqg_status s = sqg_sign(ps, sk, sizeof sk, msg, sizeof msg - 1, ctx, sizeof ctx - 1, sig, sizeof sig);
    sqg_secure_erase(sk, sizeof sk);
    if (s != SQG_OK) return 1;

    printf("%s: public key 32 B, signature %zu B\n", sqg_paramset_name(ps), sqg_signature_size(ps));
    printf("verify original : %s\n", sqg_status_string(sqg_verify(ps, pk, sizeof pk, msg, sizeof msg - 1, ctx, sizeof ctx - 1, sig, sizeof sig)));
    sig[1000] ^= 1;
    s = sqg_verify(ps, pk, sizeof pk, msg, sizeof msg - 1, ctx, sizeof ctx - 1, sig, sizeof sig);
    printf("verify modified : %s\n", sqg_status_string(s));
    return s == SQG_ERR_VERIFY_FAILED ? 0 : 1;
}
