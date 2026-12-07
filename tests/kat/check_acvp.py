#!/usr/bin/env python3
"""Validate the SQG reference code against NIST ACVP SLH-DSA vectors.
Usage: check_acvp.py <ACVP json-files dir>   (SHA2-128s/f, pure + internal)"""
import json, sys, os, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "specifications", "reference"))
import sqg_ref as r

root = sys.argv[1]
U = bytes.fromhex
def load(name): return json.load(open(os.path.join(root, name, "internalProjection.json")))["testGroups"]
ok = fail = 0
t0 = time.time()
for g in load("SLH-DSA-keyGen-FIPS205"):
    p = r.PARAMS.get(g["parameterSet"])
    if not p: continue
    for t in g["tests"]:
        sk, pk = r.keygen_internal(p, U(t["skSeed"]), U(t["skPrf"]), U(t["pkSeed"]))
        good = sk == U(t["sk"]) and pk == U(t["pk"])
        ok += good; fail += not good
print(f"keyGen: ok={ok} fail={fail}")
for name, verify in (("SLH-DSA-sigGen-FIPS205", False), ("SLH-DSA-sigVer-FIPS205", True)):
    ok = fail = 0
    for g in load(name):
        p = r.PARAMS.get(g["parameterSet"])
        if not p or g.get("preHash") == "preHash": continue
        internal = g["signatureInterface"] == "internal"
        for t in g["tests"]:
            m, sk, pk = U(t["message"]), U(t["sk"]), U(t["pk"])
            ctx = U(t.get("context", ""))
            sig = U(t["signature"])
            if verify:
                res = r.verify_internal(p, m, sig, pk) if internal else r.slh_verify(p, m, sig, ctx, pk)
                good = res == t["testPassed"]
            else:
                rnd = U(t["additionalRandomness"]) if "additionalRandomness" in t and not g["deterministic"] else None
                out = r.sign_internal(p, m, sk, rnd) if internal else r.slh_sign(p, m, ctx, sk, rnd)
                good = out == sig
            ok += good; fail += not good
            if not good: print("FAIL", name, g["tgId"], t["tcId"], t.get("reason"))
    print(f"{name}: ok={ok} fail={fail}")
print(f"time {time.time()-t0:.0f}s")
