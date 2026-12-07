// SPDX-License-Identifier: MIT
// sqg - command-line tool for SQG-256 (EXPERIMENTAL).
// Private keys are never printed and are written only to new files with
// owner-only permissions.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX  // windows.h must not define min/max macros (breaks std::max)
#endif
#include <io.h>
#include <windows.h>
#include <psapi.h>
#else
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "hash/sha256.hpp"
#include "signature/slh.hpp"
#include "sqg/sqg.h"

#ifndef SQG_VERSION_STRING
#define SQG_VERSION_STRING "0.4.0"
#endif

using Bytes = std::vector<uint8_t>;

namespace {

const char *kWarning = "EXPERIMENTAL - not independently reviewed - never use with real funds or on mainnet.";

[[noreturn]] void die(const std::string &msg, int code = 2) {
    std::fprintf(stderr, "sqg: %s\n", msg.c_str());
    std::exit(code);
}

std::string to_hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

bool from_hex(std::string s, Bytes &out) {
    s.erase(std::remove_if(s.begin(), s.end(), [](char c) { return c == ' ' || c == '\n' || c == '\r' || c == '\t'; }), s.end());
    if (s.size() % 2) return false;
    out.clear();
    for (size_t i = 0; i < s.size(); i += 2) {
        auto v = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = v(s[i]), lo = v(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(uint8_t(hi << 4 | lo));
    }
    return true;
}

bool read_file(const std::string &path, Bytes &out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), {});
    return true;
}

// Argument may be a file (hex text or binary) or an inline hex string.
Bytes load_blob(const std::string &arg, const char *what) {
    Bytes b, h;
    if (read_file(arg, b)) {
        if (from_hex(std::string(b.begin(), b.end()), h) && !h.empty()) return h;
        return b;
    }
    if (from_hex(arg, h)) return h;
    die(std::string("cannot read ") + what + ": " + arg);
}

// Create a new file with owner-only permissions; refuses to overwrite.
void write_secret_file(const std::string &path, const uint8_t *p, size_t n) {
#if defined(_WIN32)
    FILE *f = nullptr;
    if (_access(path.c_str(), 0) == 0) die("refusing to overwrite existing file " + path);
    if (fopen_s(&f, path.c_str(), "wb") != 0 || !f) die("cannot create " + path);
    bool ok = std::fwrite(p, 1, n, f) == n;
    ok &= std::fclose(f) == 0;
#else
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) die("cannot create " + path + " (exists or not writable)");
    bool ok = ::write(fd, p, n) == ssize_t(n);
    ok &= ::fsync(fd) == 0;
    ok &= ::close(fd) == 0;
#endif
    if (!ok) die("write failed: " + path);
}

void write_text(const std::string &path, const std::string &text) {
    std::ofstream f(path, std::ios::binary);
    if (!f || !(f << text << "\n")) die("cannot write " + path);
}

struct Args {
    std::string cmd;
    std::map<std::string, std::string> opt;
    bool has(const std::string &k) const { return opt.count(k) != 0; }
    std::string get(const std::string &k, const std::string &def = "") const {
        auto it = opt.find(k);
        return it == opt.end() ? def : it->second;
    }
};

Args parse(int argc, char **argv) {
    Args a;
    if (argc > 1) a.cmd = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0) die("unexpected argument: " + k);
        k = k.substr(2);
        if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) a.opt[k] = argv[++i];
        else a.opt[k] = "1";
    }
    return a;
}

sqg_paramset parse_params(const std::string &s) {
    if (s == "L1" || s == "SQG-256-L1") return SQG_PARAMS_L1;
    if (s == "L1C" || s == "SQG-256-L1C") return SQG_PARAMS_L1C;
    die("unknown parameter set '" + s + "' (use L1 or L1C)");
}

Bytes message(const Args &a) {
    if (a.has("msg-hex")) {
        Bytes m;
        if (!from_hex(a.get("msg-hex"), m)) die("--msg-hex is not valid hex");
        return m;
    }
    if (a.has("msg")) {
        Bytes m;
        if (!read_file(a.get("msg"), m)) die("cannot read message file " + a.get("msg"));
        return m;
    }
    die("missing --msg <file> or --msg-hex <hex>");
}

void check(sqg_status s, const char *what) {
    if (s != SQG_OK) die(std::string(what) + ": " + sqg_status_string(s), 3);
}

// ---------------------------------------------------------------- commands
int cmd_keygen(const Args &a) {
    sqg_paramset ps = parse_params(a.get("params", "L1"));
    if (!a.has("out")) die("missing --out <secret-key-file>");
    Bytes pk(sqg_public_key_size(ps)), sk(sqg_secret_key_size(ps));
    check(sqg_generate_keypair(ps, pk.data(), pk.size(), sk.data(), sk.size()), "keygen");
    Bytes env(3 + sk.size());
    size_t len;
    check(sqg_serialize(ps, SQG_OBJECT_SECRET_KEY, sk.data(), sk.size(), env.data(), env.size(), &len), "serialize");
    write_secret_file(a.get("out"), env.data(), len);
    sqg_secure_erase(sk.data(), sk.size());
    sqg_secure_erase(env.data(), env.size());
    Bytes penv(3 + pk.size());
    check(sqg_serialize(ps, SQG_OBJECT_PUBLIC_KEY, pk.data(), pk.size(), penv.data(), penv.size(), &len), "serialize");
    std::string pkhex = to_hex(penv.data(), len);
    if (a.has("pub")) write_text(a.get("pub"), pkhex);
    std::printf("parameter_set: %s\nsecret_key_file: %s (mode 0600, never printed)\npublic_key: %s\n",
                sqg_paramset_name(ps), a.get("out").c_str(), pkhex.c_str());
    std::fprintf(stderr, "note: rotate this key after 2^%u signatures (budget 2^%u). %s\n",
                 ps == SQG_PARAMS_L1 ? 16u : 8u, sqg_signature_budget_log2(ps), kWarning);
    return 0;
}

int cmd_sign(const Args &a) {
    if (!a.has("key")) die("missing --key <secret-key-file>");
    Bytes env;
    if (!read_file(a.get("key"), env)) die("cannot read key file");
    sqg_paramset ps;
    sqg_object_type t;
    const uint8_t *raw;
    size_t rawlen;
    check(sqg_deserialize(env.data(), env.size(), &ps, &t, &raw, &rawlen), "key file");
    if (t != SQG_OBJECT_SECRET_KEY) die("key file does not contain a secret key");
    Bytes msg = message(a);
    std::string ctx = a.get("ctx", "");
    Bytes sig(sqg_signature_size(ps));
    const unsigned threads = a.has("threads") ? unsigned(std::max(0, std::atoi(a.get("threads").c_str()))) : 0;
    sqg_signer *signer = nullptr;
    sqg_status s = sqg_signer_create(ps, raw, rawlen, threads, &signer);  // threads 0 = all cores
    sqg_secure_erase(env.data(), env.size());
    check(s, "key");
    s = sqg_signer_sign(signer, msg.data(), msg.size(), reinterpret_cast<const uint8_t *>(ctx.data()), ctx.size(),
                        sig.data(), sig.size());
    sqg_signer_destroy(signer);
    check(s, "sign");
    Bytes senv(3 + sig.size());
    size_t len;
    check(sqg_serialize(ps, SQG_OBJECT_SIGNATURE, sig.data(), sig.size(), senv.data(), senv.size(), &len), "serialize");
    std::string hex = to_hex(senv.data(), len);
    if (a.has("out")) write_text(a.get("out"), hex);
    else std::printf("%s\n", hex.c_str());
    return 0;
}

int cmd_verify(const Args &a) {
    if (!a.has("pub") || !a.has("sig")) die("missing --pub and/or --sig");
    Bytes pkenv = load_blob(a.get("pub"), "public key"), senv = load_blob(a.get("sig"), "signature");
    sqg_paramset ps1, ps2;
    sqg_object_type t1, t2;
    const uint8_t *pk, *sig;
    size_t pklen, siglen;
    check(sqg_deserialize(pkenv.data(), pkenv.size(), &ps1, &t1, &pk, &pklen), "public key");
    check(sqg_deserialize(senv.data(), senv.size(), &ps2, &t2, &sig, &siglen), "signature");
    if (t1 != SQG_OBJECT_PUBLIC_KEY || t2 != SQG_OBJECT_SIGNATURE) die("wrong object types");
    if (ps1 != ps2) { std::printf("invalid (parameter set mismatch)\n"); return 1; }
    Bytes msg = message(a);
    std::string ctx = a.get("ctx", "");
    sqg_status s = sqg_verify(ps1, pk, pklen, msg.data(), msg.size(), reinterpret_cast<const uint8_t *>(ctx.data()),
                              ctx.size(), sig, siglen);
    std::printf("%s\n", s == SQG_OK ? "valid" : "invalid");
    return s == SQG_OK ? 0 : 1;
}

// Known-answer self test (values from test-vectors/*_v1.json, tcId 2).
struct SelfKat { sqg_paramset ps; const char *pk, *sig_sha256; };
const SelfKat kSelf[] = {
    {SQG_PARAMS_L1, "c1abf8c423db54cb49f2dbb958345da50413645c57e022a734f5eac75833fa6b",
     "fd2879be0777f9d4f5efcab72783fd69c6043f715d9aa9224853174eaa6b9a38"},
    {SQG_PARAMS_L1C, "99cc3ba298833e1c336911b80c55729c135d45f7857064bbddafd3e05949bc11",
     "9bd85c06a710ed152ed272a60c04f821356a15c0942a89165643eb1f352c2aa6"},
};

int cmd_selftest(const Args &) {
    int fails = 0;
    auto report = [&](const std::string &name, bool ok) {
        std::printf("  [%s] %s\n", ok ? " ok " : "FAIL", name.c_str());
        fails += !ok;
    };
    std::printf("sqg selftest (SHA-256 backend: %s)\n", sqg_hash_backend());
    uint8_t h[32];
    sqg::hash::sha256(reinterpret_cast<const uint8_t *>("abc"), 3, h);
    report("SHA-256 known answer", to_hex(h, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    Bytes seed, msg, ctx, rnd;
    from_hex("86189c3ddc010f9d7b607b958e5e998c255bb3a1f32c29c33c536df9ca08ff62", seed);
    from_hex("6714b87b2d77586822f3085ec6f971bb8e8c0eae5015827331ca8a82bd729505", msg);
    from_hex("626974636f696e2f726567746573742f7478", ctx);
    from_hex("7c0d460409dbd0a53b7757b2ccbc6b15", rnd);
    for (const auto &k : kSelf) {
        const std::string n = sqg_paramset_name(k.ps);
        Bytes pk(sqg_public_key_size(k.ps)), sk(sqg_secret_key_size(k.ps)), sig(sqg_signature_size(k.ps));
        bool ok = sqg_derive_keypair(k.ps, seed.data(), seed.size(), pk.data(), pk.size(), sk.data(), sk.size()) == SQG_OK;
        report(n + " key derivation KAT", ok && to_hex(pk.data(), pk.size()) == k.pk);
        ok = sqg_sign_ex(k.ps, sk.data(), sk.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), rnd.data(),
                         rnd.size(), sig.data(), sig.size()) == SQG_OK;
        sqg::hash::sha256(sig.data(), sig.size(), h);
        report(n + " signature KAT", ok && to_hex(h, 32) == k.sig_sha256);
        report(n + " verify valid", sqg_verify(k.ps, pk.data(), pk.size(), msg.data(), msg.size(), ctx.data(),
                                               ctx.size(), sig.data(), sig.size()) == SQG_OK);
        sig[sig.size() / 2] ^= 0x01;
        report(n + " reject modified signature", sqg_verify(k.ps, pk.data(), pk.size(), msg.data(), msg.size(),
                                                            ctx.data(), ctx.size(), sig.data(), sig.size()) != SQG_OK);
        sqg_secure_erase(sk.data(), sk.size());
    }
    std::printf("%s\n", fails ? "SELFTEST FAILED" : "SELFTEST PASSED");
    return fails ? 1 : 0;
}

long peak_rss_kb() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    return GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc) ? long(pmc.PeakWorkingSetSize / 1024) : -1;
#else
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
#if defined(__APPLE__)
    return long(ru.ru_maxrss / 1024);
#else
    return long(ru.ru_maxrss);
#endif
#endif
}

double cpu_seconds() {
#if defined(_WIN32)
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    auto t = [](FILETIME f) { return (double(f.dwHighDateTime) * 4294967296.0 + f.dwLowDateTime) * 1e-7; };
    return t(k) + t(u);
#else
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_utime.tv_usec * 1e-6 + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec * 1e-6;
#endif
}

struct Stat { double median_ms, min_ms, cpu_util; };

Stat measure(int iters, const std::function<void()> &fn) {
    std::vector<double> t;
    double c0 = cpu_seconds();
    auto w0 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        auto a = std::chrono::steady_clock::now();
        fn();
        t.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - a).count());
    }
    double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - w0).count();
    double cpu = cpu_seconds() - c0;
    std::sort(t.begin(), t.end());
    return {t[t.size() / 2], t.front(), wall > 0 ? cpu / wall : 0};
}

int cmd_benchmark(const Args &a) {
    const int iters = std::max(1, std::atoi(a.get("iterations", "10").c_str()));
    const int viters = iters * 100;
    const std::string which = a.get("params", "all");
    if (a.has("portable")) sqg::hash::set_hw_acceleration(false);
    std::vector<const sqg::sig::Params *> sets;
    if (which == "all" || which == "L1") sets.push_back(&sqg::sig::kSqgL1);
    if (which == "all" || which == "L1C") sets.push_back(&sqg::sig::kSqgL1C);
    if (which == "all" || which == "128s") sets.push_back(&sqg::sig::kSlhDsaSha2_128s);
    if (which == "all" || which == "128f") sets.push_back(&sqg::sig::kSlhDsaSha2_128f);
    if (sets.empty()) die("--params must be all, L1, L1C, 128s or 128f");

    std::printf("# sqg benchmark %s | SHA-256 backend: %s | iterations: %d sign/keygen, %d verify\n",
                SQG_VERSION_STRING, sqg::hash::backend_name(), iters, viters);
    std::printf("# times are medians; measured on this machine only\n");
    const unsigned nthreads = a.has("threads") ? unsigned(std::max(1, std::atoi(a.get("threads").c_str())))
                                               : sqg::sig::default_threads();
    std::printf("# sign_ms: stateless, 1 thread | cached_ms: signer with cached top tree, 1 thread |"
                " fast_ms: cached + %u threads\n", nthreads);
    std::printf("%-18s %5s %6s %11s %9s %10s %8s %10s %10s %8s %8s\n", "algorithm", "pk_B", "sig_B",
                "keygen_ms", "sign_ms", "cached_ms", "fast_ms", "verify_ms", "verify/s", "tx_vB", "tx/block");
    for (const auto *p : sets) {
        Bytes seed(3 * p->n), sk(p->sk_bytes()), pk(p->pk_bytes()), sig(p->sig_bytes()), msg(32, 0xab);
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = uint8_t(i * 7 + 1);
        Stat kg = measure(std::max(1, iters / 2), [&] {
            sqg::sig::slh_keygen_internal(*p, seed.data(), seed.data() + p->n, seed.data() + 2 * p->n, sk.data(), pk.data());
        });
        Stat sg = measure(iters, [&] { sqg::sig::slh_sign_internal(*p, msg.data(), msg.size(), sk.data(), seed.data(), sig.data()); });
        sqg::sig::TopTree top;
        if (!sqg::sig::build_top_tree(*p, sk.data(), nthreads, top)) die("top tree", 4);
        sqg::sig::SignOptions o1, on;
        o1.top = &top;
        on.top = &top;
        on.threads = nthreads;
        Bytes sig2(sig.size());
        Stat sc = measure(iters, [&] { sqg::sig::slh_sign_internal(*p, msg.data(), msg.size(), sk.data(), seed.data(), sig2.data(), o1); });
        Stat sf = measure(iters, [&] { sqg::sig::slh_sign_internal(*p, msg.data(), msg.size(), sk.data(), seed.data(), sig2.data(), on); });
        if (sig2 != sig) die("benchmark: cached/threaded signature differs", 4);
        bool ok = true;
        Stat vf = measure(viters, [&] { ok &= sqg::sig::slh_verify_internal(*p, msg.data(), msg.size(), sig.data(), sig.size(), pk.data(), pk.size()); });
        if (!ok) die("benchmark self-check failed for " + std::string(p->name), 4);
        // 1 input / 2 outputs, SegWit weight, signature + public key in witness (spec 2, research/paramcalc.py)
        double vb = 10.5 + 41 + 2 * 43 + (p->sig_bytes() + p->pk_bytes() + 3) / 4.0;
        std::printf("%-18s %5u %6u %11.2f %9.1f %10.1f %8.1f %10.4f %10.0f %8.0f %8.0f\n", p->name, p->pk_bytes(),
                    p->sig_bytes(), kg.median_ms, sg.median_ms, sc.median_ms, sf.median_ms, vf.median_ms,
                    1000.0 / vf.median_ms, vb, 1e6 / vb);
    }
    std::printf("# peak RSS: %ld KiB\n", peak_rss_kb());
    std::printf("# ECDSA/Schnorr comparison: build with -DSQG_BUILD_COMPARISON=ON, run benchmarks/run_compare.sh\n");
    return 0;
}

int cmd_info(const Args &) {
    std::printf("SoloPool QuantumGuard (SQG-256) %s\n%s\n\n", SQG_VERSION_STRING, kWarning);
    std::printf("algorithm version : %u\nSHA-256 backend   : %s\n\n", sqg_get_algorithm_version(), sqg_hash_backend());
    std::printf("%-12s %-6s %6s %8s %10s  %s\n", "set", "id", "pk_B", "sig_B", "budget", "parameters");
    for (const auto *p : {&sqg::sig::kSqgL1, &sqg::sig::kSqgL1C})
        std::printf("%-12s 0x%02x %6u %8u %8s%-2u  n=%u h=%u d=%u a=%u k=%u w=%u\n", p->name, p->set_id, p->pk_bytes(),
                    p->sig_bytes(), "2^", p->qs_log2, p->n, p->h, p->d, p->a, p->k, p->w());
    std::printf("\nBased on FIPS 205 (SLH-DSA, SHA-2, category 1); parameters and profile are SQG-specific.\n");
    return 0;
}

void usage() {
    std::printf(
        "sqg %s - SoloPool QuantumGuard command-line tool\n%s\n\n"
        "usage:\n"
        "  sqg keygen    --out <sk-file> [--params L1|L1C] [--pub <pk-file>]\n"
        "  sqg sign      --key <sk-file> (--msg <file> | --msg-hex <hex>) [--ctx <app-context>] [--out <file>] [--threads N]\n"
        "  sqg verify    --pub <hex|file> --sig <hex|file> (--msg <file> | --msg-hex <hex>) [--ctx <app-context>]\n"
        "  sqg benchmark [--params all|L1|L1C|128s|128f] [--iterations N] [--threads N] [--portable]\n"
        "  sqg selftest\n  sqg info\n  sqg version\n\n"
        "exit codes: 0 ok/valid, 1 invalid/failed, 2 usage error, 3 library error\n",
        SQG_VERSION_STRING, kWarning);
}

}  // namespace

int main(int argc, char **argv) {
    Args a = parse(argc, argv);
    if (a.cmd == "keygen") return cmd_keygen(a);
    if (a.cmd == "sign") return cmd_sign(a);
    if (a.cmd == "verify") return cmd_verify(a);
    if (a.cmd == "benchmark") return cmd_benchmark(a);
    if (a.cmd == "selftest") return cmd_selftest(a);
    if (a.cmd == "info") return cmd_info(a);
    if (a.cmd == "version" || a.cmd == "--version") {
        std::printf("sqg %s (SQG-256 v%u)\n", SQG_VERSION_STRING, sqg_get_algorithm_version());
        return 0;
    }
    usage();
    return a.cmd.empty() || a.cmd == "help" || a.cmd == "--help" ? 0 : 2;
}
