// SPDX-License-Identifier: MIT
#include "security/secure.hpp"

#include <cstring>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(__linux__)
#include <cerrno>
#include <sys/random.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif
#endif

namespace sqg::security {

namespace {
// Calling memset through a volatile pointer prevents dead-store elimination.
void *(*const volatile g_memset)(void *, int, size_t) = std::memset;
}  // namespace

void secure_erase(void *p, size_t n) noexcept {
    if (!p || !n) return;
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#else
    g_memset(p, 0, n);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
#endif
}

bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) noexcept {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff = uint8_t(diff | (a[i] ^ b[i]));
    return diff == 0;
}

bool os_random(uint8_t *out, size_t n) noexcept {
    if (n == 0) return true;
#if defined(_WIN32)
    bool ok = BCryptGenRandom(nullptr, out, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#elif defined(__linux__)
    bool ok = true;
    size_t done = 0;
    while (done < n) {
        ssize_t r = getrandom(out + done, n - done, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        done += size_t(r);
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    bool ok = true;
    for (size_t done = 0; done < n;) {
        size_t chunk = n - done > 256 ? 256 : n - done;
        if (getentropy(out + done, chunk) != 0) { ok = false; break; }
        done += chunk;
    }
#else
#error "No OS CSPRNG available for this platform"
#endif
    if (!ok) secure_erase(out, n);
    return ok;
}

}  // namespace sqg::security
