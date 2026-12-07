// SPDX-License-Identifier: MIT
// Zeroization, constant-time comparison and OS randomness.
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace sqg::security {

// Overwrite memory with zeros in a way the optimizer may not remove.
void secure_erase(void *p, size_t n) noexcept;

// Constant-time equality (time depends only on n).
bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) noexcept;

// Fill with bytes from the operating system CSPRNG. Returns false on failure;
// the buffer is then zeroed and MUST NOT be used.
bool os_random(uint8_t *out, size_t n) noexcept;

// Owning byte buffer that zeroizes itself on destruction and on resize.
class SecretBytes {
public:
    explicit SecretBytes(size_t n = 0) : v_(n) {}
    SecretBytes(const SecretBytes &) = delete;
    SecretBytes &operator=(const SecretBytes &) = delete;
    ~SecretBytes() { if (!v_.empty()) secure_erase(v_.data(), v_.size()); }
    uint8_t *data() noexcept { return v_.data(); }
    const uint8_t *data() const noexcept { return v_.data(); }
    size_t size() const noexcept { return v_.size(); }
    uint8_t &operator[](size_t i) noexcept { return v_[i]; }

private:
    std::vector<uint8_t> v_;
};

}  // namespace sqg::security
