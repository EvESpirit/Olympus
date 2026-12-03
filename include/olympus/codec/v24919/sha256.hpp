#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace olympus::codec::v24919 {

constexpr std::size_t SHA256_DIGEST_SIZE     = 32;
constexpr std::size_t HMAC_SHA256_BLOCK_SIZE = 64;
constexpr std::size_t RSA2048_BYTE_SIZE      = 256;

class Sha256Hasher {
public:
    Sha256Hasher() noexcept { reset(); }

    void reset() noexcept;
    void update(std::span<const std::uint8_t> data) noexcept;
    void finalize(std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept;

private:
    void transform_block(const std::uint8_t block[64]) noexcept;

    std::array<std::uint32_t, 8>  state_{};
    std::array<std::uint8_t, 64>  buffer_{};
    std::uint64_t                 total_bytes_{0};
    std::size_t                   buffer_len_{0};
};

void compute_sha256(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept;

void compute_hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept;

// Computes base^exp mod modulus over 2048-bit unsigned little-endian integers (LSB at index 0).
// Requires modulus[0] & 1 == 1 and base < modulus.
[[nodiscard]] bool rsa2048_modexp_le(
    std::span<const std::uint8_t, RSA2048_BYTE_SIZE> base_le,
    std::span<const std::uint8_t> exp_le,
    std::span<const std::uint8_t, RSA2048_BYTE_SIZE> modulus_le,
    std::span<std::uint8_t, RSA2048_BYTE_SIZE> out_le) noexcept;

struct Rsa2048KeyPairLe {
    std::array<std::uint8_t, RSA2048_BYTE_SIZE> modulus_le{};
    std::array<std::uint8_t, 4>                 public_exp_le{}; // 65537 = {0x01,0x00,0x01,0x00}
    std::array<std::uint8_t, RSA2048_BYTE_SIZE> private_exp_le{};
};

// Returns Olympus's deterministic dev RSA-2048 keypair (e = 65537).
// prometheus.dll patches GameClientApp.exe .rdata 0x1414DB9A0 with modulus_le
// so +0x1359B10 verifies Stage 4 signatures natively without bypassing RSA checks.
[[nodiscard]] const Rsa2048KeyPairLe& dev_lobby_rsa_keypair() noexcept;

} // namespace olympus::codec::v24919
