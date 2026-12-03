#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace olympus::codec::v24919 {

constexpr std::size_t SHA1_DIGEST_SIZE_BYTES = 20;
constexpr std::size_t HMAC_SHA1_KEY_SIZE     = 20; // 0x14 bytes (delivered in ClientInLobbyInstance 0x5078 +0x88)
constexpr std::size_t HMAC_SHA1_96_TAG_SIZE  = 12;

constexpr std::size_t MD5_DIGEST_SIZE_BYTES = 16;
constexpr std::size_t HMAC_MD5_KEY_SIZE     = 20; // 0x14 bytes (+0xE535B7: mov r8d, 14h)
constexpr std::size_t HMAC_MD5_96_TAG_SIZE  = 12; // 0x0C bytes (pkt[0x00..0x0B], +0xE535A0 + +0x1350E20/E50/4C0)

// Computes raw 20-byte SHA-1 digest.
void compute_sha1(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA1_DIGEST_SIZE_BYTES> out_digest) noexcept;

// Computes raw 16-byte MD5 digest (+0x1350E20/+0x1350E50/+0x13504C0/+0x1350550).
void compute_md5(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, MD5_DIGEST_SIZE_BYTES> out_digest) noexcept;

// Computes 96-bit truncated HMAC-SHA1 over `payload`.
void compute_hmac_sha1_96(
    std::span<const std::uint8_t, HMAC_SHA1_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<std::uint8_t, HMAC_SHA1_96_TAG_SIZE> out_tag) noexcept;

// Constant-time 12-byte HMAC-SHA1-96 verification.
[[nodiscard]] bool verify_hmac_sha1_96(
    std::span<const std::uint8_t, HMAC_SHA1_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t, HMAC_SHA1_96_TAG_SIZE> expected_tag) noexcept;

// Computes 96-bit truncated HMAC-MD5 over `payload` (pkt[0x0C .. pkt_len - 1])
// using the 20-byte session secret key. Matches GameClientApp.exe +0xE535A0/+0xE542DA/+0xE528CA/+0xE53012.
void compute_hmac_md5_96(
    std::span<const std::uint8_t, HMAC_MD5_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<std::uint8_t, HMAC_MD5_96_TAG_SIZE> out_tag) noexcept;

// Constant-time 12-byte HMAC-MD5-96 verification matching +0xE53098..+0xE530C5.
[[nodiscard]] bool verify_hmac_md5_96(
    std::span<const std::uint8_t, HMAC_MD5_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t, HMAC_MD5_96_TAG_SIZE> expected_tag) noexcept;

} // namespace olympus::codec::v24919
