#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace olympus::codec::v24919 {

constexpr std::size_t PANAMA_KEY_SIZE         = 32;
constexpr std::size_t PANAMA_BLOCK_SIZE       = 32;
constexpr std::size_t PANAMA_KEYSTREAM_BUFFER = 1024; // 0x400 bytes (+0x1361C60)

// Exact C++20 implementation of GameClientApp.exe's 0x8D0-byte Panama stream cipher
// (+0x1361C60..+0x1362570), used to encrypt/decrypt Lobby TCP traffic after HELLO PRO Stage 1/2.
class PanamaCipher {
public:
    PanamaCipher() noexcept { reset(); }

    void reset() noexcept;

    // Matches +0x1362400(this, key, iv_or_null):
    //   reset() -> step(1, key) -> step(1, iv ? iv : key) -> step(32, nullptr)
    void init(
        std::span<const std::uint8_t, PANAMA_KEY_SIZE> key,
        const std::uint8_t* iv_32b_or_null = nullptr) noexcept;

    // Matches +0x1361D60(this, blocks, in_32b_blocks, out_32b_blocks)
    void step(
        std::size_t blocks,
        const std::uint8_t* in_32b_blocks,
        std::uint8_t* out_32b_blocks) noexcept;

    // Matches +0x13622C0(this, data, len): symmetric stream XOR in-place
    void crypt_inplace(std::span<std::uint8_t> data) noexcept;

private:
    // State words [rax+0x00..+0x40] in exact SIMD-striped memory order of +0x1361D60
    std::array<std::uint32_t, 17>                        st_{};
    std::array<std::array<std::uint32_t, 8>, 32>         lfsr_{};
    std::uint32_t                                        tap_byte_pos_{0}; // [rax+0x44]
    std::array<std::uint8_t, PANAMA_KEYSTREAM_BUFFER>    keystream_buf_{};
    std::size_t                                          avail_bytes_{0};  // [this+0x8C8]
};

} // namespace olympus::codec::v24919
