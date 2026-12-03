#include "olympus/codec/v24919/panama_cipher.hpp"

#include <algorithm>
#include <cstring>

namespace olympus::codec::v24919 {
namespace {

[[nodiscard]] constexpr std::uint32_t rotl32(std::uint32_t v, std::uint32_t n) noexcept {
    return (n == 0u) ? v : ((v << n) | (v >> (32u - n)));
}

[[nodiscard]] inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8u) |
           (static_cast<std::uint32_t>(p[2]) << 16u) |
           (static_cast<std::uint32_t>(p[3]) << 24u);
}

inline void store_le32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
}

} // namespace

void PanamaCipher::reset() noexcept {
    st_.fill(0);
    for (auto& tap : lfsr_) {
        tap.fill(0);
    }
    tap_byte_pos_ = 0;
    keystream_buf_.fill(0);
    avail_bytes_ = 0;
}

void PanamaCipher::init(
    std::span<const std::uint8_t, PANAMA_KEY_SIZE> key,
    const std::uint8_t* iv_32b_or_null) noexcept {
    reset();
    step(1u, key.data(), nullptr);
    step(1u, iv_32b_or_null ? iv_32b_or_null : key.data(), nullptr);
    step(32u, nullptr, nullptr);
}

void PanamaCipher::step(
    std::size_t blocks,
    const std::uint8_t* in_32b_blocks,
    std::uint8_t* out_32b_blocks) noexcept {
    if (blocks == 0u) {
        return;
    }

    std::uint32_t r14d = tap_byte_pos_;
    std::uint32_t r9d = r14d + 0xE0u;

    for (std::size_t blk = 0; blk < blocks; ++blk) {
        if (out_32b_blocks != nullptr) {
            std::uint8_t* dst = out_32b_blocks + blk * PANAMA_BLOCK_SIZE;
            store_le32(dst + 0x00u, st_[0x38u >> 2u]);
            store_le32(dst + 0x04u, st_[0x28u >> 2u]);
            store_le32(dst + 0x08u, st_[0x18u >> 2u]);
            store_le32(dst + 0x0Cu, st_[0x08u >> 2u]);
            store_le32(dst + 0x10u, st_[0x3Cu >> 2u]);
            store_le32(dst + 0x14u, st_[0x2Cu >> 2u]);
            store_le32(dst + 0x18u, st_[0x1Cu >> 2u]);
            store_le32(dst + 0x1Cu, st_[0x0Cu >> 2u]);
        }

        const std::size_t stage_16 = ((r14d - 0x200u) & 0x3E0u) >> 5u;
        const std::size_t stage_28 = ((r14d - 0x080u) & 0x3E0u) >> 5u;
        r9d  += 0x20u;
        r14d += 0x20u;
        const std::size_t stage_0 = (r14d & 0x3E0u) >> 5u;
        const std::size_t stage_q = (r9d & 0x3E0u) >> 5u;

        auto& tap0 = lfsr_[stage_0];
        auto& tapq = lfsr_[stage_q];
        const auto& tap28 = lfsr_[stage_28];
        const auto& tap16 = lfsr_[stage_16];

        // Read injection words before mutating state
        std::array<std::uint32_t, 8> in_w{};
        if (in_32b_blocks != nullptr) {
            const std::uint8_t* src = in_32b_blocks + blk * PANAMA_BLOCK_SIZE;
            for (std::size_t w = 0; w < 8u; ++w) {
                in_w[w] = load_le32(src + w * 4u);
            }
        }

        // Update LFSR (+0x1361E41..+0x1361F44) using old tap0 word values
        const std::uint32_t d0 = tap0[0];
        const std::uint32_t d1 = tap0[1];
        const std::uint32_t d2 = tap0[2];
        const std::uint32_t d3 = tap0[3];
        const std::uint32_t d4 = tap0[4];
        const std::uint32_t d5 = tap0[5];
        const std::uint32_t d6 = tap0[6];
        const std::uint32_t d7 = tap0[7];

        if (in_32b_blocks != nullptr) {
            tap0[0] = in_w[0] ^ d0; tapq[5] ^= d0;
            tap0[2] = in_w[1] ^ d2; tapq[7] ^= d2;
            tap0[4] = in_w[2] ^ d4; tapq[0] ^= d4;
            tap0[6] = in_w[3] ^ d6; tapq[2] ^= d6;
            tap0[1] = in_w[4] ^ d1; tapq[4] ^= d1;
            tap0[3] = in_w[5] ^ d3; tapq[6] ^= d3;
            tap0[5] = in_w[6] ^ d5; tapq[1] ^= d5;
            tap0[7] = in_w[7] ^ d7; tapq[3] ^= d7;
        } else {
            tap0[0] = st_[0x30u >> 2u] ^ d0; tapq[5] ^= d0;
            tap0[2] = st_[0x20u >> 2u] ^ d2; tapq[7] ^= d2;
            tap0[4] = st_[0x10u >> 2u] ^ d4; tapq[0] ^= d4;
            tap0[6] = st_[0x00u >> 2u] ^ d6; tapq[2] ^= d6;
            tap0[1] = st_[0x34u >> 2u] ^ d1; tapq[4] ^= d1;
            tap0[3] = st_[0x24u >> 2u] ^ d3; tapq[6] ^= d3;
            tap0[5] = st_[0x14u >> 2u] ^ d5; tapq[1] ^= d5;
            tap0[7] = st_[0x04u >> 2u] ^ d7; tapq[3] ^= d7;
        }

        // Gamma + Pi (+0x1361F48..+0x13620C7)
        const std::uint32_t a0  = rotl32((~st_[8]  | st_[12]) ^ st_[16], 0u);
        const std::uint32_t a1  = rotl32((~st_[4]  | st_[8])  ^ st_[12], 15u);
        const std::uint32_t a2  = rotl32((~st_[0]  | st_[4])  ^ st_[8],  23u);
        const std::uint32_t a3  = rotl32((~st_[13] | st_[0])  ^ st_[4],  24u);
        const std::uint32_t a4  = rotl32((~st_[9]  | st_[13]) ^ st_[0],  6u);
        const std::uint32_t a5  = rotl32((~st_[5]  | st_[9])  ^ st_[13], 4u);
        const std::uint32_t a6  = rotl32((~st_[1]  | st_[5])  ^ st_[9],  27u);
        const std::uint32_t a7  = rotl32((~st_[14] | st_[1])  ^ st_[5],  1u);
        const std::uint32_t a8  = rotl32((~st_[10] | st_[14]) ^ st_[1],  21u);
        const std::uint32_t a9  = rotl32((~st_[6]  | st_[10]) ^ st_[14], 2u);
        const std::uint32_t a10 = rotl32((~st_[2]  | st_[6])  ^ st_[10], 8u);
        const std::uint32_t a11 = rotl32((~st_[15] | st_[2])  ^ st_[6],  10u);
        const std::uint32_t a12 = rotl32((~st_[11] | st_[15]) ^ st_[2],  13u);
        const std::uint32_t a13 = rotl32((~st_[7]  | st_[11]) ^ st_[15], 9u);
        const std::uint32_t a14 = rotl32((~st_[3]  | st_[7])  ^ st_[11], 3u);
        const std::uint32_t a15 = rotl32((~st_[16] | st_[3])  ^ st_[7],  28u);
        const std::uint32_t a16 = rotl32((~st_[12] | st_[16]) ^ st_[3],  14u);

        // Theta (+0x13620CA..+0x1362279)
        st_[16] = a11 ^ a7 ^ a0 ^ 1u;

        const std::uint32_t* inj = (in_32b_blocks != nullptr)
            ? in_w.data()
            : nullptr;
        const std::uint32_t b0 = inj ? inj[0] : tap28[0];
        const std::uint32_t b1 = inj ? inj[1] : tap28[2];
        const std::uint32_t b2 = inj ? inj[2] : tap28[4];
        const std::uint32_t b3 = inj ? inj[3] : tap28[6];
        const std::uint32_t b4 = inj ? inj[4] : tap28[1];
        const std::uint32_t b5 = inj ? inj[5] : tap28[3];
        const std::uint32_t b6 = inj ? inj[6] : tap28[5];
        const std::uint32_t b7 = inj ? inj[7] : tap28[7];

        st_[12] = b0 ^ a14 ^ a7  ^ a1;
        st_[8]  = b1 ^ a14 ^ a8  ^ a4;
        st_[4]  = b2 ^ a15 ^ a11 ^ a4;
        st_[0]  = b3 ^ a11 ^ a5  ^ a1;
        st_[13] = b4 ^ a12 ^ a8  ^ a1;
        st_[9]  = b5 ^ a15 ^ a8  ^ a2;
        st_[5]  = b6 ^ a15 ^ a9  ^ a5;
        st_[1]  = b7 ^ a16 ^ a12 ^ a5;

        st_[14] = tap16[0] ^ a12 ^ a6  ^ a2;
        st_[10] = tap16[2] ^ a13 ^ a9  ^ a2;
        st_[6]  = tap16[4] ^ a16 ^ a9  ^ a3;
        st_[2]  = tap16[6] ^ a16 ^ a10 ^ a6;
        st_[15] = tap16[1] ^ a13 ^ a6  ^ a0;
        st_[11] = tap16[3] ^ a13 ^ a7  ^ a3;
        st_[7]  = tap16[5] ^ a14 ^ a10 ^ a3;
        st_[3]  = tap16[7] ^ a10 ^ a4  ^ a0;
    }

    tap_byte_pos_ = r14d;
}

void PanamaCipher::crypt_inplace(std::span<std::uint8_t> data) noexcept {
    std::size_t offset = 0;
    std::size_t remaining = data.size();

    if (avail_bytes_ > 0u && remaining > 0u) {
        const std::size_t n = std::min(remaining, avail_bytes_);
        const std::size_t ks_off = PANAMA_KEYSTREAM_BUFFER - avail_bytes_;
        for (std::size_t i = 0; i < n; ++i) {
            data[offset + i] ^= keystream_buf_[ks_off + i];
        }
        avail_bytes_ -= n;
        offset += n;
        remaining -= n;
    }

    while (remaining > 0u) {
        avail_bytes_ = PANAMA_KEYSTREAM_BUFFER;
        step(PANAMA_KEYSTREAM_BUFFER / PANAMA_BLOCK_SIZE, nullptr, keystream_buf_.data());
        const std::size_t n = std::min(remaining, avail_bytes_);
        for (std::size_t i = 0; i < n; ++i) {
            data[offset + i] ^= keystream_buf_[i];
        }
        avail_bytes_ -= n;
        offset += n;
        remaining -= n;
    }
}

} // namespace olympus::codec::v24919
