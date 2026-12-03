#include "olympus/codec/v24919/hmac_sha1_96.hpp"

#include <array>
#include <cstring>

namespace olympus::codec::v24919 {
namespace {

constexpr std::size_t SHA1_BLOCK_SIZE = 64;
constexpr std::size_t SHA1_DIGEST_SIZE = 20;

constexpr std::uint32_t rotl32(std::uint32_t x, unsigned int n) noexcept {
    return (x << n) | (x >> (32u - n));
}

struct Sha1Context {
    std::uint32_t state[5]{
        0x67452301u,
        0xEFCDAB89u,
        0x98BADCFEu,
        0x10325476u,
        0xC3D2E1F0u
    };
    std::uint64_t total_bytes{0};
    std::uint8_t  buffer[SHA1_BLOCK_SIZE]{};
    std::size_t   buffer_len{0};

    void process_block(const std::uint8_t block[SHA1_BLOCK_SIZE]) noexcept {
        std::uint32_t w[80]{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4 + 0]) << 24u) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16u) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8u)  |
                   (static_cast<std::uint32_t>(block[i * 4 + 3]));
        }
        for (std::size_t i = 16; i < 80; ++i) {
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
        }

        std::uint32_t a = state[0];
        std::uint32_t b = state[1];
        std::uint32_t c = state[2];
        std::uint32_t d = state[3];
        std::uint32_t e = state[4];

        for (std::size_t i = 0; i < 80; ++i) {
            std::uint32_t f = 0;
            std::uint32_t k = 0;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const std::uint32_t temp = rotl32(a, 5u) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl32(b, 30u);
            b = a;
            a = temp;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        total_bytes += data.size();
        std::size_t offset = 0;

        if (buffer_len > 0) {
            const std::size_t take = std::min(SHA1_BLOCK_SIZE - buffer_len, data.size());
            std::memcpy(buffer + buffer_len, data.data(), take);
            buffer_len += take;
            offset += take;
            if (buffer_len == SHA1_BLOCK_SIZE) {
                process_block(buffer);
                buffer_len = 0;
            }
        }

        while (offset + SHA1_BLOCK_SIZE <= data.size()) {
            process_block(data.data() + offset);
            offset += SHA1_BLOCK_SIZE;
        }

        if (offset < data.size()) {
            buffer_len = data.size() - offset;
            std::memcpy(buffer, data.data() + offset, buffer_len);
        }
    }

    void finalize(std::uint8_t digest[SHA1_DIGEST_SIZE]) noexcept {
        const std::uint64_t total_bits = total_bytes * 8ull;
        buffer[buffer_len++] = 0x80u;

        if (buffer_len > 56u) {
            std::memset(buffer + buffer_len, 0, SHA1_BLOCK_SIZE - buffer_len);
            process_block(buffer);
            buffer_len = 0;
        }

        std::memset(buffer + buffer_len, 0, 56u - buffer_len);
        for (std::size_t i = 0; i < 8; ++i) {
            buffer[56 + i] = static_cast<std::uint8_t>((total_bits >> ((7u - i) * 8u)) & 0xFFu);
        }
        process_block(buffer);

        for (std::size_t i = 0; i < 5; ++i) {
            digest[i * 4 + 0] = static_cast<std::uint8_t>((state[i] >> 24u) & 0xFFu);
            digest[i * 4 + 1] = static_cast<std::uint8_t>((state[i] >> 16u) & 0xFFu);
            digest[i * 4 + 2] = static_cast<std::uint8_t>((state[i] >> 8u) & 0xFFu);
            digest[i * 4 + 3] = static_cast<std::uint8_t>(state[i] & 0xFFu);
        }
    }
};

constexpr std::size_t MD5_BLOCK_SIZE  = 64;
constexpr std::size_t MD5_DIGEST_SIZE = 16;

struct Md5Context {
    std::uint32_t state[4]{
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u
    };
    std::uint64_t bit_count{0};
    std::uint8_t  buffer[MD5_BLOCK_SIZE]{};
    std::size_t   buffer_used{0};

    static constexpr std::uint32_t rotl32(std::uint32_t v, std::uint32_t bits) noexcept {
        return (v << bits) | (v >> (32u - bits));
    }

    static constexpr std::uint32_t load_le32(const std::uint8_t* p) noexcept {
        return static_cast<std::uint32_t>(p[0]) |
               (static_cast<std::uint32_t>(p[1]) << 8u) |
               (static_cast<std::uint32_t>(p[2]) << 16u) |
               (static_cast<std::uint32_t>(p[3]) << 24u);
    }

    static constexpr void store_le32(std::uint8_t* p, std::uint32_t v) noexcept {
        p[0] = static_cast<std::uint8_t>(v & 0xFFu);
        p[1] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
        p[2] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
        p[3] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
    }

    void process_block(const std::uint8_t* block) noexcept {
        static constexpr std::uint32_t kShifts[64] = {
            7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
            5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
            4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
            6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
        };
        static constexpr std::uint32_t kTable[64] = {
            0xD76AA478u, 0xE8C7B756u, 0x242070DBu, 0xC1BDCEEEu,
            0xF57C0FAFu, 0x4787C62Au, 0xA8304613u, 0xFD469501u,
            0x698098D8u, 0x8B44F7AFu, 0xFFFF5BB1u, 0x895CD7BEu,
            0x6B901122u, 0xFD987193u, 0xA679438Eu, 0x49B40821u,
            0xF61E2562u, 0xC040B340u, 0x265E5A51u, 0xE9B6C7AAu,
            0xD62F105Du, 0x02441453u, 0xD8A1E681u, 0xE7D3FBC8u,
            0x21E1CDE6u, 0xC33707D6u, 0xF4D50D87u, 0x455A14EDu,
            0xA9E3E905u, 0xFCEFA3F8u, 0x676F02D9u, 0x8D2A4C8Au,
            0xFFFA3942u, 0x8771F681u, 0x6D9D6122u, 0xFDE5380Cu,
            0xA4BEEA44u, 0x4BDECFA9u, 0xF6BB4B60u, 0xBEBFBC70u,
            0x289B7EC6u, 0xEAA127FAu, 0xD4EF3085u, 0x04881D05u,
            0xD9D4D039u, 0xE6DB99E5u, 0x1FA27CF8u, 0xC4AC5665u,
            0xF4292244u, 0x432AFF97u, 0xAB9423A7u, 0xFC93A039u,
            0x655B59C3u, 0x8F0CCC92u, 0xFFEFF47Du, 0x85845DD1u,
            0x6FA87E4Fu, 0xFE2CE6E0u, 0xA3014314u, 0x4E0811A1u,
            0xF7537E82u, 0xBD3AF235u, 0x2AD7D2BBu, 0xEB86D391u
        };

        std::uint32_t m[16];
        for (std::size_t i = 0; i < 16; ++i) {
            m[i] = load_le32(block + i * 4u);
        }

        std::uint32_t a = state[0];
        std::uint32_t b = state[1];
        std::uint32_t c = state[2];
        std::uint32_t d = state[3];

        for (std::uint32_t i = 0; i < 64; ++i) {
            std::uint32_t f = 0;
            std::uint32_t g = 0;
            if (i < 16u) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32u) {
                f = (d & b) | ((~d) & c);
                g = (5u * i + 1u) & 15u;
            } else if (i < 48u) {
                f = b ^ c ^ d;
                g = (3u * i + 5u) & 15u;
            } else {
                f = c ^ (b | (~d));
                g = (7u * i) & 15u;
            }
            const std::uint32_t temp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + kTable[i] + m[g], kShifts[i]);
            a = temp;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
    }

    void update(std::span<const std::uint8_t> data) noexcept {
        bit_count += static_cast<std::uint64_t>(data.size()) * 8ull;
        std::size_t offset = 0;
        if (buffer_used > 0u) {
            const std::size_t take = std::min(data.size(), MD5_BLOCK_SIZE - buffer_used);
            std::memcpy(buffer + buffer_used, data.data(), take);
            buffer_used += take;
            offset      += take;
            if (buffer_used == MD5_BLOCK_SIZE) {
                process_block(buffer);
                buffer_used = 0u;
            }
        }
        while (offset + MD5_BLOCK_SIZE <= data.size()) {
            process_block(data.data() + offset);
            offset += MD5_BLOCK_SIZE;
        }
        if (offset < data.size()) {
            const std::size_t rem = data.size() - offset;
            std::memcpy(buffer, data.data() + offset, rem);
            buffer_used = rem;
        }
    }

    void finalize(std::uint8_t* out_digest) noexcept {
        const std::uint64_t total_bits = bit_count;
        const std::uint8_t  pad80      = 0x80u;
        update(std::span<const std::uint8_t>(&pad80, 1u));
        static constexpr std::uint8_t kZeros[MD5_BLOCK_SIZE]{};
        if (buffer_used > 56u) {
            const std::size_t rem = MD5_BLOCK_SIZE - buffer_used;
            if (rem > 0u) {
                update(std::span<const std::uint8_t>(kZeros, rem));
            }
        }
        const std::size_t pad_zeros = 56u - buffer_used;
        if (pad_zeros > 0u) {
            update(std::span<const std::uint8_t>(kZeros, pad_zeros));
        }
        std::uint8_t len_le[8];
        store_le32(len_le, static_cast<std::uint32_t>(total_bits & 0xFFFFFFFFull));
        store_le32(len_le + 4u, static_cast<std::uint32_t>((total_bits >> 32u) & 0xFFFFFFFFull));
        update(len_le);
        for (std::size_t i = 0; i < 4u; ++i) {
            store_le32(out_digest + i * 4u, state[i]);
        }
    }
};

template <typename HashCtx, std::size_t BlockSize, std::size_t DigestSize, std::size_t KeySize, std::size_t TagSize>
void compute_hmac_96_impl(
    std::span<const std::uint8_t, KeySize> key,
    std::span<const std::uint8_t> payload,
    std::span<std::uint8_t, TagSize> out_tag) noexcept {

    std::uint8_t ipad[BlockSize];
    std::uint8_t opad[BlockSize];
    std::memset(ipad, 0x36, BlockSize);
    std::memset(opad, 0x5C, BlockSize);

    for (std::size_t i = 0; i < KeySize; ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    std::uint8_t inner_digest[DigestSize]{};
    {
        HashCtx inner;
        inner.update(ipad);
        inner.update(payload);
        inner.finalize(inner_digest);
    }

    std::uint8_t outer_digest[DigestSize]{};
    {
        HashCtx outer;
        outer.update(opad);
        outer.update(inner_digest);
        outer.finalize(outer_digest);
    }

    std::memcpy(out_tag.data(), outer_digest, TagSize);
}

template <typename Fn, std::size_t KeySize, std::size_t TagSize>
bool verify_hmac_96_impl(
    Fn compute_fn,
    std::span<const std::uint8_t, KeySize> key,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t, TagSize> expected_tag) noexcept {

    std::array<std::uint8_t, TagSize> computed{};
    compute_fn(key, payload, computed);

    // Constant-time comparison matching +0xE53098..+0xE530C5
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < TagSize; ++i) {
        diff |= static_cast<std::uint8_t>(computed[i] ^ expected_tag[i]);
    }
    return diff == 0u;
}

} // namespace

void compute_sha1(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA1_DIGEST_SIZE_BYTES> out_digest) noexcept {
    Sha1Context ctx;
    ctx.update(data);
    ctx.finalize(out_digest.data());
}

void compute_md5(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, MD5_DIGEST_SIZE_BYTES> out_digest) noexcept {
    Md5Context ctx;
    ctx.update(data);
    ctx.finalize(out_digest.data());
}

void compute_hmac_sha1_96(
    std::span<const std::uint8_t, HMAC_SHA1_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<std::uint8_t, HMAC_SHA1_96_TAG_SIZE> out_tag) noexcept {
    compute_hmac_96_impl<Sha1Context, SHA1_BLOCK_SIZE, SHA1_DIGEST_SIZE>(key, payload, out_tag);
}

bool verify_hmac_sha1_96(
    std::span<const std::uint8_t, HMAC_SHA1_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t, HMAC_SHA1_96_TAG_SIZE> expected_tag) noexcept {
    return verify_hmac_96_impl(compute_hmac_sha1_96, key, payload, expected_tag);
}

void compute_hmac_md5_96(
    std::span<const std::uint8_t, HMAC_MD5_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<std::uint8_t, HMAC_MD5_96_TAG_SIZE> out_tag) noexcept {
    compute_hmac_96_impl<Md5Context, MD5_BLOCK_SIZE, MD5_DIGEST_SIZE>(key, payload, out_tag);
}

bool verify_hmac_md5_96(
    std::span<const std::uint8_t, HMAC_MD5_KEY_SIZE> key,
    std::span<const std::uint8_t> payload,
    std::span<const std::uint8_t, HMAC_MD5_96_TAG_SIZE> expected_tag) noexcept {
    return verify_hmac_96_impl(compute_hmac_md5_96, key, payload, expected_tag);
}

} // namespace olympus::codec::v24919
