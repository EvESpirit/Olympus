#include "olympus/codec/v24919/sha256.hpp"

#include <algorithm>
#include <cstring>

namespace olympus::codec::v24919 {
namespace {

constexpr std::array<std::uint32_t, 64> kSha256K{
    0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
    0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
    0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
    0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
    0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
    0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
    0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
    0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u,
};

[[nodiscard]] constexpr std::uint32_t rotr32(std::uint32_t x, std::uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

[[nodiscard]] std::uint32_t load_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24u) |
           (static_cast<std::uint32_t>(p[1]) << 16u) |
           (static_cast<std::uint32_t>(p[2]) << 8u) |
           static_cast<std::uint32_t>(p[3]);
}

void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 24u) & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 16u) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((v >> 8u) & 0xFFu);
    p[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

using Limbs2048 = std::array<std::uint32_t, 64>;

[[nodiscard]] Limbs2048 limbs_from_le(std::span<const std::uint8_t, RSA2048_BYTE_SIZE> bytes) noexcept {
    Limbs2048 limbs{};
    for (std::size_t i = 0; i < 64; ++i) {
        const std::size_t base = i * 4u;
        limbs[i] = static_cast<std::uint32_t>(bytes[base]) |
                   (static_cast<std::uint32_t>(bytes[base + 1u]) << 8u) |
                   (static_cast<std::uint32_t>(bytes[base + 2u]) << 16u) |
                   (static_cast<std::uint32_t>(bytes[base + 3u]) << 24u);
    }
    return limbs;
}

void limbs_to_le(const Limbs2048& limbs, std::span<std::uint8_t, RSA2048_BYTE_SIZE> out) noexcept {
    for (std::size_t i = 0; i < 64; ++i) {
        const std::size_t base = i * 4u;
        out[base]      = static_cast<std::uint8_t>(limbs[i] & 0xFFu);
        out[base + 1u] = static_cast<std::uint8_t>((limbs[i] >> 8u) & 0xFFu);
        out[base + 2u] = static_cast<std::uint8_t>((limbs[i] >> 16u) & 0xFFu);
        out[base + 3u] = static_cast<std::uint8_t>((limbs[i] >> 24u) & 0xFFu);
    }
}

[[nodiscard]] bool limbs_geq(const Limbs2048& a, const Limbs2048& b) noexcept {
    for (std::size_t i = 64; i > 0; --i) {
        if (a[i - 1u] != b[i - 1u]) {
            return a[i - 1u] > b[i - 1u];
        }
    }
    return true;
}

void limbs_sub_inplace(Limbs2048& a, const Limbs2048& b) noexcept {
    std::int64_t borrow = 0;
    for (std::size_t i = 0; i < 64; ++i) {
        const std::int64_t diff = static_cast<std::int64_t>(a[i]) - static_cast<std::int64_t>(b[i]) - borrow;
        if (diff < 0) {
            a[i] = static_cast<std::uint32_t>(diff + (1LL << 32));
            borrow = 1;
        } else {
            a[i] = static_cast<std::uint32_t>(diff);
            borrow = 0;
        }
    }
}

[[nodiscard]] std::uint32_t mont_neg_inv32(std::uint32_t n0) noexcept {
    std::uint32_t inv = 1u;
    for (int i = 0; i < 5; ++i) {
        inv = static_cast<std::uint32_t>(inv * (2u - n0 * inv));
    }
    return static_cast<std::uint32_t>(0u - inv);
}

[[nodiscard]] Limbs2048 mont_mul(
    const Limbs2048& a,
    const Limbs2048& b,
    const Limbs2048& n,
    std::uint32_t n0_inv) noexcept {
    std::array<std::uint32_t, 66> t{};
    for (std::size_t i = 0; i < 64; ++i) {
        std::uint64_t carry = 0;
        const std::uint64_t ai = a[i];
        for (std::size_t j = 0; j < 64; ++j) {
            const std::uint64_t sum = static_cast<std::uint64_t>(t[j]) + ai * b[j] + carry;
            t[j] = static_cast<std::uint32_t>(sum);
            carry = sum >> 32u;
        }
        std::uint64_t sum_top = static_cast<std::uint64_t>(t[64]) + carry;
        t[64] = static_cast<std::uint32_t>(sum_top);
        t[65] = static_cast<std::uint32_t>(sum_top >> 32u);

        const std::uint64_t m_factor = static_cast<std::uint32_t>(static_cast<std::uint64_t>(t[0]) * n0_inv);
        const std::uint64_t sum0 = static_cast<std::uint64_t>(t[0]) + m_factor * n[0];
        carry = sum0 >> 32u;
        for (std::size_t j = 1; j < 64; ++j) {
            const std::uint64_t sum = static_cast<std::uint64_t>(t[j]) + m_factor * n[j] + carry;
            t[j - 1u] = static_cast<std::uint32_t>(sum);
            carry = sum >> 32u;
        }
        sum_top = static_cast<std::uint64_t>(t[64]) + carry;
        t[63] = static_cast<std::uint32_t>(sum_top);
        t[64] = static_cast<std::uint32_t>(t[65] + (sum_top >> 32u));
        t[65] = 0;
    }

    Limbs2048 res{};
    std::copy_n(t.data(), 64, res.data());
    if (t[64] != 0u || limbs_geq(res, n)) {
        limbs_sub_inplace(res, n);
    }
    return res;
}

[[nodiscard]] Limbs2048 compute_r2_mod_n(const Limbs2048& n) noexcept {
    // 2^4096 mod n via 4096 modular doublings starting from 1 (mod n)
    Limbs2048 r{};
    r[0] = 1u;
    for (int bit = 0; bit < 4096; ++bit) {
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint64_t doubled = (static_cast<std::uint64_t>(r[i]) << 1u) | carry;
            r[i] = static_cast<std::uint32_t>(doubled);
            carry = doubled >> 32u;
        }
        if (carry != 0u || limbs_geq(r, n)) {
            limbs_sub_inplace(r, n);
        }
    }
    return r;
}

} // namespace

void Sha256Hasher::reset() noexcept {
    state_ = {
        0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
        0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u,
    };
    buffer_.fill(0);
    total_bytes_ = 0;
    buffer_len_ = 0;
}

void Sha256Hasher::transform_block(const std::uint8_t block[64]) noexcept {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = load_be32(block + i * 4u);
    }
    for (std::size_t i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        const std::uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];

    for (std::size_t i = 0; i < 64; ++i) {
        const std::uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        const std::uint32_t ch = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        const std::uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256Hasher::update(std::span<const std::uint8_t> data) noexcept {
    std::size_t offset = 0;
    total_bytes_ += data.size();

    if (buffer_len_ > 0u) {
        const std::size_t take = std::min<std::size_t>(64u - buffer_len_, data.size());
        std::memcpy(buffer_.data() + buffer_len_, data.data(), take);
        buffer_len_ += take;
        offset += take;
        if (buffer_len_ == 64u) {
            transform_block(buffer_.data());
            buffer_len_ = 0u;
        }
    }

    while (offset + 64u <= data.size()) {
        transform_block(data.data() + offset);
        offset += 64u;
    }

    if (offset < data.size()) {
        const std::size_t rem = data.size() - offset;
        std::memcpy(buffer_.data(), data.data() + offset, rem);
        buffer_len_ = rem;
    }
}

void Sha256Hasher::finalize(std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept {
    const std::uint64_t total_bits = total_bytes_ * 8ull;
    const std::uint8_t pad_80 = 0x80u;
    update(std::span<const std::uint8_t>(&pad_80, 1u));

    while (buffer_len_ != 56u) {
        if (buffer_len_ < 56u) {
            const std::size_t zeroes = 56u - buffer_len_;
            std::memset(buffer_.data() + buffer_len_, 0, zeroes);
            buffer_len_ = 56u;
        } else {
            const std::size_t zeroes = 64u - buffer_len_;
            std::memset(buffer_.data() + buffer_len_, 0, zeroes);
            transform_block(buffer_.data());
            buffer_len_ = 0u;
        }
    }

    store_be32(buffer_.data() + 56u, static_cast<std::uint32_t>(total_bits >> 32u));
    store_be32(buffer_.data() + 60u, static_cast<std::uint32_t>(total_bits & 0xFFFFFFFFull));
    transform_block(buffer_.data());

    for (std::size_t i = 0; i < 8; ++i) {
        store_be32(out_digest.data() + i * 4u, state_[i]);
    }
}

void compute_sha256(
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept {
    Sha256Hasher hasher;
    hasher.update(data);
    hasher.finalize(out_digest);
}

void compute_hmac_sha256(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t, SHA256_DIGEST_SIZE> out_digest) noexcept {
    std::array<std::uint8_t, HMAC_SHA256_BLOCK_SIZE> normalized_key{};
    if (key.size() > HMAC_SHA256_BLOCK_SIZE) {
        std::array<std::uint8_t, SHA256_DIGEST_SIZE> hashed_key{};
        compute_sha256(key, hashed_key);
        std::memcpy(normalized_key.data(), hashed_key.data(), hashed_key.size());
    } else if (!key.empty()) {
        std::memcpy(normalized_key.data(), key.data(), key.size());
    }

    std::array<std::uint8_t, HMAC_SHA256_BLOCK_SIZE> ipad{};
    std::array<std::uint8_t, HMAC_SHA256_BLOCK_SIZE> opad{};
    for (std::size_t i = 0; i < HMAC_SHA256_BLOCK_SIZE; ++i) {
        ipad[i] = static_cast<std::uint8_t>(normalized_key[i] ^ 0x36u);
        opad[i] = static_cast<std::uint8_t>(normalized_key[i] ^ 0x5Cu);
    }

    std::array<std::uint8_t, SHA256_DIGEST_SIZE> inner_hash{};
    Sha256Hasher inner;
    inner.update(ipad);
    inner.update(data);
    inner.finalize(inner_hash);

    Sha256Hasher outer;
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize(out_digest);
}

bool rsa2048_modexp_le(
    std::span<const std::uint8_t, RSA2048_BYTE_SIZE> base_le,
    std::span<const std::uint8_t> exp_le,
    std::span<const std::uint8_t, RSA2048_BYTE_SIZE> modulus_le,
    std::span<std::uint8_t, RSA2048_BYTE_SIZE> out_le) noexcept {
    if ((modulus_le[0] & 1u) == 0u || exp_le.empty()) {
        return false;
    }

    const Limbs2048 n = limbs_from_le(modulus_le);
    const Limbs2048 base = limbs_from_le(base_le);
    if (limbs_geq(base, n)) {
        return false;
    }

    const std::uint32_t n0_inv = mont_neg_inv32(n[0]);
    const Limbs2048 r2 = compute_r2_mod_n(n);

    Limbs2048 one_plain{};
    one_plain[0] = 1u;

    Limbs2048 acc = mont_mul(one_plain, r2, n, n0_inv);
    Limbs2048 cur = mont_mul(base, r2, n, n0_inv);

    // Find highest set bit in exp_le so e = 65537 finishes in 17 iterations
    std::size_t top_byte = exp_le.size();
    while (top_byte > 0 && exp_le[top_byte - 1u] == 0u) {
        --top_byte;
    }
    if (top_byte == 0u) {
        limbs_to_le(one_plain, out_le);
        return true;
    }

    const std::size_t total_bits = (top_byte - 1u) * 8u + [&]() noexcept {
        std::uint8_t b = exp_le[top_byte - 1u];
        std::size_t bits = 0u;
        while (b != 0u) {
            ++bits;
            b >>= 1u;
        }
        return bits;
    }();

    for (std::size_t bit_idx = 0; bit_idx < total_bits; ++bit_idx) {
        const std::uint8_t byte_val = exp_le[bit_idx >> 3u];
        if (((byte_val >> (bit_idx & 7u)) & 1u) != 0u) {
            acc = mont_mul(acc, cur, n, n0_inv);
        }
        if (bit_idx + 1u < total_bits) {
            cur = mont_mul(cur, cur, n, n0_inv);
        }
    }

    const Limbs2048 plain = mont_mul(acc, one_plain, n, n0_inv);
    limbs_to_le(plain, out_le);
    return true;
}

const Rsa2048KeyPairLe& dev_lobby_rsa_keypair() noexcept {
    static const Rsa2048KeyPairLe kKeyPair{
        .modulus_le = {
            0x2D, 0xEA, 0xC9, 0x0E, 0x98, 0x9F, 0x9C, 0xC4, 0x7E, 0xE8, 0xFF, 0xC9, 0x3A, 0x19, 0x23, 0x7C,
            0x79, 0x1D, 0xC6, 0x5F, 0x0A, 0x8D, 0x6E, 0x64, 0x5C, 0xC3, 0xA3, 0xF3, 0x34, 0xA3, 0xA4, 0x07,
            0xB7, 0x85, 0xFB, 0x71, 0x1F, 0x83, 0x02, 0x9E, 0xAB, 0xDC, 0xE9, 0x68, 0xB2, 0x8C, 0x50, 0xA8,
            0x55, 0x89, 0x2D, 0x94, 0xE9, 0xE5, 0xB4, 0x1B, 0x48, 0x7A, 0x3A, 0x34, 0x7F, 0x8F, 0x48, 0xE6,
            0xA0, 0x56, 0x83, 0x76, 0x16, 0x48, 0xD3, 0xD2, 0xD0, 0xC1, 0x94, 0x67, 0xF1, 0xD2, 0xC1, 0x62,
            0x70, 0x61, 0x51, 0x18, 0xA3, 0x48, 0xEA, 0x88, 0x76, 0xB3, 0x06, 0x13, 0xF8, 0xD5, 0x58, 0x88,
            0x8B, 0xA7, 0xF4, 0xB5, 0xAA, 0x79, 0xAA, 0xEE, 0xCB, 0xCA, 0x75, 0xE2, 0xE1, 0x43, 0xB9, 0x9E,
            0x27, 0x0D, 0xF6, 0x1A, 0x65, 0x7A, 0xA6, 0x6E, 0x9C, 0x61, 0x39, 0x44, 0x09, 0x5E, 0x5F, 0xAB,
            0xA1, 0xB8, 0x8B, 0x0F, 0xFD, 0x50, 0xB2, 0x43, 0x6C, 0x9A, 0xD6, 0x03, 0xF6, 0x47, 0xCF, 0x44,
            0xF7, 0x3F, 0x48, 0x35, 0xAC, 0xD8, 0x3C, 0x8D, 0xE1, 0x34, 0x98, 0x9F, 0xBB, 0x67, 0x62, 0xDE,
            0x6E, 0x7F, 0xB6, 0x8B, 0xF5, 0xFC, 0x9D, 0x23, 0x20, 0x81, 0x9A, 0x98, 0xE0, 0x3D, 0x2B, 0x56,
            0x08, 0x8B, 0x7F, 0x76, 0xC5, 0xE2, 0x90, 0xA6, 0x0E, 0x7B, 0xDE, 0x97, 0x47, 0x06, 0x1B, 0xBC,
            0x8E, 0x84, 0xA0, 0x88, 0xE3, 0x15, 0x31, 0x1B, 0x7A, 0x7C, 0x2F, 0x6D, 0x6E, 0x8C, 0x8A, 0x3D,
            0xC1, 0x7E, 0x7D, 0x52, 0x48, 0xBA, 0x64, 0x00, 0xD8, 0x6D, 0xEA, 0x4E, 0x2D, 0x20, 0x17, 0xE9,
            0x50, 0x89, 0x41, 0x72, 0xEC, 0xEA, 0x4F, 0x1A, 0x4B, 0x67, 0x58, 0x0D, 0x45, 0xB6, 0x31, 0x66,
            0x00, 0xD0, 0x4B, 0x83, 0x25, 0xA8, 0xF5, 0xD6, 0xD4, 0x01, 0x68, 0x5F, 0x41, 0x8B, 0xC0, 0xA2,
        },
        .public_exp_le = { 0x01, 0x00, 0x01, 0x00 },
        .private_exp_le = {
            0x05, 0x87, 0x85, 0xDD, 0x19, 0x01, 0x39, 0x64, 0xAC, 0x54, 0xC6, 0x7E, 0x4E, 0xB4, 0xB8, 0xCB,
            0x28, 0x32, 0xBA, 0xCC, 0xDB, 0x6A, 0xA9, 0x36, 0x5C, 0x49, 0xBC, 0xF2, 0x3E, 0x68, 0xC0, 0xE0,
            0x26, 0x9A, 0xD9, 0xB5, 0x40, 0x0B, 0x83, 0x25, 0xC2, 0xC1, 0x31, 0x9E, 0x0D, 0x54, 0x0A, 0x1C,
            0xC2, 0xB4, 0xBA, 0xF5, 0xAC, 0x60, 0xD4, 0x30, 0x34, 0x64, 0xA7, 0xFF, 0xAA, 0x4A, 0x9D, 0x48,
            0x34, 0x94, 0x43, 0x97, 0x00, 0xDC, 0xEF, 0x97, 0xCC, 0x25, 0xE2, 0xBF, 0x59, 0x2B, 0xE9, 0xC7,
            0xB3, 0x71, 0xCF, 0xFC, 0x58, 0xDB, 0x33, 0xFC, 0x6C, 0xDF, 0xD2, 0x97, 0x10, 0x52, 0x93, 0xB6,
            0x97, 0x81, 0x9C, 0x96, 0x46, 0xDC, 0x0D, 0xC2, 0x95, 0x7F, 0xA5, 0x6B, 0xD8, 0xBF, 0x39, 0x2B,
            0xDB, 0x90, 0x9D, 0x95, 0xE2, 0xA8, 0x79, 0x45, 0x55, 0x33, 0x9A, 0xBF, 0xAC, 0xF6, 0x64, 0x96,
            0xDB, 0x66, 0x17, 0x20, 0x12, 0x65, 0x6E, 0x37, 0x4A, 0x0E, 0xC7, 0x5D, 0x63, 0x5F, 0xBD, 0x33,
            0xEC, 0xB0, 0x12, 0xD1, 0xFB, 0x3C, 0x8B, 0xCE, 0x8F, 0x9F, 0x08, 0x91, 0x45, 0x51, 0xC6, 0x38,
            0x5E, 0x09, 0x2D, 0xB4, 0x33, 0xE8, 0xA1, 0xD5, 0xBC, 0xF0, 0x94, 0xA0, 0x84, 0xCC, 0xC2, 0xDB,
            0xA9, 0xCA, 0x5B, 0x03, 0x20, 0xBB, 0x90, 0x96, 0x79, 0xBE, 0x7B, 0x5F, 0x04, 0x61, 0xDE, 0x09,
            0xC9, 0xF3, 0x98, 0x44, 0x4C, 0x9A, 0xC8, 0x7B, 0xA8, 0x83, 0x3F, 0x58, 0xC9, 0x71, 0xB4, 0x89,
            0xB4, 0xAE, 0xDE, 0x8F, 0xF1, 0x0E, 0x72, 0xD3, 0xBF, 0x91, 0x5D, 0xE1, 0xD3, 0x70, 0x1D, 0x0B,
            0x72, 0x7C, 0xE6, 0xBF, 0xE3, 0xC9, 0xBA, 0x33, 0xEF, 0xA3, 0xDB, 0x9B, 0xCE, 0x34, 0x03, 0x06,
            0x04, 0x34, 0x7A, 0x19, 0xE3, 0xEC, 0x47, 0x18, 0x7C, 0xE9, 0x49, 0xCC, 0xF1, 0x72, 0xF8, 0x0F,
        },
    };
    return kKeyPair;
}

} // namespace olympus::codec::v24919
