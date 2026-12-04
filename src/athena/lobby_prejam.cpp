#include "olympus/athena/lobby_prejam.hpp"
#include "olympus/codec/v24919/hmac_sha1_96.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>

namespace olympus::athena {
namespace {

constexpr std::array<std::uint8_t, kLobbyPreJamClientHelloSize> kClientHelloBytes{
    'H','E','L','L','O',' ','P','R','O',' ','C','L','I','E','N','T','\0'
};

constexpr std::array<std::uint8_t, kLobbyPreJamServerHelloSize> kServerHelloBytes{
    'H','E','L','L','O',' ','P','R','O',' ','S','E','R','V','E','R','\0'
};

void fill_random_32(std::array<std::uint8_t, 32>& out) noexcept {
    std::random_device rd;
    const std::uint64_t now = static_cast<std::uint64_t>(
        std::chrono::high_resolution_clock::now().time_since_epoch().count());
    std::mt19937_64 rng(static_cast<std::uint64_t>(rd()) ^ now);
    for (std::size_t i = 0; i < 4; ++i) {
        const std::uint64_t r = rng();
        for (std::size_t b = 0; b < 8; ++b) {
            out[i * 8u + b] = static_cast<std::uint8_t>((r >> (b * 8u)) & 0xFFu);
        }
    }
}

void append_le64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((v >> (i * 8)) & 0xFFu));
    }
}

void log_hex_prefix(const char* tag, std::span<const std::uint8_t> bytes) {
    std::fprintf(stderr, "[PreJAM] %s (%zuB):", tag, bytes.size());
    const std::size_t n = (std::min)(bytes.size(), static_cast<std::size_t>(48u));
    for (std::size_t i = 0; i < n; ++i) {
        std::fprintf(stderr, " %02X", bytes[i]);
    }
    if (bytes.size() > n) {
        std::fprintf(stderr, " ...");
    }
    std::fprintf(stderr, "\n");
    std::fflush(stderr);
}

} // namespace

const std::array<std::uint8_t, 64>& LobbyPreJamSession::stage4_hmac_key() noexcept {
    // Exact 64B HMAC-SHA256 key at .rdata 0x1414DCB80 in GameClientApp.exe (+0x112A400)
    static constexpr std::array<std::uint8_t, 64> kKey{
        0x35, 0x86, 0xF3, 0x62, 0x8A, 0x63, 0x1B, 0x70,
        0x57, 0x12, 0x40, 0x5B, 0x8A, 0xCC, 0x71, 0xD4,
        0x0F, 0xD1, 0x67, 0x0C, 0xC1, 0xB0, 0x3E, 0xA3,
        0x84, 0x97, 0x4A, 0x6F, 0xB1, 0xA7, 0x61, 0x96,
        0xB1, 0x42, 0xF0, 0xB7, 0x23, 0x10, 0xEA, 0x81,
        0x16, 0xD0, 0x0A, 0x4C, 0x35, 0x2F, 0x09, 0xAC,
        0xDB, 0xFB, 0x50, 0xA6, 0x3E, 0xC5, 0x15, 0x3E,
        0x62, 0xE4, 0xD6, 0x7F, 0xE0, 0x9B, 0xEE, 0xCC,
    };
    return kKey;
}

LobbyPreJamSession::LobbyPreJamSession(
    AthenaJamSession& jam_session,
    LobbyPreJamConfig config) noexcept
    : jam_session_(jam_session)
    , config_(config) {}

bool LobbyPreJamSession::feed_incoming_tcp(std::span<const std::uint8_t> tcp_bytes) {
    if (stage_ == LobbyPreJamStage::Failed) {
        return false;
    }
    if (tcp_bytes.empty()) {
        return true;
    }

    if (stage_ != LobbyPreJamStage::ActiveJam) {
        rx_buffer_.insert(rx_buffer_.end(), tcp_bytes.begin(), tcp_bytes.end());
        if (!process_handshake_buffer()) {
            stage_ = LobbyPreJamStage::Failed;
            return false;
        }
        if (stage_ != LobbyPreJamStage::ActiveJam || rx_buffer_.empty()) {
            return true;
        }
        // Any remaining bytes after Stage 1's 40B were encrypted by client with C->S Panama
        std::vector<std::uint8_t> trailing = std::move(rx_buffer_);
        rx_buffer_.clear();
        c2s_cipher_.crypt_inplace(trailing);
        log_hex_prefix("Post-Stage2 decrypted C->S trailing", trailing);
        return jam_session_.feed_incoming_bytes(trailing);
    }

    std::vector<std::uint8_t> decrypted(tcp_bytes.begin(), tcp_bytes.end());
    c2s_cipher_.crypt_inplace(decrypted);
    log_hex_prefix("ActiveJam decrypted C->S chunk", decrypted);
    return jam_session_.feed_incoming_bytes(decrypted);
}

void LobbyPreJamSession::flush_outbound(std::vector<std::uint8_t>& out_tcp_bytes) {
    while (!outbound_chunks_.empty()) {
        const auto& chunk = outbound_chunks_.front();
        out_tcp_bytes.insert(out_tcp_bytes.end(), chunk.begin(), chunk.end());
        outbound_chunks_.pop_front();
    }

    if (stage_ == LobbyPreJamStage::ActiveJam) {
        std::vector<std::uint8_t> pkt;
        while (jam_session_.pop_outbound_wire_packet(pkt)) {
            s2c_cipher_.crypt_inplace(pkt);
            out_tcp_bytes.insert(out_tcp_bytes.end(), pkt.begin(), pkt.end());
        }
    }
}

bool LobbyPreJamSession::process_handshake_buffer() {
    while (true) {
        if (stage_ == LobbyPreJamStage::AwaitingClientHello) {
            if (rx_buffer_.size() < kLobbyPreJamClientHelloSize) {
                return true;
            }
            if (std::memcmp(rx_buffer_.data(), kClientHelloBytes.data(), kLobbyPreJamClientHelloSize) != 0) {
                return false;
            }
            rx_buffer_.erase(rx_buffer_.begin(), rx_buffer_.begin() + kLobbyPreJamClientHelloSize);

            outbound_chunks_.emplace_back(kServerHelloBytes.begin(), kServerHelloBytes.end());
            stage_ = LobbyPreJamStage::AwaitingClientNonce;
            continue;
        }

        if (stage_ == LobbyPreJamStage::AwaitingClientNonce) {
            if (rx_buffer_.size() < kLobbyPreJamStage1ReqSize) {
                return true;
            }
            client_cid_ = 0;
            for (int i = 0; i < 8; ++i) {
                client_cid_ |= (static_cast<std::uint64_t>(rx_buffer_[i]) << (i * 8));
            }
            std::memcpy(client_nonce_.data(), rx_buffer_.data() + 8u, 32u);
            rx_buffer_.erase(rx_buffer_.begin(), rx_buffer_.begin() + kLobbyPreJamStage1ReqSize);

            if (config_.use_deterministic_nonces) {
                pow_target_ = config_.pow_target_override;
                server_nonce_ = config_.server_nonce_override;
            } else {
                fill_random_32(pow_target_);
                fill_random_32(server_nonce_);
            }

            std::vector<std::uint8_t> challenge;
            challenge.reserve(kLobbyPreJamStage1RespSize);
            challenge.insert(challenge.end(), pow_target_.begin(), pow_target_.end());
            challenge.push_back(config_.pow_difficulty_bits);
            challenge.insert(challenge.end(), server_nonce_.begin(), server_nonce_.end());
            outbound_chunks_.push_back(std::move(challenge));

            stage_ = LobbyPreJamStage::AwaitingPowAndHmac;
            continue;
        }

        if (stage_ == LobbyPreJamStage::AwaitingPowAndHmac) {
            if (rx_buffer_.size() < kLobbyPreJamStage2ReqSize) {
                return true;
            }
            std::uint64_t pow_counter = 0;
            for (int i = 0; i < 8; ++i) {
                pow_counter |= (static_cast<std::uint64_t>(rx_buffer_[i]) << (i * 8));
            }
            if (pow_counter == 0u) {
                return false;
            }
            if (config_.pow_difficulty_bits > 0u) {
                std::array<std::uint8_t, 40> pow_input{};
                std::memcpy(pow_input.data(), pow_target_.data(), 32u);
                for (int i = 0; i < 8; ++i) {
                    pow_input[32u + static_cast<std::size_t>(i)] =
                        static_cast<std::uint8_t>((pow_counter >> (i * 8)) & 0xFFu);
                }
                std::array<std::uint8_t, codec::v24919::SHA1_DIGEST_SIZE_BYTES> pow_digest{};
                codec::v24919::compute_sha1(pow_input, pow_digest);

                std::uint32_t trailing_zero_bits = 0u;
                for (std::size_t i = 0; i < pow_digest.size(); ++i) {
                    const std::uint8_t b = pow_digest[i];
                    if (b == 0u) {
                        trailing_zero_bits += 8u;
                    } else {
                        std::uint8_t v = b;
                        while ((v & 1u) == 0u) {
                            ++trailing_zero_bits;
                            v >>= 1u;
                        }
                        break;
                    }
                }
                if (trailing_zero_bits < config_.pow_difficulty_bits) {
                    return false;
                }
            }

            std::array<std::uint8_t, 32> client_hmac{};
            std::memcpy(client_hmac.data(), rx_buffer_.data() + 8u, 32u);
            rx_buffer_.erase(rx_buffer_.begin(), rx_buffer_.begin() + kLobbyPreJamStage2ReqSize);

            // Verify client_hmac = HMAC-SHA256(k0, client_nonce || server_nonce)
            std::array<std::uint8_t, 64> nonces_c_s{};
            std::memcpy(nonces_c_s.data(), client_nonce_.data(), 32u);
            std::memcpy(nonces_c_s.data() + 32u, server_nonce_.data(), 32u);

            std::array<std::uint8_t, 32> expected_client_hmac{};
            codec::v24919::compute_hmac_sha256(config_.hmac_root_keys[0], nonces_c_s, expected_client_hmac);
            if (client_hmac != expected_client_hmac) {
                return false;
            }

            std::array<std::uint8_t, 64> nonces_s_c{};
            std::memcpy(nonces_s_c.data(), server_nonce_.data(), 32u);
            std::memcpy(nonces_s_c.data() + 32u, client_nonce_.data(), 32u);

            // Derive Panama keys (+0x10E30F0):
            //   S->C ([pipe+0x1040]): HMAC(k2, client_nonce || server_nonce)
            //   C->S ([pipe+0x1038]): HMAC(k3, server_nonce || client_nonce)
            std::array<std::uint8_t, 32> s2c_key{};
            std::array<std::uint8_t, 32> c2s_key{};
            codec::v24919::compute_hmac_sha256(config_.hmac_root_keys[2], nonces_c_s, s2c_key);
            codec::v24919::compute_hmac_sha256(config_.hmac_root_keys[3], nonces_s_c, c2s_key);

            s2c_cipher_.init(s2c_key, nullptr);
            c2s_cipher_.init(c2s_key, nullptr);

            // Emit Stage 2 (unencrypted): server_hmac = HMAC(k1, server_nonce || client_nonce)
            std::vector<std::uint8_t> server_hmac(kLobbyPreJamStage2RespSize);
            codec::v24919::compute_hmac_sha256(config_.hmac_root_keys[1], nonces_s_c,
                std::span<std::uint8_t, 32>(server_hmac.data(), 32u));
            outbound_chunks_.push_back(std::move(server_hmac));

            // Build Stage 4 (encrypted under S->C Panama, no 3-byte BE prefix yet!)
            // Plaintext 256B block (+0x112A400 + +0xE5DC40/+0xE5DD94):
            //   m[0]       = 0x01 (IPv4)
            //   m[1..4]    = advertised IPv4 bytes (e.g. 127.0.0.1)
            //   m[5..6]    = advertised u16 LE port (e.g. 3724)
            //   m[0xB0..CF]= HMAC-SHA256(stage4_hmac_key, m[0..0xAF] || m[0xD0..0xFF])
            //   m[0xFF]    = 0x00 (ensures m < modulus)
            std::array<std::uint8_t, codec::v24919::RSA2048_BYTE_SIZE> plain_m{};
            plain_m[0] = 0x01u;
            std::memcpy(plain_m.data() + 1u, config_.advertised_ipv4.data(), 4u);
            plain_m[5] = static_cast<std::uint8_t>(config_.advertised_port & 0xFFu);
            plain_m[6] = static_cast<std::uint8_t>((config_.advertised_port >> 8u) & 0xFFu);
            plain_m[0xFF] = 0x00u;

            std::array<std::uint8_t, 0xE0u> hmac_input{};
            std::memcpy(hmac_input.data(), plain_m.data(), 0xB0u);
            std::memcpy(hmac_input.data() + 0xB0u, plain_m.data() + 0xD0u, 0x30u);
            codec::v24919::compute_hmac_sha256(
                stage4_hmac_key(),
                hmac_input,
                std::span<std::uint8_t, 32>(plain_m.data() + 0xB0u, 32u));

            std::vector<std::uint8_t> stage4(kLobbyPreJamStage4RespSize, 0u);
            const auto& rsa_key = codec::v24919::dev_lobby_rsa_keypair();
            if (!codec::v24919::rsa2048_modexp_le(
                    plain_m,
                    rsa_key.private_exp_le,
                    rsa_key.modulus_le,
                    std::span<std::uint8_t, codec::v24919::RSA2048_BYTE_SIZE>(stage4.data(), codec::v24919::RSA2048_BYTE_SIZE))) {
                return false;
            }

            // Append 36-byte post-RSA metadata ([rdi+0x1D0/1D8/1E0/1E8] + 4B skipped at +0x10E2879):
            // Stage4Complete(+0x10E3340) -> ConnectToLobby(+0xC658F0) swaps r8/r9 when calling JAMListener::AddConnection(+0xF24DD0):
            //   - stage4[0x100..0x10F] -> [conn_sys+0x1D0] -> arg4 of AddConnection -> [conn+0x30] (Local/Client JAMConnectionId)
            //   - stage4[0x110..0x11F] -> [conn_sys+0x1E0] -> arg3 of AddConnection -> [conn+0x20] (Remote/Lobby JAMConnectionId, >>40 MUST == 0x0D!)
            const auto& server_id = jam_session_.local_connection_id();
            const auto client_id  = JAMConnectionId::make(
                JAMConnectionId::kResourceClient, 0x01u, 1u, 0x7F000001u, 0u, 1u);
            std::vector<std::uint8_t> meta;
            meta.reserve(32);
            append_le64(meta, client_id.word0);
            append_le64(meta, client_id.word1);
            append_le64(meta, server_id.word0);
            append_le64(meta, server_id.word1);
            std::memcpy(stage4.data() + 0x100u, meta.data(), 32u);

            // Stage 4 (292B) is decrypted by client in +0x112AD00 before reading Stage 4!
            s2c_cipher_.crypt_inplace(stage4);
            outbound_chunks_.push_back(std::move(stage4));

            stage_ = LobbyPreJamStage::ActiveJam;
            return true;
        }

        return true;
    }
}

} // namespace olympus::athena
