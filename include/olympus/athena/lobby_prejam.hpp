#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <span>
#include <vector>

#include "olympus/athena/athena_server.hpp"
#include "olympus/codec/v24919/panama_cipher.hpp"
#include "olympus/codec/v24919/sha256.hpp"

namespace olympus::athena {

constexpr std::size_t kLobbyPreJamClientHelloSize = 17;  // "HELLO PRO CLIENT\0"
constexpr std::size_t kLobbyPreJamServerHelloSize = 17;  // "HELLO PRO SERVER\0"
constexpr std::size_t kLobbyPreJamStage1RespSize  = 65;  // 32B target + 1B diff + 32B server_nonce
constexpr std::size_t kLobbyPreJamStage1ReqSize   = 40;  // 8B cid + 32B client_nonce
constexpr std::size_t kLobbyPreJamStage2ReqSize   = 40;  // 8B counter + 32B client_hmac
constexpr std::size_t kLobbyPreJamStage2RespSize  = 32;  // 32B server_hmac (unencrypted)
constexpr std::size_t kLobbyPreJamStage4RespSize  = 292; // 256B RSA LE sig + 36B metadata (Panama-encrypted)

enum class LobbyPreJamStage : std::uint8_t {
    AwaitingClientHello   = 0, // waiting "HELLO PRO CLIENT\0" (17B)
    AwaitingClientNonce   = 1, // sent "HELLO PRO SERVER\0", waiting 40B (u64 cid + 32B client_nonce)
    AwaitingPowAndHmac    = 2, // sent 65B challenge, waiting 40B (u64 counter + 32B client_hmac)
    ActiveJam             = 3, // sent 32B server_hmac + encrypted 292B Stage 4; tunneling AthenaJamSession
    Failed                = 4,
};

struct LobbyPreJamConfig {
    // 4 x 64-byte root HMAC keys matching LobbyClientConnectionSystem +0x68/+0xA8/+0xE8/+0x128.
    // All zeroes in --lobbyServer direct mode (+0x10E1BA0 -> +0x10D3020).
    std::array<std::array<std::uint8_t, 64>, 4> hmac_root_keys{};
    std::uint8_t                                pow_difficulty_bits{0}; // <= 160 (0xA0)
    std::array<std::uint8_t, 4>                 advertised_ipv4{127, 0, 0, 1};
    std::uint16_t                               advertised_port{3724};
    std::array<std::uint8_t, 32>                pow_target_override{};
    std::array<std::uint8_t, 32>                server_nonce_override{};
    bool                                        use_deterministic_nonces{false};
};

// Native GameClientApp.exe (+0x10E2050..+0x10E3340 & LobbyClientPacketPipe +0x112A400..+0x112B00A)
// server-side HELLO PRO + Panama pre-JAM wrapper around an inner AthenaJamSession.
class LobbyPreJamSession {
public:
    explicit LobbyPreJamSession(
        AthenaJamSession& jam_session,
        LobbyPreJamConfig config = {}) noexcept;

    [[nodiscard]] LobbyPreJamStage stage() const noexcept { return stage_; }
    [[nodiscard]] bool is_encrypted_active() const noexcept { return stage_ == LobbyPreJamStage::ActiveJam; }
    [[nodiscard]] std::uint64_t client_cid() const noexcept { return client_cid_; }
    [[nodiscard]] const std::array<std::uint8_t, 32>& client_nonce() const noexcept { return client_nonce_; }
    [[nodiscard]] const std::array<std::uint8_t, 32>& server_nonce() const noexcept { return server_nonce_; }

    // Feeds raw TCP bytes from client. Handles HELLO PRO handshake first, then decrypts C->S
    // stream via Panama and forwards frames to the inner AthenaJamSession.
    [[nodiscard]] bool feed_incoming_tcp(std::span<const std::uint8_t> tcp_bytes);

    // Pulls all pending outbound wire chunks (unencrypted Stage 0..2, Panama-encrypted Stage 4 & JAM).
    void flush_outbound(std::vector<std::uint8_t>& out_tcp_bytes);

    // Returns the exact 64-byte Stage 4 HMAC key (.rdata 0x1414DCB80 in GameClientApp.exe).
    [[nodiscard]] static const std::array<std::uint8_t, 64>& stage4_hmac_key() noexcept;

private:
    [[nodiscard]] bool process_handshake_buffer();

    AthenaJamSession&                  jam_session_;
    LobbyPreJamConfig                  config_;
    LobbyPreJamStage                   stage_{LobbyPreJamStage::AwaitingClientHello};
    std::vector<std::uint8_t>          rx_buffer_{};
    std::deque<std::vector<std::uint8_t>> outbound_chunks_{};
    std::uint64_t                      client_cid_{0};
    std::array<std::uint8_t, 32>       pow_target_{};
    std::array<std::uint8_t, 32>       client_nonce_{};
    std::array<std::uint8_t, 32>       server_nonce_{};
    codec::v24919::PanamaCipher        c2s_cipher_{};
    codec::v24919::PanamaCipher        s2c_cipher_{};
};

} // namespace olympus::athena
