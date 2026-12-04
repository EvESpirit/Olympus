#include "olympus/athena/athena_server.hpp"
#include "olympus/athena/lobby_prejam.hpp"

#include <cstring>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace olympus::athena {

namespace {

constexpr std::uint32_t kBaseProtocolHash             = 0x11D82194u;
constexpr std::uint32_t kOpcodeBaseHashList_0x0001    = 0x0001u;
constexpr std::uint32_t kOpcodeBaseHello_0x0002       = 0x0002u;
constexpr std::uint32_t kOpcodeBaseReady_0x0003       = 0x0003u;
// +0xF285B0 JAMConnection::Tick sends Base_0x0004 (0 fields) every 10s/12s of idle time;
// +0xF2B380 client dispatcher executes `xor eax, eax; ret` (keepalive no-op, NOT disconnect).
constexpr std::uint32_t kOpcodeBaseKeepAlive_0x0004   = 0x0004u;
constexpr std::uint32_t kOpcodeBaseDisconnect_0x0004  = kOpcodeBaseKeepAlive_0x0004;
constexpr std::uint32_t kOpcodeLobbyConnectOut_0x5528 = 0x5528u;
constexpr std::uint32_t kOpcodeLobbyConnectIn_0x5014  = 0x5014u;
constexpr std::uint32_t kOpcodeLobbyConnectIn_0x5015  = 0x5015u;
constexpr std::uint32_t kOpcodeLobbyConnectIn_0x5016  = 0x5016u;
constexpr std::uint32_t kOpcodeLobbyConnectIn_0x5017  = 0x5017u;
constexpr std::uint32_t kOpcodeLobbyConnectIn_0x5018      = 0x5018u;
constexpr std::uint32_t kOpcodeLobbyInstanceIn_0x5078     = 0x5078u;
constexpr std::uint32_t kOpcodeLobbyCustomGameOut_0x5DC1  = 0x5DC1u;
constexpr std::uint32_t kOpcodeLobbyMatchmakeOut_0x55F0   = 0x55F0u;
constexpr std::uint32_t kProtocolLobbyPlayerProgIn        = 0xBD212AB1u;
constexpr std::uint32_t kOpcodeLobbyPlayerProgOut_0x5E88  = 0x5E88u;
constexpr std::uint32_t kOpcodeLobbyPlayerProgIn_0x5EEC   = 0x5EECu;
constexpr std::uint32_t kProtocolLobbyPartyIn             = 0xC988E4B3u;
constexpr std::uint32_t kOpcodeLobbyPartyIn_0x50DC        = 0x50DCu;

#if defined(_WIN32)
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

void ensure_winsock_initialized() {
    static const bool initialized = []() {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)initialized;
}

void close_native_socket(NativeSocket s) noexcept {
    if (s != kInvalidSocket) {
        closesocket(s);
    }
}

bool set_socket_nonblocking_and_nodelay(NativeSocket s) noexcept {
    u_long non_blocking = 1;
    if (ioctlsocket(s, FIONBIO, &non_blocking) != 0) {
        return false;
    }
    BOOL no_delay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&no_delay), sizeof(no_delay));
    return true;
}

bool is_would_block() noexcept {
    const int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;

void ensure_winsock_initialized() {}

void close_native_socket(NativeSocket s) noexcept {
    if (s != kInvalidSocket) {
        close(s);
    }
}

bool set_socket_nonblocking_and_nodelay(NativeSocket s) noexcept {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK) < 0) {
        return false;
    }
    int no_delay = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay));
    return true;
}

bool is_would_block() noexcept {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
}
#endif

codec::v24919::JAMObject build_player_progression_0x5EEC(bool tutorial_dismissed) {
    // Verified ClientInLobbyPlayerProgression_0x5EEC (+0xC69F1F -> +0xCE8770 / +0xCE88D0, kFields_0x1739120):
    // - +0x68 (kFields_0x1733330): { +0x00 bool -> [Comp53+0x148] tutorial_dialog_dismissed,
    //                                +0x08 i64  -> [Comp53+0x150], +0x10 array<kFields_0x1730090> }
    // - +0x90 (kFields_0x1730040): { +0x00 array<kFields_0x1730090> }
    codec::v24919::JAMObject state_obj{};
    state_obj.set_bool(0x00u, tutorial_dismissed);
    state_obj.set_int(0x08u, 0ll);
    state_obj.set_array(0x10u, {});

    codec::v24919::JAMObject hero_obj{};
    hero_obj.set_array(0x00u, {});

    codec::v24919::JAMObject msg{};
    msg.set_struct(0x68u, std::move(state_obj));
    msg.set_struct(0x90u, std::move(hero_obj));
    return msg;
}

codec::v24919::JAMObject build_solo_party_0x50DC(const AthenaLobbyIdentity& id) {
    // Verified ClientInLobbyParty_0x50DC (+0xC69C74 -> +0xCDA220, kFields_0x1738970):
    // - +0x68 (kFields_0x17C7000): Party UUID { bgs_account_id, bgs_game_account_id }
    // - +0x78 (array<kFields_0x1730F40>, elem_size = 0x50):
    //   - +0x00 (kString): BattleTag
    //   - +0x10 (kBool):   is_leader = true (checked at +0xCD9E2A)
    //   - +0x11 (kInt8):   member_status = 6 (checked at +0xCD9E22 & +0xCDAB97: (byte_11 - 5) <= 2)
    //   - +0x20 (kUInt64): 0
    //   - +0x28 (kUInt64): 0
    //   - +0x30 (kFields_0x17C7000): Member Player UUID (compared against [Comp53+0x60..0x68] at +0xCD9DF8)
    //   - +0x40 (kFields_0x17C7000): Member Account UUID
    codec::v24919::JAMObject acct_uuid{};
    acct_uuid.set_int(0x00u, static_cast<std::int64_t>(id.bgs_account_id));
    acct_uuid.set_int(0x08u, static_cast<std::int64_t>(id.bgs_game_account_id));

    codec::v24919::JAMObject member{};
    member.set_string(0x00u, id.battle_tag);
    member.set_bool(0x10u, true);
    member.set_int(0x11u, 6);
    member.set_uint(0x20u, 0ull);
    member.set_uint(0x28u, 0ull);
    member.set_struct(0x30u, acct_uuid);
    member.set_struct(0x40u, acct_uuid);

    codec::v24919::JAMObject msg{};
    msg.set_struct(0x68u, std::move(acct_uuid));
    msg.set_array(0x78u, {codec::v24919::JAMScalarValue{std::move(member)}});
    return msg;
}

} // namespace

// ------------------------------------------------------------------------------
// 1. Lobby Pool List & Base_0x0002 Builder (+0xC66560 & +0xF265B0)
// ------------------------------------------------------------------------------
std::vector<codec::v24919::JAMPoolSpec> get_lobby_jam_pools() {
    std::vector<codec::v24919::JAMPoolSpec> result;
    result.reserve(32u);
    for (const auto& pool : codec::v24919::all_jam_pools()) {
        const std::string_view name(pool.name);
        if (name.starts_with("ClientInLobby") || name.starts_with("ClientOutLobby")) {
            result.push_back(pool);
        }
    }
    return result;
}

codec::v24919::JAMObject build_base_0x0002_hello(
    const JAMConnectionId& conn_id,
    std::span<const codec::v24919::JAMPoolSpec> advertised_pools) {

    codec::v24919::JAMObject msg{};

    // +0x68: kFields_0x172C910 (16-byte connection ID: word0 at +0x00, word1 at +0x08)
    codec::v24919::JAMObject id_obj{};
    id_obj.set_int(0x00, static_cast<std::int64_t>(conn_id.word0));
    id_obj.set_int(0x08, static_cast<std::int64_t>(conn_id.word1));
    msg.set_struct(0x68, std::move(id_obj));

    // +0x78: teList<kFields_0x172C9B0> (+0xF265B0..+0xF2667D & +0xF2A960..+0xF2AC41)
    std::vector<codec::v24919::JAMScalarValue> pool_entries;
    pool_entries.reserve(advertised_pools.size());
    for (const auto& pool : advertised_pools) {
        if (pool.protocol_hash == kBaseProtocolHash) {
            continue; // Base is always implicitly pool_index 0 (+0xF2A470)
        }
        codec::v24919::JAMObject entry{};
        entry.set_int(0x00, static_cast<std::int32_t>(pool.protocol_hash));
        entry.set_int(0x04, static_cast<std::int32_t>(pool.start_opcode));
        entry.set_int(0x08, static_cast<std::int32_t>(pool.end_opcode));
        entry.set_int(0x0C, 0x04); // Flag 0x04 = has pool name string (+0xF2A980)
        entry.set_uint(0x10, 0u);  // reserved_10 == 0 (+0xF2972A)
        entry.set_string(0x18, std::string(pool.name));
        pool_entries.emplace_back(std::move(entry));
    }
    msg.set_array(0x78, std::move(pool_entries));
    return msg;
}

// ------------------------------------------------------------------------------
// 2. AthenaJamSession Implementation
// ------------------------------------------------------------------------------
AthenaJamSession::AthenaJamSession(AthenaConfig config, AthenaSessionRole role)
    : config_(std::move(config)),
      role_(role),
      state_(AthenaSessionState::AwaitingPeerHello_0x0002),
      local_conn_id_(JAMConnectionId::make_lobby(config_.jam_lobby_port, 1u)),
      negotiated_pools_(get_lobby_jam_pools()) {

    rebuild_negotiated_pool_maps();

    // In ActiveConnector mode (Athena connects to Client's JAMListener on port 13000, +0xF281A0),
    // Athena immediately sends Base_0x0002 upon connection start!
    if (role_ == AthenaSessionRole::ActiveConnector) {
        const auto hello = build_base_0x0002_hello(local_conn_id_, negotiated_pools_);
        (void)queue_jam_message(kOpcodeBaseHello_0x0002, hello);
    }
}

void AthenaJamSession::rebuild_negotiated_pool_maps() {
    hash_to_pool_index_.clear();
    pool_index_to_hash_.clear();
    pool_index_to_hash_.emplace(static_cast<std::uint8_t>(0u), kBaseProtocolHash);
    hash_to_pool_index_.emplace(kBaseProtocolHash, base_pool_index_);
    pool_index_to_hash_[base_pool_index_] = kBaseProtocolHash;
    std::uint8_t next_idx = static_cast<std::uint8_t>(base_pool_index_ + 1u);
    for (std::size_t i = 0; i < negotiated_pools_.size() && next_idx < 255u; ++i) {
        if (negotiated_pools_[i].protocol_hash == kBaseProtocolHash) {
            continue;
        }
        hash_to_pool_index_.emplace(negotiated_pools_[i].protocol_hash, next_idx);
        pool_index_to_hash_.emplace(next_idx, negotiated_pools_[i].protocol_hash);
        ++next_idx;
    }
}

bool AthenaJamSession::feed_incoming_bytes(std::span<const std::uint8_t> tcp_bytes) {
    if (state_ == AthenaSessionState::Disconnected) {
        return false;
    }
    rx_assembler_.feed_bytes(tcp_bytes);

    codec::v24919::JAMTcpFrame frame{};
    while (rx_assembler_.pop_frame(frame, 0u)) {
        if (!handle_decoded_frame(frame)) {
            state_ = AthenaSessionState::Disconnected;
            return false;
        }
    }
    return true;
}

bool AthenaJamSession::pop_outbound_wire_packet(std::vector<std::uint8_t>& out_packet) {
    if (outbound_wire_packets_.empty()) {
        return false;
    }
    out_packet = std::move(outbound_wire_packets_.front());
    outbound_wire_packets_.pop_front();
    return true;
}

bool AthenaJamSession::queue_jam_message(
    std::uint32_t opcode,
    const codec::v24919::JAMObject& fields) {

    const codec::v24919::JAMMessageDesc* desc = codec::v24919::find_jam_message_by_opcode(opcode);
    if (!desc) {
        return false;
    }
    const codec::v24919::JAMPoolSpec* pool = codec::v24919::find_jam_pool_by_hash(desc->protocol_hash);
    if (!pool) {
        return false;
    }

    auto it = hash_to_pool_index_.find(desc->protocol_hash);
    if (it == hash_to_pool_index_.end()) {
        std::fprintf(stderr, "[Athena] TX JAM failed: opcode=0x%04X (%s) pool=0x%08X ('%s') not in negotiated hash_to_pool_index_\n",
                     opcode, desc->msg_name, pool->protocol_hash, pool->name);
        std::fflush(stderr);
        return false;
    }

    codec::v24919::JAMCompactWriter payload_writer;
    if (!codec::v24919::serialize_jam_schema(payload_writer, desc->fields, fields)) {
        return false;
    }

    codec::v24919::JAMTcpFrame frame{};
    frame.pool_index      = it->second;
    frame.relative_opcode = static_cast<std::uint8_t>(opcode - pool->start_opcode);
    frame.compact_payload = payload_writer.take_bytes();

    std::fprintf(stderr, "[Athena] TX JAM pool=%u (0x%08X '%s') opcode=0x%04X (%s) rel=%u len=%zu\n",
                 frame.pool_index, pool->protocol_hash, pool->name, opcode, desc->msg_name,
                 frame.relative_opcode, frame.compact_payload.size());
    std::fflush(stderr);

    outbound_wire_packets_.push_back(codec::v24919::encode_jam_tcp_wire_packet(frame, 0u));
    return true;
}

bool AthenaJamSession::queue_instance_handoff(
    std::uint64_t instance_id,
    std::uint32_t session_token_28bit,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    std::uint64_t map_id) {

    // In +0xC7D580 (ClientInLobbyInstance_0x5078 handler), +0xC7D725..+0xC7D734 calls
    // SetWantedMapId(GameEA.World, msg[+0x68]). Ensure msg.m_instanceId (+0x68) always
    // matches the target map_id sent in Chiron's 0x4F4C so +0xC65F51 never triggers an unload.
    const std::uint64_t effective_instance_map = (map_id != 0ULL) ? map_id : instance_id;

    codec::v24919::JAM_ClientInLobbyInstance_0x5078 msg{};
    msg.m_instanceId         = effective_instance_map;
    msg.m_address            = config_.chiron_public_ip;
    msg.m_udpPort            = config_.chiron_udp_port;
    msg.m_connectionToken    = session_token_28bit & 0x0FFFFFFFu;
    std::memcpy(msg.m_secretKey, hmac_key.data(), codec::v24919::HMAC_SHA1_KEY_SIZE);
    msg.m_gameServerAddressA = effective_instance_map;
    msg.m_gameServerAddressB = 1ull;

    if (!queue_jam_message(kOpcodeLobbyInstanceIn_0x5078, msg.to_jam_object())) {
        return false;
    }
    IssuedInstanceHandoff issued{};
    issued.instance_id         = effective_instance_map;
    issued.session_token_28bit = msg.m_connectionToken;
    std::memcpy(issued.hmac_key.data(), msg.m_secretKey, codec::v24919::HMAC_SHA1_KEY_SIZE);
    issued.map_id              = map_id;
    issued_handoffs_.push_back(issued);
    state_ = AthenaSessionState::InstanceHandedOff;
    return true;
}

bool AthenaJamSession::queue_disconnect() {
    const bool ok = queue_jam_message(kOpcodeBaseDisconnect_0x0004, {});
    state_ = AthenaSessionState::Disconnected;
    return ok;
}

void AthenaJamSession::drain_issued_handoffs(std::vector<IssuedInstanceHandoff>& out) {
    out.insert(out.end(), issued_handoffs_.begin(), issued_handoffs_.end());
    issued_handoffs_.clear();
}

bool AthenaJamSession::handle_decoded_frame(const codec::v24919::JAMTcpFrame& frame) {
    const codec::v24919::JAMPoolSpec* pool = nullptr;
    if (state_ == AthenaSessionState::AwaitingPeerHello_0x0002 &&
        role_ == AthenaSessionRole::PassiveListener &&
        frame.relative_opcode == 0u &&
        frame.pool_index != 0u) {
        // Real GameClientApp.exe (+0xC65A16 arg6=0 -> +0xF298B6) calls +0xF2A600 -> +0xF2AB10
        // after +0xF2A470, placing Base (0x11D82194) at sorted slot 1+k in [conn+0xB8] and sending
        // Base_0x0001 (rel_op = 0). Adopt Base at frame.pool_index until Base_0x0001 payload updates all slots!
        base_pool_index_ = frame.pool_index;
        rebuild_negotiated_pool_maps();
        pool = codec::v24919::find_jam_pool_by_hash(kBaseProtocolHash);
    } else if (const auto it = pool_index_to_hash_.find(frame.pool_index); it != pool_index_to_hash_.end()) {
        pool = codec::v24919::find_jam_pool_by_hash(it->second);
    }
    if (!pool) {
        std::fprintf(stderr, "[Athena] handle_decoded_frame: unknown pool_index=%u rel=%u len=%zu payload:",
                     frame.pool_index, frame.relative_opcode, frame.compact_payload.size());
        for (std::size_t i = 0; i < frame.compact_payload.size() && i < 64u; ++i) {
            std::fprintf(stderr, " %02X", frame.compact_payload[i]);
        }
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
        return false;
    }

    const std::uint32_t opcode = pool->start_opcode + frame.relative_opcode;
    const codec::v24919::JAMMessageDesc* desc = codec::v24919::find_jam_message(pool->protocol_hash, opcode);
    if (!desc) {
        std::fprintf(stderr, "[Athena] handle_decoded_frame: unknown opcode=0x%04X in pool='%s' (0x%08X, start=0x%X, rel=%u)\n",
                     opcode, pool->name, pool->protocol_hash, pool->start_opcode, frame.relative_opcode);
        std::fflush(stderr);
        return false;
    }

    codec::v24919::JAMCompactReader reader(frame.compact_payload);
    codec::v24919::JAMObject decoded_fields{};
    if (!codec::v24919::deserialize_jam_schema(reader, desc->fields, decoded_fields)) {
        std::fprintf(stderr, "[Athena] handle_decoded_frame: deserialize failed for opcode=0x%04X (%s), len=%zu payload:",
                     opcode, desc->msg_name, frame.compact_payload.size());
        for (std::size_t i = 0; i < frame.compact_payload.size() && i < 64u; ++i) {
            std::fprintf(stderr, " %02X", frame.compact_payload[i]);
        }
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
        return false;
    }
    std::fprintf(stderr, "[Athena] RX JAM pool=%u (0x%08X '%s') opcode=0x%04X (%s) len=%zu\n",
                 frame.pool_index, pool->protocol_hash, pool->name, opcode, desc->msg_name,
                 frame.compact_payload.size());
    std::fflush(stderr);

    received_messages_.push_back(AthenaReceivedMessage{
        pool->protocol_hash,
        opcode,
        pool->name,
        desc->msg_name,
        decoded_fields
    });

    if (pool->protocol_hash == kBaseProtocolHash) {
        if (opcode == kOpcodeBaseHashList_0x0001) {
            return handle_base_0x0001(decoded_fields);
        }
        if (opcode == kOpcodeBaseHello_0x0002) {
            return handle_base_0x0002(decoded_fields);
        }
        if (opcode == kOpcodeBaseReady_0x0003) {
            return handle_base_0x0003();
        }
        if (opcode == kOpcodeBaseKeepAlive_0x0004) {
            std::printf("[Athena] RX Base_0x0004 keepalive (pool=%u, state=%u)\n",
                        static_cast<unsigned>(frame.pool_index),
                        static_cast<unsigned>(state_));
            return true;
        }
        return true;
    }

    if (opcode == kOpcodeLobbyConnectOut_0x5528) {
        return handle_lobby_connect_0x5528(decoded_fields);
    }

    if (opcode == kOpcodeLobbyPlayerProgOut_0x5E88) {
        std::fprintf(stderr,
                     "[Athena] 0x5E88 ClientOutLobbyPlayerProgression received (state=%u)\n",
                     static_cast<unsigned>(state_));
        std::fflush(stderr);
        if (hash_to_pool_index_.contains(kProtocolLobbyPlayerProgIn)) {
            return queue_jam_message(
                kOpcodeLobbyPlayerProgIn_0x5EEC,
                build_player_progression_0x5EEC(true));
        }
        return true;
    }

    if (opcode == kOpcodeLobbyMatchmakeOut_0x55F0) {
        const bool flag_78 = decoded_fields.get_bool(0x78u, false);
        std::fprintf(stderr,
                     "[Athena] 0x55F0 Play/Matchmaking request: +0x78=%u (state=%u)\n",
                     flag_78 ? 1u : 0u,
                     static_cast<unsigned>(state_));
        std::fflush(stderr);
        if (state_ == AthenaSessionState::LobbyConnected) {
            return queue_instance_handoff(
                config_.default_instance_id,
                config_.default_session_token_28bit,
                config_.default_hmac_key,
                0ULL);
        }
        return true;
    }

    if (opcode == kOpcodeLobbyCustomGameOut_0x5DC1) {
        const std::uint64_t mode_flag = decoded_fields.get_uint(0x68u, 0u);
        const std::string_view s70    = decoded_fields.get_string(0x70u);
        const std::string_view s80    = decoded_fields.get_string(0x80u);
        std::fprintf(stderr,
                     "[Athena] 0x5DC1 CustomGame/Tutorial request: +0x68=%llu +0x70='%.*s' +0x80='%.*s' (state=%u)\n",
                     static_cast<unsigned long long>(mode_flag),
                     static_cast<int>(s70.size()), s70.data() ? s70.data() : "",
                     static_cast<int>(s80.size()), s80.data() ? s80.data() : "",
                     static_cast<unsigned>(state_));
        std::fflush(stderr);
        if (state_ == AthenaSessionState::LobbyConnected) {
            const std::uint64_t requested_map =
                (mode_flag == 4u) ? 0x0800000000000661ULL : 0ULL; // +0x68=4 -> Tutorial_Final
            return queue_instance_handoff(
                config_.default_instance_id,
                config_.default_session_token_28bit,
                config_.default_hmac_key,
                requested_map);
        }
        return true;
    }

    return true;
}

bool AthenaJamSession::handle_base_0x0001(const codec::v24919::JAMObject& msg) {
    if (state_ != AthenaSessionState::AwaitingPeerHello_0x0002) {
        return false;
    }

    // Base_0x0001 (+0xF298B6, kFields_0x172CBD0 at +0x68: uint32_t[] protocol_hashes)
    std::vector<std::uint32_t> all_hashes;
    std::vector<codec::v24919::JAMPoolSpec> peer_pools;
    if (const auto* arr = msg.get_array(0x68)) {
        std::fprintf(stderr, "[Athena] Base_0x0001 hashes (%zu):", arr->size());
        all_hashes.reserve(arr->size());
        for (const auto& elem : *arr) {
            const auto* hash_val = std::get_if<std::uint64_t>(&elem);
            if (!hash_val) {
                std::fprintf(stderr, " <non-u64>\n");
                return false;
            }
            const auto hash = static_cast<std::uint32_t>(*hash_val);
            const auto* known_pool = codec::v24919::find_jam_pool_by_hash(hash);
            std::fprintf(stderr, " 0x%08X('%s')", hash, known_pool ? known_pool->name : "?");
            if (!known_pool) {
                std::fprintf(stderr, "\n[Athena] Base_0x0001 unknown pool hash=0x%08X\n", hash);
                return false;
            }
            all_hashes.push_back(hash);
            if (hash != kBaseProtocolHash) {
                peer_pools.push_back(*known_pool);
            }
        }
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
    }

    if (!peer_pools.empty()) {
        negotiated_pools_ = std::move(peer_pools);
        // Adopt exact client [conn+0xA0] slot layout: slot 0 = Base (+0xF2A470),
        // slots 1..K = exact elements of Base_0x0001 (+0xF2A600 -> +0xF2AB10).
        hash_to_pool_index_.clear();
        pool_index_to_hash_.clear();
        pool_index_to_hash_.emplace(static_cast<std::uint8_t>(0u), kBaseProtocolHash);
        hash_to_pool_index_.emplace(kBaseProtocolHash, base_pool_index_);
        for (std::size_t j = 0; j < all_hashes.size() && (j + 1u) < 255u; ++j) {
            const auto slot = static_cast<std::uint8_t>(j + 1u);
            pool_index_to_hash_[slot] = all_hashes[j];
            hash_to_pool_index_[all_hashes[j]] = slot;
            if (all_hashes[j] == kBaseProtocolHash) {
                base_pool_index_ = slot;
            }
        }
    }

    // Per +0xF2AC90 -> +0xF2AFE0 (+0xF2B025): when byte [conn+0x82] == 0, peer expects Base_0x0003
    // in direct reply to Base_0x0001 and transitions immediately to ConnectionUp!
    if (!queue_jam_message(kOpcodeBaseReady_0x0003, {})) {
        return false;
    }
    state_ = AthenaSessionState::AwaitingLobbyConnect_0x5528;
    return true;
}

bool AthenaJamSession::handle_base_0x0002(const codec::v24919::JAMObject& msg) {
    if (state_ != AthenaSessionState::AwaitingPeerHello_0x0002) {
        return false;
    }

    // 1. Extract peer's 16-byte connection ID (+0x68: kFields_0x172C910)
    if (const auto* id_struct = msg.get_struct(0x68)) {
        peer_conn_id_.word0 = id_struct->get_uint(0x00);
        peer_conn_id_.word1 = id_struct->get_uint(0x08);
    }

    // 2. Parse and verify peer's advertised JAMProtocolPool list (+0x78: teList<kFields_0x172C9B0>)
    std::vector<codec::v24919::JAMPoolSpec> peer_pools;
    if (const auto* arr = msg.get_array(0x78)) {
        peer_pools.reserve(arr->size());
        for (const auto& elem : *arr) {
            const auto* entry = std::get_if<codec::v24919::JAMObject>(&elem);
            if (!entry) return false;

            const auto hash     = static_cast<std::uint32_t>(entry->get_uint(0x00));
            const auto start_op = static_cast<std::uint32_t>(entry->get_uint(0x04));
            const auto end_op   = static_cast<std::uint32_t>(entry->get_uint(0x08));
            const auto reserved = static_cast<std::uint32_t>(entry->get_uint(0x10));
            if (reserved != 0u) {
                std::fprintf(stderr, "[Athena] Base_0x0002 pool hash=0x%08X non-zero reserved=%u\n", hash, reserved);
                return false; // Checked at +0xF2972A
            }

            const auto* known_pool = codec::v24919::find_jam_pool_by_hash(hash);
            if (!known_pool || known_pool->start_opcode != start_op || known_pool->end_opcode != end_op) {
                std::fprintf(stderr, "[Athena] Base_0x0002 unknown/mismatch pool hash=0x%08X start=0x%X end=0x%X (known=%p)\n",
                             hash, start_op, end_op, static_cast<const void*>(known_pool));
                return false; // Checked at +0xF2A960..+0xF2AB00
            }
            peer_pools.push_back(*known_pool);
        }
    }

    if (role_ == AthenaSessionRole::PassiveListener) {
        // In PassiveListener mode (Client connected to Athena and sent Base_0x0002 first):
        // Adopt the Client's exact pool list order (if non-empty) so both sides share identical pool_index 1..N,
        // reply with Athena's Base_0x0002 (resource_type = 0x000D), and wait for Client's Base_0x0003!
        if (!peer_pools.empty()) {
            negotiated_pools_ = std::move(peer_pools);
            rebuild_negotiated_pool_maps();
        }
        const auto reply_hello = build_base_0x0002_hello(local_conn_id_, negotiated_pools_);
        if (!queue_jam_message(kOpcodeBaseHello_0x0002, reply_hello)) {
            return false;
        }
        state_ = AthenaSessionState::AwaitingPeerReady_0x0003;
        return true;
    }

    // In ActiveConnector mode (Athena connected to Client's JAMListener on port 13000 and sent Base_0x0002 first):
    // Client is at state_18 == 4 (+0xF2AEB6) waiting for Athena's Base_0x0003 (+0xF2AF90).
    if (!queue_jam_message(kOpcodeBaseReady_0x0003, {})) {
        return false;
    }
    state_ = AthenaSessionState::AwaitingLobbyConnect_0x5528;
    return true;
}

bool AthenaJamSession::handle_base_0x0003() {
    if (state_ != AthenaSessionState::AwaitingPeerReady_0x0003) {
        return false;
    }
    state_ = AthenaSessionState::AwaitingLobbyConnect_0x5528;
    return true;
}

bool AthenaJamSession::handle_lobby_connect_0x5528(const codec::v24919::JAMObject& msg) {
    // Verified ClientOutLobbyConnect_0x5528 (+0xC669A0 -> +0xFEF2D0, kFields_0x1739EC0):
    // - +0x68 (teString): Player BattleTag (empty "" if bypassing BNet)
    // - +0x78 (kFields_0x17C7000): { uint64_t bgs_account_id, uint64_t bgs_game_account_id }
    // - +0x88 (uint32_t): [0x1417B8768] (0 at startup, or 1/2 from +0xDAB276)
    // - +0x90 (kFields_0x17305E0): Platform/session struct (0x10 = "Overwatch/0.8.0.0 Beta...")
    const auto field_88 = static_cast<std::uint32_t>(msg.get_uint(0x88));
    if (config_.required_client_build != 0u && field_88 != config_.required_client_build) {
        std::fprintf(stderr, "[Athena] 0x5528 rejected: +0x88=%u != required_client_build=%u\n",
                     field_88, config_.required_client_build);
        std::fflush(stderr);
        return false;
    }

    AthenaLobbyIdentity id{};
    const std::string_view tag_view = msg.get_string(0x68);
    id.battle_tag    = tag_view.empty() ? std::string("Hero#1337") : std::string(tag_view);
    id.build_version = field_88;
    std::string_view client_str{};
    if (const auto* plat = msg.get_struct(0x90)) {
        client_str = plat->get_string(0x10);
    }
    if (const auto* acct = msg.get_struct(0x78)) {
        id.bgs_account_id      = acct->get_uint(0x00, 1ull);
        id.bgs_game_account_id = acct->get_uint(0x08, 1ull);
    } else {
        id.bgs_account_id      = 1ull;
        id.bgs_game_account_id = 1ull;
    }
    if (id.bgs_account_id == 0ull) {
        id.bgs_account_id = 1ull;
    }
    if (id.bgs_game_account_id == 0ull) {
        id.bgs_game_account_id = 1ull;
    }
    std::fprintf(stderr, "[Athena] 0x5528 accepted: tag='%s' acct=(%llu,%llu) +0x88=%u ver='%.*s'\n",
                 id.battle_tag.c_str(),
                 static_cast<unsigned long long>(id.bgs_account_id),
                 static_cast<unsigned long long>(id.bgs_game_account_id),
                 field_88,
                 static_cast<int>(client_str.size()),
                 client_str.data() ? client_str.data() : "");
    std::fflush(stderr);
    client_identity_ = id;
    state_           = AthenaSessionState::LobbyConnected;

    // 1. Send ClientInLobbyConnect_0x5014 (+0xC695EF -> +0xC7D0E0):
    //    +0x68 (kFields_0x17C7000: { bgs_account_id, bgs_game_account_id }), +0x78 (teString BattleTag)
    codec::v24919::JAMObject msg_5014{};
    codec::v24919::JAMObject acct_obj{};
    acct_obj.set_int(0x00, static_cast<std::int64_t>(id.bgs_account_id));
    acct_obj.set_int(0x08, static_cast<std::int64_t>(id.bgs_game_account_id));
    msg_5014.set_struct(0x68, std::move(acct_obj));
    msg_5014.set_string(0x78, id.battle_tag);
    if (!queue_jam_message(kOpcodeLobbyConnectIn_0x5014, msg_5014)) {
        return false;
    }

    // 2. Send ClientInLobbyConnect_0x5015 (+0xC69606):
    //    Empty payload -> sets [Lobby + 0x23C] = 1 and notifies [bnet + 0x1B8] via +0xC87220
    if (!queue_jam_message(kOpcodeLobbyConnectIn_0x5015, {})) {
        return false;
    }

    // 2b. Send ClientInLobbyConnect_0x5017 (+0xC6968E -> +0xC7F090):
    //     Populates [0x14182CA50]+0x58, registers 0x6E000000000008D/B5, calls afterdatapackload
    //     (+0xF3EB10(0x6E0000000000079, 4)), and sets [comp54_Lobbymap + 0x59] = 1 for Main Menu.
    codec::v24919::JAMObject msg_5017{};
    msg_5017.set_array(0x68u, {});
    msg_5017.set_array(0x80u, {});
    if (!queue_jam_message(kOpcodeLobbyConnectIn_0x5017, msg_5017)) {
        return false;
    }

    // 2c. Send ClientInLobbyConnect_0x5018 (+0xC696A5 -> +0xC7F1F0):
    //     Passes the 4 dynamic uint64 catalog lists to [0x1417B7FE8] -> +0xC53390.
    codec::v24919::JAMObject msg_5018{};
    msg_5018.set_array(0x68u, {});
    msg_5018.set_array(0x80u, {});
    msg_5018.set_array(0x98u, {});
    msg_5018.set_array(0xB0u, {});
    if (!queue_jam_message(kOpcodeLobbyConnectIn_0x5018, msg_5018)) {
        return false;
    }

    // 2d. Send ClientInLobbyPlayerProgression_0x5EEC (+0xC69F1F -> +0xCE8770):
    //     Sets [Component_53_Settings + 0x148] (tutorial_dialog_dismissed) = 1 BEFORE Lobby scripts
    //     finish loading (0x6E0000000000079), so STUConfigVar +0xD98540 (!tutorial_dialog_dismissed)
    //     evaluates false and stops cleanly at the Main Menu instead of auto-launching Tutorial.
    if (hash_to_pool_index_.contains(kProtocolLobbyPlayerProgIn)) {
        if (!queue_jam_message(kOpcodeLobbyPlayerProgIn_0x5EEC, build_player_progression_0x5EEC(true))) {
            return false;
        }
    }

    // 2e. Send ClientInLobbyParty_0x50DC (+0xC69C74 -> +0xCDA220):
    //     Populates [PartySys + 0xB0/+0xB8] with the local player as solo party leader
    //     (entry->byte_10 = 1, entry->byte_11 = 6, entry+0x30 = player UUID from 0x5014).
    //     Required so STU 0xA9BD7AD3 (+0xD92F90 -> +0xCD9DC0) returns TRUE and enables
    //     PLAY, PRIVATE GAME, PRACTICE VS AI, and TUTORIAL on the Main Menu (0x0580000000000134).
    if (hash_to_pool_index_.contains(kProtocolLobbyPartyIn)) {
        if (!queue_jam_message(kOpcodeLobbyPartyIn_0x50DC, build_solo_party_0x50DC(id))) {
            return false;
        }
    }

    // 3. Do NOT send ClientInLobbyConnect_0x5016 (+0xC69640) on accepted logins:
    //    0x5016 invokes +0xC65A70 (+0x10D2C20 failure/disconnect transition on states 2/4/5)
    //    and sets [0x1417B7FE0] = 1 when +0x68 != 0, triggering Loop Exit Scheduled (+0x5A3EF3 -> App::Shutdown).
    (void)kOpcodeLobbyConnectIn_0x5016;

    // 4. Automatically transition the client onto Chiron's UDP Simulation Plane via 0x5078 if enabled!
    if (config_.auto_handoff_to_chiron) {
        return queue_instance_handoff(
            config_.default_instance_id,
            config_.default_session_token_28bit,
            config_.default_hmac_key);
    }

    return true;
}

// ------------------------------------------------------------------------------
// 3. AthenaServer Implementation (TCP Listener & Active Client Connector)
// ------------------------------------------------------------------------------
struct AthenaServer::SocketPeer {
    NativeSocket                        sock{kInvalidSocket};
    AthenaJamSession                    session;
    std::unique_ptr<LobbyPreJamSession> prejam{};
    std::vector<std::uint8_t>           current_tx_buf{};
    std::size_t                         current_tx_offset{0};

    SocketPeer(
        NativeSocket s,
        const AthenaConfig& cfg,
        AthenaSessionRole role,
        std::array<std::uint8_t, 4> local_ipv4,
        std::uint16_t local_port)
        : sock(s), session(cfg, role) {
        if (cfg.enable_pre_jam_handshake && role == AthenaSessionRole::PassiveListener) {
            LobbyPreJamConfig prejam_cfg{};
            prejam_cfg.pow_difficulty_bits = cfg.pre_jam_pow_difficulty_bits;
            prejam_cfg.advertised_ipv4     = local_ipv4;
            prejam_cfg.advertised_port     = local_port;
            prejam = std::make_unique<LobbyPreJamSession>(session, prejam_cfg);
        }
    }

    ~SocketPeer() {
        close_native_socket(sock);
    }
};

AthenaServer::AthenaServer(AthenaConfig config) noexcept
    : config_(std::move(config)) {}

AthenaServer::~AthenaServer() {
    stop();
}

codec::v24919::JAM_ClientInLobbyInstance_0x5078 AthenaServer::build_instance_handoff(
    std::uint64_t instance_id,
    std::uint32_t session_token_28bit,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key) const {

    codec::v24919::JAM_ClientInLobbyInstance_0x5078 msg{};
    msg.m_instanceId         = instance_id;
    msg.m_address            = config_.chiron_public_ip;
    msg.m_udpPort            = config_.chiron_udp_port;
    msg.m_connectionToken    = session_token_28bit & 0x0FFFFFFFu;
    std::memcpy(msg.m_secretKey, hmac_key.data(), codec::v24919::HMAC_SHA1_KEY_SIZE);
    msg.m_gameServerAddressA = instance_id;
    msg.m_gameServerAddressB = 1ull;
    return msg;
}

bool AthenaServer::start_listening(std::uint16_t port_override) {
    ensure_winsock_initialized();
    stop();

    const std::uint16_t listen_port = (port_override == 0xFFFFu) ? config_.jam_lobby_port : port_override;
    NativeSocket s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kInvalidSocket) {
        return false;
    }

    int reuse = 1;
#if defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#endif

    if (!set_socket_nonblocking_and_nodelay(s)) {
        close_native_socket(s);
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(listen_port);
    if (config_.bind_address.empty() || config_.bind_address == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(s, SOMAXCONN) != 0) {
        close_native_socket(s);
        return false;
    }

    sockaddr_in bound{};
#if defined(_WIN32)
    int bound_len = sizeof(bound);
#else
    socklen_t bound_len = sizeof(bound);
#endif
    if (::getsockname(s, reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    } else {
        bound_port_ = listen_port;
    }

    listen_socket_ = static_cast<std::uintptr_t>(s);
    return true;
}

void AthenaServer::stop() {
    peers_.clear();
    const auto s = static_cast<NativeSocket>(listen_socket_);
    if (s != kInvalidSocket) {
        close_native_socket(s);
        listen_socket_ = static_cast<std::uintptr_t>(kInvalidSocket);
    }
    bound_port_ = 0;
}

AthenaJamSession* AthenaServer::connect_to_client_jam_listener(
    const std::string& host,
    std::uint16_t port) {

    ensure_winsock_initialized();
    const std::string& target_host = host.empty() ? config_.client_jam_listener_host : host;
    const std::uint16_t target_port = (port == 0u) ? config_.client_jam_listener_port : port;

    NativeSocket s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kInvalidSocket) {
        return nullptr;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(target_port);
    if (::inet_pton(AF_INET, target_host.c_str(), &addr.sin_addr) != 1) {
        close_native_socket(s);
        return nullptr;
    }

    // Connect synchronously on loopback/LAN, then switch to non-blocking + TCP_NODELAY
    if (::connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_native_socket(s);
        return nullptr;
    }
    if (!set_socket_nonblocking_and_nodelay(s)) {
        close_native_socket(s);
        return nullptr;
    }

    peers_.push_back(std::make_unique<SocketPeer>(
        s, config_, AthenaSessionRole::ActiveConnector,
        std::array<std::uint8_t, 4>{127u, 0u, 0u, 1u}, target_port));
    return &peers_.back()->session;
}

void AthenaServer::poll_once() {
    // 1. Accept any pending incoming TCP connections on listen_socket_
    const auto ls = static_cast<NativeSocket>(listen_socket_);
    if (ls != kInvalidSocket) {
        while (true) {
            sockaddr_in client_addr{};
#if defined(_WIN32)
            int addr_len = sizeof(client_addr);
#else
            socklen_t addr_len = sizeof(client_addr);
#endif
            NativeSocket cs = ::accept(ls, reinterpret_cast<sockaddr*>(&client_addr), &addr_len);
            if (cs == kInvalidSocket) {
                break;
            }
            if (!set_socket_nonblocking_and_nodelay(cs)) {
                close_native_socket(cs);
                continue;
            }
            std::array<std::uint8_t, 4> local_ipv4{127u, 0u, 0u, 1u};
            std::uint16_t local_port = bound_port_;
            sockaddr_in local_addr{};
#if defined(_WIN32)
            int local_len = sizeof(local_addr);
#else
            socklen_t local_len = sizeof(local_addr);
#endif
            if (::getsockname(cs, reinterpret_cast<sockaddr*>(&local_addr), &local_len) == 0 &&
                local_addr.sin_family == AF_INET) {
                const std::uint32_t ip_be = local_addr.sin_addr.s_addr;
                if (ip_be != 0u) {
                    std::memcpy(local_ipv4.data(), &ip_be, 4);
                }
                const std::uint16_t port_host = ntohs(local_addr.sin_port);
                if (port_host != 0u) {
                    local_port = port_host;
                }
            }
            peers_.push_back(std::make_unique<SocketPeer>(
                cs, config_, AthenaSessionRole::PassiveListener, local_ipv4, local_port));
        }
    }

    // 2. Service RX and TX for all active sessions
    std::array<std::uint8_t, 4096> rx_buf{};
    for (auto& peer : peers_) {
        if (peer->sock == kInvalidSocket) continue;

        // 2a. Read incoming bytes
        while (true) {
#if defined(_WIN32)
            const int n = ::recv(peer->sock, reinterpret_cast<char*>(rx_buf.data()), static_cast<int>(rx_buf.size()), 0);
#else
            const ssize_t n = ::recv(peer->sock, rx_buf.data(), rx_buf.size(), 0);
#endif
            if (n > 0) {
                const std::span<const std::uint8_t> chunk(rx_buf.data(), static_cast<std::size_t>(n));
                const bool ok = peer->prejam
                    ? peer->prejam->feed_incoming_tcp(chunk)
                    : peer->session.feed_incoming_bytes(chunk);
                if (!ok) {
                    close_native_socket(peer->sock);
                    peer->sock = kInvalidSocket;
                    break;
                }
            } else if (n == 0) {
                std::fprintf(stderr, "[Athena] Peer TCP EOF (state=%u)\n",
                             static_cast<unsigned>(peer->session.state()));
                std::fflush(stderr);
                close_native_socket(peer->sock);
                peer->sock = kInvalidSocket;
                break;
            } else {
                if (!is_would_block()) {
                    std::fprintf(stderr, "[Athena] Peer TCP error (state=%u)\n",
                                 static_cast<unsigned>(peer->session.state()));
                    std::fflush(stderr);
                    close_native_socket(peer->sock);
                    peer->sock = kInvalidSocket;
                }
                break;
            }
        }

        if (peer->sock == kInvalidSocket) continue;

        // 2b. Flush outbound wire packets
        while (true) {
            if (peer->current_tx_offset >= peer->current_tx_buf.size()) {
                peer->current_tx_buf.clear();
                peer->current_tx_offset = 0;
                if (peer->prejam) {
                    peer->prejam->flush_outbound(peer->current_tx_buf);
                    if (peer->current_tx_buf.empty()) {
                        break;
                    }
                } else if (!peer->session.pop_outbound_wire_packet(peer->current_tx_buf)) {
                    break;
                }
            }

            const std::uint8_t* ptr = peer->current_tx_buf.data() + peer->current_tx_offset;
            const std::size_t rem   = peer->current_tx_buf.size() - peer->current_tx_offset;
#if defined(_WIN32)
            const int sent = ::send(peer->sock, reinterpret_cast<const char*>(ptr), static_cast<int>(rem), 0);
#else
            const ssize_t sent = ::send(peer->sock, ptr, rem, 0);
#endif
            if (sent > 0) {
                peer->current_tx_offset += static_cast<std::size_t>(sent);
            } else {
                if (!is_would_block()) {
                    close_native_socket(peer->sock);
                    peer->sock = kInvalidSocket;
                }
                break;
            }
        }
    }
}

std::size_t AthenaServer::active_session_count() const noexcept {
    return peers_.size();
}

AthenaJamSession* AthenaServer::session_at(std::size_t index) noexcept {
    if (index >= peers_.size()) {
        return nullptr;
    }
    return &peers_[index]->session;
}

bool AthenaServer::is_session_encrypted(std::size_t index) const noexcept {
    if (index >= peers_.size()) {
        return false;
    }
    return peers_[index]->prejam && peers_[index]->prejam->is_encrypted_active();
}

void AthenaServer::drain_issued_handoffs(std::vector<IssuedInstanceHandoff>& out) {
    for (auto& peer : peers_) {
        peer->session.drain_issued_handoffs(out);
    }
}

} // namespace olympus::athena
