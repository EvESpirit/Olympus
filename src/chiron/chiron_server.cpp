#include "olympus/chiron/chiron_server.hpp"

#include <algorithm>
#include <cstring>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace olympus::chiron {

namespace {

#if defined(_WIN32)
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

void ensure_winsock_initialized() noexcept {
    static const bool initialized = []() noexcept {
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

bool set_socket_nonblocking(NativeSocket s) noexcept {
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode) == 0;
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;

void ensure_winsock_initialized() noexcept {}

void close_native_socket(NativeSocket s) noexcept {
    if (s != kInvalidSocket) {
        close(s);
    }
}

bool set_socket_nonblocking(NativeSocket s) noexcept {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}
#endif

} // namespace

// ------------------------------------------------------------------------------
// 1. ChironEcsWorld (Sparse-Set ECS Core)
// ------------------------------------------------------------------------------
EntityId ChironEcsWorld::spawn_combat_actor(
    std::uint64_t hero_stu_id,
    std::uint8_t team_index,
    bool is_bot,
    float pos_x,
    float pos_y,
    float pos_z,
    float max_hp) {

    const EntityId id = 0x40000000u | (next_entity_low_id_++ & 0x1FFFFFFFu);
    active_entities_.push_back(id);

    NetTransformC12 tf{};
    tf.pos_x = pos_x;
    tf.pos_y = pos_y;
    tf.pos_z = pos_z;
    tf.rot_w = 1.0f;
    transforms_.upsert(id, tf);

    NetInputC15 inp{};
    inputs_.upsert(id, inp);

    NetHealthC28 hp{};
    hp.hp_current = max_hp;
    hp.hp_max     = max_hp;
    hp.is_alive   = (max_hp > 0.0f);
    healths_.upsert(id, hp);

    NetFilterC10 flt{};
    flt.hero_stu_id = hero_stu_id;
    flt.team_index  = team_index;
    flt.is_bot      = is_bot;
    flt.filter_bits = 0x00800001u | (static_cast<std::uint32_t>(team_index & 0x1Fu) << 1u);
    filters_.upsert(id, flt);

    return id;
}

bool ChironEcsWorld::destroy_entity(EntityId id) noexcept {
    auto it = std::find(active_entities_.begin(), active_entities_.end(), id);
    if (it == active_entities_.end()) {
        return false;
    }
    active_entities_.erase(it);
    transforms_.remove(id);
    inputs_.remove(id);
    healths_.remove(id);
    filters_.remove(id);
    return true;
}

bool ChironEcsWorld::apply_damage(EntityId target_id, float raw_damage) noexcept {
    NetHealthC28* hp = healths_.find(target_id);
    if (!hp || !hp->is_alive || raw_damage <= 0.0f) {
        return false;
    }

    float rem = raw_damage;
    if (hp->shield_current > 0.0f) {
        const float absorbed = std::min(hp->shield_current, rem);
        hp->shield_current -= absorbed;
        rem -= absorbed;
    }
    if (rem > 0.0f && hp->armor_current > 0.0f) {
        const float mitigated = std::max(1.0f, rem - 5.0f);
        const float absorbed  = std::min(hp->armor_current, mitigated);
        hp->armor_current -= absorbed;
        rem = std::max(0.0f, mitigated - absorbed);
    }
    if (rem > 0.0f) {
        hp->hp_current = std::max(0.0f, hp->hp_current - rem);
    }
    if (hp->hp_current <= 0.0f && hp->armor_current <= 0.0f && hp->shield_current <= 0.0f) {
        hp->is_alive = false;
    }
    return true;
}

void ChironEcsWorld::step_physics(float dt_seconds) noexcept {
    const auto ents = transforms_.entities();
    auto tf_span    = transforms_.dense();
    for (std::size_t i = 0; i < ents.size(); ++i) {
        tf_span[i].pos_x += tf_span[i].vel_x * dt_seconds;
        tf_span[i].pos_y += tf_span[i].vel_y * dt_seconds;
        tf_span[i].pos_z += tf_span[i].vel_z * dt_seconds;
    }
}

// ------------------------------------------------------------------------------
// 2. ChironGcmSession (+0xE54470, +0xE548F0, +0xC701D0, +0xC72DC0)
// ------------------------------------------------------------------------------
ChironGcmSession::ChironGcmSession(
    std::uint32_t session_token_28bit,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    std::uint32_t local_peer_id,
    std::uint64_t bootstrap_map_id) noexcept
    : session_token_28bit_(session_token_28bit & 0x0FFFFFFFu),
      local_peer_id_(local_peer_id),
      bootstrap_map_id_(bootstrap_map_id) {
    std::copy(hmac_key.begin(), hmac_key.end(), hmac_key_.begin());
}

void ChironGcmSession::update_receive_window(std::uint32_t incoming_seq) noexcept {
    // Matches +0xE548F0:
    // ack_num_ stores latest_received_seq + 1, and window_state_ bit k ACKs (ack_num_ - 1 - k).
    if (!has_received_any_seq_) {
        has_received_any_seq_ = true;
        ack_num_      = incoming_seq + 1u;
        window_state_ = 1ULL;
        return;
    }

    if (incoming_seq >= ack_num_) {
        const std::uint32_t delta = (incoming_seq - ack_num_) + 1u;
        if (delta >= 64u) {
            window_state_ = 1ULL;
        } else {
            window_state_ = (window_state_ << delta) | 1ULL;
        }
        ack_num_ = incoming_seq + 1u;
    } else {
        const std::uint32_t bit_idx = (ack_num_ - 1u) - incoming_seq;
        if (bit_idx < 64u) {
            window_state_ |= (std::uint64_t{1u} << bit_idx);
        }
    }
}

void ChironGcmSession::process_remote_ack_window(
    std::uint32_t remote_ack_num,
    std::uint64_t remote_window_state) {

    // Matches +0xE54A20 -> +0x104F8F0:
    // Any in-flight packet with seq_num < remote_ack_num is checked against remote_window_state.
    auto it = in_flight_records_.begin();
    while (it != in_flight_records_.end()) {
        if (it->seq_num >= remote_ack_num) {
            ++it;
            continue;
        }

        const std::uint32_t k = (remote_ack_num - 1u) - it->seq_num;
        const bool is_acked = (k < 64u) && (((remote_window_state >> k) & 1ULL) != 0ULL);
        const std::uint64_t token0 = it->channel_tokens[0];

        if (is_acked) {
            jam_subchannel0_.on_packet_acked(token0);
            it = in_flight_records_.erase(it);
        } else {
            jam_subchannel0_.on_packet_dropped(token0);
            it = in_flight_records_.erase(it);
        }
    }
}

void ChironGcmSession::notify_packet_dropped(std::uint32_t dropped_seq_num) {
    for (auto it = in_flight_records_.begin(); it != in_flight_records_.end(); ++it) {
        if (it->seq_num == dropped_seq_num) {
            jam_subchannel0_.on_packet_dropped(it->channel_tokens[0]);
            in_flight_records_.erase(it);
            return;
        }
    }
}

bool ChironGcmSession::queue_map_bootstrap(std::uint64_t map_resource_id) {
    using namespace codec::v24919;

    // 1. ClientInInstance_0x4F4C (+0xC65F00: +0x68 = 64-bit Map Resource ID)
    JAMObject msg_4f4c{};
    msg_4f4c.set_uint(0x68u, map_resource_id);
    msg_4f4c.set_uint(0x70u, 0u);
    std::vector<JAMScalarValue> key_arr(16u, JAMScalarValue{std::uint64_t{0u}});
    msg_4f4c.set_array(0x74u, std::move(key_arr));
    if (!jam_subchannel0_.queue_outbound_message(
            SimOpcodes::kClientInInstance_LoadMap_0x4F4C, msg_4f4c, true)) {
        return false;
    }

    // 2. ClientInInstance_0x4F4D (+0xC71219: +0x80 = GameEntityAdmin+0x220)
    JAMObject msg_4f4d{};
    msg_4f4d.set_uint(0x68u, 1u);
    JAMObject sub_80{};
    sub_80.set_uint(0x00u, 1u);
    msg_4f4d.set_struct(0x80u, std::move(sub_80));
    msg_4f4d.set_bool(0x84u, false);
    if (!jam_subchannel0_.queue_outbound_message(
            SimOpcodes::kClientInInstance_SetFlags_0x4F4D, msg_4f4d, true)) {
        return false;
    }

    // 3. ClientInInstance_0x4F50 (+0xC71273: +0x68 = 1.0f interp scale as 0x3F800000)
    JAMObject msg_4f50{};
    msg_4f50.set_uint(0x68u, 0x3F800000u);
    msg_4f50.set_array(0x70u, {});
    if (!jam_subchannel0_.queue_outbound_message(
            SimOpcodes::kClientInInstance_TickScale_0x4F50, msg_4f50, true)) {
        return false;
    }

    map_bootstrap_queued_ = true;
    return true;
}

bool ChironGcmSession::queue_sim_jam_message(
    std::uint32_t opcode,
    const codec::v24919::JAMObject& fields,
    bool reliable) {
    return jam_subchannel0_.queue_outbound_message(opcode, fields, reliable);
}

bool ChironGcmSession::unpack_client_simulation_payload(
    std::span<const std::uint8_t> payload_bytes) {
    using namespace codec::v24919;

    // Matches +0xC72DC0..+0xC72F20:
    // Client-to-Server datagrams have NO Phase 0 tick header; Bit 0 is Sub-Channel 0's has_jam_section bit!
    BitStreamReader reader(payload_bytes);
    std::vector<JAMUdpQueuedMessage> ready_msgs;
    if (!jam_subchannel0_.read_inbound_datagram(reader, ready_msgs)) {
        return false;
    }

    for (const auto& qmsg : ready_msgs) {
        const std::uint32_t opcode = qmsg.full_opcode();
        const JAMMessageDesc* desc = find_jam_message_by_opcode(opcode);
        if (!desc) continue;

        JAMCompactReader jam_reader(qmsg.compact_payload);
        JAMObject decoded{};
        if (deserialize_jam_schema(jam_reader, desc->fields, decoded)) {
            if (opcode == SimOpcodes::kClientOutInstance_MapReady_0x5460) {
                client_map_ready_ = true;
            } else if (opcode == 0x546Au) {
                selected_hero_id_ = decoded.get_uint(0x70u, 0u);
            }
            received_client_jam_messages_.push_back(DecodedClientInputMessage{
                opcode,
                std::move(decoded)
            });
        }
    }

    // Optional Sub-Channel 3 client command frame (if present after Sub-Channel 0)
    if (reader.remaining_bits() >= 2u) {
        bool has_cmd_frame = false;
        if (reader.read_bit(has_cmd_frame) && has_cmd_frame) {
            std::uint32_t cmd_frame = 0;
            if (read_varint_18_24_32(reader, cmd_frame)) {
                acked_client_cmd_frame_ = std::max(acked_client_cmd_frame_, cmd_frame);
            }
        }
    }

    return true;
}

bool ChironGcmSession::on_datagram_received(
    std::span<const std::uint8_t> raw_datagram,
    std::vector<std::uint8_t>& out_immediate_reply) {
    using namespace codec::v24919;

    out_immediate_reply.clear();
    if (!verify_gcm_udp_packet(raw_datagram, hmac_key_)) {
        return false;
    }

    NativeGCMUdpHeader hdr{};
    std::memcpy(&hdr, raw_datagram.data(), sizeof(NativeGCMUdpHeader));
    if (hdr.session_token() != session_token_28bit_) {
        return false;
    }

    // 1. Update receiver sliding window (+0xE548F0)
    update_receive_window(hdr.seq_num);

    // 2. Process remote ACKs against in-flight packets (+0xE54A20)
    if ((hdr.control_flags & GCMControlFlags::ACK) != 0u) {
        process_remote_ack_window(hdr.ack_num, hdr.window_state);
    }

    // 3. Drive 3-way GCM connection state machine (+0xE54470)
    if ((hdr.control_flags & GCMControlFlags::FIN) != 0u) {
        state_ = GCMSessionState::Closed;
        return true;
    }

    if (state_ == GCMSessionState::Listen) {
        if ((hdr.control_flags & GCMControlFlags::SYN) != 0u) {
            state_ = GCMSessionState::SynReceived;

            // Reply immediately with SYN | ACK (0x03) (+0xE54537)
            out_immediate_reply.resize(GCM_HEADER_SIZE, 0u);
            NativeGCMUdpHeader reply_hdr{};
            reply_hdr.set_session_and_type(session_token_28bit_, GCMPacketType::ControlOrHandshake);
            reply_hdr.seq_num             = next_out_seq_++;
            reply_hdr.ack_num             = ack_num_;
            reply_hdr.window_state        = window_state_;
            reply_hdr.control_flags       = GCMControlFlags::SYN | GCMControlFlags::ACK;
            reply_hdr.congestion_feedback = 0u;
            std::memcpy(out_immediate_reply.data(), &reply_hdr, sizeof(NativeGCMUdpHeader));
            (void)sign_gcm_udp_packet(out_immediate_reply, hmac_key_);
            return true;
        }
        return false;
    }

    if (state_ == GCMSessionState::SynReceived) {
        if ((hdr.control_flags & GCMControlFlags::ACK) != 0u) {
            state_ = GCMSessionState::Established;
            if (!map_bootstrap_queued_ && bootstrap_map_id_ != 0u) {
                (void)queue_map_bootstrap(bootstrap_map_id_);
            }
        }
    }

    if (state_ == GCMSessionState::Established &&
        hdr.packet_type() == GCMPacketType::SequencedSimulation &&
        raw_datagram.size() > GCM_HEADER_SIZE) {
        return unpack_client_simulation_payload(raw_datagram.subspan(GCM_HEADER_SIZE));
    }

    return true;
}

std::vector<std::uint8_t> ChironGcmSession::build_simulation_datagram(
    std::uint32_t server_command_frame,
    std::span<const EntityId> replicated_entities) {
    using namespace codec::v24919;

    BitStreamWriter bitstream(GCM_MAX_PAYLOAD_SIZE);

    // Phase 0 (+0xC7023F -> +0x102DFF0): Top-level server_command_frame varint {18, 24}
    (void)write_varint_18_24_32(bitstream, server_command_frame);

    // Phase 1 (+0xC7025D..+0xC702DB): Sub-Channels 0..4 global sections
    // - Sub-Channel 0 (+0x10504C0): ClientJAMUDPSubChannel
    std::uint64_t token0 = 0u;
    (void)jam_subchannel0_.write_outbound_datagram(bitstream, token0);

    // - Sub-Channel 1 (Sys38 +0x5A0C20): 0 bits
    // - Sub-Channel 2 (Sys37 +0x5A0C20): 0 bits
    // - Sub-Channel 3 (Sys36 +0xC27430): acked_client_cmd_frame varint {18, 24} + 4-bit cmd_window_delta
    (void)write_varint_18_24_32(bitstream, acked_client_cmd_frame_);
    (void)bitstream.write_bits(cmd_window_delta_ & 0x0Fu, 4u);

    // - Sub-Channel 4 (Sys39 +0xC22100): 1 bit (true = empty global Sys39 section, +0xC22111)
    (void)bitstream.write_bit(true);

    // Phase 2 (+0xC702DB..+0xC70387): 7-bit replicated_entity_count (0..127)
    const std::size_t ent_count = std::min<std::size_t>(replicated_entities.size(), 127u);
    (void)bitstream.write_bits(ent_count, 7u);

    // Phase 3 (+0xC7038F..+0xC70565): Per-entity IDs and 5-bit Sub-Channel 0..4 delta masks
    for (std::size_t i = 0; i < ent_count; ++i) {
        (void)write_replicated_entity_id(bitstream, replicated_entities[i]);
        // 5 bits = 0 (no per-entity sub-channel payload attached to header baseline)
        (void)bitstream.write_bits(0u, 5u);
    }

    const auto payload_span = bitstream.bytes();
    std::vector<std::uint8_t> packet(GCM_HEADER_SIZE + payload_span.size(), 0u);

    const std::uint32_t seq = next_out_seq_++;
    NativeGCMUdpHeader hdr{};
    hdr.set_session_and_type(session_token_28bit_, GCMPacketType::SequencedSimulation);
    hdr.seq_num             = seq;
    hdr.ack_num             = ack_num_;
    hdr.window_state        = window_state_;
    hdr.control_flags       = GCMControlFlags::ACK;
    hdr.congestion_feedback = 0u;

    std::memcpy(packet.data(), &hdr, sizeof(NativeGCMUdpHeader));
    if (!payload_span.empty()) {
        std::memcpy(packet.data() + GCM_HEADER_SIZE, payload_span.data(), payload_span.size());
    }
    (void)sign_gcm_udp_packet(packet, hmac_key_);

    if (token0 != 0u) {
        GCMInFlightPacketRecord rec{};
        rec.channel_tokens[0] = token0;
        rec.seq_num           = seq;
        rec.byte_size         = static_cast<std::uint32_t>(packet.size());
        in_flight_records_.push_back(rec);
    }

    return packet;
}

bool ChironGcmSession::decode_server_simulation_datagram(
    std::span<const std::uint8_t> raw_datagram,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    codec::v24919::JAMSubChannel0Tracker& client_subchannel0_rx,
    DecodedSimulationDatagram& out_decoded) {
    using namespace codec::v24919;

    out_decoded = DecodedSimulationDatagram{};
    if (!verify_gcm_udp_packet(raw_datagram, hmac_key)) {
        return false;
    }

    std::memcpy(&out_decoded.header, raw_datagram.data(), sizeof(NativeGCMUdpHeader));
    if (out_decoded.header.packet_type() != GCMPacketType::SequencedSimulation ||
        raw_datagram.size() <= GCM_HEADER_SIZE) {
        return false;
    }

    BitStreamReader reader(raw_datagram.subspan(GCM_HEADER_SIZE));

    // Phase 0: Top-level server_command_frame (+0xC7023F)
    if (!read_varint_18_24_32(reader, out_decoded.server_command_frame)) {
        return false;
    }

    // Phase 1: Sub-Channel 0 (+0x10504C0)
    if (!client_subchannel0_rx.read_inbound_datagram(reader, out_decoded.subchannel0_messages)) {
        return false;
    }

    // Phase 1: Sub-Channel 3 (+0xC27430)
    if (!read_varint_18_24_32(reader, out_decoded.acked_client_cmd_frame)) {
        return false;
    }
    std::uint64_t delta_bits = 0;
    if (!reader.read_bits(4u, delta_bits)) {
        return false;
    }
    out_decoded.cmd_window_delta = static_cast<std::uint8_t>(delta_bits);

    // Phase 1: Sub-Channel 4 (+0xC22100)
    if (!reader.read_bit(out_decoded.sys39_empty_flag)) {
        return false;
    }

    // Phase 2: 7-bit replicated_entity_count (+0xC702E7)
    std::uint64_t ent_count = 0;
    if (!reader.read_bits(7u, ent_count)) {
        return false;
    }

    // Phase 3: Per-entity loop (+0xC7038F..+0xC70565)
    out_decoded.replicated_entities.reserve(static_cast<std::size_t>(ent_count));
    for (std::uint64_t i = 0; i < ent_count; ++i) {
        EntityId ent_id = 0;
        if (!read_replicated_entity_id(reader, ent_id)) {
            return false;
        }
        std::uint64_t ch_mask = 0;
        if (!reader.read_bits(5u, ch_mask)) {
            return false;
        }
        out_decoded.replicated_entities.push_back(ent_id);
    }

    return true;
}

std::vector<std::uint8_t> ChironGcmSession::build_client_datagram(
    std::uint32_t session_token_28bit,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    codec::v24919::GCMPacketType pkt_type,
    std::uint32_t seq_num,
    std::uint32_t ack_num,
    std::uint64_t window_state,
    std::uint8_t control_flags,
    codec::v24919::JAMSubChannel0Tracker* opt_client_subchannel0_tx,
    std::optional<std::uint32_t> opt_client_cmd_frame) {
    using namespace codec::v24919;

    std::vector<std::uint8_t> payload_bytes;
    if (pkt_type == GCMPacketType::SequencedSimulation) {
        BitStreamWriter writer(GCM_MAX_PAYLOAD_SIZE);
        std::uint64_t dummy_token = 0u;
        if (opt_client_subchannel0_tx) {
            (void)opt_client_subchannel0_tx->write_outbound_datagram(writer, dummy_token);
        } else {
            (void)writer.write_bit(false);
        }

        if (opt_client_cmd_frame.has_value()) {
            (void)writer.write_bit(true);
            (void)write_varint_18_24_32(writer, *opt_client_cmd_frame);
        } else {
            (void)writer.write_bit(false);
        }

        const auto span = writer.bytes();
        payload_bytes.assign(span.begin(), span.end());
    }

    std::vector<std::uint8_t> packet(GCM_HEADER_SIZE + payload_bytes.size(), 0u);
    NativeGCMUdpHeader hdr{};
    hdr.set_session_and_type(session_token_28bit, pkt_type);
    hdr.seq_num             = seq_num;
    hdr.ack_num             = ack_num;
    hdr.window_state        = window_state;
    hdr.control_flags       = control_flags;
    hdr.congestion_feedback = 0u;

    std::memcpy(packet.data(), &hdr, sizeof(NativeGCMUdpHeader));
    if (!payload_bytes.empty()) {
        std::memcpy(packet.data() + GCM_HEADER_SIZE, payload_bytes.data(), payload_bytes.size());
    }
    (void)sign_gcm_udp_packet(packet, hmac_key);
    return packet;
}

// ------------------------------------------------------------------------------
// 3. ChironServer (Non-Blocking UDP Socket + 62.5 Hz Fixed-Timestep Loop)
// ------------------------------------------------------------------------------
ChironServer::ChironServer(ChironConfig config)
    : config_(std::move(config)) {
    ensure_winsock_initialized();
}

ChironServer::~ChironServer() {
    stop();
}

ChironGcmSession& ChironServer::register_expected_session(
    std::uint32_t session_token_28bit,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    std::uint32_t local_peer_id) {

    const std::uint32_t key = session_token_28bit & 0x0FFFFFFFu;
    auto session = std::make_unique<ChironGcmSession>(
        key, hmac_key, local_peer_id, config_.default_map_id);
    ChironGcmSession& ref = *session;
    sessions_[key] = std::move(session);
    return ref;
}

ChironGcmSession* ChironServer::find_session(std::uint32_t session_token_28bit) noexcept {
    auto it = sessions_.find(session_token_28bit & 0x0FFFFFFFu);
    return (it != sessions_.end()) ? it->second.get() : nullptr;
}

bool ChironServer::is_listening() const noexcept {
    return static_cast<NativeSocket>(udp_socket_) != kInvalidSocket;
}

bool ChironServer::start_listening(std::uint16_t port_override) {
    stop();
    ensure_winsock_initialized();

    const NativeSocket s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == kInvalidSocket) {
        return false;
    }

    if (!set_socket_nonblocking(s)) {
        close_native_socket(s);
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    const std::uint16_t target_port = (port_override != 0u) ? port_override : config_.udp_port;
    addr.sin_port = htons(target_port);
    if (::inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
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
        bound_port_ = target_port;
    }

    udp_socket_ = static_cast<std::uintptr_t>(s);
    return true;
}

void ChironServer::stop() {
    const NativeSocket s = static_cast<NativeSocket>(udp_socket_);
    if (s != kInvalidSocket) {
        close_native_socket(s);
        udp_socket_ = ~std::uintptr_t{0};
    }
    bound_port_ = 0;
}

std::size_t ChironServer::poll_once() {
    const NativeSocket s = static_cast<NativeSocket>(udp_socket_);
    if (s == kInvalidSocket) {
        return 0u;
    }

    std::size_t processed = 0u;
    std::array<std::uint8_t, codec::v24919::GCM_MAX_WIRE_MTU> rx_buf{};

    while (true) {
        sockaddr_in from_addr{};
#if defined(_WIN32)
        int from_len = sizeof(from_addr);
        const int r = ::recvfrom(
            s,
            reinterpret_cast<char*>(rx_buf.data()),
            static_cast<int>(rx_buf.size()),
            0,
            reinterpret_cast<sockaddr*>(&from_addr),
            &from_len);
#else
        socklen_t from_len = sizeof(from_addr);
        const ssize_t r = ::recvfrom(
            s,
            rx_buf.data(),
            rx_buf.size(),
            0,
            reinterpret_cast<sockaddr*>(&from_addr),
            &from_len);
#endif
        if (r < static_cast<int>(codec::v24919::GCM_HEADER_SIZE)) {
            break;
        }

        codec::v24919::NativeGCMUdpHeader hdr{};
        std::memcpy(&hdr, rx_buf.data(), sizeof(hdr));
        const std::uint32_t token = hdr.session_token();

        ChironGcmSession* session = find_session(token);
        if (!session) {
            continue;
        }

        std::vector<std::uint8_t> immediate_reply;
        if (session->on_datagram_received(
                std::span<const std::uint8_t>(rx_buf.data(), static_cast<std::size_t>(r)),
                immediate_reply)) {
            ++processed;

            PeerEndpoint ep{};
            std::memcpy(ep.sockaddr_storage.data(), &from_addr, sizeof(from_addr));
            ep.sockaddr_len = static_cast<int>(sizeof(from_addr));
            ep.has_endpoint = true;
            peer_endpoints_[token] = ep;

            if (!immediate_reply.empty()) {
#if defined(_WIN32)
                (void)::sendto(
                    s,
                    reinterpret_cast<const char*>(immediate_reply.data()),
                    static_cast<int>(immediate_reply.size()),
                    0,
                    reinterpret_cast<const sockaddr*>(&from_addr),
                    from_len);
#else
                (void)::sendto(
                    s,
                    immediate_reply.data(),
                    immediate_reply.size(),
                    0,
                    reinterpret_cast<const sockaddr*>(&from_addr),
                    from_len);
#endif
            }
        }
    }

    return processed;
}

std::size_t ChironServer::step_tick() {
    ++current_command_frame_;
    world_.step_physics(config_.fixed_dt_seconds());

    const NativeSocket s = static_cast<NativeSocket>(udp_socket_);
    std::size_t sent_datagrams = 0u;
    const auto& entities = world_.active_entities();

    for (auto& [token, session] : sessions_) {
        if (!session || session->state() != codec::v24919::GCMSessionState::Established) {
            continue;
        }

        auto ep_it = peer_endpoints_.find(token);
        if (s == kInvalidSocket || ep_it == peer_endpoints_.end() || !ep_it->second.has_endpoint) {
            continue;
        }

        const std::vector<std::uint8_t> dgram =
            session->build_simulation_datagram(current_command_frame_, entities);

#if defined(_WIN32)
        const int sent = ::sendto(
            s,
            reinterpret_cast<const char*>(dgram.data()),
            static_cast<int>(dgram.size()),
            0,
            reinterpret_cast<const sockaddr*>(ep_it->second.sockaddr_storage.data()),
            ep_it->second.sockaddr_len);
#else
        const ssize_t sent = ::sendto(
            s,
            dgram.data(),
            dgram.size(),
            0,
            reinterpret_cast<const sockaddr*>(ep_it->second.sockaddr_storage.data()),
            static_cast<socklen_t>(ep_it->second.sockaddr_len));
#endif
        if (sent == static_cast<int>(dgram.size())) {
            ++sent_datagrams;
        }
    }

    return sent_datagrams;
}

} // namespace olympus::chiron
