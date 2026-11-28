#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>

#include "olympus/athena/athena_server.hpp"
#include "olympus/chiron/chiron_server.hpp"
#include "olympus/codec/v24919/bitstream.hpp"
#include "olympus/codec/v24919/gcm_udp_header.hpp"
#include "olympus/codec/v24919/hmac_sha1_96.hpp"
#include "olympus/codec/v24919/jam_compact_codec.hpp"
#include "olympus/codec/v24919/jam_schema_db.hpp"
#include "olympus/codec/v24919/jam_transport_framing.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace olympus;
using namespace olympus::codec::v24919;

static void verify(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "[FAIL] %s\n", msg);
        std::abort();
    }
}

static void test_gcm_header_and_hmac() {
    static_assert(sizeof(NativeGCMUdpHeader) == 0x22, "Header must be 34 bytes");

    std::array<std::uint8_t, HMAC_SHA1_KEY_SIZE> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(0xA0u + i);
    }

    std::vector<std::uint8_t> pkt(GCM_HEADER_SIZE + 16u, 0u);
    auto* hdr = reinterpret_cast<NativeGCMUdpHeader*>(pkt.data());
    hdr->set_session_and_type(0x0ABCDEFull, GCMPacketType::SequencedSimulation);
    hdr->seq_num = 42u;
    hdr->ack_num = 41u;
    hdr->window_state = 0xFFFFFFFFFFFFFFFFull;
    hdr->control_flags = GCMControlFlags::ACK;

    verify(hdr->session_token() == 0x0ABCDEFull, "Session token unpack");
    verify(hdr->packet_type() == GCMPacketType::SequencedSimulation, "Packet type unpack");

    verify(sign_gcm_udp_packet(pkt, key), "GCM packet signing");
    verify(verify_gcm_udp_packet(pkt, key), "GCM packet verification");

    // Tamper with 1 bit of payload -> verification must fail
    pkt.back() ^= 0x01u;
    verify(!verify_gcm_udp_packet(pkt, key), "Tampered GCM packet must fail HMAC");
}

static void test_jam_bit_packed_bools_and_0x5078_parity() {
    JAMCompactWriter writer;
    const bool flags[8] = {true, false, true, true, false, false, true, false};
    for (bool b : flags) {
        writer.write_bool(b);
    }
    verify(writer.bytes().size() == 1u, "8 consecutive bools must pack into 1 byte");

    writer.write_u32(0x12345678u);
    verify(writer.bytes().size() == 5u, "Non-bool must reset bit_pos and align to next byte");

    JAMCompactReader reader(writer.bytes());
    for (bool expected : flags) {
        bool actual = false;
        verify(reader.read_bool(actual) && actual == expected, "Bit-packed bool round-trip");
    }
    std::uint32_t u32_val = 0;
    verify(reader.read_u32(u32_val) && u32_val == 0x12345678u, "Aligned u32 round-trip");

    // Verify byte-for-byte parity between typed JAM_ClientInLobbyInstance_0x5078 and
    // generic table-driven .data schema (kFields_0x1737FE0 + nested kFields_0x17C7000)
    athena::AthenaServer athena{};
    std::array<std::uint8_t, HMAC_SHA1_KEY_SIZE> key{};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::uint8_t>(i + 1u);
    }
    auto handoff_out = athena.build_instance_handoff(0xCAFEBABE12345678ull, 0x07654321u, key);

    JAMCompactWriter typed_writer;
    handoff_out.serialize_compact(typed_writer);

    const JAMMessageDesc* desc_5078 = find_jam_message_by_opcode(0x5078u);
    verify(desc_5078 != nullptr, "0x5078 schema must exist in generated DB");
    verify(desc_5078->protocol_hash == 0x6E5D38B1u, "0x5078 protocol hash must match");

    JAMCompactWriter schema_writer;
    JAMObject obj_5078 = handoff_out.to_jam_object();
    verify(serialize_jam_schema(schema_writer, desc_5078->fields, obj_5078), "0x5078 schema serialize");

    verify(typed_writer.bytes().size() == schema_writer.bytes().size() &&
           std::memcmp(typed_writer.bytes().data(), schema_writer.bytes().data(), typed_writer.bytes().size()) == 0,
           "Typed 0x5078 and table-driven .data schema 0x5078 must produce identical wire bytes");

    JAMCompactReader schema_reader(schema_writer.bytes());
    JAMObject decoded_5078{};
    verify(deserialize_jam_schema(schema_reader, desc_5078->fields, decoded_5078), "0x5078 schema deserialize");
    verify(decoded_5078.get_uint(0x68) == 0xCAFEBABE12345678ull, "0x5078 +0x68 m_instanceId");
    verify(decoded_5078.get_string(0x70) == "127.0.0.1", "0x5078 +0x70 m_address");
    verify(decoded_5078.get_uint(0x80) == 26503u, "0x5078 +0x80 m_udpPort");
    verify(decoded_5078.get_uint(0x84) == 0x07654321u, "0x5078 +0x84 m_connectionToken");
    const JAMObject* sub_addr = decoded_5078.get_struct(0xA0);
    verify(sub_addr != nullptr && sub_addr->get_uint(0x00) == 0xCAFEBABE12345678ull, "0x5078 +0xA0 nested sub-schema");
}

static void test_all_52_pools_and_371_messages_round_trip() {
    auto pools = all_jam_pools();
    auto msgs  = all_jam_messages();
    verify(pools.size() == 52u, "Must have all 52 JAMProtocolPool specs");
    verify(msgs.size() == 371u, "Must have all 371 JAMMessageDesc schemas");

    // Verify all 8 Simulation Plane pools (0..7)
    for (std::uint8_t sim_idx = 0; sim_idx < 8u; ++sim_idx) {
        const JAMPoolSpec* sim_pool = find_sim_jam_pool(sim_idx);
        verify(sim_pool != nullptr, "Simulation JAM pool 0..7 must exist");
    }

    // Round-trip every single one of the 371 JAM messages through the table-driven codec!
    for (const auto& desc : msgs) {
        verify(desc.fields != nullptr, "Message fields pointer must not be null");
        JAMCompactWriter writer;
        JAMObject default_obj{};
        verify(serialize_jam_schema(writer, desc.fields, default_obj), "Default serialize of JAM message");

        JAMCompactReader reader(writer.bytes());
        JAMObject round_trip_obj{};
        verify(deserialize_jam_schema(reader, desc.fields, round_trip_obj), "Default deserialize of JAM message");
        verify(reader.remaining() == 0u, "Deserializer must consume exact byte length written by serializer");
    }
}

static void test_subchannel0_reliable_retransmission_and_combat_jams() {
    JAMSubChannel0Tracker sender;
    JAMSubChannel0Tracker receiver;

    // 1. Queue reliable ClientInCombat 0x61A9 (OnNetworkDamageDealt +0xCA7860:
    //    +0x68 target_entid [kFields_0x17C6FB0], +0x6C damage_int, +0x70 ticks, +0x74 flags)
    JAMObject dmg_msg{};
    dmg_msg.set_uint(0x68, 0x0000072Du); // target_entid (auto-wrapped into kFields_0x17C6FB0)
    dmg_msg.set_uint(0x6C, 120u);        // damage_int
    dmg_msg.set_uint(0x70, 62500u);      // duration_ticks
    dmg_msg.set_uint(0x74, 0x01u);       // Crit flag

    // 2. Queue reliable ClientInCombat 0x61AB (OnEliminationBanner +0xCA7EE0:
    //    +0x68 u64=0, +0x70 assister_entid, +0x74 victim_entid, +0x78 score=100)
    JAMObject elim_msg{};
    elim_msg.set_uint(0x68, 0ull);
    elim_msg.set_uint(0x70, 0xFFFFFFFFu);
    elim_msg.set_uint(0x74, 0x0000072Du);
    elim_msg.set_uint(0x78, 100u);

    verify(sender.queue_outbound_message(0x61A9u, dmg_msg, true), "Queue reliable 0x61A9");
    verify(sender.queue_outbound_message(0x61ABu, elim_msg, true), "Queue reliable 0x61AB");
    verify(sender.pending_reliable_count() == 2u, "2 reliable messages pending");

    // Pack into Datagram #1 -> simulate UDP packet drop!
    BitStreamWriter pkt1;
    std::uint64_t token1 = 0;
    verify(sender.write_outbound_datagram(pkt1, token1), "Write Datagram #1");
    verify(token1 != 0u, "Reliable batch must allocate non-zero delivery token");
    verify(sender.pending_reliable_count() == 0u, "Pending queue drained into in-flight batch");

    // GCM notifies packet 1 was dropped (+0x10503D0) -> messages must return to head of queue!
    sender.on_packet_dropped(token1);
    verify(sender.pending_reliable_count() == 2u, "Dropped reliable batch restored to pending queue");

    // Pack into Datagram #2 -> deliver to receiver and ACK!
    BitStreamWriter pkt2;
    std::uint64_t token2 = 0;
    verify(sender.write_outbound_datagram(pkt2, token2), "Write Datagram #2");
    sender.on_packet_acked(token2);
    verify(sender.in_flight_token_count() == 0u, "Acked token freed");

    BitStreamReader rx_stream(pkt2.bytes());
    std::vector<JAMUdpQueuedMessage> rx_msgs;
    verify(receiver.read_inbound_datagram(rx_stream, rx_msgs), "Read Datagram #2 on receiver");
    verify(rx_msgs.size() == 2u, "Receiver unpacked both retransmitted reliable JAM messages");
    verify(rx_msgs[0].full_opcode() == 0x61A9u, "First message is 0x61A9");
    verify(rx_msgs[1].full_opcode() == 0x61ABu, "Second message is 0x61AB");

    // Verify field values inside received 0x61A9
    const JAMMessageDesc* desc_61a9 = find_jam_message_by_opcode(0x61A9u);
    JAMCompactReader r61a9(rx_msgs[0].compact_payload);
    JAMObject decoded_61a9{};
    verify(deserialize_jam_schema(r61a9, desc_61a9->fields, decoded_61a9), "Decode received 0x61A9");
    verify(decoded_61a9.get_uint(0x68) == 0x0000072Du, "0x61A9 target_entid");
    verify(decoded_61a9.get_uint(0x6C) == 120u, "0x61A9 damage_int");
    verify(decoded_61a9.get_uint(0x70) == 62500u, "0x61A9 duration_ticks");
    verify(decoded_61a9.get_uint(0x74) == 0x01u, "0x61A9 crit flag");
}

static void test_tcp_24bit_framing_and_assembler() {
    JAMTcpFrame f1{};
    f1.pool_index      = 0u;
    f1.relative_opcode = 1u; // Base_0x0002
    f1.compact_payload = {0x11u, 0x22u, 0x33u, 0x44u};

    JAMTcpFrame f2{};
    f2.pool_index      = 3u;
    f2.relative_opcode = 0u; // 0x5078
    f2.compact_payload = {0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu};

    const auto wire1 = encode_jam_tcp_wire_packet(f1, 0u);
    const auto wire2 = encode_jam_tcp_wire_packet(f2, 0u);

    // Verify 3-byte 24-bit Big-Endian length header (+0xE65610)
    verify(wire1.size() == 3u + 2u + f1.compact_payload.size(), "24-bit BE length header + JAMStream");
    verify(wire1[0] == 0x00u && wire1[1] == 0x00u && wire1[2] == 6u, "wire1 24-bit BE length == 6");
    verify(wire2[0] == 0x00u && wire2[1] == 0x00u && wire2[2] == 7u, "wire2 24-bit BE length == 7");

    std::vector<std::uint8_t> combined;
    combined.insert(combined.end(), wire1.begin(), wire1.end());
    combined.insert(combined.end(), wire2.begin(), wire2.end());

    // Feed 1 byte at a time to simulate arbitrary TCP stream segmentation (+0xE65750)
    JAMTcpStreamAssembler assembler;
    std::vector<JAMTcpFrame> out_frames;
    for (std::uint8_t b : combined) {
        assembler.feed_bytes(std::span<const std::uint8_t>(&b, 1u));
        JAMTcpFrame decoded{};
        while (assembler.pop_frame(decoded, 0u)) {
            out_frames.push_back(std::move(decoded));
        }
    }
    verify(out_frames.size() == 2u, "Assembler reconstructed both fragmented TCP JAM frames");
    verify(out_frames[0].pool_index == f1.pool_index &&
           out_frames[0].relative_opcode == f1.relative_opcode &&
           out_frames[0].compact_payload == f1.compact_payload, "Reassembled frame 1 matches");
    verify(out_frames[1].pool_index == f2.pool_index &&
           out_frames[1].relative_opcode == f2.relative_opcode &&
           out_frames[1].compact_payload == f2.compact_payload, "Reassembled frame 2 matches");
}

static std::vector<std::uint8_t> build_client_wire_frame(
    std::uint8_t pool_index,
    std::uint32_t opcode,
    const JAMObject& fields) {

    const JAMMessageDesc* desc = find_jam_message_by_opcode(opcode);
    verify(desc != nullptr, "Client message descriptor must exist");
    const JAMPoolSpec* pool = find_jam_pool_by_hash(desc->protocol_hash);
    verify(pool != nullptr, "Client message pool must exist");

    JAMCompactWriter writer;
    verify(serialize_jam_schema(writer, desc->fields, fields), "Serialize client JAM message");

    JAMTcpFrame frame{};
    frame.pool_index      = pool_index;
    frame.relative_opcode = static_cast<std::uint8_t>(opcode - pool->start_opcode);
    frame.compact_payload = writer.take_bytes();
    return encode_jam_tcp_wire_packet(frame, 0u);
}

static void test_athena_lobby_handshake_both_roles() {
    const auto lobby_pools = athena::get_lobby_jam_pools();
    verify(lobby_pools.size() == 32u, "All 32 ClientInLobby*/ClientOutLobby* pools registered");

    // Find pool_index (1..32) of ClientOutLobbyConnect (0xD7D457DD), ClientInLobbyConnect (0x4E958DAF),
    // and ClientInLobbyInstance (0x6E5D38B1)
    std::uint8_t idx_out_connect = 0;
    std::uint8_t idx_in_connect  = 0;
    std::uint8_t idx_in_instance = 0;
    for (std::size_t i = 0; i < lobby_pools.size(); ++i) {
        if (lobby_pools[i].protocol_hash == 0xD7D457DDu) idx_out_connect = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0x4E958DAFu) idx_in_connect  = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0x6E5D38B1u) idx_in_instance = static_cast<std::uint8_t>(i + 1u);
    }
    verify(idx_out_connect != 0u && idx_in_connect != 0u && idx_in_instance != 0u, "Lobby pool indices found");

    // --------------------------------------------------------------------------
    // Mode A: PassiveListener (Client connects to Athena TCP port -> Client sends Base_0x0002 first)
    // --------------------------------------------------------------------------
    {
        athena::AthenaConfig cfg{};
        athena::AthenaJamSession session(cfg, athena::AthenaSessionRole::PassiveListener);
        verify(session.state() == athena::AthenaSessionState::AwaitingPeerHello_0x0002, "Initial state");

        // 1. Client sends Base_0x0002
        const auto client_id = athena::JAMConnectionId::make(
            athena::JAMConnectionId::kResourceClient, 0x01u, 42u, 0x7F000001u, 13000u, 1234u);
        const auto client_hello = athena::build_base_0x0002_hello(client_id, lobby_pools);
        verify(session.feed_incoming_bytes(build_client_wire_frame(0u, 0x0002u, client_hello)),
               "Athena processes Client Base_0x0002");
        verify(session.state() == athena::AthenaSessionState::AwaitingPeerReady_0x0003,
               "Athena transitions to AwaitingPeerReady_0x0003");

        // 2. Verify Athena queued Base_0x0002 with word0 resource_type == 0x000D (+0xC67442)
        std::vector<std::uint8_t> athena_hello_pkt;
        verify(session.pop_outbound_wire_packet(athena_hello_pkt), "Athena queued Base_0x0002 reply");
        JAMTcpStreamAssembler client_rx;
        client_rx.feed_bytes(athena_hello_pkt);
        JAMTcpFrame rx_hello_frame{};
        verify(client_rx.pop_frame(rx_hello_frame, 0u), "Client decodes Athena Base_0x0002 frame");
        verify(rx_hello_frame.pool_index == 0u && rx_hello_frame.relative_opcode == 1u, "Frame is Base_0x0002");

        const JAMMessageDesc* desc_0002 = find_jam_message_by_opcode(0x0002u);
        JAMCompactReader r0002(rx_hello_frame.compact_payload);
        JAMObject decoded_0002{};
        verify(deserialize_jam_schema(r0002, desc_0002->fields, decoded_0002), "Client deserializes Athena Base_0x0002");
        const JAMObject* id_obj = decoded_0002.get_struct(0x68);
        verify(id_obj != nullptr, "Base_0002 +0x68 connection ID struct present");
        const std::uint64_t athena_word0 = id_obj->get_uint(0x00);
        verify(((athena_word0 >> 40u) & 0xFFFFu) == 0x000Du,
               "CRITICAL (+0xC67442): Athena word0 resource_type MUST be 0x000D (Lobby)");

        // 3. Client sends Base_0x0003 -> Athena enters AwaitingLobbyConnect_0x5528
        verify(session.feed_incoming_bytes(build_client_wire_frame(0u, 0x0003u, {})),
               "Athena processes Client Base_0x0003");
        verify(session.state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
               "Athena enters AwaitingLobbyConnect_0x5528");

        // 4. Client sends ClientOutLobbyConnect_0x5528 (+0xC669A0)
        JAMObject msg_5528{};
        msg_5528.set_string(0x68, "Tracer#24919");
        JAMObject bgs_ids{};
        bgs_ids.set_int(0x00, 0x1111222233334444ll);
        bgs_ids.set_int(0x08, 0x5555666677778888ll);
        msg_5528.set_struct(0x78, std::move(bgs_ids));
        msg_5528.set_uint(0x88, 24919u); // Client build version

        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_connect, 0x5528u, msg_5528)),
               "Athena processes ClientOutLobbyConnect_0x5528");
        verify(session.state() == athena::AthenaSessionState::InstanceHandedOff,
               "Athena completes Lobby Connect and auto-handoffs to Chiron (InstanceHandedOff)");
        verify(session.client_identity().has_value() &&
               session.client_identity()->battle_tag == "Tracer#24919" &&
               session.client_identity()->bgs_account_id == 0x1111222233334444ull,
               "Athena recorded Client BattleTag and BGS Account IDs");

        // 5. Verify Athena queued 0x5014, 0x5015, 0x5016, and 0x5078!
        verify(session.pending_outbound_packets() == 4u, "Athena queued 0x5014, 0x5015, 0x5016, and 0x5078");
        std::vector<std::uint8_t> pkt;
        while (session.pop_outbound_wire_packet(pkt)) {
            client_rx.feed_bytes(pkt);
        }

        JAMTcpFrame f_5014{}, f_5015{}, f_5016{}, f_5078{};
        verify(client_rx.pop_frame(f_5014, 0u) && f_5014.pool_index == idx_in_connect && f_5014.relative_opcode == 0u,
               "Client receives 0x5014");
        verify(client_rx.pop_frame(f_5015, 0u) && f_5015.pool_index == idx_in_connect && f_5015.relative_opcode == 1u,
               "Client receives 0x5015");
        verify(client_rx.pop_frame(f_5016, 0u) && f_5016.pool_index == idx_in_connect && f_5016.relative_opcode == 2u,
               "Client receives 0x5016");
        verify(client_rx.pop_frame(f_5078, 0u) && f_5078.pool_index == idx_in_instance && f_5078.relative_opcode == 0u,
               "Client receives 0x5078 (ClientInLobbyInstance)");
    }

    // --------------------------------------------------------------------------
    // Mode B: ActiveConnector (Athena connects to Client's JAMListener on port 13000)
    // --------------------------------------------------------------------------
    {
        athena::AthenaConfig cfg{};
        athena::AthenaJamSession session(cfg, athena::AthenaSessionRole::ActiveConnector);
        // ActiveConnector queues Base_0x0002 immediately upon construction!
        verify(session.pending_outbound_packets() == 1u, "ActiveConnector immediately queues Base_0x0002");

        std::vector<std::uint8_t> athena_hello;
        verify(session.pop_outbound_wire_packet(athena_hello), "Pop Athena's initial Base_0x0002");

        // Client replies with Client's Base_0x0002 (+0xF2ADE0 at state == 2)
        const auto client_id = athena::JAMConnectionId::make(
            athena::JAMConnectionId::kResourceClient, 0x01u, 1u, 0x7F000001u, 13000u, 1u);
        const auto client_hello = athena::build_base_0x0002_hello(client_id, lobby_pools);
        verify(session.feed_incoming_bytes(build_client_wire_frame(0u, 0x0002u, client_hello)),
               "ActiveConnector processes Client Base_0x0002");

        // Athena immediately queues Base_0x0003 and enters AwaitingLobbyConnect_0x5528!
        verify(session.state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
               "ActiveConnector enters AwaitingLobbyConnect_0x5528");
        std::vector<std::uint8_t> athena_ready;
        verify(session.pop_outbound_wire_packet(athena_ready), "Pop Athena's Base_0x0003");
    }
}

static void test_athena_live_loopback_tcp_socket() {
    athena::AthenaConfig cfg{};
    cfg.bind_address = "127.0.0.1";
    athena::AthenaServer server(cfg);

    // Bind on OS-assigned ephemeral loopback port (port 0)
    verify(server.start_listening(0u), "AthenaServer bind & listen on loopback");
    verify(server.bound_port() != 0u, "AthenaServer assigned non-zero ephemeral TCP port");

#if defined(_WIN32)
    SOCKET client_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(client_sock != INVALID_SOCKET, "Create loopback client TCP socket");
#else
    int client_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(client_sock >= 0, "Create loopback client TCP socket");
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(server.bound_port());
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    verify(::connect(client_sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0,
           "Connect loopback client socket to AthenaServer");

    const auto lobby_pools = athena::get_lobby_jam_pools();
    std::uint8_t idx_out_connect = 0;
    for (std::size_t i = 0; i < lobby_pools.size(); ++i) {
        if (lobby_pools[i].protocol_hash == 0xD7D457DDu) {
            idx_out_connect = static_cast<std::uint8_t>(i + 1u);
            break;
        }
    }

    // 1. Send Client Base_0x0002 over TCP socket
    const auto client_id = athena::JAMConnectionId::make(
        athena::JAMConnectionId::kResourceClient, 0x01u, 99u, 0x7F000001u, 13000u, 1u);
    const auto pkt_0002 = build_client_wire_frame(0u, 0x0002u, athena::build_base_0x0002_hello(client_id, lobby_pools));
    ::send(client_sock, reinterpret_cast<const char*>(pkt_0002.data()), static_cast<int>(pkt_0002.size()), 0);

    for (int i = 0; i < 20; ++i) {
        server.poll_once();
    }
    verify(server.active_session_count() == 1u, "AthenaServer accepted 1 TCP session");

    // 2. Send Client Base_0x0003 + ClientOutLobbyConnect_0x5528 over TCP socket
    const auto pkt_0003 = build_client_wire_frame(0u, 0x0003u, {});
    JAMObject msg_5528{};
    msg_5528.set_string(0x68, "Winston#24919");
    msg_5528.set_uint(0x88, 24919u);
    const auto pkt_5528 = build_client_wire_frame(idx_out_connect, 0x5528u, msg_5528);

    ::send(client_sock, reinterpret_cast<const char*>(pkt_0003.data()), static_cast<int>(pkt_0003.size()), 0);
    ::send(client_sock, reinterpret_cast<const char*>(pkt_5528.data()), static_cast<int>(pkt_5528.size()), 0);

    for (int i = 0; i < 20; ++i) {
        server.poll_once();
    }

    auto* sess = server.session_at(0);
    verify(sess != nullptr && sess->state() == athena::AthenaSessionState::InstanceHandedOff,
           "Loopback TCP session reached InstanceHandedOff");

    // 3. Read all 5 wire frames sent by AthenaServer (Base_0x0002, 0x5014, 0x5015, 0x5016, 0x5078)
    JAMTcpStreamAssembler rx_assembler;
    std::vector<JAMTcpFrame> rx_frames;
    std::array<std::uint8_t, 4096> buf{};
    while (rx_frames.size() < 5u) {
        server.poll_once();
        const int n = ::recv(client_sock, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
        verify(n > 0, "Receive AthenaServer TCP frames on client socket");
        rx_assembler.feed_bytes(std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
        JAMTcpFrame f{};
        while (rx_assembler.pop_frame(f, 0u)) {
            rx_frames.push_back(std::move(f));
        }
    }
    verify(rx_frames.size() == 5u, "Client received all 5 TCP JAM frames from AthenaServer over loopback socket");

#if defined(_WIN32)
    closesocket(client_sock);
#else
    close(client_sock);
#endif
    server.stop();

    // --------------------------------------------------------------------------
    // Part B: Live TCP Socket Test of ActiveConnector (Athena connects to Client's JAMListener)
    // --------------------------------------------------------------------------
#if defined(_WIN32)
    SOCKET listener_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(listener_sock != INVALID_SOCKET, "Create simulated Client JAMListener socket");
#else
    int listener_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(listener_sock >= 0, "Create simulated Client JAMListener socket");
#endif
    sockaddr_in listen_addr{};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_port   = htons(0u);
    ::inet_pton(AF_INET, "127.0.0.1", &listen_addr.sin_addr);
    verify(::bind(listener_sock, reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr)) == 0 &&
           ::listen(listener_sock, 1) == 0,
           "Bind & listen simulated Client JAMListener");

    sockaddr_in bound_client_listener{};
#if defined(_WIN32)
    int blen = sizeof(bound_client_listener);
#else
    socklen_t blen = sizeof(bound_client_listener);
#endif
    verify(::getsockname(listener_sock, reinterpret_cast<sockaddr*>(&bound_client_listener), &blen) == 0,
           "Get simulated Client JAMListener port");
    const std::uint16_t client_listener_port = ntohs(bound_client_listener.sin_port);

    // Athena connects outbound to Client's JAMListener!
    auto* active_sess = server.connect_to_client_jam_listener("127.0.0.1", client_listener_port);
    verify(active_sess != nullptr && active_sess->role() == athena::AthenaSessionRole::ActiveConnector,
           "Athena connected to simulated Client JAMListener");

    sockaddr_in peer_addr{};
#if defined(_WIN32)
    int plen = sizeof(peer_addr);
    SOCKET accepted_athena = ::accept(listener_sock, reinterpret_cast<sockaddr*>(&peer_addr), &plen);
    verify(accepted_athena != INVALID_SOCKET, "Client JAMListener accepted Athena connection");
#else
    socklen_t plen = sizeof(peer_addr);
    int accepted_athena = ::accept(listener_sock, reinterpret_cast<sockaddr*>(&peer_addr), &plen);
    verify(accepted_athena >= 0, "Client JAMListener accepted Athena connection");
#endif

    // Poll Athena to flush Athena's initial Base_0x0002, then reply with Client's Base_0x0002 + 0x5528
    server.poll_once();
    ::send(accepted_athena, reinterpret_cast<const char*>(pkt_0002.data()), static_cast<int>(pkt_0002.size()), 0);
    for (int i = 0; i < 20; ++i) {
        server.poll_once();
    }
    verify(active_sess->state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
           "ActiveConnector reached AwaitingLobbyConnect_0x5528 over live TCP socket");

    ::send(accepted_athena, reinterpret_cast<const char*>(pkt_5528.data()), static_cast<int>(pkt_5528.size()), 0);
    for (int i = 0; i < 20; ++i) {
        server.poll_once();
    }
    verify(active_sess->state() == athena::AthenaSessionState::InstanceHandedOff,
           "ActiveConnector reached InstanceHandedOff over live TCP socket");

#if defined(_WIN32)
    closesocket(accepted_athena);
    closesocket(listener_sock);
#else
    close(accepted_athena);
    close(listener_sock);
#endif
    server.stop();
}

static void test_chiron_bitstream_primitives() {
    // 1. Test +0x102DFF0 varint {18, 24, 32} across all 3 tiers
    const std::uint32_t test_ticks[] = {
        0u,
        1u,
        3750u,             // < 2^18 (18-bit tier)
        (1u << 18u) - 1u,  // max 18-bit tier
        (1u << 18u),       // min 24-bit tier
        (1u << 24u) - 1u,  // max 24-bit tier
        (1u << 24u),       // min 32-bit tier
        0xDEADBEEFu        // 32-bit tier
    };

    BitStreamWriter w;
    for (std::uint32_t v : test_ticks) {
        verify(write_varint_18_24_32(w, v), "write_varint_18_24_32");
    }

    // 2. Test Phase 3 EntityId (+0xC70392 + +0xF04FF0) across 8-bit, 16-bit, and 32-bit low IDs
    const std::uint32_t test_ent_ids[] = {
        0x40000001u, // 0x40000000 prefix, 8-bit low ID
        0x400000FFu, // 0x40000000 prefix, max 8-bit low ID
        0x6000072Du, // 0x60000000 prefix, 16-bit low ID
        0x4000FFFFu, // 0x40000000 prefix, max 16-bit low ID
        0x60123456u  // 0x60000000 prefix, 32-bit low ID
    };
    for (std::uint32_t eid : test_ent_ids) {
        verify(write_replicated_entity_id(w, eid), "write_replicated_entity_id");
    }

    BitStreamReader r(w.bytes());
    for (std::uint32_t expected : test_ticks) {
        std::uint32_t actual = 0;
        verify(read_varint_18_24_32(r, actual) && actual == expected, "read_varint_18_24_32 round-trip");
    }
    for (std::uint32_t expected : test_ent_ids) {
        std::uint32_t actual = 0;
        verify(read_replicated_entity_id(r, actual) && actual == expected, "read_replicated_entity_id round-trip");
    }
}

static void test_chiron_ecs_sparse_set_and_damage() {
    chiron::ChironEcsWorld world;
    const auto player_ent = world.spawn_combat_actor(0x02E0000000000004ULL, 0u, false, 10.0f, 0.0f, -5.0f, 200.0f);
    const auto bot_ent    = world.spawn_combat_actor(0x02E0000000000079ULL, 1u, true,  25.0f, 0.0f, -5.0f, 200.0f);

    verify(player_ent == 0x40000001u && bot_ent == 0x40000002u, "Sequential 0x40000000 entity IDs");
    verify(world.active_entities().size() == 2u, "2 active ECS entities");

    auto* tf = world.transforms().find(player_ent);
    verify(tf != nullptr, "Player transform exists");
    tf->vel_x = 10.0f;
    world.step_physics(0.5f);
    verify(tf->pos_x == 15.0f, "Deterministic ECS velocity integration");

    // Apply shield + armor + health damage mitigation
    auto* bot_hp = world.healths().find(bot_ent);
    verify(bot_hp != nullptr, "Bot health component exists");
    bot_hp->armor_current = 50.0f;
    bot_hp->armor_max     = 50.0f;
    verify(world.apply_damage(bot_ent, 20.0f), "Apply 20 raw damage against armor");
    // 20 raw damage against armor mitigates by 5 -> 15 armor damage -> 35 armor left, 200 HP left
    verify(bot_hp->armor_current == 35.0f && bot_hp->hp_current == 200.0f && bot_hp->is_alive,
           "Overwatch armor damage reduction (-5 per hit)");

    verify(world.apply_damage(bot_ent, 300.0f), "Apply lethal damage");
    verify(!bot_hp->is_alive && bot_hp->hp_current == 0.0f, "Bot marked dead at 0 HP");

    verify(world.destroy_entity(player_ent), "Destroy player entity");
    verify(world.transforms().find(player_ent) == nullptr && world.transforms().find(bot_ent) != nullptr,
           "Sparse-set swap-and-pop preserves remaining entity lookup");
}

static void test_athena_to_chiron_live_udp_handoff_and_simulation() {
    chiron::ChironConfig chiron_cfg{};
    chiron_cfg.bind_address   = "127.0.0.1";
    chiron_cfg.default_map_id = chiron::SimOpcodes::kDefaultPracticeRangeMapId;
    chiron::ChironServer chiron(chiron_cfg);

    verify(chiron.start_listening(0u), "ChironServer bind non-blocking UDP socket on loopback");
    verify(chiron.bound_port() != 0u, "ChironServer bound to non-zero ephemeral UDP port");

    // Spawn a local player actor and 2 Practice Range training bots in Chiron's ECS world
    const auto e_player = chiron.world().spawn_combat_actor(0x02E0000000000004ULL, 0u, false, 0.0f, 0.0f, 0.0f, 200.0f);
    const auto e_bot1   = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 12.0f, 0.0f, 4.0f, 200.0f);
    const auto e_bot2   = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 18.0f, 0.0f, 4.0f, 200.0f);
    (void)e_player;
    (void)e_bot1;
    (void)e_bot2;

    // 1. Provision session credentials via Athena's 0x5078 handoff builder and register in Chiron
    athena::AthenaConfig athena_cfg{};
    athena_cfg.chiron_udp_port = chiron.bound_port();
    athena::AthenaServer athena(athena_cfg);

    std::array<std::uint8_t, HMAC_SHA1_KEY_SIZE> secret_key{};
    for (std::size_t i = 0; i < secret_key.size(); ++i) {
        secret_key[i] = static_cast<std::uint8_t>(0x30u + i);
    }
    const std::uint32_t session_token = 0x05A5A5A5u;
    const auto handoff_5078 = athena.build_instance_handoff(1u, session_token, secret_key);

    auto& chiron_sess = chiron.register_expected_session(handoff_5078.m_connectionToken, handoff_5078.m_secretKey, 1u);
    verify(chiron_sess.state() == GCMSessionState::Listen, "Chiron session starts in Listen (0)");

    // 2. Create simulated client UDP socket
#if defined(_WIN32)
    SOCKET client_udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    verify(client_udp != INVALID_SOCKET, "Create simulated client UDP socket");
#else
    int client_udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    verify(client_udp >= 0, "Create simulated client UDP socket");
#endif

    sockaddr_in chiron_addr{};
    chiron_addr.sin_family = AF_INET;
    chiron_addr.sin_port   = htons(chiron.bound_port());
    ::inet_pton(AF_INET, "127.0.0.1", &chiron_addr.sin_addr);

    // 3. Step 1 of GCM 3-Way Handshake (+0xE54470): Client sends SYN (seq=0, flags=0x01)
    const auto syn_pkt = chiron::ChironGcmSession::build_client_datagram(
        session_token, secret_key, GCMPacketType::ControlOrHandshake,
        0u, 0u, 0ULL, GCMControlFlags::SYN);
    ::sendto(client_udp, reinterpret_cast<const char*>(syn_pkt.data()), static_cast<int>(syn_pkt.size()),
             0, reinterpret_cast<const sockaddr*>(&chiron_addr), sizeof(chiron_addr));

    for (int i = 0; i < 10 && chiron_sess.state() == GCMSessionState::Listen; ++i) {
        chiron.poll_once();
    }
    verify(chiron_sess.state() == GCMSessionState::SynReceived,
           "Chiron session transitions to SynReceived (2) after Client SYN");
    verify(chiron_sess.ack_num() == 1u && chiron_sess.window_state() == 1ULL,
           "Chiron sets ack_num = 1 (latest_seq + 1) and window_state = 1");

    // 4. Client receives Chiron's immediate SYN | ACK (0x03) reply
    std::array<std::uint8_t, GCM_MAX_WIRE_MTU> rx_buf{};
    sockaddr_in from_addr{};
#if defined(_WIN32)
    int from_len = sizeof(from_addr);
#else
    socklen_t from_len = sizeof(from_addr);
#endif
    const int syn_ack_len = ::recvfrom(
        client_udp, reinterpret_cast<char*>(rx_buf.data()), static_cast<int>(rx_buf.size()),
        0, reinterpret_cast<sockaddr*>(&from_addr), &from_len);
    verify(syn_ack_len == static_cast<int>(GCM_HEADER_SIZE), "Client received 34-byte SYN|ACK from Chiron");
    verify(verify_gcm_udp_packet(std::span<const std::uint8_t>(rx_buf.data(), static_cast<std::size_t>(syn_ack_len)), secret_key),
           "Chiron SYN|ACK passes HMAC-SHA1-96 verification");

    NativeGCMUdpHeader syn_ack_hdr{};
    std::memcpy(&syn_ack_hdr, rx_buf.data(), sizeof(syn_ack_hdr));
    verify((syn_ack_hdr.control_flags & (GCMControlFlags::SYN | GCMControlFlags::ACK)) ==
               (GCMControlFlags::SYN | GCMControlFlags::ACK),
           "Chiron reply has control_flags == SYN | ACK (0x03) (+0xE54537)");
    verify(syn_ack_hdr.ack_num == 1u && syn_ack_hdr.window_state == 1ULL,
           "Chiron SYN|ACK acknowledges client seq 0");

    // 5. Step 3 of GCM 3-Way Handshake (+0xE5451B): Client sends ACK (seq=1, ack=1, window=1, flags=0x02)
    const auto ack_pkt = chiron::ChironGcmSession::build_client_datagram(
        session_token, secret_key, GCMPacketType::ControlOrHandshake,
        1u, syn_ack_hdr.seq_num + 1u, 1ULL, GCMControlFlags::ACK);
    ::sendto(client_udp, reinterpret_cast<const char*>(ack_pkt.data()), static_cast<int>(ack_pkt.size()),
             0, reinterpret_cast<const sockaddr*>(&chiron_addr), sizeof(chiron_addr));

    for (int i = 0; i < 10 && chiron_sess.state() != GCMSessionState::Established; ++i) {
        chiron.poll_once();
    }
    verify(chiron_sess.state() == GCMSessionState::Established,
           "Chiron session transitions to Established (3) and queues ClientInInstance Map Bootstrap");
    verify(chiron_sess.subchannel0().pending_reliable_count() == 3u,
           "Chiron queued 0x4F4C (LoadMap), 0x4F4D (SetFlags), and 0x4F50 (TickScale)");

    // 6. Chiron steps Tick #1 and broadcasts SequencedSimulation (0x01) datagram over UDP!
    verify(chiron.step_tick() == 1u, "Chiron broadcast Tick #1 simulation datagram");

    const int sim1_len = ::recvfrom(
        client_udp, reinterpret_cast<char*>(rx_buf.data()), static_cast<int>(rx_buf.size()),
        0, reinterpret_cast<sockaddr*>(&from_addr), &from_len);
    verify(sim1_len > static_cast<int>(GCM_HEADER_SIZE), "Client received Tick #1 SequencedSimulation datagram");

    JAMSubChannel0Tracker client_sub0_rx;
    chiron::DecodedSimulationDatagram decoded_sim1{};
    verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
               std::span<const std::uint8_t>(rx_buf.data(), static_cast<std::size_t>(sim1_len)),
               secret_key, client_sub0_rx, decoded_sim1),
           "Client decoded Tick #1 simulation datagram (Phases 0, 1, 2, 3)");

    verify(decoded_sim1.server_command_frame == 1u, "Phase 0 server_command_frame == 1");
    verify(decoded_sim1.sys39_empty_flag == true, "Phase 1 Sub-Channel 4 empty flag == 1 (+0xC22111)");
    verify(decoded_sim1.subchannel0_messages.size() == 3u, "Phase 1 Sub-Channel 0 delivered all 3 bootstrap messages");
    verify(decoded_sim1.subchannel0_messages[0].full_opcode() == chiron::SimOpcodes::kClientInInstance_LoadMap_0x4F4C,
           "Bootstrap msg[0] is ClientInInstance_0x4F4C (LoadMap)");
    verify(decoded_sim1.subchannel0_messages[1].full_opcode() == chiron::SimOpcodes::kClientInInstance_SetFlags_0x4F4D,
           "Bootstrap msg[1] is ClientInInstance_0x4F4D");
    verify(decoded_sim1.subchannel0_messages[2].full_opcode() == chiron::SimOpcodes::kClientInInstance_TickScale_0x4F50,
           "Bootstrap msg[2] is ClientInInstance_0x4F50");

    // Verify 0x4F4C +0x68 Map Resource ID == 0x08000000000006E8ULL (+0xC65F00)
    const JAMMessageDesc* desc_4f4c = find_jam_message_by_opcode(0x4F4Cu);
    JAMCompactReader r4f4c(decoded_sim1.subchannel0_messages[0].compact_payload);
    JAMObject obj_4f4c{};
    verify(deserialize_jam_schema(r4f4c, desc_4f4c->fields, obj_4f4c), "Deserialize 0x4F4C payload");
    verify(obj_4f4c.get_uint(0x68) == chiron::SimOpcodes::kDefaultPracticeRangeMapId,
           "0x4F4C +0x68 Map Resource ID matches Practice Range (0x08000000000006E8)");

    // Verify Phase 2 & Phase 3 replicated entity IDs (player + 2 bots)
    verify(decoded_sim1.replicated_entities.size() == 3u &&
           decoded_sim1.replicated_entities[0] == 0x40000001u &&
           decoded_sim1.replicated_entities[1] == 0x40000002u &&
           decoded_sim1.replicated_entities[2] == 0x40000003u,
           "Phase 2/3 replicated all 3 ECS entities (0x40000001..0x40000003)");

    // 7. Client sends SequencedSimulation datagram with ClientOutInstance_0x5460 (MapReady),
    //    ClientOutInstance_0x546A (Hero Select), and Sub-Channel 3 client_cmd_frame = 77!
    JAMSubChannel0Tracker client_sub0_tx;
    JAMObject map_ready_msg{};
    map_ready_msg.set_string(0x68, "Estadio_das_Ras");
    verify(client_sub0_tx.queue_outbound_message(0x5460u, map_ready_msg, true), "Client queues 0x5460 MapReady");

    JAMObject select_hero_msg{};
    select_hero_msg.set_uint(0x68, 1u);
    select_hero_msg.set_uint(0x6C, 0u);
    select_hero_msg.set_uint(0x70, 0x02E0000000000004ULL); // Tracer STUHero ID
    verify(client_sub0_tx.queue_outbound_message(0x546Au, select_hero_msg, true), "Client queues 0x546A HeroSelect");

    const auto client_sim_pkt = chiron::ChironGcmSession::build_client_datagram(
        session_token, secret_key, GCMPacketType::SequencedSimulation,
        2u, decoded_sim1.header.seq_num + 1u, 0x03ULL, GCMControlFlags::ACK,
        &client_sub0_tx, 77u);
    ::sendto(client_udp, reinterpret_cast<const char*>(client_sim_pkt.data()), static_cast<int>(client_sim_pkt.size()),
             0, reinterpret_cast<const sockaddr*>(&chiron_addr), sizeof(chiron_addr));

    for (int i = 0; i < 10 && !chiron_sess.client_map_ready(); ++i) {
        chiron.poll_once();
    }
    verify(chiron_sess.client_map_ready(), "Chiron processed ClientOutInstance_0x5460 (MapReady)");
    verify(chiron_sess.selected_hero_id() == 0x02E0000000000004ULL, "Chiron recorded selected Hero STU ID");
    verify(chiron_sess.acked_client_cmd_frame() == 77u, "Chiron updated Sub-Channel 3 acked_client_cmd_frame == 77");
    verify(chiron_sess.subchannel0().in_flight_token_count() == 0u,
           "Chiron sliding-window ACK freed in-flight bootstrap token");

#if defined(_WIN32)
    closesocket(client_udp);
#else
    close(client_udp);
#endif
    chiron.stop();
}

int main() {
    test_gcm_header_and_hmac();
    test_jam_bit_packed_bools_and_0x5078_parity();
    test_all_52_pools_and_371_messages_round_trip();
    test_subchannel0_reliable_retransmission_and_combat_jams();
    test_tcp_24bit_framing_and_assembler();
    test_athena_lobby_handshake_both_roles();
    test_athena_live_loopback_tcp_socket();
    test_chiron_bitstream_primitives();
    test_chiron_ecs_sparse_set_and_damage();
    test_athena_to_chiron_live_udp_handoff_and_simulation();
    std::printf("[PASS] All olympus::codec::v24919, olympus::athena, & olympus::chiron verification suites succeeded.\n");
    return 0;
}
