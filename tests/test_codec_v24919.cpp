#include <algorithm>
#include <array>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "olympus/athena/athena_server.hpp"
#include "olympus/athena/lobby_prejam.hpp"
#include "olympus/chiron/chiron_server.hpp"
#include "olympus/codec/v24919/bitstream.hpp"
#include "olympus/codec/v24919/gcm_udp_header.hpp"
#include "olympus/codec/v24919/hmac_sha1_96.hpp"
#include "olympus/codec/v24919/jam_compact_codec.hpp"
#include "olympus/codec/v24919/jam_schema_db.hpp"
#include "olympus/codec/v24919/jam_transport_framing.hpp"
#include "olympus/codec/v24919/panama_cipher.hpp"
#include "olympus/codec/v24919/sha256.hpp"
#include "olympus/codec/v24919/sim_subchannels.hpp"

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

    // Verify RFC 1321 MD5 ("abc") and RFC 2202 Test Case 2 HMAC-MD5 ("Jefe" -> "what do ya want for nothing?")
    {
        const std::array<std::uint8_t, 3> abc{ 'a', 'b', 'c' };
        std::array<std::uint8_t, MD5_DIGEST_SIZE_BYTES> md5_abc{};
        compute_md5(abc, md5_abc);
        const std::array<std::uint8_t, 16> expected_abc{
            0x90u, 0x01u, 0x50u, 0x98u, 0x3Cu, 0xD2u, 0x4Fu, 0xB0u,
            0xD6u, 0x96u, 0x3Fu, 0x7Du, 0x28u, 0xE1u, 0x7Fu, 0x72u
        };
        verify(md5_abc == expected_abc, "RFC 1321 MD5('abc') digest parity");

        std::array<std::uint8_t, HMAC_MD5_KEY_SIZE> jefe_key{};
        jefe_key[0] = 'J';
        jefe_key[1] = 'e';
        jefe_key[2] = 'f';
        jefe_key[3] = 'e';
        const char* msg_str = "what do ya want for nothing?";
        const auto msg_span = std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(msg_str), 28u);
        std::array<std::uint8_t, HMAC_MD5_96_TAG_SIZE> hmac96_tag{};
        compute_hmac_md5_96(jefe_key, msg_span, hmac96_tag);
        const std::array<std::uint8_t, 12> expected_jefe96{
            0x75u, 0x0Cu, 0x78u, 0x3Eu, 0x6Au, 0xB0u, 0xB5u, 0x03u, 0xEAu, 0xA8u, 0x6Eu, 0x31u
        };
        verify(hmac96_tag == expected_jefe96, "RFC 2202 HMAC-MD5-96 ('Jefe') parity");
    }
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
    // ClientInLobbyInstance (0x6E5D38B1), ClientInLobbyPlayerProgression (0xBD212AB1),
    // ClientOutLobbyPlayerProgression (0xC345520E), and ClientOutLobbyCustomGame (0x0AF5E1B5)
    std::uint8_t idx_out_connect  = 0;
    std::uint8_t idx_in_connect   = 0;
    std::uint8_t idx_in_instance  = 0;
    std::uint8_t idx_in_prog      = 0;
    std::uint8_t idx_out_prog     = 0;
    std::uint8_t idx_out_custom   = 0;
    std::uint8_t idx_in_party     = 0;
    std::uint8_t idx_out_match    = 0;
    for (std::size_t i = 0; i < lobby_pools.size(); ++i) {
        if (lobby_pools[i].protocol_hash == 0xD7D457DDu) idx_out_connect = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0x4E958DAFu) idx_in_connect  = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0x6E5D38B1u) idx_in_instance = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0xBD212AB1u) idx_in_prog     = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0xC345520Eu) idx_out_prog    = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0x0AF5E1B5u) idx_out_custom  = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0xC988E4B3u) idx_in_party    = static_cast<std::uint8_t>(i + 1u);
        if (lobby_pools[i].protocol_hash == 0xECB33337u) idx_out_match   = static_cast<std::uint8_t>(i + 1u);
    }
    verify(idx_out_connect != 0u && idx_in_connect != 0u && idx_in_instance != 0u &&
           idx_in_prog != 0u && idx_out_prog != 0u && idx_out_custom != 0u &&
           idx_in_party != 0u && idx_out_match != 0u,
           "Lobby pool indices found");

    // --------------------------------------------------------------------------
    // Mode A: PassiveListener (Client connects to Athena TCP port -> Client sends Base_0x0002 first)
    // --------------------------------------------------------------------------
    {
        athena::AthenaConfig cfg{};
        cfg.auto_handoff_to_chiron = true;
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

        // 5. Verify Athena queued 0x5014, 0x5015, 0x5017, 0x5018, 0x5EEC, 0x50DC, and 0x5078 (0x5016 is disconnect/exit and must NOT be sent)!
        verify(session.pending_outbound_packets() == 7u,
               "Athena queued 0x5014, 0x5015, 0x5017, 0x5018, 0x5EEC, 0x50DC, and 0x5078");
        std::vector<std::uint8_t> pkt;
        while (session.pop_outbound_wire_packet(pkt)) {
            client_rx.feed_bytes(pkt);
        }

        JAMTcpFrame f_5014{}, f_5015{}, f_5017{}, f_5018{}, f_5eec{}, f_50dc{}, f_5078{};
        verify(client_rx.pop_frame(f_5014, 0u) && f_5014.pool_index == idx_in_connect && f_5014.relative_opcode == 0u,
               "Client receives 0x5014");
        verify(client_rx.pop_frame(f_5015, 0u) && f_5015.pool_index == idx_in_connect && f_5015.relative_opcode == 1u,
               "Client receives 0x5015");
        verify(client_rx.pop_frame(f_5017, 0u) && f_5017.pool_index == idx_in_connect && f_5017.relative_opcode == 3u,
               "Client receives 0x5017");
        verify(client_rx.pop_frame(f_5018, 0u) && f_5018.pool_index == idx_in_connect && f_5018.relative_opcode == 4u,
               "Client receives 0x5018");
        verify(client_rx.pop_frame(f_5eec, 0u) && f_5eec.pool_index == idx_in_prog && f_5eec.relative_opcode == 0u,
               "Client receives 0x5EEC (ClientInLobbyPlayerProgression)");
        verify(client_rx.pop_frame(f_50dc, 0u) && f_50dc.pool_index == idx_in_party && f_50dc.relative_opcode == 0u,
               "Client receives 0x50DC (ClientInLobbyParty)");
        verify(client_rx.pop_frame(f_5078, 0u) && f_5078.pool_index == idx_in_instance && f_5078.relative_opcode == 0u,
               "Client receives 0x5078 (ClientInLobbyInstance)");

        const JAMMessageDesc* desc_50dc = find_jam_message_by_opcode(0x50DCu);
        verify(desc_50dc != nullptr, "Find 0x50DC descriptor");
        JAMCompactReader r50dc(f_50dc.compact_payload);
        JAMObject decoded_50dc{};
        verify(deserialize_jam_schema(r50dc, desc_50dc->fields, decoded_50dc) && r50dc.remaining() == 0u,
               "Client deserializes Athena 0x50DC cleanly");
        const auto* party_members = decoded_50dc.get_array(0x78u);
        verify(party_members != nullptr && party_members->size() == 1u,
               "0x50DC contains 1 solo party member");
        const auto* member_obj = std::get_if<JAMObject>(&(*party_members)[0]);
        verify(member_obj != nullptr &&
               member_obj->get_bool(0x10u) == true &&
               member_obj->get_uint(0x11u) == 6u &&
               member_obj->get_struct(0x30u) != nullptr &&
               member_obj->get_struct(0x30u)->get_uint(0x00u) == 0x1111222233334444ull &&
               member_obj->get_struct(0x30u)->get_uint(0x08u) == 0x5555666677778888ull,
               "0x50DC member is solo party leader (+0x10=true, +0x11=6) with matching player UUID");

        const JAMMessageDesc* desc_5eec = find_jam_message_by_opcode(0x5EECu);
        verify(desc_5eec != nullptr, "Find 0x5EEC descriptor");
        JAMCompactReader r5eec(f_5eec.compact_payload);
        JAMObject decoded_5eec{};
        verify(deserialize_jam_schema(r5eec, desc_5eec->fields, decoded_5eec) && r5eec.remaining() == 0u,
               "Client deserializes Athena 0x5EEC cleanly");
        const JAMObject* prog_state = decoded_5eec.get_struct(0x68u);
        const JAMObject* hero_prog  = decoded_5eec.get_struct(0x90u);
        verify(prog_state != nullptr && prog_state->get_bool(0x00u) == true &&
               prog_state->get_array(0x10u) != nullptr && prog_state->get_array(0x10u)->empty(),
               "0x5EEC sets tutorial_dialog_dismissed=true (+0x148) with empty milestone list");
        verify(hero_prog != nullptr && hero_prog->get_array(0x00u) != nullptr &&
               hero_prog->get_array(0x00u)->empty(),
               "0x5EEC sets empty hero progression list");
    }

    // --------------------------------------------------------------------------
    // Mode C: Default Main-Menu-First Flow (auto_handoff_to_chiron=false)
    // --------------------------------------------------------------------------
    {
        athena::AthenaConfig cfg{};
        cfg.auto_handoff_to_chiron = false;
        athena::AthenaJamSession session(cfg, athena::AthenaSessionRole::PassiveListener);

        const auto client_id = athena::JAMConnectionId::make(
            athena::JAMConnectionId::kResourceClient, 0x01u, 43u, 0x7F000001u, 13000u, 1235u);
        verify(session.feed_incoming_bytes(build_client_wire_frame(
                   0u, 0x0002u, athena::build_base_0x0002_hello(client_id, lobby_pools))),
               "MainMenu: client Base_0x0002");
        std::vector<std::uint8_t> pkt;
        verify(session.pop_outbound_wire_packet(pkt), "MainMenu: pop Base_0x0002");
        verify(session.feed_incoming_bytes(build_client_wire_frame(0u, 0x0003u, {})),
               "MainMenu: client Base_0x0003");

        JAMObject msg_5528{};
        msg_5528.set_string(0x68, "Mei#24919");
        JAMObject bgs_ids{};
        bgs_ids.set_int(0x00, 1ll);
        bgs_ids.set_int(0x08, 1ll);
        msg_5528.set_struct(0x78, std::move(bgs_ids));
        msg_5528.set_uint(0x88, 24919u);
        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_connect, 0x5528u, msg_5528)),
               "MainMenu: Athena accepts 0x5528");
        verify(session.state() == athena::AthenaSessionState::LobbyConnected,
               "MainMenu: stays in LobbyConnected without immediate 0x5078");
        verify(session.pending_outbound_packets() == 6u,
               "MainMenu: queues 0x5014, 0x5015, 0x5017, 0x5018, 0x5EEC, 0x50DC");
        while (session.pop_outbound_wire_packet(pkt)) {}

        // ClientOutLobbyPlayerProgression_0x5E88 must be handled gracefully and sync 0x5EEC
        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_prog, 0x5E88u, {})),
               "MainMenu: Athena handles ClientOutLobbyPlayerProgression_0x5E88");
        verify(session.state() == athena::AthenaSessionState::LobbyConnected,
               "MainMenu: stays LobbyConnected after 0x5E88");
        verify(session.pending_outbound_packets() == 1u,
               "MainMenu: queues 0x5EEC sync in response to 0x5E88");
        JAMTcpStreamAssembler rx_ack;
        verify(session.pop_outbound_wire_packet(pkt), "MainMenu: pop 0x5EEC ack");
        rx_ack.feed_bytes(pkt);
        JAMTcpFrame f_ack{};
        verify(rx_ack.pop_frame(f_ack, 0u) && f_ack.pool_index == idx_in_prog && f_ack.relative_opcode == 0u,
               "MainMenu: ack frame is 0x5EEC");

        // Later manual CustomGame/Tutorial request (0x5DC1 +0x68=4) transitions to Chiron
        JAMObject req_5dc1{};
        req_5dc1.set_uint(0x68u, 4u);
        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_custom, 0x5DC1u, req_5dc1)),
               "MainMenu: Athena handles manual 0x5DC1 (+0x68=4)");
        verify(session.state() == athena::AthenaSessionState::InstanceHandedOff,
               "MainMenu: transitions to InstanceHandedOff on explicit 0x5DC1");
        std::vector<athena::IssuedInstanceHandoff> handoffs;
        session.drain_issued_handoffs(handoffs);
        verify(handoffs.size() == 1u && handoffs[0].map_id == 0x0800000000000661ULL,
               "MainMenu: 0x5DC1 (+0x68=4) records Tutorial_Final map_id");
    }

    // --------------------------------------------------------------------------
    // Mode D: Clicking PLAY on Main Menu (ClientOutLobbyMatchmaking_0x55F0 -> 0x5078)
    // --------------------------------------------------------------------------
    {
        athena::AthenaConfig cfg{};
        cfg.auto_handoff_to_chiron = false;
        athena::AthenaJamSession session(cfg, athena::AthenaSessionRole::PassiveListener);

        const auto client_id = athena::JAMConnectionId::make(
            athena::JAMConnectionId::kResourceClient, 0x01u, 44u, 0x7F000001u, 13000u, 1236u);
        verify(session.feed_incoming_bytes(build_client_wire_frame(
                   0u, 0x0002u, athena::build_base_0x0002_hello(client_id, lobby_pools))),
               "PlayBtn: client Base_0x0002");
        std::vector<std::uint8_t> pkt;
        verify(session.pop_outbound_wire_packet(pkt), "PlayBtn: pop Base_0x0002");
        verify(session.feed_incoming_bytes(build_client_wire_frame(0u, 0x0003u, {})),
               "PlayBtn: client Base_0x0003");

        JAMObject msg_5528{};
        msg_5528.set_string(0x68, "Soldier76#24919");
        msg_5528.set_uint(0x88, 24919u);
        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_connect, 0x5528u, msg_5528)),
               "PlayBtn: Athena accepts 0x5528");
        while (session.pop_outbound_wire_packet(pkt)) {}

        // Client clicks PLAY -> Node 1 (STU 0x4B33A20A -> +0xDA2200 -> +0xC87220) sends 0x55F0
        JAMObject req_55f0{};
        req_55f0.set_bool(0x78u, false);
        verify(session.feed_incoming_bytes(build_client_wire_frame(idx_out_match, 0x55F0u, req_55f0)),
               "PlayBtn: Athena handles ClientOutLobbyMatchmaking_0x55F0");
        verify(session.state() == athena::AthenaSessionState::InstanceHandedOff,
               "PlayBtn: transitions to InstanceHandedOff on 0x55F0");
        std::vector<athena::IssuedInstanceHandoff> handoffs;
        session.drain_issued_handoffs(handoffs);
        verify(handoffs.size() == 1u && handoffs[0].map_id == 0ULL,
               "PlayBtn: 0x55F0 issues Chiron handoff with default map_id");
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
    cfg.bind_address           = "127.0.0.1";
    cfg.auto_handoff_to_chiron = true;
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

    // 3. Read all 8 wire frames sent by AthenaServer (Base_0x0002, 0x5014, 0x5015, 0x5017, 0x5018, 0x5EEC, 0x50DC, 0x5078)
    JAMTcpStreamAssembler rx_assembler;
    std::vector<JAMTcpFrame> rx_frames;
    std::array<std::uint8_t, 4096> buf{};
    while (rx_frames.size() < 8u) {
        server.poll_once();
        const int n = ::recv(client_sock, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
        verify(n > 0, "Receive AthenaServer TCP frames on client socket");
        rx_assembler.feed_bytes(std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
        JAMTcpFrame f{};
        while (rx_assembler.pop_frame(f, 0u)) {
            rx_frames.push_back(std::move(f));
        }
    }
    verify(rx_frames.size() == 8u, "Client received all 8 TCP JAM frames from AthenaServer over loopback socket");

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
    chiron_cfg.udp_port       = 0u;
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
           "Chiron queued 0x4F4C (LoadMap), 0x4F4D (SetFlags), and 0x4F51 (TickScale)");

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
    verify(decoded_sim1.subchannel0_messages[2].full_opcode() == chiron::SimOpcodes::kClientInInstance_TickScale_0x4F51,
           "Bootstrap msg[2] is ClientInInstance_0x4F51");
    {
        JAMCompactReader r_4f51(decoded_sim1.subchannel0_messages[2].compact_payload);
        JAMObject obj_4f51{};
        const JAMMessageDesc* d_4f51 = find_jam_message_by_opcode(chiron::SimOpcodes::kClientInInstance_TickScale_0x4F51);
        verify(d_4f51 != nullptr && deserialize_jam_schema(r_4f51, d_4f51->fields, obj_4f51),
               "Deserialize 0x4F51 TickScale");
        verify(obj_4f51.get_float(0x68u, 0.0) == 1.0, "Bootstrap 0x4F51 +0x68 Float32LE TickScale == 1.0");
    }

    // Verify 0x4F4C +0x68 Map Resource ID == 0x0800000000000661ULL (Maps\Tutorial\Tutorial_Final, +0xC65F00)
    const JAMMessageDesc* desc_4f4c = find_jam_message_by_opcode(0x4F4Cu);
    JAMCompactReader r4f4c(decoded_sim1.subchannel0_messages[0].compact_payload);
    JAMObject obj_4f4c{};
    verify(deserialize_jam_schema(r4f4c, desc_4f4c->fields, obj_4f4c), "Deserialize 0x4F4C payload");
    verify(obj_4f4c.get_uint(0x68) == chiron::SimOpcodes::kDefaultPracticeRangeMapId,
           "0x4F4C +0x68 Map Resource ID matches Tutorial_Final (0x0800000000000661)");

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

    // 8. Client sends 0x5468 clock sync ping and Chiron replies with 0x4F50 (>= 4 timestamps)
    const std::size_t rel_before_clock = chiron_sess.subchannel0().pending_reliable_count();
    JAMObject clock_ping{};
    clock_ping.set_uint(0x68u, 42u);
    clock_ping.set_array(0x70u, {JAMScalarValue{1000ull}, JAMScalarValue{2000ull}});
    verify(client_sub0_tx.queue_outbound_message(chiron::SimOpcodes::kClientOutInstance_ClockSync_0x5468, clock_ping, true),
           "Client queues 0x5468 ClockSync");
    const auto client_clock_pkt = chiron::ChironGcmSession::build_client_datagram(
        session_token, secret_key, GCMPacketType::SequencedSimulation,
        3u, decoded_sim1.header.seq_num + 1u, 0x03ULL, GCMControlFlags::ACK,
        &client_sub0_tx, 78u);
    ::sendto(client_udp, reinterpret_cast<const char*>(client_clock_pkt.data()),
             static_cast<int>(client_clock_pkt.size()),
             0, reinterpret_cast<const sockaddr*>(&chiron_addr), sizeof(chiron_addr));

    for (int i = 0; i < 10 && chiron_sess.ack_num() < 4u; ++i) {
        chiron.poll_once();
    }
    verify(chiron_sess.ack_num() == 4u &&
               chiron_sess.subchannel0().pending_reliable_count() == rel_before_clock + 1u,
           "Chiron received seq=3 (0x5468) and queued 0x4F50 ClockSync reply");
    verify(chiron.step_tick() == 1u, "Chiron broadcast Tick #2 with 0x4F50 ClockSync reply");

    const int sim2_len = ::recvfrom(
        client_udp, reinterpret_cast<char*>(rx_buf.data()), static_cast<int>(rx_buf.size()),
        0, reinterpret_cast<sockaddr*>(&from_addr), &from_len);
    verify(sim2_len > static_cast<int>(GCM_HEADER_SIZE), "Client received Tick #2 simulation datagram");
    chiron::DecodedSimulationDatagram decoded_sim2{};
    verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
               std::span<const std::uint8_t>(rx_buf.data(), static_cast<std::size_t>(sim2_len)),
               secret_key, client_sub0_rx, decoded_sim2),
           "Client decoded Tick #2 simulation datagram");
    const codec::v24919::JAMUdpQueuedMessage* msg_4f50 = nullptr;
    for (const auto& qm : decoded_sim2.subchannel0_messages) {
        if (qm.full_opcode() == chiron::SimOpcodes::kClientInInstance_ClockSync_0x4F50) {
            msg_4f50 = &qm;
            break;
        }
    }
    verify(msg_4f50 != nullptr, "Tick #2 delivered ClientInInstance_0x4F50 ClockSync reply");
    {
        JAMCompactReader r_4f50(msg_4f50->compact_payload);
        JAMObject obj_4f50{};
        const JAMMessageDesc* d_4f50 = find_jam_message_by_opcode(chiron::SimOpcodes::kClientInInstance_ClockSync_0x4F50);
        verify(d_4f50 != nullptr && deserialize_jam_schema(r_4f50, d_4f50->fields, obj_4f50),
               "Deserialize 0x4F50 ClockSync");
        const auto* ts_arr = obj_4f50.get_array(0x70u);
        verify(obj_4f50.get_uint(0x68u, 0u) == 42u && ts_arr != nullptr && ts_arr->size() >= 4u,
               "0x4F50 ClockSync echoed token 42 and returned >= 4 timestamps");
    }

#if defined(_WIN32)
    closesocket(client_udp);
#else
    close(client_udp);
#endif
    chiron.stop();
}

static void test_sim_subchannels_and_usercmd_parity() {
    // 1. Varint {8,16,32} (+0x10707E0), {16,24,32} (+0x1070590), & zig-zag signed delta
    {
        BitStreamWriter w;
        const std::uint32_t v8[]  = {0u, 255u, 256u, 65535u, 65536u, 0xCAFEBABEu};
        const std::uint32_t v16[] = {0u, 65535u, 65536u, 0xFFFFFFu, 0x1000000u, 0x89ABCDEFu};
        const std::int32_t  s32[] = {0, 1, -1, 127, -128, 30000, -30000, -2147483647, 2147483647};

        for (std::uint32_t x : v8) verify(write_varint_8_16_32(w, x), "write_varint_8_16_32");
        for (std::uint32_t x : v16) verify(write_varint_16_24_32(w, x), "write_varint_16_24_32");
        for (std::int32_t x : s32) verify(write_signed_varint_delta(w, x), "write_signed_varint_delta");

        BitStreamReader r(w.bytes());
        for (std::uint32_t expected : v8) {
            std::uint32_t actual = 0;
            verify(read_varint_8_16_32(r, actual) && actual == expected, "read_varint_8_16_32");
        }
        for (std::uint32_t expected : v16) {
            std::uint32_t actual = 0;
            verify(read_varint_16_24_32(r, actual) && actual == expected, "read_varint_16_24_32");
        }
        for (std::int32_t expected : s32) {
            std::int32_t actual = 0;
            verify(read_signed_varint_delta(r, actual) && actual == expected, "read_signed_varint_delta");
        }
    }

    // 2. C2S Sub-Channel 3 SimUserCmdBatch (+0xC25260 -> +0x100F1C0)
    {
        BitStreamWriter empty_w;
        SimUserCmdBatch empty_in{};
        verify(write_subchannel3_usercmd_batch(empty_w, empty_in), "Write empty UserCmd batch");
        verify(empty_w.bit_offset() == 1u, "Empty UserCmd batch is 1 bit");

        SimUserCmdBatch batch_in{};
        batch_in.has_payload         = true;
        batch_in.subtick_time_offset = 420u;

        SimUserCmd c0{};
        c0.command_frame  = 100u;
        c0.aim_yaw_q16    = quantize_angle_i16(0.5f);
        c0.aim_pitch_q16  = quantize_angle_i16(-0.25f);
        c0.move_right     = -64;
        c0.move_forward   = 127;
        c0.buttons        = UserCmdButtons::kPrimaryFire | UserCmdButtons::kJump;
        c0.checksum_or_seq = 0x1122u;

        SimUserCmd c1 = c0;
        c1.command_frame = 101u; // delta_flags == 0x00 (all input fields unchanged -> 0 field bytes!)
        SimUserCmd c2 = c0;
        c2.command_frame = 104u;
        c2.buttons       = UserCmdButtons::kAbility1; // delta_flags == 0x10 (only u16 buttons!)

        batch_in.cmds = {c0, c1, c2};

        BitStreamWriter w;
        verify(write_subchannel3_usercmd_batch(w, batch_in), "Write 3-cmd UserCmd batch");
        verify(w.write_bits(0x55u, 8u), "Sentinel after UserCmd batch");

        BitStreamReader r(w.bytes());
        SimUserCmdBatch batch_out{};
        verify(read_subchannel3_usercmd_batch(r, batch_out), "Read 3-cmd UserCmd batch");
        verify(batch_out.has_payload && batch_out.subtick_time_offset == 420u, "UserCmd subtick offset");
        verify(batch_out.cmds.size() == 3u, "UserCmd count");
        verify(batch_out.cmds[0].command_frame == 100u &&
                   batch_out.cmds[1].command_frame == 101u &&
                   batch_out.cmds[2].command_frame == 104u,
               "UserCmd frame numbers");
        verify(batch_out.cmds[1].delta_flags == 0x00u &&
                   batch_out.cmds[2].delta_flags == 0x10u,
               "UserCmd delta_flags match +0x100F1C0 bitmask");
        verify(std::abs(dequantize_angle_i16(batch_out.cmds[0].aim_yaw_q16) - 0.5f) < 1e-3f &&
                   batch_out.cmds[1].aim_yaw_q16 == c0.aim_yaw_q16 &&
                   batch_out.cmds[1].move_right == -64 &&
                   batch_out.cmds[1].checksum_or_seq == 0x1122u &&
                   batch_out.cmds[2].move_forward == 127,
               "UserCmd baseline and delta inheritance");
        verify(batch_out.cmds[0].buttons == (UserCmdButtons::kPrimaryFire | UserCmdButtons::kJump) &&
                   batch_out.cmds[1].buttons == (UserCmdButtons::kPrimaryFire | UserCmdButtons::kJump) &&
                   batch_out.cmds[2].buttons == UserCmdButtons::kAbility1,
               "UserCmd buttons");

        std::uint64_t sentinel = 0;
        verify(r.read_bits(8u, sentinel) && sentinel == 0x55u, "Exact bit alignment after UserCmd batch");

        // Verify hand-built native +0xC253D0 -> +0x100F1C0 bitstream (2 cmds: cmd0 full without delta byte, cmd1 delta=0x14 move_right+buttons)
        BitStreamWriter raw_inner;
        verify(write_u16(raw_inner, 17u) && write_u8(raw_inner, 2u) &&
                   write_u32(raw_inner, 500u) &&
                   write_i16(raw_inner, -1234) && write_i16(raw_inner, 567) &&
                   write_i8(raw_inner, -127) && write_i8(raw_inner, 100) &&
                   write_u16(raw_inner, 0x0001u) && write_u8(raw_inner, 3u) &&
                   write_u16(raw_inner, 0xABCDu) &&
                   write_u32(raw_inner, 501u) && write_u8(raw_inner, 0x14u) &&
                   write_i8(raw_inner, 64) && write_u16(raw_inner, 0x0008u),
               "Construct raw native +0x100F1C0 batch");
        BitStreamWriter native_pkt;
        verify(native_pkt.write_bit(true) && write_u32(native_pkt, static_cast<std::uint32_t>(raw_inner.bit_offset())),
               "Write native SubCh3 header");
        for (std::size_t bi = 0; bi < raw_inner.bit_offset(); ++bi) {
            const bool b = ((raw_inner.bytes()[bi >> 3u] >> (bi & 7u)) & 1u) != 0u;
            verify(native_pkt.write_bit(b), "Copy native inner bit");
        }
        verify(native_pkt.write_bits(0xA5u, 8u), "Write trailing byte");
        BitStreamReader nr(native_pkt.bytes());
        SimUserCmdBatch native_out{};
        verify(read_subchannel3_usercmd_batch(nr, native_out), "Decode native +0x100F1C0 batch");
        std::uint64_t nr_tail = 0;
        verify(native_out.cmds.size() == 2u &&
                   native_out.cmds[0].command_frame == 500u &&
                   native_out.cmds[0].aim_yaw_q16 == -1234 &&
                   native_out.cmds[0].move_right == -127 &&
                   native_out.cmds[1].command_frame == 501u &&
                   native_out.cmds[1].aim_yaw_q16 == -1234 &&
                   native_out.cmds[1].move_right == 64 &&
                   native_out.cmds[1].move_forward == 100 &&
                   native_out.cmds[1].buttons == 0x0008u &&
                   native_out.cmds[1].checksum_or_seq == 0xABCDu &&
                   nr.read_bits(8u, nr_tail) && nr_tail == 0xA5u,
               "Native +0x100F1C0 field inheritance and exact bit alignment");
    }

    // 3. S2C Sub-Channel 1 Statescript Mirror (+0xD16770)
    {
        SubCh1StatescriptDelta s1{};
        s1.has_update         = true;
        s1.tick0              = 70000u;
        s1.delta_tick         = 12u;
        s1.has_owner          = true;
        s1.owner_id           = 0x1234u;
        s1.owner_flag         = true;
        s1.payload_bit_length = 13u;
        s1.payload_bytes      = {0xA5u, 0x1Bu};

        BitStreamWriter w;
        verify(write_subchannel1_delta(w, s1), "Write SubCh1");
        verify(w.write_bits(0x3Cu, 6u), "Sentinel after SubCh1");

        BitStreamReader r(w.bytes());
        SubCh1StatescriptDelta s1_out{};
        verify(read_subchannel1_delta(r, s1_out), "Read SubCh1");
        verify(s1_out.has_update && s1_out.tick0 == 70000u && s1_out.delta_tick == 12u, "SubCh1 ticks");
        verify(s1_out.has_owner && s1_out.owner_id == 0x1234u && s1_out.owner_flag, "SubCh1 owner");
        verify(s1_out.payload_bit_length == 13u &&
                   s1_out.payload_bytes[0] == 0xA5u &&
                   (s1_out.payload_bytes[1] & 0x1Fu) == 0x1Bu,
               "SubCh1 partial-byte bit payload");

        std::uint64_t sentinel = 0;
        verify(r.read_bits(6u, sentinel) && sentinel == 0x3Cu, "Exact alignment after SubCh1");
    }

    // 4. S2C Sub-Channel 2 (Projectile chain + Comp27), Sub-Channel 3 (MovDelta), Sub-Channel 4 (Spawn/Sync/Delete)
    {
        SubCh2Delta s2{};
        s2.has_events = true;
        s2.events.push_back(SubCh2ProjectileEvent{
            0x40000001u, 1u, 0x40000002u, 1.0f, 2.0f, 3.0f, 0.0f, 0.0f, 1.0f, 55u});
        s2.has_comp27               = true;
        s2.comp27.ability_flags     = 0x7u;
        s2.comp27.ammo_count        = 39u;
        s2.comp27.max_ammo          = 40u;
        s2.comp27.cooldown_remaining_sec = 0.125f;

        MovementWireState base_mv{};
        base_mv.pos_x = 1.0f;
        base_mv.pos_z = 2.0f;
        base_mv.rot_w = 1.0f;
        base_mv.command_frame = 10u;

        SubCh3MovementDelta s3_mv{};
        s3_mv.has_movstate      = true;
        s3_mv.has_baseline_tick = true;
        s3_mv.baseline_tick     = 10u;
        s3_mv.state             = base_mv;
        s3_mv.state.pos_z       = 2.25f;
        s3_mv.state.vel_z       = 5.5f;
        s3_mv.state.move_flags  = 3u;
        s3_mv.state.command_frame = 15u;

        SubCh4Delta s4_del{};
        s4_del.mode = SubCh4EntityMode::Delete;

        BitStreamWriter w;
        verify(write_subchannel2_delta(w, s2), "Write SubCh2");
        verify(write_subchannel3_movement_delta(w, s3_mv, base_mv), "Write SubCh3");
        verify(write_subchannel4_delta(w, s4_del), "Write SubCh4 Delete");
        const std::size_t bits_before_del = w.bit_offset();
        verify(w.write_bits(0x9Au, 8u), "Sentinel after SubCh4 Delete");

        BitStreamReader r(w.bytes());
        SubCh2Delta s2_out{};
        SubCh3MovementDelta s3_out{};
        SubCh4Delta s4_out{};
        verify(read_subchannel2_delta(r, s2_out), "Read SubCh2");
        verify(s2_out.has_events && s2_out.events.size() == 1u &&
                   s2_out.events[0].target_entity_id == 0x40000002u,
               "SubCh2 event round-trip");
        verify(s2_out.has_comp27 && s2_out.comp27.ammo_count == 39u &&
                   s2_out.comp27.ability_flags == 0x7u,
               "SubCh2 comp27 round-trip");

        verify(read_subchannel3_movement_delta(r, base_mv, s3_out), "Read SubCh3");
        verify(s3_out.has_movstate && s3_out.has_baseline_tick && s3_out.baseline_tick == 10u,
               "SubCh3 header");
        verify(std::abs(s3_out.state.pos_z - 2.25f) < 1e-3f &&
                   std::abs(s3_out.state.vel_z - 5.5f) < 1e-3f &&
                   s3_out.state.move_flags == 3u &&
                   s3_out.state.command_frame == 15u,
               "SubCh3 delta movement reconstruction");

        const std::size_t pos_before_del = r.bit_offset();
        verify(read_subchannel4_delta(r, s4_out), "Read SubCh4 Delete");
        verify(s4_out.mode == SubCh4EntityMode::Delete, "SubCh4 Delete mode");
        verify(r.bit_offset() - pos_before_del == 2u, "SubCh4 Delete has NO 14-bit length field");
        (void)bits_before_del;

        std::uint64_t sentinel = 0;
        verify(r.read_bits(8u, sentinel) && sentinel == 0x9Au, "Sentinel after SubCh4 Delete");
    }
}

static void test_chiron_64tick_delta_compression_and_combat_loop() {
    athena::AthenaServer athena{};
    std::array<std::uint8_t, HMAC_SHA1_KEY_SIZE> hmac_key{};
    for (std::size_t i = 0; i < hmac_key.size(); ++i) {
        hmac_key[i] = static_cast<std::uint8_t>(0x30u + i);
    }
    const std::uint32_t session_token = 0x05551234u;

    chiron::ChironConfig cfg{};
    cfg.bind_address             = "127.0.0.1";
    cfg.udp_port                 = 0u;
    cfg.tick_rate_hz             = 62.5;
    cfg.auto_spawn_on_hero_select = true;
    cfg.practice_range_bot_count = 1u;

    chiron::ChironServer chiron(cfg);
    chiron::ChironGcmSession& sess = chiron.register_expected_session(session_token, hmac_key, 1u);
    verify(chiron.start_listening(0u), "Start Unit4 Chiron UDP socket");

#if defined(_WIN32)
    SOCKET client_udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    verify(client_udp != INVALID_SOCKET, "Create Unit4 UDP client socket");
    u_long nb = 1;
    ioctlsocket(client_udp, FIONBIO, &nb);
#else
    int client_udp = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    verify(client_udp >= 0, "Create Unit4 UDP client socket");
#endif

    sockaddr_in srv_addr{};
    srv_addr.sin_family = AF_INET;
    srv_addr.sin_port   = htons(chiron.bound_port());
    ::inet_pton(AF_INET, "127.0.0.1", &srv_addr.sin_addr);

    auto send_pkt = [&](const std::vector<std::uint8_t>& p) {
        (void)::sendto(
            client_udp,
            reinterpret_cast<const char*>(p.data()),
            static_cast<int>(p.size()),
            0,
            reinterpret_cast<const sockaddr*>(&srv_addr),
            sizeof(srv_addr));
    };

    auto recv_latest = [&](std::vector<std::uint8_t>& out_pkt) -> bool {
        std::array<std::uint8_t, GCM_MAX_WIRE_MTU> buf{};
        const int r = ::recvfrom(client_udp, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0, nullptr, nullptr);
        if (r <= 0) return false;
        out_pkt.assign(buf.begin(), buf.begin() + r);
        return true;
    };

    std::uint32_t cli_seq     = 1u;
    std::uint32_t cli_ack     = 0u;
    std::uint64_t cli_win     = 0u;
    auto record_srv_seq = [&](std::uint32_t srv_seq) {
        if (cli_ack == 0u || srv_seq >= cli_ack) {
            const std::uint32_t shift = (cli_ack == 0u) ? 64u : (srv_seq - cli_ack + 1u);
            cli_win = (shift >= 64u) ? 1ULL : ((cli_win << shift) | 1ULL);
            cli_ack = srv_seq + 1u;
        } else {
            const std::uint32_t k = (cli_ack - 1u) - srv_seq;
            if (k < 64u) cli_win |= (1ULL << k);
        }
    };

    // 1. 3-way GCM UDP Handshake
    send_pkt(chiron::ChironGcmSession::build_client_datagram(
        session_token, hmac_key, GCMPacketType::ControlOrHandshake,
        cli_seq++, 0u, 0u, GCMControlFlags::SYN));
    for (int i = 0; i < 10; ++i) (void)chiron.poll_once();

    std::vector<std::uint8_t> pkt_syn_ack;
    verify(recv_latest(pkt_syn_ack), "Receive SYN|ACK");
    NativeGCMUdpHeader syn_ack_hdr{};
    std::memcpy(&syn_ack_hdr, pkt_syn_ack.data(), sizeof(syn_ack_hdr));
    record_srv_seq(syn_ack_hdr.seq_num);

    // 2. Complete ACK + send MapReady (0x5460) + HeroSelect (0x546A)
    send_pkt(chiron::ChironGcmSession::build_client_datagram(
        session_token, hmac_key, GCMPacketType::ControlOrHandshake,
        cli_seq++, cli_ack, cli_win, GCMControlFlags::ACK));
    for (int i = 0; i < 10; ++i) (void)chiron.poll_once();

    JAMSubChannel0Tracker client_sub0_tx{};
    JAMSubChannel0Tracker client_sub0_rx{};
    chiron::ClientReplicationTracker client_tracker{};

    JAMObject msg_map_ready{};
    msg_map_ready.set_string(0x68u, "PracticeRange");
    verify(client_sub0_tx.queue_outbound_message(chiron::SimOpcodes::kClientOutInstance_MapReady_0x5460, msg_map_ready, true),
           "Queue MapReady");
    JAMObject msg_hero{};
    JAMObject h_sub{};
    h_sub.set_int(0x00u, 1);
    msg_hero.set_struct(0x68u, std::move(h_sub));
    msg_hero.set_uint(0x6Cu, 0u);
    msg_hero.set_uint(0x70u, chiron::SimOpcodes::kDefaultHeroTracerId);
    verify(client_sub0_tx.queue_outbound_message(chiron::SimOpcodes::kClientOutInstance_HeroSelect_0x546A, msg_hero, true),
           "Queue HeroSelect");

    send_pkt(chiron::ChironGcmSession::build_client_datagram(
        session_token, hmac_key, GCMPacketType::SequencedSimulation,
        cli_seq++, cli_ack, cli_win, GCMControlFlags::ACK, &client_sub0_tx, nullptr));
    for (int i = 0; i < 10; ++i) (void)chiron.poll_once();

    verify(sess.client_map_ready() && sess.match_actors_spawned(), "Match flow auto-spawn triggered");
    const chiron::EntityId player_id = sess.player_entity_id();
    verify(player_id != 0u && chiron.world().active_entities().size() == 2u,
           "Auto-spawned player + 1 Practice Range bot");
    const chiron::EntityId bot_id = (chiron.world().active_entities()[0] == player_id)
                                        ? chiron.world().active_entities()[1]
                                        : chiron.world().active_entities()[0];

    // 3. Tick 1: Receive bootstrap + 0x61A8/0x61B1 + SubCh4 Spawns, then ACK tick 1
    verify(chiron.step_tick() == 1u, "Step tick 1");
    std::vector<std::uint8_t> dgram1;
    verify(recv_latest(dgram1), "Receive tick 1 datagram");
    chiron::DecodedSimulationDatagram dec1{};
    verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
               dgram1, hmac_key, client_sub0_rx, client_tracker, dec1),
           "Decode tick 1 datagram");
    record_srv_seq(dec1.header.seq_num);

    bool saw_61a8 = false, saw_61b1 = false;
    for (const auto& m : dec1.subchannel0_messages) {
        if (m.full_opcode() == chiron::SimOpcodes::kClientInCombat_GameSetup_0x61A8) saw_61a8 = true;
        if (m.full_opcode() == chiron::SimOpcodes::kClientInCombat_RoundState_0x61B1) saw_61b1 = true;
    }
    verify(saw_61a8 && saw_61b1, "Match flow emitted 0x61A8 GameSetup & 0x61B1 RoundState");
    verify(dec1.per_entity_deltas.size() == 2u &&
               (dec1.per_entity_deltas[0].channel_mask & (1u << 4u)) != 0u &&
               dec1.per_entity_deltas[0].subch4.mode == SubCh4EntityMode::Spawn,
           "Tick 1 replicated SubCh4 Spawn for player & bot");

    // Client ACKs tick 1 so server advances client_last_acked_tick_ = 1
    send_pkt(chiron::ChironGcmSession::build_client_datagram(
        session_token, hmac_key, GCMPacketType::ControlOrHandshake,
        cli_seq++, cli_ack, cli_win, GCMControlFlags::ACK));
    for (int i = 0; i < 10; ++i) (void)chiron.poll_once();
    verify(sess.client_last_acked_tick() == 1u, "64-tick delta baseline updated to tick 1");

    // 4. Tick 2 (Idle): zero movement, zero shots -> ch_mask MUST be 0 on both entities!
    verify(chiron.step_tick() == 1u, "Step idle tick 2");
    std::vector<std::uint8_t> dgram2;
    verify(recv_latest(dgram2), "Receive tick 2 datagram");
    chiron::DecodedSimulationDatagram dec2{};
    verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
               dgram2, hmac_key, client_sub0_rx, client_tracker, dec2),
           "Decode tick 2 datagram");
    record_srv_seq(dec2.header.seq_num);
    verify(dec2.per_entity_deltas.size() == 2u &&
               dec2.per_entity_deltas[0].channel_mask == 0u &&
               dec2.per_entity_deltas[1].channel_mask == 0u,
           "64-tick delta compression emits ch_mask==0 when entity state is unchanged");

    // 5. Combat Loop: Aim along +Z at bot at (0,0,12), move forward & fire 5 hits (5 * 40 = 200 dmg)
    std::uint32_t next_cmd = 1u;
    bool saw_damage_61a9 = false, saw_elim_61ab = false, saw_shot_subch2 = false, saw_mov_subch3 = false;
    bool saw_bot_hp_160 = false;

    for (int step = 0; step < 45 && !saw_elim_61ab; ++step) {
        SimUserCmdBatch batch{};
        batch.has_payload = true;
        SimUserCmd cmd{};
        cmd.command_frame = next_cmd++;
        cmd.aim_yaw_q16   = quantize_angle_i16(0.0f);
        cmd.aim_pitch_q16 = quantize_angle_i16(0.0f);
        cmd.move_forward  = 127;
        cmd.buttons       = UserCmdButtons::kPrimaryFire;
        batch.cmds.push_back(cmd);

        send_pkt(chiron::ChironGcmSession::build_client_datagram(
            session_token, hmac_key, GCMPacketType::SequencedSimulation,
            cli_seq++, cli_ack, cli_win, GCMControlFlags::ACK, nullptr, &batch));
        for (int i = 0; i < 5; ++i) (void)chiron.poll_once();

        verify(chiron.step_tick() == 1u, "Step combat tick");
        std::vector<std::uint8_t> dgram;
        verify(recv_latest(dgram), "Receive combat tick datagram");
        chiron::DecodedSimulationDatagram dec{};
        verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
                   dgram, hmac_key, client_sub0_rx, client_tracker, dec),
               "Decode combat tick datagram");
        record_srv_seq(dec.header.seq_num);

        for (const auto& m : dec.subchannel0_messages) {
            if (m.full_opcode() == chiron::SimOpcodes::kClientInCombat_Damage_0x61A9) saw_damage_61a9 = true;
            if (m.full_opcode() == chiron::SimOpcodes::kClientInCombat_Elimination_0x61AB) saw_elim_61ab = true;
        }
        for (const auto& d : dec.per_entity_deltas) {
            if (d.entity_id == player_id &&
                (d.channel_mask & (1u << 2u)) != 0u &&
                d.subch2.has_events &&
                !d.subch2.events.empty() &&
                d.subch2.events[0].target_entity_id == bot_id) {
                saw_shot_subch2 = true;
            }
            if (d.entity_id == player_id &&
                (d.channel_mask & (1u << 3u)) != 0u &&
                d.subch3.has_movstate &&
                d.subch3.has_baseline_tick &&
                d.subch3.state.pos_z > 0.0f) {
                saw_mov_subch3 = true;
            }
            if (d.entity_id == bot_id &&
                (d.channel_mask & (1u << 4u)) != 0u &&
                d.subch4.mode == SubCh4EntityMode::ComponentSync) {
                for (const auto& sl : d.subch4.component_slots) {
                    if (sl.slot_idx == static_cast<std::uint8_t>(SubCh4ComponentSlot::CombatHealth) &&
                        std::abs(sl.health - 160.0f) < 0.01f) {
                        saw_bot_hp_160 = true;
                    }
                }
            }
        }
    }

    verify(saw_shot_subch2, "SubCh 2A replicated hitscan shot targeting Practice Range bot");
    verify(saw_mov_subch3, "SubCh 3 replicated player delta movement along +Z against ACKed baseline");
    verify(saw_bot_hp_160, "SubCh 4 ComponentSync synced bot HP == 160 after first hit");
    verify(saw_damage_61a9, "SubCh 0 emitted ClientInCombat_0x61A9 (Damage)");
    verify(saw_elim_61ab, "SubCh 0 emitted ClientInCombat_0x61AB (Elimination)");
    const auto* dead_bot_hp = chiron.world().healths().find(bot_id);
    verify(dead_bot_hp && !dead_bot_hp->is_alive && dead_bot_hp->hp_current == 0.0f,
           "Eliminated bot is dead with 0 HP");

    // 6. Auto-Respawn Loop (~2.0s = 125 ticks at 62.5 Hz) -> verify 0x61AA + full HP restoration
    bool saw_respawn_61aa = false;
    for (int step = 0; step < 140 && !saw_respawn_61aa; ++step) {
        SimUserCmdBatch idle_batch{};
        idle_batch.has_payload = true;
        SimUserCmd idle_cmd{};
        idle_cmd.command_frame = next_cmd++;
        idle_batch.cmds.push_back(idle_cmd);
        send_pkt(chiron::ChironGcmSession::build_client_datagram(
            session_token, hmac_key, GCMPacketType::SequencedSimulation,
            cli_seq++, cli_ack, cli_win, GCMControlFlags::ACK, nullptr, &idle_batch));
        for (int i = 0; i < 3; ++i) (void)chiron.poll_once();

        (void)chiron.step_tick();
        std::vector<std::uint8_t> dgram;
        verify(recv_latest(dgram), "Receive respawn loop tick");
        chiron::DecodedSimulationDatagram dec{};
        verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
                   dgram, hmac_key, client_sub0_rx, client_tracker, dec),
               "Decode respawn loop tick");
        record_srv_seq(dec.header.seq_num);
        for (const auto& m : dec.subchannel0_messages) {
            if (m.full_opcode() == chiron::SimOpcodes::kClientInCombat_HealRespawn_0x61AA) {
                saw_respawn_61aa = true;
            }
        }
    }
    verify(saw_respawn_61aa, "Respawn timer emitted ClientInCombat_0x61AA");
    const auto* respawned_hp = chiron.world().healths().find(bot_id);
    verify(respawned_hp && respawned_hp->is_alive && respawned_hp->hp_current == 200.0f,
           "Respawned bot restored to full 200 HP");

    // 7. Entity Destruction -> SubCh4EntityMode::Delete
    verify(chiron.world().destroy_entity(bot_id), "Destroy bot entity");
    (void)chiron.step_tick();
    std::vector<std::uint8_t> dgram_del;
    verify(recv_latest(dgram_del), "Receive destroy tick datagram");
    chiron::DecodedSimulationDatagram dec_del{};
    verify(chiron::ChironGcmSession::decode_server_simulation_datagram(
               dgram_del, hmac_key, client_sub0_rx, client_tracker, dec_del),
           "Decode destroy tick datagram");
    bool saw_subch4_delete = false;
    for (const auto& d : dec_del.per_entity_deltas) {
        if (d.entity_id == bot_id &&
            (d.channel_mask & (1u << 4u)) != 0u &&
            d.subch4.mode == SubCh4EntityMode::Delete) {
            saw_subch4_delete = true;
        }
    }
    verify(saw_subch4_delete, "SubCh 4 replicated DeleteEntity (mode=3) upon entity destruction");

#if defined(_WIN32)
    closesocket(client_udp);
#else
    close(client_udp);
#endif
    chiron.stop();
}

static void test_sha256_hmac_rsa2048_and_panama() {
    // 1. SHA-256 NIST vector: "abc"
    const std::array<std::uint8_t, 3> abc{'a', 'b', 'c'};
    std::array<std::uint8_t, 32> digest{};
    compute_sha256(abc, digest);
    const std::array<std::uint8_t, 32> expected_abc{
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA,
        0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
        0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
        0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
    };
    verify(digest == expected_abc, "SHA-256('abc') NIST KAT matches");

    // 2. HMAC-SHA256 RFC 4231 Test Case 2
    const char* key_str  = "Jefe";
    const char* data_str = "what do ya want for nothing?";
    std::array<std::uint8_t, 32> mac{};
    compute_hmac_sha256(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(key_str), 4),
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data_str), 28),
        mac);
    const std::array<std::uint8_t, 32> expected_rfc4231_tc2{
        0x5B, 0xDC, 0xC1, 0x46, 0xBF, 0x60, 0x75, 0x4E,
        0x6A, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xC7,
        0x5A, 0x00, 0x3F, 0x08, 0x9D, 0x27, 0x39, 0x83,
        0x9D, 0xEC, 0x58, 0xB9, 0x64, 0xEC, 0x38, 0x43,
    };
    verify(mac == expected_rfc4231_tc2, "HMAC-SHA256 RFC 4231 Test Case 2 matches");

    // 3. RSA-2048 little-endian modexp sign -> verify roundtrip (e = 65537)
    const auto& kp = dev_lobby_rsa_keypair();
    verify((kp.modulus_le[0] & 1u) == 1u && kp.modulus_le[255] >= 0x80u, "RSA-2048 modulus is 2048-bit odd");
    std::array<std::uint8_t, 256> msg_le{};
    msg_le[0] = 0x01u;
    msg_le[1] = 127u;
    msg_le[2] = 0u;
    msg_le[3] = 0u;
    msg_le[4] = 1u;
    msg_le[5] = static_cast<std::uint8_t>(3724u & 0xFFu);
    msg_le[6] = static_cast<std::uint8_t>(3724u >> 8u);
    msg_le[254] = 0x5Au;
    msg_le[255] = 0x00u; // strictly < modulus

    std::array<std::uint8_t, 256> sig_le{};
    verify(rsa2048_modexp_le(msg_le, kp.private_exp_le, kp.modulus_le, sig_le), "RSA-2048 private sign succeeds");
    std::array<std::uint8_t, 256> recovered_le{};
    verify(rsa2048_modexp_le(sig_le, kp.public_exp_le, kp.modulus_le, recovered_le), "RSA-2048 public verify succeeds");
    verify(recovered_le == msg_le, "RSA-2048 LE sign/verify roundtrip recovers exact plaintext");

    // 4. PanamaCipher symmetry across 1024-byte keystream buffer refills and chunk boundaries
    std::array<std::uint8_t, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(0xA5u ^ i);

    PanamaCipher enc1, enc2, dec;
    enc1.init(key, nullptr);
    enc2.init(key, key.data()); // +0x1362400 aliases iv=nullptr to key
    dec.init(key, nullptr);

    std::vector<std::uint8_t> plain(2500u);
    for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<std::uint8_t>((i * 37u + 11u) & 0xFFu);

    std::vector<std::uint8_t> ct1 = plain;
    enc1.crypt_inplace(ct1);
    verify(ct1 != plain, "Panama ciphertext mutates plaintext");

    std::vector<std::uint8_t> ct2 = plain;
    std::size_t off = 0;
    const std::array<std::size_t, 6> chunks{17u, 292u, 715u, 1u, 1023u, 452u};
    for (std::size_t len : chunks) {
        enc2.crypt_inplace(std::span<std::uint8_t>(ct2.data() + off, len));
        off += len;
    }
    verify(off == ct2.size() && ct1 == ct2, "Panama keystream identical for iv=nullptr vs iv=key and arbitrary chunks");

    dec.crypt_inplace(std::span<std::uint8_t>(ct2.data(), 1024u));
    dec.crypt_inplace(std::span<std::uint8_t>(ct2.data() + 1024u, ct2.size() - 1024u));
    verify(ct2 == plain, "Panama decryption across 1024B boundary recovers exact plaintext");
}

static void test_prejam_hellopro_and_athena_server_loopback() {
    athena::AthenaConfig cfg{};
    cfg.bind_address                = "127.0.0.1";
    cfg.jam_lobby_port              = 0u; // ephemeral
    cfg.chiron_public_ip            = "127.0.0.1";
    cfg.chiron_udp_port             = 26503u;
    cfg.enable_pre_jam_handshake    = true;
    cfg.pre_jam_pow_difficulty_bits = 8u; // exercise real SHA-1 PoW verification
    cfg.auto_handoff_to_chiron      = true;

    athena::AthenaServer server(cfg);
    verify(server.start_listening(0u), "PreJAM AthenaServer start_listening(0)");
    const std::uint16_t srv_port = server.bound_port();
    verify(srv_port != 0u, "PreJAM AthenaServer bound to valid ephemeral port");

#if defined(_WIN32)
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(sock != INVALID_SOCKET, "PreJAM test socket creation");
#else
    int sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    verify(sock >= 0, "PreJAM test socket creation");
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(srv_port);
    verify(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1, "PreJAM inet_pton");
    verify(::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0, "PreJAM TCP connect");

    auto send_all = [&](std::span<const std::uint8_t> data) {
        std::size_t off = 0;
        while (off < data.size()) {
#if defined(_WIN32)
            const int n = ::send(sock, reinterpret_cast<const char*>(data.data() + off),
                                 static_cast<int>(data.size() - off), 0);
#else
            const ssize_t n = ::send(sock, data.data() + off, data.size() - off, 0);
#endif
            verify(n > 0, "PreJAM client TCP send");
            off += static_cast<std::size_t>(n);
        }
    };
    auto recv_exact = [&](std::size_t need, std::vector<std::uint8_t>& out) {
        out.clear();
        out.reserve(need);
        std::array<std::uint8_t, 4096> tmp{};
        for (int iter = 0; iter < 500 && out.size() < need; ++iter) {
            server.poll_once();
#if defined(_WIN32)
            u_long avail = 0;
            ::ioctlsocket(sock, FIONREAD, &avail);
            if (avail == 0) {
                ::Sleep(1);
                continue;
            }
            const std::size_t want = (std::min)(need - out.size(), tmp.size());
            const int n = ::recv(sock, reinterpret_cast<char*>(tmp.data()), static_cast<int>(want), 0);
#else
            const std::size_t want = (std::min)(need - out.size(), tmp.size());
            const ssize_t n = ::recv(sock, tmp.data(), want, MSG_DONTWAIT);
            if (n < 0) continue;
#endif
            if (n > 0) {
                out.insert(out.end(), tmp.data(), tmp.data() + n);
            }
        }
        verify(out.size() == need, "PreJAM recv_exact received full byte count");
    };

    // 1. Stage 0: "HELLO PRO CLIENT\0" <-> "HELLO PRO SERVER\0"
    const std::array<std::uint8_t, 17> cli_hello{
        'H','E','L','L','O',' ','P','R','O',' ','C','L','I','E','N','T','\0'
    };
    send_all(cli_hello);

    std::vector<std::uint8_t> srv_hello;
    recv_exact(17u, srv_hello);
    const std::vector<std::uint8_t> exp_srv_hello{
        'H','E','L','L','O',' ','P','R','O',' ','S','E','R','V','E','R','\0'
    };
    verify(srv_hello == exp_srv_hello, "PreJAM Stage 0 HELLO PRO SERVER\0 matched");

    // 2. Stage 1 Client -> Server: u64 cid + 32B client_nonce
    std::array<std::uint8_t, 32> client_nonce{};
    for (std::size_t i = 0; i < 32u; ++i) client_nonce[i] = static_cast<std::uint8_t>(0x30u + i);
    std::vector<std::uint8_t> stage1_req(40u, 0u);
    const std::uint64_t cid = 0x1122334455667788ULL;
    for (int i = 0; i < 8; ++i) stage1_req[i] = static_cast<std::uint8_t>((cid >> (i * 8)) & 0xFFu);
    std::memcpy(stage1_req.data() + 8u, client_nonce.data(), 32u);
    send_all(stage1_req);

    // Recv 65B Stage 1 challenge: 32B pow_target + 1B diff + 32B server_nonce
    std::vector<std::uint8_t> stage1_resp;
    recv_exact(65u, stage1_resp);
    verify(stage1_resp[32] == 8u, "PreJAM Stage 1 PoW difficulty is 8 bits");
    std::array<std::uint8_t, 32> server_nonce{};
    std::memcpy(server_nonce.data(), stage1_resp.data() + 33u, 32u);

    // Solve SHA-1 PoW (trailing 8 zero bits in SHA-1(pow_target || u64_le counter))
    std::array<std::uint8_t, 40> pow_input{};
    std::memcpy(pow_input.data(), stage1_resp.data(), 32u);
    std::uint64_t pow_counter = 1ULL;
    std::array<std::uint8_t, 20> sha1_out{};
    while (true) {
        for (int b = 0; b < 8; ++b) {
            pow_input[32u + b] = static_cast<std::uint8_t>((pow_counter >> (b * 8)) & 0xFFu);
        }
        compute_sha1(pow_input, sha1_out);
        if (sha1_out[0] == 0u) { // byte[0] == 0 -> >= 8 LSB zero bits (+0x10E3074)
            break;
        }
        ++pow_counter;
        verify(pow_counter < 100000ULL, "PreJAM PoW solved within bound");
    }

    // Derive Stage 1 HMAC & Panama keys (k0..k3 = zeros in --lobbyServer mode)
    const std::array<std::uint8_t, 64> zero_key{};
    std::array<std::uint8_t, 64> nonces_c_s{};
    std::array<std::uint8_t, 64> nonces_s_c{};
    std::memcpy(nonces_c_s.data(), client_nonce.data(), 32u);
    std::memcpy(nonces_c_s.data() + 32u, server_nonce.data(), 32u);
    std::memcpy(nonces_s_c.data(), server_nonce.data(), 32u);
    std::memcpy(nonces_s_c.data() + 32u, client_nonce.data(), 32u);

    std::array<std::uint8_t, 32> client_hmac{}, exp_server_hmac{}, s2c_key{}, c2s_key{};
    compute_hmac_sha256(zero_key, nonces_c_s, client_hmac);
    compute_hmac_sha256(zero_key, nonces_s_c, exp_server_hmac);
    compute_hmac_sha256(zero_key, nonces_c_s, s2c_key);
    compute_hmac_sha256(zero_key, nonces_s_c, c2s_key);

    PanamaCipher cli_s2c, cli_c2s;
    cli_s2c.init(s2c_key, nullptr);
    cli_c2s.init(c2s_key, nullptr);

    // Send 40B Stage 2: u64 pow_counter + 32B client_hmac
    std::vector<std::uint8_t> stage2_req(40u, 0u);
    for (int b = 0; b < 8; ++b) stage2_req[b] = static_cast<std::uint8_t>((pow_counter >> (b * 8)) & 0xFFu);
    std::memcpy(stage2_req.data() + 8u, client_hmac.data(), 32u);
    send_all(stage2_req);

    // Recv 32B unencrypted server_hmac + 292B Panama(s2c)-encrypted Stage 4
    std::vector<std::uint8_t> srv_hmac_and_stage4;
    recv_exact(32u + 292u, srv_hmac_and_stage4);
    verify(std::memcmp(srv_hmac_and_stage4.data(), exp_server_hmac.data(), 32u) == 0,
           "PreJAM Stage 2 server_hmac matched");
    verify(server.is_session_encrypted(0u), "AthenaServer reports Panama stream active after Stage 2");

    std::vector<std::uint8_t> stage4_plain(srv_hmac_and_stage4.begin() + 32, srv_hmac_and_stage4.end());
    cli_s2c.crypt_inplace(stage4_plain);

    // Client verifies RSA-2048 signature (+0x1359B10) and .rdata 0x1414DCB80 HMAC (+0x112A400)
    std::array<std::uint8_t, 256> rsa_sig{}, rsa_msg{};
    std::memcpy(rsa_sig.data(), stage4_plain.data(), 256u);
    const auto& kp = dev_lobby_rsa_keypair();
    verify(rsa2048_modexp_le(rsa_sig, kp.public_exp_le, kp.modulus_le, rsa_msg), "Client RSA-2048 modexp");

    std::array<std::uint8_t, 0xE0u> stage4_hmac_in{};
    std::memcpy(stage4_hmac_in.data(), rsa_msg.data(), 0xB0u);
    std::memcpy(stage4_hmac_in.data() + 0xB0u, rsa_msg.data() + 0xD0u, 0x30u);
    std::array<std::uint8_t, 32> stage4_hmac_chk{};
    compute_hmac_sha256(athena::LobbyPreJamSession::stage4_hmac_key(), stage4_hmac_in, stage4_hmac_chk);
    verify(std::memcmp(stage4_hmac_chk.data(), rsa_msg.data() + 0xB0u, 32u) == 0,
           "PreJAM Stage 4 HMAC-SHA256 (.rdata 0x1414DCB80) matched");
    verify(rsa_msg[0] == 0x01u && rsa_msg[1] == 127u && rsa_msg[2] == 0u && rsa_msg[3] == 0u && rsa_msg[4] == 1u,
           "PreJAM Stage 4 verified advertised IPv4 127.0.0.1");
    const std::uint16_t dec_port =
        static_cast<std::uint16_t>(rsa_msg[5]) | (static_cast<std::uint16_t>(rsa_msg[6]) << 8u);
    verify(dec_port == srv_port, "PreJAM Stage 4 verified advertised TCP port");

    auto read_le64 = [](const std::uint8_t* p) {
        std::uint64_t v = 0u;
        for (int b = 0; b < 8; ++b) {
            v |= (static_cast<std::uint64_t>(p[b]) << (b * 8));
        }
        return v;
    };
    verify(stage4_plain.size() >= 0x120u, "PreJAM Stage 4 length covers 32B JAMConnectionId trailer");
    const std::uint64_t s4_client_w0 = read_le64(stage4_plain.data() + 0x100u);
    const std::uint64_t s4_server_w0 = read_le64(stage4_plain.data() + 0x110u);
    verify(s4_client_w0 != 0u && ((s4_client_w0 >> 40u) & 0xFFFFu) == athena::JAMConnectionId::kResourceClient,
           "PreJAM Stage 4 trailer[0x100..0x10F] carries Client JAMConnectionId ([conn+0x30])");
    verify(((s4_server_w0 >> 40u) & 0xFFFFu) == athena::JAMConnectionId::kResourceLobby,
           "PreJAM Stage 4 trailer[0x110..0x11F] carries Lobby (0x0D) JAMConnectionId ([conn+0x20])");

    // 3. Encrypted Base_0x0002 -> Base_0x0003 -> 0x5528 -> 0x5014/15/16 -> 0x5078 over the same TCP socket!
    const auto lobby_pools = athena::get_lobby_jam_pools();
    auto send_enc_jam = [&](std::uint32_t opcode, const JAMObject& obj) {
        const auto* desc = find_jam_message_by_opcode(opcode);
        verify(desc != nullptr, "Find JAM opcode desc");
        const auto* pool = find_jam_pool_by_hash(desc->protocol_hash);
        verify(pool != nullptr, "Find JAM pool");
        std::uint8_t pool_index = 0u;
        if (pool->protocol_hash != 0x11D82194u) {
            for (std::size_t i = 0; i < lobby_pools.size(); ++i) {
                if (lobby_pools[i].protocol_hash == pool->protocol_hash) {
                    pool_index = static_cast<std::uint8_t>(i + 1u);
                    break;
                }
            }
            verify(pool_index != 0u, "Lobby pool index found");
        }
        JAMCompactWriter w;
        verify(serialize_jam_schema(w, desc->fields, obj), "Serialize client JAM");
        JAMTcpFrame frame{};
        frame.pool_index      = pool_index;
        frame.relative_opcode = static_cast<std::uint8_t>(opcode - pool->start_opcode);
        frame.compact_payload = w.take_bytes();
        auto wire = encode_jam_tcp_wire_packet(frame, 0u);
        cli_c2s.crypt_inplace(wire);
        send_all(wire);
    };

    const auto cli_conn = athena::JAMConnectionId::make(0x70u, 1u, 1u, 0x7F000001u, 13000u, 1u);
    send_enc_jam(0x0002u, athena::build_base_0x0002_hello(cli_conn, lobby_pools));

    // Read encrypted responses using JAMTcpStreamAssembler after cli_s2c decryption
    JAMTcpStreamAssembler cli_rx;
    std::array<std::uint8_t, 4096> rx_tmp{};
    std::vector<JAMTcpFrame> rx_frames;
    auto pump_dec_frames = [&]() {
        server.poll_once();
#if defined(_WIN32)
        u_long avail = 0;
        ::ioctlsocket(sock, FIONREAD, &avail);
        if (avail > 0) {
            const int n = ::recv(sock, reinterpret_cast<char*>(rx_tmp.data()), static_cast<int>(rx_tmp.size()), 0);
#else
        {
            const ssize_t n = ::recv(sock, rx_tmp.data(), rx_tmp.size(), MSG_DONTWAIT);
#endif
            if (n > 0) {
                std::span<std::uint8_t> s(rx_tmp.data(), static_cast<std::size_t>(n));
                cli_s2c.crypt_inplace(s);
                cli_rx.feed_bytes(s);
                JAMTcpFrame f{};
                while (cli_rx.pop_frame(f, 0u)) {
                    rx_frames.push_back(std::move(f));
                }
            }
        }
    };

    for (int i = 0; i < 200 && rx_frames.empty(); ++i) {
        pump_dec_frames();
#if defined(_WIN32)
        ::Sleep(1);
#endif
    }
    verify(!rx_frames.empty() && rx_frames[0].pool_index == 0u && rx_frames[0].relative_opcode == 1u,
           "Received Panama-encrypted Base_0x0002 Hello from Athena");
    rx_frames.clear();

    send_enc_jam(0x0003u, {});
    for (int i = 0; i < 50 && server.session_at(0)->state() != athena::AthenaSessionState::AwaitingLobbyConnect_0x5528; ++i) {
        server.poll_once();
#if defined(_WIN32)
        ::Sleep(1);
#endif
    }
    verify(server.session_at(0)->state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
           "Athena entered AwaitingLobbyConnect_0x5528 after Panama-encrypted Base_0x0003");

    JAMObject req_5528{};
    req_5528.set_string(0x68, "Tracer#24919");
    JAMObject bgs_ids{};
    bgs_ids.set_int(0x00, 0x2002ll);
    bgs_ids.set_int(0x08, 0x1001ll);
    req_5528.set_struct(0x78, std::move(bgs_ids));
    req_5528.set_uint(0x88, 24919u);
    send_enc_jam(0x5528u, req_5528);

    for (int i = 0; i < 300 && rx_frames.size() < 7u; ++i) {
        pump_dec_frames();
#if defined(_WIN32)
        ::Sleep(1);
#endif
    }
    verify(rx_frames.size() == 7u, "Received Panama-encrypted 0x5014, 0x5015, 0x5017, 0x5018, 0x5EEC, 0x50DC, and 0x5078");

    std::vector<athena::IssuedInstanceHandoff> handoffs;
    server.drain_issued_handoffs(handoffs);
    verify(handoffs.size() == 1u &&
           handoffs[0].session_token_28bit == cfg.default_session_token_28bit,
           "AthenaServer recorded and drained 0x5078 handoff");

#if defined(_WIN32)
    closesocket(sock);
#else
    close(sock);
#endif
    server.stop();
}

void test_athena_base_0x0001_pool_index_1_live_handshake() {
    athena::AthenaConfig cfg{};
    cfg.required_client_build   = 24919u;
    cfg.auto_handoff_to_chiron = true;
    athena::AthenaJamSession session(cfg, athena::AthenaSessionRole::PassiveListener);

    // Exact decrypted C->S frame observed from live GameClientApp.exe (+0xC65A16 -> +0xF298B6):
    // 3B BE length = 10, byte0 = pool_index 0x01, byte1 = rel_op 0x00 (Base_0x0001),
    // u32 count = 1, u32 hash = 0x11D82194 (Base).
    const std::vector<std::uint8_t> live_client_base_0001{
        0x00u, 0x00u, 0x0Au,
        0x01u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x94u, 0x21u, 0xD8u, 0x11u
    };
    verify(session.feed_incoming_bytes(live_client_base_0001),
           "Athena processes live Base_0x0001 with pool_index=1");
    verify(session.state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
           "Athena enters AwaitingLobbyConnect_0x5528 directly after Base_0x0001");

    std::vector<std::uint8_t> reply_wire;
    verify(session.pop_outbound_wire_packet(reply_wire), "Athena queued Base_0x0003 reply");
    const std::vector<std::uint8_t> expected_0003{ 0x00u, 0x00u, 0x02u, 0x01u, 0x02u };
    verify(reply_wire == expected_0003, "Base_0x0003 reply mirrors pool_index=1 and rel_op=2");

    // Multi-pool Base_0x0001 where client advertises Base at slot 4 and ClientOutLobbyConnect at slot 5
    // (alongside ClientOutLobbyChat, ClientInLobbyConnect, ClientInLobbyInstance):
    athena::AthenaJamSession session_multi(cfg, athena::AthenaSessionRole::PassiveListener);
    const std::vector<std::uint8_t> multi_base_0001{
        0x00u, 0x00u, 0x1Au,
        0x04u, 0x00u,
        0x05u, 0x00u, 0x00u, 0x00u,
        0x02u, 0x77u, 0x75u, 0x11u, // [1] 0x11757702 ClientOutLobbyChat
        0xAFu, 0x8Du, 0x95u, 0x4Eu, // [2] 0x4E958DAF ClientInLobbyConnect
        0xB1u, 0x38u, 0x5Du, 0x6Eu, // [3] 0x6E5D38B1 ClientInLobbyInstance
        0x94u, 0x21u, 0xD8u, 0x11u, // [4] 0x11D82194 Base
        0xDDu, 0x57u, 0xD4u, 0xD7u  // [5] 0xD7D457DD ClientOutLobbyConnect
    };
    verify(session_multi.feed_incoming_bytes(multi_base_0001),
           "Athena processes multi-pool Base_0x0001 with Base at pool_index=4");
    verify(session_multi.state() == athena::AthenaSessionState::AwaitingLobbyConnect_0x5528,
           "Athena enters AwaitingLobbyConnect_0x5528 after multi-pool Base_0x0001");
    std::vector<std::uint8_t> multi_reply_0003;
    verify(session_multi.pop_outbound_wire_packet(multi_reply_0003), "Athena queued multi-pool Base_0x0003");
    const std::vector<std::uint8_t> expected_multi_0003{ 0x00u, 0x00u, 0x02u, 0x04u, 0x02u };
    verify(multi_reply_0003 == expected_multi_0003, "Base_0x0003 mirrors adopted base_pool_index=4");

    const auto* desc_5528 = find_jam_message_by_opcode(0x5528u);
    verify(desc_5528 != nullptr, "Find 0x5528 descriptor");
    JAMObject req_5528{};
    req_5528.set_string(0x68, "Rose#24919");
    JAMObject bgs_ids{};
    bgs_ids.set_int(0x00, 0x2002ll);
    bgs_ids.set_int(0x08, 0x1001ll);
    req_5528.set_struct(0x78, std::move(bgs_ids));
    req_5528.set_uint(0x88, 24919u);
    JAMCompactWriter w5528;
    verify(serialize_jam_schema(w5528, desc_5528->fields, req_5528), "Serialize 0x5528");
    JAMTcpFrame frame_5528{};
    frame_5528.pool_index      = 5u;
    frame_5528.relative_opcode = 0u;
    frame_5528.compact_payload = w5528.take_bytes();
    verify(session_multi.feed_incoming_bytes(encode_jam_tcp_wire_packet(frame_5528, 0u)),
           "Athena decodes ClientOutLobbyConnect_0x5528 on negotiated client pool_index=5");
    verify(session_multi.state() == athena::AthenaSessionState::InstanceHandedOff,
           "Athena reaches InstanceHandedOff after multi-pool 0x5528");

    std::size_t out_count = 0u;
    while (session_multi.pop_outbound_wire_packet(reply_wire)) {
        ++out_count;
    }
    verify(out_count == 5u, "Athena queues 0x5014/0x5015/0x5017/0x5018/0x5078 after multi-pool 0x5528");

    // Live GameClientApp.exe 0x5528 parity with default AthenaConfig{}:
    // Tag="", acct=(0,0), +0x88 ([0x1417B8768])=0, +0x90.0x10="Overwatch/0.8.0.0 Beta"
    athena::AthenaJamSession session_live5528(athena::AthenaConfig{}, athena::AthenaSessionRole::PassiveListener);
    verify(session_live5528.feed_incoming_bytes(multi_base_0001), "Base_0x0001 for default AthenaConfig");
    verify(session_live5528.pop_outbound_wire_packet(reply_wire), "Pop Base_0x0003 for default AthenaConfig");
    JAMObject live_5528{};
    live_5528.set_string(0x68, "");
    JAMObject live_acct{};
    live_acct.set_int(0x00, 0ll);
    live_acct.set_int(0x08, 0ll);
    live_5528.set_struct(0x78, std::move(live_acct));
    live_5528.set_uint(0x88, 0u);
    JAMObject live_plat{};
    live_plat.set_string(0x10, "Overwatch/0.8.0.0 Beta (24919)");
    live_5528.set_struct(0x90, std::move(live_plat));
    JAMCompactWriter wlive;
    verify(serialize_jam_schema(wlive, desc_5528->fields, live_5528), "Serialize live 0x5528");
    JAMTcpFrame frame_live{};
    frame_live.pool_index      = 5u;
    frame_live.relative_opcode = 0u;
    frame_live.compact_payload = wlive.take_bytes();
    verify(session_live5528.feed_incoming_bytes(encode_jam_tcp_wire_packet(frame_live, 0u)),
           "Default AthenaConfig accepts live 0x5528 with +0x88=0 and empty Tag");
    verify(session_live5528.state() == athena::AthenaSessionState::LobbyConnected,
           "Default AthenaConfig lands in LobbyConnected (Main Menu) without immediate 0x5078 handoff");
    std::size_t live_out_count = 0u;
    while (session_live5528.pop_outbound_wire_packet(reply_wire)) {
        ++live_out_count;
    }
    verify(live_out_count == 4u, "Athena queues 0x5014/0x5015/0x5017/0x5018 on default Main Menu login");
}

void test_athena_base_0x0004_keepalive_preserves_lobby_connected() {
    athena::AthenaJamSession session(athena::AthenaConfig{}, athena::AthenaSessionRole::PassiveListener);
    const std::vector<std::uint8_t> multi_base_0001{
        0x00u, 0x00u, 0x1Au,
        0x04u, 0x00u,
        0x05u, 0x00u, 0x00u, 0x00u,
        0x02u, 0x77u, 0x75u, 0x11u, // [1] 0x11757702 ClientOutLobbyChat
        0xAFu, 0x8Du, 0x95u, 0x4Eu, // [2] 0x4E958DAF ClientInLobbyConnect
        0xB1u, 0x38u, 0x5Du, 0x6Eu, // [3] 0x6E5D38B1 ClientInLobbyInstance
        0x94u, 0x21u, 0xD8u, 0x11u, // [4] 0x11D82194 Base
        0xDDu, 0x57u, 0xD4u, 0xD7u  // [5] 0xD7D457DD ClientOutLobbyConnect
    };
    verify(session.feed_incoming_bytes(multi_base_0001), "Base_0x0001 for keepalive test");
    std::vector<std::uint8_t> wire;
    verify(session.pop_outbound_wire_packet(wire), "Pop Base_0x0003 for keepalive test");

    const auto* desc_5528 = find_jam_message_by_opcode(0x5528u);
    verify(desc_5528 != nullptr, "Find 0x5528 descriptor for keepalive test");
    JAMObject req_5528{};
    req_5528.set_string(0x68, "");
    JAMObject acct{};
    acct.set_int(0x00, 0ll);
    acct.set_int(0x08, 0ll);
    req_5528.set_struct(0x78, std::move(acct));
    req_5528.set_uint(0x88, 0u);
    JAMCompactWriter w5528;
    verify(serialize_jam_schema(w5528, desc_5528->fields, req_5528), "Serialize 0x5528 for keepalive test");
    JAMTcpFrame f5528{};
    f5528.pool_index      = 5u;
    f5528.relative_opcode = 0u;
    f5528.compact_payload = w5528.take_bytes();
    verify(session.feed_incoming_bytes(encode_jam_tcp_wire_packet(f5528, 0u)), "Feed 0x5528 for keepalive test");
    verify(session.state() == athena::AthenaSessionState::LobbyConnected,
           "Session enters LobbyConnected prior to Base_0x0004 keepalives");
    while (session.pop_outbound_wire_packet(wire)) {
    }

    // Real client sends Base_0x0004 (pool=base_pool_index, rel_op=3, 0B payload) every 10s when idle.
    const std::vector<std::uint8_t> keepalive_0004{ 0x00u, 0x00u, 0x02u, 0x04u, 0x03u };
    for (int i = 0; i < 3; ++i) {
        verify(session.feed_incoming_bytes(keepalive_0004),
               "Athena keeps accepting sequential Base_0x0004 keepalive frames");
        verify(session.state() == athena::AthenaSessionState::LobbyConnected,
               "Base_0x0004 keepalive leaves session in LobbyConnected");
        verify(!session.pop_outbound_wire_packet(wire),
               "Base_0x0004 keepalive does not enqueue unsolicited packets");
    }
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
    test_sim_subchannels_and_usercmd_parity();
    test_chiron_64tick_delta_compression_and_combat_loop();
    test_sha256_hmac_rsa2048_and_panama();
    test_prejam_hellopro_and_athena_server_loopback();
    test_athena_base_0x0001_pool_index_1_live_handshake();
    test_athena_base_0x0004_keepalive_preserves_lobby_connected();
    std::printf("[PASS] All olympus::codec::v24919, olympus::athena, & olympus::chiron verification suites succeeded.\n");
    return 0;
}
