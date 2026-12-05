#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "olympus/codec/v24919/bitstream.hpp"
#include "olympus/codec/v24919/gcm_udp_header.hpp"
#include "olympus/codec/v24919/hmac_sha1_96.hpp"
#include "olympus/codec/v24919/jam_compact_codec.hpp"
#include "olympus/codec/v24919/jam_schema_db.hpp"
#include "olympus/codec/v24919/jam_transport_framing.hpp"
#include "olympus/codec/v24919/sim_subchannels.hpp"

namespace olympus::chiron {

// ------------------------------------------------------------------------------
// 1. Simulation Plane JAM Opcodes (Verified in GameClientApp.exe & jam_schema_db)
// ------------------------------------------------------------------------------
namespace SimOpcodes {
    // Pool 0: ClientInInstance (0xE3C778BC, Opcodes 0x4F4C..0x4F53)
    constexpr std::uint32_t kClientInInstance_LoadMap_0x4F4C     = 0x4F4Cu; // +0xC65F00: +0x68 = Map Resource ID
    constexpr std::uint32_t kClientInInstance_SetFlags_0x4F4D    = 0x4F4Du; // +0xC71219: +0x80 = GameEntityAdmin+0x220
    constexpr std::uint32_t kClientInInstance_SetState_0x4F4E    = 0x4F4Eu;
    constexpr std::uint32_t kClientInInstance_Config_0x4F4F      = 0x4F4Fu;
    constexpr std::uint32_t kClientInInstance_ClockSync_0x4F50   = 0x4F50u; // +0xC65FD0: +0x68 u32 token, +0x70 u64[] timestamps
    constexpr std::uint32_t kClientInInstance_TickScale_0x4F51   = 0x4F51u; // +0xC71273: +0x68 Float32LE TickScale -> [0x1417B7FE4]
    constexpr std::uint32_t kClientInInstance_Disconnect_0x4F53  = 0x4F53u;

    // Pool 1: ClientOutInstance (0xF0877B67, Opcodes 0x5460..0x546F)
    constexpr std::uint32_t kClientOutInstance_MapReady_0x5460   = 0x5460u;
    constexpr std::uint32_t kClientOutInstance_0x5461            = 0x5461u; // +0x68 vec3, +0x74 vec4, +0x84 bool
    constexpr std::uint32_t kClientOutInstance_0x5462            = 0x5462u; // empty ready/ack message
    constexpr std::uint32_t kClientOutInstance_ClockSync_0x5468  = 0x5468u; // +0x1050A38: +0x68 u32 token, +0x70 u64[] timestamps
    constexpr std::uint32_t kClientOutInstance_HeroSelect_0x546A = 0x546Au; // +0x70 = hero_stu_id

    // Pool 2: ClientInCombat (0x469A6C4D, Opcodes 0x61A8..0x61BB)
    constexpr std::uint32_t kClientInCombat_GameSetup_0x61A8     = 0x61A8u;
    constexpr std::uint32_t kClientInCombat_Damage_0x61A9        = 0x61A9u;
    constexpr std::uint32_t kClientInCombat_HealRespawn_0x61AA   = 0x61AAu;
    constexpr std::uint32_t kClientInCombat_Elimination_0x61AB   = 0x61ABu;
    constexpr std::uint32_t kClientInCombat_RoundState_0x61B1    = 0x61B1u;

    // Pool 6: ClientOutPvP (0x494A1C53, Opcodes 0x571C..0x5724)
    constexpr std::uint32_t kClientOutPvP_SelectHero_0x571C      = 0x571Cu;

    // Default Map & Hero STU GUIDs (verified against live 0.8.0.24919 STUMapHeader corpus)
    constexpr std::uint64_t kDefaultTutorialMapId                = 0x0800000000000661ULL; // Maps\Tutorial\Tutorial_Final
    constexpr std::uint64_t kDefaultHanamuraMapId                = 0x0800000000000165ULL; // Maps\Assault\Hanamura
    constexpr std::uint64_t kDefaultPracticeRangeMapId           = kDefaultTutorialMapId;
    constexpr std::uint64_t kDefaultHeroTracerId                 = 0x02E0000000000003ULL;
    constexpr std::uint64_t kDefaultTrainingBotHeroId            = 0x02E000000000016BULL;

    // Legacy compatibility aliases
    constexpr std::uint32_t kClientInPvP_GameSetup_0x61A8        = kClientInCombat_GameSetup_0x61A8;
    constexpr std::uint32_t kClientInPvP_RoundState_0x61B1       = kClientInCombat_RoundState_0x61B1;
} // namespace SimOpcodes

// ------------------------------------------------------------------------------
// 2. Protocol-Agnostic Sparse-Set ECS Core (ChironEcsWorld)
// ------------------------------------------------------------------------------
using EntityId = std::uint32_t;

template <typename ComponentT>
class SparseComponentPool {
public:
    ComponentT& upsert(EntityId id, const ComponentT& value = {}) {
        auto it = sparse_.find(id);
        if (it != sparse_.end()) {
            dense_[it->second] = value;
            return dense_[it->second];
        }
        const std::size_t idx = dense_.size();
        sparse_.emplace(id, idx);
        entities_.push_back(id);
        dense_.push_back(value);
        return dense_.back();
    }

    [[nodiscard]] ComponentT* find(EntityId id) noexcept {
        auto it = sparse_.find(id);
        return (it != sparse_.end()) ? &dense_[it->second] : nullptr;
    }

    [[nodiscard]] const ComponentT* find(EntityId id) const noexcept {
        auto it = sparse_.find(id);
        return (it != sparse_.end()) ? &dense_[it->second] : nullptr;
    }

    bool remove(EntityId id) noexcept {
        auto it = sparse_.find(id);
        if (it == sparse_.end()) return false;
        const std::size_t idx = it->second;
        const std::size_t last_idx = dense_.size() - 1u;
        if (idx != last_idx) {
            dense_[idx] = std::move(dense_[last_idx]);
            const EntityId moved_ent = entities_[last_idx];
            entities_[idx] = moved_ent;
            sparse_[moved_ent] = idx;
        }
        dense_.pop_back();
        entities_.pop_back();
        sparse_.erase(it);
        return true;
    }

    [[nodiscard]] std::span<const EntityId> entities() const noexcept { return entities_; }
    [[nodiscard]] std::span<ComponentT> dense() noexcept { return dense_; }
    [[nodiscard]] std::span<const ComponentT> dense() const noexcept { return dense_; }
    [[nodiscard]] std::size_t size() const noexcept { return dense_.size(); }

private:
    std::unordered_map<EntityId, std::size_t> sparse_;
    std::vector<EntityId>                     entities_;
    std::vector<ComponentT>                   dense_;
};

// Component_12_NetworkMovement equivalent
struct NetTransformC12 {
    float         pos_x{0.0f};
    float         pos_y{0.0f};
    float         pos_z{0.0f};
    float         rot_x{0.0f};
    float         rot_y{0.0f};
    float         rot_z{0.0f};
    float         rot_w{1.0f};
    float         vel_x{0.0f};
    float         vel_y{0.0f};
    float         vel_z{0.0f};
    std::uint32_t move_flags{0};
};

// Component_15_Input equivalent
struct NetInputC15 {
    std::uint32_t client_cmd_frame{0};
    float         aim_yaw{0.0f};
    float         aim_pitch{0.0f};
    std::uint32_t button_mask{0};
    float         forward_move{0.0f};
    float         strafe_move{0.0f};
};

// Component_28_CombatHealth equivalent
struct NetHealthC28 {
    float hp_current{200.0f};
    float hp_max{200.0f};
    float armor_current{0.0f};
    float armor_max{0.0f};
    float shield_current{0.0f};
    float shield_max{0.0f};
    bool  is_alive{true};
};

// Component_10_FilterBits & Identity equivalent
struct NetFilterC10 {
    std::uint64_t hero_stu_id{0};
    std::uint32_t filter_bits{0x00800001u}; // 0x800000 + team + 0x1 lock-on candidate bit
    std::uint8_t  team_index{0};
    bool          is_bot{false};
};

// Component_27 / Weapon & Respawn Runtime equivalent
struct NetCombatRuntimeC27 {
    std::uint32_t ability_flags{0};
    float         fire_cooldown_sec{0.0f};
    float         fire_interval_sec{0.125f};
    float         hitscan_damage{40.0f};
    float         hitscan_range{80.0f};
    float         hitbox_radius{0.75f};
    std::uint16_t ammo_count{40};
    std::uint16_t max_ammo{40};
    float         spawn_pos_x{0.0f};
    float         spawn_pos_y{0.0f};
    float         spawn_pos_z{0.0f};
    bool          auto_respawn{true};
    float         respawn_delay_sec{2.0f};
    float         respawn_timer_sec{0.0f};
    EntityId      last_attacker_id{0};
};

enum class CombatEventKind : std::uint8_t {
    ShotFired   = 1u,
    Damage      = 2u,
    HealRespawn = 3u,
    Elimination = 4u,
};

struct CombatEventRecord {
    std::uint32_t   tick{0};
    CombatEventKind kind{CombatEventKind::ShotFired};
    EntityId        source_id{0};
    EntityId        target_id{0};
    std::int32_t    amount{0};
    bool            is_critical{false};
    float           origin_x{0.0f};
    float           origin_y{0.0f};
    float           origin_z{0.0f};
    float           dir_x{0.0f};
    float           dir_y{0.0f};
    float           dir_z{1.0f};
};

struct EntitySnapshot {
    EntityId                         entity_id{0};
    codec::v24919::MovementWireState movement{};
    NetHealthC28                     health{};
    NetFilterC10                     filter{};
    NetCombatRuntimeC27              combat{};
    std::uint32_t                    last_cmd_frame{0};
    std::uint16_t                    buttons{0};
};

struct WorldSnapshot {
    bool                                         valid{false};
    std::uint32_t                                command_frame{0};
    std::unordered_map<EntityId, EntitySnapshot> entities{};
};

class ChironEcsWorld {
public:
    static constexpr std::size_t kSnapshotHistorySize = 64u;

    EntityId spawn_combat_actor(
        std::uint64_t hero_stu_id,
        std::uint8_t team_index,
        bool is_bot,
        float pos_x = 0.0f,
        float pos_y = 0.0f,
        float pos_z = 0.0f,
        float max_hp = 200.0f);

    bool destroy_entity(EntityId id) noexcept;
    bool apply_damage(EntityId target_id, float raw_damage) noexcept;
    bool apply_damage_from(
        EntityId attacker_id,
        EntityId target_id,
        float raw_damage,
        std::uint32_t tick,
        bool is_critical = false);
    bool apply_heal(EntityId target_id, float heal_amount, std::uint32_t tick = 0);
    bool respawn_actor(EntityId target_id, std::uint32_t tick);
    bool fire_hitscan(EntityId shooter_id, std::uint32_t tick);
    void step_physics(float dt_seconds, std::uint32_t current_tick = 0);

    void record_snapshot(std::uint32_t command_frame);
    [[nodiscard]] const WorldSnapshot* find_snapshot(std::uint32_t command_frame) const noexcept;
    [[nodiscard]] std::vector<CombatEventRecord> drain_combat_events();

    [[nodiscard]] const std::vector<EntityId>& active_entities() const noexcept { return active_entities_; }
    [[nodiscard]] SparseComponentPool<NetTransformC12>& transforms() noexcept { return transforms_; }
    [[nodiscard]] const SparseComponentPool<NetTransformC12>& transforms() const noexcept { return transforms_; }
    [[nodiscard]] SparseComponentPool<NetInputC15>& inputs() noexcept { return inputs_; }
    [[nodiscard]] const SparseComponentPool<NetInputC15>& inputs() const noexcept { return inputs_; }
    [[nodiscard]] SparseComponentPool<NetHealthC28>& healths() noexcept { return healths_; }
    [[nodiscard]] const SparseComponentPool<NetHealthC28>& healths() const noexcept { return healths_; }
    [[nodiscard]] SparseComponentPool<NetFilterC10>& filters() noexcept { return filters_; }
    [[nodiscard]] const SparseComponentPool<NetFilterC10>& filters() const noexcept { return filters_; }
    [[nodiscard]] SparseComponentPool<NetCombatRuntimeC27>& combat_runtimes() noexcept { return combat_runtimes_; }
    [[nodiscard]] const SparseComponentPool<NetCombatRuntimeC27>& combat_runtimes() const noexcept {
        return combat_runtimes_;
    }

private:
    EntityId                                       next_entity_low_id_{1};
    std::vector<EntityId>                          active_entities_;
    SparseComponentPool<NetTransformC12>           transforms_;
    SparseComponentPool<NetInputC15>               inputs_;
    SparseComponentPool<NetHealthC28>              healths_;
    SparseComponentPool<NetFilterC10>              filters_;
    SparseComponentPool<NetCombatRuntimeC27>       combat_runtimes_;
    std::array<WorldSnapshot, kSnapshotHistorySize> snapshot_history_{};
    std::vector<CombatEventRecord>                 pending_combat_events_;
};

// ------------------------------------------------------------------------------
// 3. Decoded Simulation Datagram View (Mirrors +0xC701D0 Phases 0..3)
// ------------------------------------------------------------------------------
struct DecodedEntityDelta {
    EntityId                              entity_id{0};
    std::uint8_t                          channel_mask{0};
    codec::v24919::SubCh1StatescriptDelta subch1{};
    codec::v24919::SubCh2Delta            subch2{};
    codec::v24919::SubCh3MovementDelta    subch3{};
    codec::v24919::SubCh4Delta            subch4{};
};

struct ClientReplicationTracker {
    struct TickEntry {
        bool                                                              valid{false};
        std::uint32_t                                                     tick{0};
        std::unordered_map<EntityId, codec::v24919::MovementWireState>    movements{};
    };

    std::array<TickEntry, ChironEcsWorld::kSnapshotHistorySize> history{};
    std::unordered_map<EntityId, codec::v24919::MovementWireState> latest_movements{};

    [[nodiscard]] const codec::v24919::MovementWireState* find_baseline(
        EntityId id,
        bool has_baseline_tick,
        std::uint32_t baseline_tick) const noexcept;
    void record_tick_movements(
        std::uint32_t tick,
        const std::unordered_map<EntityId, codec::v24919::MovementWireState>& states);
};

struct DecodedSimulationDatagram {
    codec::v24919::NativeGCMUdpHeader                header{};
    std::uint32_t                                    server_command_frame{0};
    std::vector<codec::v24919::JAMUdpQueuedMessage>  subchannel0_messages{};
    std::uint32_t                                    acked_client_cmd_frame{0};
    std::uint8_t                                     cmd_window_delta{0};
    bool                                             sys39_empty_flag{true};
    std::vector<EntityId>                            replicated_entities{};
    std::vector<DecodedEntityDelta>                  per_entity_deltas{};
};

struct DecodedClientInputMessage {
    std::uint32_t           opcode{0};
    codec::v24919::JAMObject fields{};
};

// ------------------------------------------------------------------------------
// 4. Per-Client GCM UDP Session State Machine (+0xE54470, +0xE548F0, +0xC701D0)
// ------------------------------------------------------------------------------
class ChironGcmSession {
public:
    ChironGcmSession(
        std::uint32_t session_token_28bit,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        std::uint32_t local_peer_id = 1u,
        std::uint64_t bootstrap_map_id = SimOpcodes::kDefaultPracticeRangeMapId) noexcept;

    // Processes an incoming UDP packet (SYN, ACK, FIN, or SequencedSimulation).
    // If an immediate handshake reply (such as SYN|ACK) is generated, populates `out_immediate_reply`.
    [[nodiscard]] bool on_datagram_received(
        std::span<const std::uint8_t> raw_datagram,
        std::vector<std::uint8_t>& out_immediate_reply);

    // Queues ClientInInstance_0x4F4C (Map Load), 0x4F4D, and 0x4F50 onto Sub-Channel 0.
    bool queue_map_bootstrap(std::uint64_t map_resource_id);

    // Queues any Simulation Plane JAM message (Pool 0, 2, 4, 6) onto Sub-Channel 0.
    bool queue_sim_jam_message(
        std::uint32_t opcode,
        const codec::v24919::JAMObject& fields,
        bool reliable = true);

    // Builds and HMAC-SHA1-96 signs a Server-to-Client SequencedSimulation (0x01) datagram
    // matching +0xC701D0 Phases 0..3 (explicit entity list wrapper).
    [[nodiscard]] std::vector<std::uint8_t> build_simulation_datagram(
        std::uint32_t server_command_frame,
        std::span<const EntityId> replicated_entities = {});

    // Builds and HMAC-SHA1-96 signs a delta-compressed Server-to-Client SequencedSimulation
    // datagram against this session's `client_last_acked_tick_` snapshot in the 64-tick history.
    [[nodiscard]] std::vector<std::uint8_t> build_simulation_datagram(
        std::uint32_t server_command_frame,
        const ChironEcsWorld& world,
        std::span<const CombatEventRecord> tick_events = {});

    // Simulates an Explicit Packet Loss notification (+0xE54A20 -> +0x104F8F0) for testing/recovery.
    void notify_packet_dropped(std::uint32_t dropped_seq_num);

    // Static helpers that decode a Server-to-Client SequencedSimulation datagram bit-for-bit
    // matching +0xC701D0 (Phases 0, 1, 2, 3), Sub-Channel 0 tracker, and Sub-Channels 1..4.
    [[nodiscard]] static bool decode_server_simulation_datagram(
        std::span<const std::uint8_t> raw_datagram,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        codec::v24919::JAMSubChannel0Tracker& client_subchannel0_rx,
        ClientReplicationTracker& in_out_tracker,
        DecodedSimulationDatagram& out_decoded);

    [[nodiscard]] static bool decode_server_simulation_datagram(
        std::span<const std::uint8_t> raw_datagram,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        codec::v24919::JAMSubChannel0Tracker& client_subchannel0_rx,
        DecodedSimulationDatagram& out_decoded);

    // Static helpers that build a Client-to-Server UDP packet (SYN, ACK, or SequencedSimulation +0xC72DC0)
    [[nodiscard]] static std::vector<std::uint8_t> build_client_datagram(
        std::uint32_t session_token_28bit,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        codec::v24919::GCMPacketType pkt_type,
        std::uint32_t seq_num,
        std::uint32_t ack_num,
        std::uint64_t window_state,
        std::uint8_t control_flags,
        codec::v24919::JAMSubChannel0Tracker* opt_client_subchannel0_tx,
        const codec::v24919::SimUserCmdBatch* opt_usercmd_batch);

    [[nodiscard]] static std::vector<std::uint8_t> build_client_datagram(
        std::uint32_t session_token_28bit,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        codec::v24919::GCMPacketType pkt_type,
        std::uint32_t seq_num,
        std::uint32_t ack_num,
        std::uint64_t window_state,
        std::uint8_t control_flags,
        codec::v24919::JAMSubChannel0Tracker* opt_client_subchannel0_tx = nullptr,
        std::optional<std::uint32_t> opt_client_cmd_frame = std::nullopt);

    [[nodiscard]] codec::v24919::GCMSessionState state() const noexcept { return state_; }
    [[nodiscard]] std::uint32_t session_token() const noexcept { return session_token_28bit_; }
    [[nodiscard]] std::uint32_t next_out_seq() const noexcept { return next_out_seq_; }
    [[nodiscard]] std::uint32_t ack_num() const noexcept { return ack_num_; }
    [[nodiscard]] std::uint64_t window_state() const noexcept { return window_state_; }
    [[nodiscard]] std::uint32_t acked_client_cmd_frame() const noexcept { return acked_client_cmd_frame_; }
    [[nodiscard]] std::optional<std::uint32_t> client_last_acked_tick() const noexcept {
        return client_last_acked_tick_;
    }
    [[nodiscard]] bool client_map_ready() const noexcept { return client_map_ready_; }
    [[nodiscard]] std::uint64_t bootstrap_map_id() const noexcept { return bootstrap_map_id_; }
    void set_bootstrap_map_id(std::uint64_t map_id) noexcept {
        if (map_id != 0u) {
            bootstrap_map_id_ = map_id;
        }
    }
    [[nodiscard]] std::uint64_t selected_hero_id() const noexcept { return selected_hero_id_; }
    [[nodiscard]] EntityId player_entity_id() const noexcept { return player_entity_id_; }
    void set_player_entity_id(EntityId id) noexcept { player_entity_id_ = id; }
    [[nodiscard]] bool match_actors_spawned() const noexcept { return match_actors_spawned_; }
    void set_match_actors_spawned(bool spawned) noexcept { match_actors_spawned_ = spawned; }
    [[nodiscard]] std::optional<codec::v24919::SimUserCmd> last_received_user_cmd() const noexcept {
        return latest_user_cmd_;
    }
    [[nodiscard]] std::vector<codec::v24919::SimUserCmd> consume_pending_user_cmds();
    [[nodiscard]] const std::vector<DecodedClientInputMessage>& received_client_jam_messages() const noexcept {
        return received_client_jam_messages_;
    }
    [[nodiscard]] const codec::v24919::JAMSubChannel0Tracker& subchannel0() const noexcept {
        return jam_subchannel0_;
    }

private:
    void update_receive_window(std::uint32_t incoming_seq) noexcept;
    void process_remote_ack_window(std::uint32_t remote_ack_num, std::uint64_t remote_window_state);
    bool unpack_client_simulation_payload(std::span<const std::uint8_t> payload_bytes);
    [[nodiscard]] std::vector<std::uint8_t> finalize_simulation_packet(
        const codec::v24919::BitStreamWriter& bitstream,
        std::uint64_t token0,
        std::optional<std::uint32_t> server_command_frame = std::nullopt);

    std::uint32_t session_token_28bit_{0};
    std::array<std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key_{};
    std::uint32_t local_peer_id_{1};
    std::uint64_t bootstrap_map_id_{SimOpcodes::kDefaultPracticeRangeMapId};

    codec::v24919::GCMSessionState state_{codec::v24919::GCMSessionState::Listen};
    bool          has_received_any_seq_{false};
    std::uint32_t next_out_seq_{0};   // [session + 0x54]
    std::uint32_t ack_num_{0};        // [session + 0x58]: latest_received_seq + 1
    std::uint64_t window_state_{0};   // [session + 0xE0..0xE7]: bit k ACKs (ack_num - 1 - k)
    std::uint32_t acked_client_cmd_frame_{0};
    std::uint32_t last_applied_cmd_frame_{0};
    std::uint8_t  cmd_window_delta_{0};

    std::optional<std::uint32_t>              client_last_acked_tick_{};
    std::deque<std::pair<std::uint32_t, std::uint32_t>> sent_seq_ticks_;
    std::unordered_set<EntityId>              session_known_entities_;
    std::unordered_map<EntityId, EntitySnapshot> session_spawn_baselines_;

    bool          map_bootstrap_queued_{false};
    bool          client_map_ready_{false};
    std::uint64_t selected_hero_id_{0};
    EntityId      player_entity_id_{0};
    bool          match_actors_spawned_{false};
    std::uint64_t established_rx_count_{0};

    std::optional<codec::v24919::SimUserCmd> latest_user_cmd_{};
    std::vector<codec::v24919::SimUserCmd>   pending_user_cmds_;

    codec::v24919::JAMSubChannel0Tracker jam_subchannel0_;
    std::deque<codec::v24919::GCMInFlightPacketRecord> in_flight_records_;
    std::vector<DecodedClientInputMessage> received_client_jam_messages_;
};

// ------------------------------------------------------------------------------
// 5. ChironServer: UDP Transport & 62.5 Hz Fixed-Timestep Simulation Server
// ------------------------------------------------------------------------------
struct ChironConfig {
    std::string   bind_address{"127.0.0.1"};
    std::uint16_t udp_port{26503};
    double        tick_rate_hz{62.5}; // Native 62.5 Hz (16.0 ms fixed dt), scalable to 125/250 Hz
    std::uint64_t default_map_id{SimOpcodes::kDefaultHanamuraMapId};
    bool          auto_spawn_on_hero_select{true};
    std::uint8_t  practice_range_bot_count{2};

    [[nodiscard]] constexpr float fixed_dt_seconds() const noexcept {
        return static_cast<float>(1.0 / tick_rate_hz);
    }
};

class ChironServer {
public:
    explicit ChironServer(ChironConfig config = {});
    ~ChironServer();

    ChironServer(const ChironServer&) = delete;
    ChironServer& operator=(const ChironServer&) = delete;

    // Registers an expected client UDP session provisioned by Athena's 0x5078 handoff.
    ChironGcmSession& register_expected_session(
        std::uint32_t session_token_28bit,
        std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
        std::uint32_t local_peer_id = 1u,
        std::uint64_t bootstrap_map_id = 0u);

    [[nodiscard]] ChironGcmSession* find_session(std::uint32_t session_token_28bit) noexcept;

    // Starts the non-blocking UDP socket on `config_.bind_address:port` (0 = ephemeral port).
    [[nodiscard]] bool start_listening(std::uint16_t port_override = 0);
    void stop();

    // Polls incoming UDP datagrams, dispatches to matching ChironGcmSession, and sends immediate replies.
    std::size_t poll_once();

    // Advances the fixed-timestep simulation by 1 tick, steps ECS physics, and broadcasts
    // a SequencedSimulation (0x01) datagram to all Established UDP peers.
    std::size_t step_tick();

    [[nodiscard]] bool is_listening() const noexcept;
    [[nodiscard]] std::uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] const ChironConfig& config() const noexcept { return config_; }
    [[nodiscard]] std::uint32_t current_command_frame() const noexcept { return current_command_frame_; }
    [[nodiscard]] ChironEcsWorld& world() noexcept { return world_; }
    [[nodiscard]] const ChironEcsWorld& world() const noexcept { return world_; }

private:
    struct PeerEndpoint {
        std::array<std::uint8_t, 28> sockaddr_storage{};
        int                          sockaddr_len{0};
        bool                         has_endpoint{false};
    };

    ChironConfig  config_;
    std::uint32_t current_command_frame_{0};
    std::uint16_t bound_port_{0};
    std::uintptr_t udp_socket_{~std::uintptr_t{0}};

    ChironEcsWorld world_;
    std::unordered_map<std::uint32_t, std::unique_ptr<ChironGcmSession>> sessions_;
    std::unordered_map<std::uint32_t, PeerEndpoint> peer_endpoints_;
};

} // namespace olympus::chiron
