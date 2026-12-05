#include "olympus/chiron/chiron_server.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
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

constexpr float kDefaultMoveSpeedMetersPerSec = 5.5f;

[[nodiscard]] codec::v24919::MovementWireState make_movement_wire_state(
    const NetTransformC12& tf,
    std::uint32_t command_frame) noexcept {
    codec::v24919::MovementWireState mv{};
    mv.pos_x         = tf.pos_x;
    mv.pos_y         = tf.pos_y;
    mv.pos_z         = tf.pos_z;
    mv.rot_x         = tf.rot_x;
    mv.rot_y         = tf.rot_y;
    mv.rot_z         = tf.rot_z;
    mv.rot_w         = tf.rot_w;
    mv.vel_x         = tf.vel_x;
    mv.vel_y         = tf.vel_y;
    mv.vel_z         = tf.vel_z;
    mv.move_flags    = tf.move_flags;
    mv.command_frame = command_frame;
    return mv;
}

[[nodiscard]] EntitySnapshot make_entity_snapshot(
    EntityId id,
    const ChironEcsWorld& world,
    std::uint32_t server_command_frame) noexcept {
    EntitySnapshot snap{};
    snap.entity_id = id;
    if (const NetTransformC12* tf = world.transforms().find(id)) {
        snap.movement = make_movement_wire_state(*tf, server_command_frame);
    }
    if (const NetHealthC28* hp = world.healths().find(id)) {
        snap.health = *hp;
    }
    if (const NetFilterC10* flt = world.filters().find(id)) {
        snap.filter = *flt;
    }
    if (const NetCombatRuntimeC27* rt = world.combat_runtimes().find(id)) {
        snap.combat = *rt;
    }
    if (const NetInputC15* inp = world.inputs().find(id)) {
        snap.last_cmd_frame = inp->client_cmd_frame;
        snap.buttons        = static_cast<std::uint16_t>(inp->button_mask & 0xFFFFu);
    }
    return snap;
}

[[nodiscard]] bool movement_changed(
    const codec::v24919::MovementWireState& a,
    const codec::v24919::MovementWireState& b) noexcept {
    return a.pos_x != b.pos_x || a.pos_y != b.pos_y || a.pos_z != b.pos_z ||
           a.rot_x != b.rot_x || a.rot_y != b.rot_y || a.rot_z != b.rot_z || a.rot_w != b.rot_w ||
           a.vel_x != b.vel_x || a.vel_y != b.vel_y || a.vel_z != b.vel_z ||
           a.move_flags != b.move_flags;
}

[[nodiscard]] bool health_changed(const NetHealthC28& a, const NetHealthC28& b) noexcept {
    return a.hp_current != b.hp_current || a.hp_max != b.hp_max ||
           a.armor_current != b.armor_current || a.armor_max != b.armor_max ||
           a.shield_current != b.shield_current || a.shield_max != b.shield_max ||
           a.is_alive != b.is_alive;
}

[[nodiscard]] bool filter_changed(const NetFilterC10& a, const NetFilterC10& b) noexcept {
    return a.hero_stu_id != b.hero_stu_id ||
           a.filter_bits != b.filter_bits ||
           a.team_index != b.team_index;
}

[[nodiscard]] bool combat_changed(const NetCombatRuntimeC27& a, const NetCombatRuntimeC27& b) noexcept {
    return a.ability_flags != b.ability_flags ||
           a.ammo_count != b.ammo_count ||
           a.max_ammo != b.max_ammo;
}

[[nodiscard]] codec::v24919::JAMObject make_entity_ref_struct(EntityId id) {
    codec::v24919::JAMObject obj{};
    obj.set_int(0x00u, static_cast<std::int64_t>(static_cast<std::int32_t>(id)));
    return obj;
}

[[nodiscard]] codec::v24919::JAMObject build_0x61A8_game_setup(std::uint32_t mode) {
    codec::v24919::JAMObject obj{};
    obj.set_uint(0x68u, mode);
    obj.set_int(0xB4u, 1);
    return obj;
}

[[nodiscard]] codec::v24919::JAMObject build_0x61B1_round_state(
    EntityId player_id,
    std::string map_name) {
    codec::v24919::JAMObject obj{};
    obj.set_struct(0x68u, make_entity_ref_struct(player_id));
    obj.set_string(0x70u, std::move(map_name));
    obj.set_uint(0xC8u, 1u);
    return obj;
}

[[nodiscard]] codec::v24919::JAMObject build_0x61A9_damage(const CombatEventRecord& ev) {
    codec::v24919::JAMObject obj{};
    obj.set_struct(0x68u, make_entity_ref_struct(ev.target_id));
    obj.set_int(0x6Cu, static_cast<std::int64_t>(ev.amount));
    obj.set_int(0x70u, static_cast<std::int64_t>(static_cast<std::int32_t>(ev.source_id)));
    obj.set_uint(0x74u, ev.is_critical ? 1u : 0u);
    return obj;
}

[[nodiscard]] codec::v24919::JAMObject build_0x61AA_heal_respawn(const CombatEventRecord& ev) {
    codec::v24919::JAMObject obj{};
    obj.set_uint(0x68u, ev.is_critical ? 1u : 0u); // 1 = full respawn, 0 = heal
    obj.set_struct(0x6Cu, make_entity_ref_struct(ev.target_id));
    return obj;
}

[[nodiscard]] codec::v24919::JAMObject build_0x61AB_elimination(const CombatEventRecord& ev) {
    codec::v24919::JAMObject obj{};
    obj.set_int(0x68u, static_cast<std::int64_t>(ev.tick));
    obj.set_struct(0x70u, make_entity_ref_struct(ev.target_id));
    obj.set_struct(0x74u, make_entity_ref_struct(ev.source_id));
    obj.set_int(0x78u, static_cast<std::int64_t>(ev.amount));
    return obj;
}

} // namespace

// ------------------------------------------------------------------------------
// 1. ChironEcsWorld (Sparse-Set ECS Core + 64-Tick Snapshot Ring Buffer)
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

    NetCombatRuntimeC27 rt{};
    rt.spawn_pos_x = pos_x;
    rt.spawn_pos_y = pos_y;
    rt.spawn_pos_z = pos_z;
    combat_runtimes_.upsert(id, rt);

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
    combat_runtimes_.remove(id);
    return true;
}

bool ChironEcsWorld::apply_damage(EntityId target_id, float raw_damage) noexcept {
    return apply_damage_from(0u, target_id, raw_damage, 0u, false);
}

bool ChironEcsWorld::apply_damage_from(
    EntityId attacker_id,
    EntityId target_id,
    float raw_damage,
    std::uint32_t tick,
    bool is_critical) {
    NetHealthC28* hp = healths_.find(target_id);
    if (!hp || !hp->is_alive || raw_damage <= 0.0f) {
        return false;
    }

    const float total_before = hp->shield_current + hp->armor_current + hp->hp_current;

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

    const float total_after = hp->shield_current + hp->armor_current + hp->hp_current;
    const std::int32_t dealt = static_cast<std::int32_t>(std::lround(total_before - total_after));

    CombatEventRecord dmg_ev{};
    dmg_ev.tick        = tick;
    dmg_ev.kind        = CombatEventKind::Damage;
    dmg_ev.source_id   = attacker_id;
    dmg_ev.target_id   = target_id;
    dmg_ev.amount      = dealt;
    dmg_ev.is_critical = is_critical;
    pending_combat_events_.push_back(dmg_ev);

    if (hp->hp_current <= 0.0f && hp->armor_current <= 0.0f && hp->shield_current <= 0.0f) {
        hp->is_alive = false;
        if (NetCombatRuntimeC27* rt = combat_runtimes_.find(target_id)) {
            rt->last_attacker_id  = attacker_id;
            rt->respawn_timer_sec = rt->respawn_delay_sec;
        }
        CombatEventRecord elim_ev{};
        elim_ev.tick      = tick;
        elim_ev.kind      = CombatEventKind::Elimination;
        elim_ev.source_id = attacker_id;
        elim_ev.target_id = target_id;
        elim_ev.amount    = dealt;
        pending_combat_events_.push_back(elim_ev);
    }
    return true;
}

bool ChironEcsWorld::apply_heal(
    EntityId target_id,
    float heal_amount,
    std::uint32_t tick) {
    NetHealthC28* hp = healths_.find(target_id);
    if (!hp || !hp->is_alive || heal_amount <= 0.0f) {
        return false;
    }
    const float prev = hp->hp_current;
    hp->hp_current   = std::min(hp->hp_max, hp->hp_current + heal_amount);
    const std::int32_t healed = static_cast<std::int32_t>(std::lround(hp->hp_current - prev));
    if (healed > 0) {
        CombatEventRecord ev{};
        ev.tick        = tick;
        ev.kind        = CombatEventKind::HealRespawn;
        ev.source_id   = target_id;
        ev.target_id   = target_id;
        ev.amount      = healed;
        ev.is_critical = false;
        pending_combat_events_.push_back(ev);
    }
    return true;
}

bool ChironEcsWorld::respawn_actor(EntityId target_id, std::uint32_t tick) {
    NetHealthC28* hp = healths_.find(target_id);
    if (!hp) {
        return false;
    }
    hp->hp_current     = hp->hp_max;
    hp->armor_current  = hp->armor_max;
    hp->shield_current = hp->shield_max;
    hp->is_alive       = (hp->hp_max > 0.0f);

    if (NetCombatRuntimeC27* rt = combat_runtimes_.find(target_id)) {
        rt->respawn_timer_sec = 0.0f;
        rt->fire_cooldown_sec = 0.0f;
        rt->ammo_count        = rt->max_ammo;
        rt->last_attacker_id  = 0u;
        if (NetTransformC12* tf = transforms_.find(target_id)) {
            tf->pos_x = rt->spawn_pos_x;
            tf->pos_y = rt->spawn_pos_y;
            tf->pos_z = rt->spawn_pos_z;
            tf->vel_x = 0.0f;
            tf->vel_y = 0.0f;
            tf->vel_z = 0.0f;
        }
    }

    CombatEventRecord ev{};
    ev.tick        = tick;
    ev.kind        = CombatEventKind::HealRespawn;
    ev.source_id   = 0u;
    ev.target_id   = target_id;
    ev.amount      = static_cast<std::int32_t>(std::lround(hp->hp_max));
    ev.is_critical = true; // marks full respawn on 0x61AA
    pending_combat_events_.push_back(ev);
    return true;
}

bool ChironEcsWorld::fire_hitscan(EntityId shooter_id, std::uint32_t tick) {
    const NetTransformC12* shooter_tf   = transforms_.find(shooter_id);
    const NetInputC15* shooter_inp      = inputs_.find(shooter_id);
    const NetHealthC28* shooter_hp      = healths_.find(shooter_id);
    const NetFilterC10* shooter_flt     = filters_.find(shooter_id);
    NetCombatRuntimeC27* shooter_rt     = combat_runtimes_.find(shooter_id);
    if (!shooter_tf || !shooter_inp || !shooter_hp || !shooter_flt || !shooter_rt ||
        !shooter_hp->is_alive || shooter_rt->fire_cooldown_sec > 0.0f) {
        return false;
    }

    shooter_rt->fire_cooldown_sec = shooter_rt->fire_interval_sec;
    if (shooter_rt->ammo_count > 0u) {
        --shooter_rt->ammo_count;
    } else if (shooter_rt->max_ammo > 0u) {
        shooter_rt->ammo_count = static_cast<std::uint16_t>(shooter_rt->max_ammo - 1u);
    }

    const float cy    = std::cos(shooter_inp->aim_yaw);
    const float sy    = std::sin(shooter_inp->aim_yaw);
    const float cp    = std::cos(shooter_inp->aim_pitch);
    const float sp    = std::sin(shooter_inp->aim_pitch);
    const float dir_x = cp * sy;
    const float dir_y = sp;
    const float dir_z = cp * cy;

    EntityId best_target = 0u;
    float    best_t      = shooter_rt->hitscan_range;

    for (EntityId tid : active_entities_) {
        if (tid == shooter_id) {
            continue;
        }
        const NetHealthC28* thp   = healths_.find(tid);
        const NetFilterC10* tflt  = filters_.find(tid);
        const NetTransformC12* ttf = transforms_.find(tid);
        const NetCombatRuntimeC27* trt = combat_runtimes_.find(tid);
        if (!thp || !thp->is_alive || !tflt || !ttf || tflt->team_index == shooter_flt->team_index) {
            continue;
        }
        const float lx     = ttf->pos_x - shooter_tf->pos_x;
        const float ly     = ttf->pos_y - shooter_tf->pos_y;
        const float lz     = ttf->pos_z - shooter_tf->pos_z;
        const float proj_t = lx * dir_x + ly * dir_y + lz * dir_z;
        if (proj_t < 0.0f || proj_t > best_t) {
            continue;
        }
        const float len2  = lx * lx + ly * ly + lz * lz;
        const float dist2 = std::max(0.0f, len2 - proj_t * proj_t);
        const float rad   = trt ? trt->hitbox_radius : 0.75f;
        if (dist2 <= rad * rad) {
            best_t      = proj_t;
            best_target = tid;
        }
    }

    CombatEventRecord shot_ev{};
    shot_ev.tick      = tick;
    shot_ev.kind      = CombatEventKind::ShotFired;
    shot_ev.source_id = shooter_id;
    shot_ev.target_id = best_target;
    shot_ev.origin_x  = shooter_tf->pos_x;
    shot_ev.origin_y  = shooter_tf->pos_y;
    shot_ev.origin_z  = shooter_tf->pos_z;
    shot_ev.dir_x     = dir_x;
    shot_ev.dir_y     = dir_y;
    shot_ev.dir_z     = dir_z;
    pending_combat_events_.push_back(shot_ev);

    if (best_target != 0u) {
        (void)apply_damage_from(shooter_id, best_target, shooter_rt->hitscan_damage, tick, false);
    }
    return true;
}

void ChironEcsWorld::step_physics(float dt_seconds, std::uint32_t current_tick) {
    // 1. Update cooldowns, process respawns, apply player input velocities, and integrate transforms.
    const std::vector<EntityId> snapshot_ids = active_entities_;
    for (EntityId id : snapshot_ids) {
        NetCombatRuntimeC27* rt = combat_runtimes_.find(id);
        if (rt && rt->fire_cooldown_sec > 0.0f) {
            rt->fire_cooldown_sec = std::max(0.0f, rt->fire_cooldown_sec - dt_seconds);
        }

        NetHealthC28* hp = healths_.find(id);
        if (hp && !hp->is_alive) {
            if (rt && rt->auto_respawn) {
                rt->respawn_timer_sec -= dt_seconds;
                if (rt->respawn_timer_sec <= 0.0f) {
                    (void)respawn_actor(id, current_tick);
                }
            }
            continue;
        }

        NetTransformC12* tf = transforms_.find(id);
        if (!tf) {
            continue;
        }
        const NetInputC15* inp = inputs_.find(id);
        if (inp && inp->client_cmd_frame != 0u) {
            const float cy   = std::cos(inp->aim_yaw);
            const float sy   = std::sin(inp->aim_yaw);
            const float fwd  = inp->forward_move;
            const float strf = inp->strafe_move;
            tf->vel_x = kDefaultMoveSpeedMetersPerSec * (sy * fwd + cy * strf);
            tf->vel_z = kDefaultMoveSpeedMetersPerSec * (cy * fwd - sy * strf);
            tf->rot_x = 0.0f;
            tf->rot_y = std::sin(inp->aim_yaw * 0.5f);
            tf->rot_z = 0.0f;
            tf->rot_w = std::cos(inp->aim_yaw * 0.5f);
            if (rt && (inp->button_mask & codec::v24919::UserCmdButtons::kReload) != 0u) {
                rt->ammo_count = rt->max_ammo;
            }
        }

        tf->pos_x += tf->vel_x * dt_seconds;
        tf->pos_y += tf->vel_y * dt_seconds;
        tf->pos_z += tf->vel_z * dt_seconds;
    }

    // 2. Process hitscan firing against updated entity positions for this tick.
    for (EntityId id : snapshot_ids) {
        const NetInputC15* inp = inputs_.find(id);
        if (inp && inp->client_cmd_frame != 0u &&
            (inp->button_mask & codec::v24919::UserCmdButtons::kPrimaryFire) != 0u) {
            (void)fire_hitscan(id, current_tick);
        }
    }
}

void ChironEcsWorld::record_snapshot(std::uint32_t command_frame) {
    WorldSnapshot& slot = snapshot_history_[command_frame % kSnapshotHistorySize];
    slot.valid         = true;
    slot.command_frame = command_frame;
    slot.entities.clear();
    for (EntityId id : active_entities_) {
        slot.entities.emplace(id, make_entity_snapshot(id, *this, command_frame));
    }
}

const WorldSnapshot* ChironEcsWorld::find_snapshot(std::uint32_t command_frame) const noexcept {
    const WorldSnapshot& slot = snapshot_history_[command_frame % kSnapshotHistorySize];
    if (!slot.valid || slot.command_frame != command_frame) {
        return nullptr;
    }
    return &slot;
}

std::vector<CombatEventRecord> ChironEcsWorld::drain_combat_events() {
    std::vector<CombatEventRecord> out;
    out.swap(pending_combat_events_);
    return out;
}

const codec::v24919::MovementWireState* ClientReplicationTracker::find_baseline(
    EntityId id,
    bool has_baseline_tick,
    std::uint32_t baseline_tick) const noexcept {
    if (!has_baseline_tick) {
        return nullptr;
    }
    const TickEntry& slot = history[baseline_tick % ChironEcsWorld::kSnapshotHistorySize];
    if (slot.valid && slot.tick == baseline_tick) {
        auto it = slot.movements.find(id);
        if (it != slot.movements.end()) {
            return &it->second;
        }
    }
    auto lit = latest_movements.find(id);
    return (lit != latest_movements.end()) ? &lit->second : nullptr;
}

void ClientReplicationTracker::record_tick_movements(
    std::uint32_t tick,
    const std::unordered_map<EntityId, codec::v24919::MovementWireState>& states) {
    latest_movements = states;
    TickEntry& slot  = history[tick % ChironEcsWorld::kSnapshotHistorySize];
    slot.valid       = true;
    slot.tick        = tick;
    slot.movements   = states;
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

    // Advance 64-tick delta compression baseline (`client_last_acked_tick_`) from ACKed server sequences.
    auto st_it = sent_seq_ticks_.begin();
    while (st_it != sent_seq_ticks_.end()) {
        if (st_it->first >= remote_ack_num) {
            ++st_it;
            continue;
        }
        const std::uint32_t k = (remote_ack_num - 1u) - st_it->first;
        const bool is_acked = (k < 64u) && (((remote_window_state >> k) & 1ULL) != 0ULL);
        if (is_acked) {
            if (!client_last_acked_tick_.has_value() || st_it->second > *client_last_acked_tick_) {
                client_last_acked_tick_ = st_it->second;
            }
            st_it = sent_seq_ticks_.erase(st_it);
        } else if (k >= 64u) {
            st_it = sent_seq_ticks_.erase(st_it);
        } else {
            ++st_it;
        }
    }
}

std::vector<codec::v24919::SimUserCmd> ChironGcmSession::consume_pending_user_cmds() {
    std::vector<codec::v24919::SimUserCmd> out;
    out.swap(pending_user_cmds_);
    return out;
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
    JAMObject sub_70{};
    sub_70.set_uint(0x00u, 1ull);
    sub_70.set_uint(0x08u, 1ull);
    msg_4f4d.set_struct(0x70u, std::move(sub_70));
    JAMObject sub_80{};
    sub_80.set_uint(0x00u, 1u);
    msg_4f4d.set_struct(0x80u, std::move(sub_80));
    msg_4f4d.set_bool(0x84u, false);
    if (!jam_subchannel0_.queue_outbound_message(
            SimOpcodes::kClientInInstance_SetFlags_0x4F4D, msg_4f4d, true)) {
        return false;
    }

    // 3. ClientInInstance_0x4F51 (+0xC71273: +0x68 Float32LE = 1.0f TickScale -> [0x1417B7FE4])
    JAMObject msg_4f51{};
    msg_4f51.set_float(0x68u, 1.0);
    if (!jam_subchannel0_.queue_outbound_message(
            SimOpcodes::kClientInInstance_TickScale_0x4F51, msg_4f51, true)) {
        return false;
    }

    std::fprintf(stderr,
                 "[Chiron] Queued bootstrap: 0x4F4C(map=0x%016llX) 0x4F4D(ent=1) 0x4F51(TickScale=1.0)\n",
                 static_cast<unsigned long long>(map_resource_id));
    std::fflush(stderr);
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
        std::fprintf(stderr,
                     "[Chiron] SubCh0 read_inbound_datagram failed (token=0x%07X payload=%zuB)\n",
                     session_token_28bit_,
                     payload_bytes.size());
        std::fflush(stderr);
        return false;
    }

    for (const auto& qmsg : ready_msgs) {
        const std::uint32_t opcode = qmsg.full_opcode();
        std::fprintf(stderr,
                     "[Chiron] RX sim JAM token=0x%07X opcode=0x%04X payload=%zuB\n",
                     session_token_28bit_,
                     opcode,
                     qmsg.compact_payload.size());
        std::fflush(stderr);
        const JAMMessageDesc* desc = find_jam_message_by_opcode(opcode);
        if (!desc) continue;

        JAMCompactReader jam_reader(qmsg.compact_payload);
        JAMObject decoded{};
        if (deserialize_jam_schema(jam_reader, desc->fields, decoded)) {
            if (opcode == SimOpcodes::kClientOutInstance_MapReady_0x5460) {
                client_map_ready_ = true;
                std::fprintf(stderr, "[Chiron] RX SubCh0 0x5460 (MapReady)\n");
                std::fflush(stderr);
            } else if (opcode == SimOpcodes::kClientOutInstance_0x5461) {
                client_map_ready_ = true;
                std::fprintf(stderr,
                             "[Chiron] RX SubCh0 0x5461 (WorldLoaded, payload=%zuB flag84=%llu)\n",
                             qmsg.compact_payload.size(),
                             static_cast<unsigned long long>(decoded.get_uint(0x84u, 0u)));
                std::fflush(stderr);
            } else if (opcode == SimOpcodes::kClientOutInstance_0x5462) {
                client_map_ready_ = true;
                std::fprintf(stderr,
                             "[Chiron] RX SubCh0 0x5462 (WorldReplicating, payload=%zuB)\n",
                             qmsg.compact_payload.size());
                std::fflush(stderr);
            } else if (opcode == SimOpcodes::kClientOutInstance_ClockSync_0x5468) {
                const std::uint64_t token = decoded.get_uint(0x68u, 0u);
                const auto* in_ts = decoded.get_array(0x70u);
                const std::uint64_t now_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count());
                std::vector<JAMScalarValue> reply_ts;
                if (in_ts) {
                    reply_ts.reserve(std::max<std::size_t>(4u, in_ts->size() + 1u));
                    for (const auto& v : *in_ts) {
                        reply_ts.push_back(v);
                    }
                }
                reply_ts.push_back(JAMScalarValue{now_us});
                while (reply_ts.size() < 4u) {
                    reply_ts.push_back(JAMScalarValue{now_us});
                }
                JAMObject msg_4f50{};
                msg_4f50.set_uint(0x68u, token);
                msg_4f50.set_array(0x70u, std::move(reply_ts));
                (void)jam_subchannel0_.queue_outbound_message(
                    SimOpcodes::kClientInInstance_ClockSync_0x4F50, msg_4f50, true);
            } else if (opcode == SimOpcodes::kClientOutInstance_HeroSelect_0x546A) {
                selected_hero_id_ = decoded.get_uint(0x70u, 0u);
            } else if (opcode == SimOpcodes::kClientOutPvP_SelectHero_0x571C) {
                if (selected_hero_id_ == 0u) {
                    selected_hero_id_ = SimOpcodes::kDefaultHeroTracerId;
                }
            }
            received_client_jam_messages_.push_back(DecodedClientInputMessage{
                opcode,
                std::move(decoded)
            });
        }
    }

    // Sub-Channel 3: Client UserCmd Batch (+0xC72DC0 -> Sys36 vt[+0x28] +0xC25260 -> +0x100F1C0)
    if (reader.remaining_bits() >= 1u) {
        const std::size_t pre_sub3_bit = reader.bit_offset();
        SimUserCmdBatch batch{};
        if (!read_subchannel3_usercmd_batch(reader, batch)) {
            std::fprintf(stderr,
                         "[Chiron] SubCh3 read_subchannel3_usercmd_batch failed (token=0x%07X bit_off=%zu/%zu payload=%zuB)\n",
                         session_token_28bit_,
                         pre_sub3_bit,
                         payload_bytes.size() * 8u,
                         payload_bytes.size());
            std::fflush(stderr);
            return false;
        }
        if (batch.has_payload) {
            for (const SimUserCmd& cmd : batch.cmds) {
                acked_client_cmd_frame_ = std::max(acked_client_cmd_frame_, cmd.command_frame);
                if (cmd.command_frame > last_applied_cmd_frame_) {
                    last_applied_cmd_frame_ = cmd.command_frame;
                    latest_user_cmd_        = cmd;
                    pending_user_cmds_.push_back(cmd);
                }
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
    const std::size_t in_flight_before = in_flight_records_.size();
    if ((hdr.control_flags & GCMControlFlags::ACK) != 0u) {
        process_remote_ack_window(hdr.ack_num, hdr.window_state);
    }
    if (in_flight_records_.size() != in_flight_before) {
        std::fprintf(stderr,
                     "[Chiron] ACK window retired %zu record(s) (token=0x%07X remote_ack=%u win=0x%llX remaining=%zu)\n",
                     in_flight_before - in_flight_records_.size(),
                     session_token_28bit_,
                     hdr.ack_num,
                     static_cast<unsigned long long>(hdr.window_state),
                     in_flight_records_.size());
        std::fflush(stderr);
    }

    // 3. Drive 3-way GCM connection state machine (+0xE54470)
    if ((hdr.control_flags & GCMControlFlags::FIN) != 0u) {
        state_ = GCMSessionState::Closed;
        std::fprintf(stderr,
                     "[Chiron] RX FIN token=0x%07X seq=%u ack=%u -> Closed\n",
                     session_token_28bit_,
                     hdr.seq_num,
                     hdr.ack_num);
        std::fflush(stderr);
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
            reply_hdr.congestion_feedback = 0xADu; // +0xE542D5: mov byte ptr [rsp+61h], 0ADh
            std::memcpy(out_immediate_reply.data(), &reply_hdr, sizeof(NativeGCMUdpHeader));
            (void)sign_gcm_udp_packet(out_immediate_reply, hmac_key_);
            std::fprintf(stderr,
                         "[Chiron] RX SYN token=0x%07X rx_seq=%u -> SynReceived, reply SYN|ACK (%zuB seq=%u ack=%u next_out=%u)\n",
                         session_token_28bit_,
                         hdr.seq_num,
                         out_immediate_reply.size(),
                         reply_hdr.seq_num,
                         reply_hdr.ack_num,
                         next_out_seq_);
            std::fflush(stderr);
            return true;
        }
        return false;
    }

    if (state_ == GCMSessionState::SynReceived) {
        if ((hdr.control_flags & GCMControlFlags::ACK) != 0u) {
            state_ = GCMSessionState::Established;
            bool queued = false;
            if (!map_bootstrap_queued_ && bootstrap_map_id_ != 0u) {
                queued = queue_map_bootstrap(bootstrap_map_id_);
            }
            std::fprintf(stderr,
                         "[Chiron] RX ACK token=0x%07X rx_seq=%u rx_ack=%u -> Established (map=0x%016llX queued=%u next_out=%u ack_num=%u)\n",
                         session_token_28bit_,
                         hdr.seq_num,
                         hdr.ack_num,
                         static_cast<unsigned long long>(bootstrap_map_id_),
                         queued ? 1u : 0u,
                         next_out_seq_,
                         ack_num_);
            std::fflush(stderr);
        }
    }

    if (state_ == GCMSessionState::Established && raw_datagram.size() > GCM_HEADER_SIZE) {
        ++established_rx_count_;
        if (established_rx_count_ <= 8u || raw_datagram.size() >= 128u || (established_rx_count_ % 250u) == 0u) {
            std::fprintf(stderr,
                         "[Chiron] RX Established payload token=0x%07X count=%llu type=%u flags=0x%02X seq=%u ack=%u len=%zu\n",
                         session_token_28bit_,
                         static_cast<unsigned long long>(established_rx_count_),
                         static_cast<unsigned>(hdr.packet_type()),
                         static_cast<unsigned>(hdr.control_flags),
                         hdr.seq_num,
                         hdr.ack_num,
                         raw_datagram.size());
            std::fflush(stderr);
        }
    }

    if (state_ == GCMSessionState::Established &&
        hdr.packet_type() == GCMPacketType::SequencedSimulation &&
        raw_datagram.size() > GCM_HEADER_SIZE) {
        return unpack_client_simulation_payload(raw_datagram.subspan(GCM_HEADER_SIZE));
    }

    return true;
}

std::vector<std::uint8_t> ChironGcmSession::finalize_simulation_packet(
    const codec::v24919::BitStreamWriter& bitstream,
    std::uint64_t token0,
    std::optional<std::uint32_t> server_command_frame) {
    using namespace codec::v24919;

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

    if (server_command_frame.has_value()) {
        sent_seq_ticks_.emplace_back(seq, *server_command_frame);
        while (sent_seq_ticks_.size() > 256u) {
            sent_seq_ticks_.pop_front();
        }
    }

    if (seq <= 4u || token0 != 0u) {
        std::fprintf(stderr,
                     "[Chiron] TX sim dgram token=0x%07X seq=%u ack=%u frame=%u len=%zu token0=0x%llX raw=",
                     session_token_28bit_,
                     seq,
                     hdr.ack_num,
                     server_command_frame.value_or(0u),
                     packet.size(),
                     static_cast<unsigned long long>(token0));
        const std::size_t hex_n = (packet.size() < 48u) ? packet.size() : 48u;
        for (std::size_t i = 0; i < hex_n; ++i) {
            std::fprintf(stderr, "%s%02X", (i == 0u ? "" : " "), packet[i]);
        }
        if (packet.size() > hex_n) std::fprintf(stderr, " ...");
        std::fprintf(stderr, "\n");
        std::fflush(stderr);
    }

    return packet;
}

std::vector<std::uint8_t> ChironGcmSession::build_simulation_datagram(
    std::uint32_t server_command_frame,
    std::span<const EntityId> replicated_entities) {
    using namespace codec::v24919;

    BitStreamWriter bitstream(GCM_MAX_PAYLOAD_SIZE);

    // Phase 0 (+0xC7023F -> +0x102DFF0): Top-level server_command_frame varint {18, 24}
    (void)write_varint_18_24_32(bitstream, server_command_frame);

    // Phase 1 (+0xC7025D..+0xC702DB): Sub-Channels 0..4 global sections
    std::uint64_t token0 = 0u;
    (void)jam_subchannel0_.write_outbound_datagram(bitstream, token0);

    (void)write_varint_18_24_32(bitstream, acked_client_cmd_frame_);
    (void)bitstream.write_bits(cmd_window_delta_ & 0x0Fu, 4u);
    (void)bitstream.write_bit(true);

    // Phase 2 (+0xC702DB..+0xC70387): 7-bit replicated_entity_count (0..127)
    const std::size_t ent_count = std::min<std::size_t>(replicated_entities.size(), 127u);
    (void)bitstream.write_bits(ent_count, 7u);

    // Phase 3 (+0xC7038F..+0xC70565): Per-entity IDs and 5-bit Sub-Channel 0..4 delta masks
    for (std::size_t i = 0; i < ent_count; ++i) {
        (void)write_replicated_entity_id(bitstream, replicated_entities[i]);
        (void)bitstream.write_bits(0u, 5u);
    }

    return finalize_simulation_packet(bitstream, token0, server_command_frame);
}

std::vector<std::uint8_t> ChironGcmSession::build_simulation_datagram(
    std::uint32_t server_command_frame,
    const ChironEcsWorld& world,
    std::span<const CombatEventRecord> tick_events) {
    using namespace codec::v24919;

    struct PendingEntityWrite {
        EntityId            entity_id{0};
        std::uint8_t        channel_mask{0};
        SubCh2Delta         subch2{};
        SubCh3MovementDelta subch3{};
        MovementWireState   subch3_baseline{};
        SubCh4Delta         subch4{};
    };

    std::unordered_map<EntityId, std::vector<SubCh2ProjectileEvent>> shot_events_by_source;
    for (const CombatEventRecord& ev : tick_events) {
        if (ev.kind != CombatEventKind::ShotFired) {
            continue;
        }
        SubCh2ProjectileEvent pev{};
        pev.event_entity_id  = ev.source_id;
        pev.event_type       = static_cast<std::uint8_t>(ev.kind);
        pev.target_entity_id = ev.target_id;
        pev.origin_x         = ev.origin_x;
        pev.origin_y         = ev.origin_y;
        pev.origin_z         = ev.origin_z;
        pev.dir_x            = ev.dir_x;
        pev.dir_y            = ev.dir_y;
        pev.dir_z            = ev.dir_z;
        pev.tick             = ev.tick;
        shot_events_by_source[ev.source_id].push_back(pev);
    }

    std::vector<PendingEntityWrite> writes;

    // 1. Replicate pending entity deletions (`SubCh4EntityMode::Delete`) for removed entities
    std::vector<EntityId> to_delete;
    for (EntityId known_id : session_known_entities_) {
        if (!world.filters().find(known_id)) {
            to_delete.push_back(known_id);
        }
    }
    std::sort(to_delete.begin(), to_delete.end());
    for (EntityId del_id : to_delete) {
        PendingEntityWrite pw{};
        pw.entity_id    = del_id;
        pw.channel_mask = static_cast<std::uint8_t>(1u << 4u);
        pw.subch4.mode  = SubCh4EntityMode::Delete;
        writes.push_back(std::move(pw));
        session_known_entities_.erase(del_id);
        session_spawn_baselines_.erase(del_id);
    }

    // 2. Lookup client's ACKed snapshot from the 64-tick circular ring buffer
    const WorldSnapshot* acked_snap = client_last_acked_tick_.has_value()
                                          ? world.find_snapshot(*client_last_acked_tick_)
                                          : nullptr;

    // 3. Collect per-entity SubCh 2/3/4 deltas or initial spawns
    for (EntityId ent_id : world.active_entities()) {
        if (writes.size() >= 127u) {
            break;
        }

        const EntitySnapshot cur = make_entity_snapshot(ent_id, world, server_command_frame);
        const auto shot_it       = shot_events_by_source.find(ent_id);

        PendingEntityWrite pw{};
        pw.entity_id = ent_id;

        if (!session_known_entities_.contains(ent_id)) {
            session_known_entities_.insert(ent_id);
            session_spawn_baselines_[ent_id] = cur;

            pw.channel_mask |= static_cast<std::uint8_t>(1u << 4u);
            pw.subch4.mode                     = SubCh4EntityMode::Spawn;
            pw.subch4.spawn.initial_movement   = cur.movement;
            pw.subch4.spawn.hero_stu_id        = cur.filter.hero_stu_id;
            pw.subch4.spawn.team_id            = cur.filter.team_index;
            pw.subch4.spawn.health             = cur.health.hp_current;
            pw.subch4.spawn.max_health         = cur.health.hp_max;
            pw.subch4.spawn.armor              = cur.health.armor_current;
            pw.subch4.spawn.max_armor          = cur.health.armor_max;
            pw.subch4.spawn.shields            = cur.health.shield_current;
            pw.subch4.spawn.max_shields        = cur.health.shield_max;

            if (shot_it != shot_events_by_source.end() && !shot_it->second.empty()) {
                pw.channel_mask      |= static_cast<std::uint8_t>(1u << 2u);
                pw.subch2.has_events  = true;
                pw.subch2.events      = shot_it->second;
            }
            writes.push_back(std::move(pw));
            continue;
        }

        const EntitySnapshot* base_ptr = nullptr;
        bool has_baseline_tick         = false;
        std::uint32_t baseline_tick    = 0u;

        if (acked_snap != nullptr) {
            auto bit = acked_snap->entities.find(ent_id);
            if (bit != acked_snap->entities.end()) {
                base_ptr          = &bit->second;
                has_baseline_tick = true;
                baseline_tick     = *client_last_acked_tick_;
            }
        } else if (!client_last_acked_tick_.has_value()) {
            auto sit = session_spawn_baselines_.find(ent_id);
            if (sit != session_spawn_baselines_.end()) {
                base_ptr = &sit->second;
            }
        }

        const bool has_shot   = (shot_it != shot_events_by_source.end() && !shot_it->second.empty());
        const bool c27_diff   = (!base_ptr) || combat_changed(cur.combat, base_ptr->combat);
        if (has_shot || c27_diff) {
            pw.channel_mask |= static_cast<std::uint8_t>(1u << 2u);
            if (has_shot) {
                pw.subch2.has_events = true;
                pw.subch2.events     = shot_it->second;
            }
            if (c27_diff) {
                pw.subch2.has_comp27                    = true;
                pw.subch2.comp27.ability_flags          = cur.combat.ability_flags;
                pw.subch2.comp27.cooldown_remaining_sec = cur.combat.fire_cooldown_sec;
                pw.subch2.comp27.ammo_count             = cur.combat.ammo_count;
                pw.subch2.comp27.max_ammo               = cur.combat.max_ammo;
            }
        }

        if (!base_ptr || movement_changed(cur.movement, base_ptr->movement)) {
            pw.channel_mask             |= static_cast<std::uint8_t>(1u << 3u);
            pw.subch3.has_movstate       = true;
            pw.subch3.has_baseline_tick  = has_baseline_tick;
            pw.subch3.baseline_tick      = baseline_tick;
            pw.subch3.state              = cur.movement;
            pw.subch3_baseline           = base_ptr ? base_ptr->movement : MovementWireState{};
        }

        const bool flt_diff = (!base_ptr) || filter_changed(cur.filter, base_ptr->filter);
        const bool hp_diff  = (!base_ptr) || health_changed(cur.health, base_ptr->health);
        if (flt_diff || hp_diff) {
            pw.channel_mask |= static_cast<std::uint8_t>(1u << 4u);
            pw.subch4.mode   = SubCh4EntityMode::ComponentSync;
            if (flt_diff) {
                SubCh4ComponentSyncData slot{};
                slot.slot_idx    = static_cast<std::uint8_t>(SubCh4ComponentSlot::FilterHero);
                slot.team_id     = cur.filter.team_index;
                slot.filter_bits = cur.filter.filter_bits;
                slot.hero_stu_id = cur.filter.hero_stu_id;
                pw.subch4.component_slots.push_back(slot);
            }
            if (hp_diff) {
                SubCh4ComponentSyncData slot{};
                slot.slot_idx    = static_cast<std::uint8_t>(SubCh4ComponentSlot::CombatHealth);
                slot.health      = cur.health.hp_current;
                slot.max_health  = cur.health.hp_max;
                slot.armor       = cur.health.armor_current;
                slot.max_armor   = cur.health.armor_max;
                slot.shields     = cur.health.shield_current;
                slot.max_shields = cur.health.shield_max;
                slot.alive       = cur.health.is_alive;
                pw.subch4.component_slots.push_back(slot);
            }
        }

        writes.push_back(std::move(pw));
    }

    BitStreamWriter bitstream(GCM_MAX_PAYLOAD_SIZE);

    // Phase 0 (+0xC7023F -> +0x102DFF0): Top-level server_command_frame varint {18, 24}
    (void)write_varint_18_24_32(bitstream, server_command_frame);

    // Phase 1 (+0xC7025D..+0xC702DB): Sub-Channels 0..4 global sections
    std::uint64_t token0 = 0u;
    (void)jam_subchannel0_.write_outbound_datagram(bitstream, token0);

    (void)write_varint_18_24_32(bitstream, acked_client_cmd_frame_);
    (void)bitstream.write_bits(cmd_window_delta_ & 0x0Fu, 4u);
    (void)bitstream.write_bit(true);

    // Phase 2 (+0xC702DB..+0xC70387): 7-bit replicated_entity_count (0..127)
    const std::size_t ent_count = std::min<std::size_t>(writes.size(), 127u);
    (void)bitstream.write_bits(ent_count, 7u);

    // Phase 3 (+0xC7038F..+0xC70565): Per-entity IDs, 5-bit masks, and Sub-Channel 1..4 slices
    for (std::size_t i = 0; i < ent_count; ++i) {
        const PendingEntityWrite& pw = writes[i];
        (void)write_replicated_entity_id(bitstream, pw.entity_id);
        (void)bitstream.write_bits(pw.channel_mask & 0x1Fu, 5u);

        if ((pw.channel_mask & static_cast<std::uint8_t>(1u << 2u)) != 0u) {
            (void)write_subchannel2_delta(bitstream, pw.subch2);
        }
        if ((pw.channel_mask & static_cast<std::uint8_t>(1u << 3u)) != 0u) {
            (void)write_subchannel3_movement_delta(bitstream, pw.subch3, pw.subch3_baseline);
        }
        if ((pw.channel_mask & static_cast<std::uint8_t>(1u << 4u)) != 0u) {
            (void)write_subchannel4_delta(bitstream, pw.subch4);
        }
    }

    return finalize_simulation_packet(bitstream, token0, server_command_frame);
}

bool ChironGcmSession::decode_server_simulation_datagram(
    std::span<const std::uint8_t> raw_datagram,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    codec::v24919::JAMSubChannel0Tracker& client_subchannel0_rx,
    ClientReplicationTracker& in_out_tracker,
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
    out_decoded.per_entity_deltas.reserve(static_cast<std::size_t>(ent_count));

    auto tick_movements = in_out_tracker.latest_movements;

    for (std::uint64_t i = 0; i < ent_count; ++i) {
        EntityId ent_id = 0;
        if (!read_replicated_entity_id(reader, ent_id)) {
            return false;
        }
        std::uint64_t ch_mask_raw = 0;
        if (!reader.read_bits(5u, ch_mask_raw)) {
            return false;
        }

        DecodedEntityDelta delta{};
        delta.entity_id    = ent_id;
        delta.channel_mask = static_cast<std::uint8_t>(ch_mask_raw & 0x1Fu);

        if ((delta.channel_mask & static_cast<std::uint8_t>(1u << 1u)) != 0u) {
            if (!read_subchannel1_delta(reader, delta.subch1)) {
                return false;
            }
        }
        if ((delta.channel_mask & static_cast<std::uint8_t>(1u << 2u)) != 0u) {
            if (!read_subchannel2_delta(reader, delta.subch2)) {
                return false;
            }
        }
        if ((delta.channel_mask & static_cast<std::uint8_t>(1u << 3u)) != 0u) {
            if (!read_subchannel3_movement_header(
                    reader,
                    delta.subch3.has_movstate,
                    delta.subch3.has_baseline_tick,
                    delta.subch3.baseline_tick)) {
                return false;
            }
            if (delta.subch3.has_movstate) {
                const MovementWireState* base = in_out_tracker.find_baseline(
                    ent_id,
                    delta.subch3.has_baseline_tick,
                    delta.subch3.baseline_tick);
                const MovementWireState zero_base{};
                if (!read_subchannel3_movement_fields(
                        reader,
                        base ? *base : zero_base,
                        delta.subch3.state)) {
                    return false;
                }
                tick_movements[ent_id] = delta.subch3.state;
            }
        }
        if ((delta.channel_mask & static_cast<std::uint8_t>(1u << 4u)) != 0u) {
            if (!read_subchannel4_delta(reader, delta.subch4)) {
                return false;
            }
            if (delta.subch4.mode == SubCh4EntityMode::Spawn) {
                tick_movements[ent_id] = delta.subch4.spawn.initial_movement;
            } else if (delta.subch4.mode == SubCh4EntityMode::ComponentSync) {
                for (const SubCh4ComponentSyncData& slot : delta.subch4.component_slots) {
                    if (slot.slot_idx == static_cast<std::uint8_t>(SubCh4ComponentSlot::Transform)) {
                        MovementWireState& mv = tick_movements[ent_id];
                        mv.pos_x              = slot.pos_x;
                        mv.pos_y              = slot.pos_y;
                        mv.pos_z              = slot.pos_z;
                        mv.vel_x              = slot.vel_x;
                        mv.vel_y              = slot.vel_y;
                        mv.vel_z              = slot.vel_z;
                        mv.rot_x              = slot.rot_x;
                        mv.rot_y              = slot.rot_y;
                        mv.rot_z              = slot.rot_z;
                        mv.rot_w              = slot.rot_w;
                    }
                }
            } else if (delta.subch4.mode == SubCh4EntityMode::Delete) {
                tick_movements.erase(ent_id);
            }
        }

        out_decoded.replicated_entities.push_back(ent_id);
        out_decoded.per_entity_deltas.push_back(std::move(delta));
    }

    in_out_tracker.record_tick_movements(out_decoded.server_command_frame, tick_movements);
    return true;
}

bool ChironGcmSession::decode_server_simulation_datagram(
    std::span<const std::uint8_t> raw_datagram,
    std::span<const std::uint8_t, codec::v24919::HMAC_SHA1_KEY_SIZE> hmac_key,
    codec::v24919::JAMSubChannel0Tracker& client_subchannel0_rx,
    DecodedSimulationDatagram& out_decoded) {
    ClientReplicationTracker transient_tracker{};
    return decode_server_simulation_datagram(
        raw_datagram, hmac_key, client_subchannel0_rx, transient_tracker, out_decoded);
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
    const codec::v24919::SimUserCmdBatch* opt_usercmd_batch) {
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

        if (opt_usercmd_batch) {
            (void)write_subchannel3_usercmd_batch(writer, *opt_usercmd_batch);
        } else {
            SimUserCmdBatch empty_batch{};
            (void)write_subchannel3_usercmd_batch(writer, empty_batch);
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

    if (opt_client_cmd_frame.has_value()) {
        SimUserCmdBatch batch{};
        batch.has_payload         = true;
        batch.subtick_time_offset = 0u;
        SimUserCmd cmd{};
        cmd.command_frame = *opt_client_cmd_frame;
        batch.cmds.push_back(cmd);
        return build_client_datagram(
            session_token_28bit,
            hmac_key,
            pkt_type,
            seq_num,
            ack_num,
            window_state,
            control_flags,
            opt_client_subchannel0_tx,
            &batch);
    }

    return build_client_datagram(
        session_token_28bit,
        hmac_key,
        pkt_type,
        seq_num,
        ack_num,
        window_state,
        control_flags,
        opt_client_subchannel0_tx,
        static_cast<const SimUserCmdBatch*>(nullptr));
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
    std::uint32_t local_peer_id,
    std::uint64_t bootstrap_map_id) {

    const std::uint32_t key = session_token_28bit & 0x0FFFFFFFu;
    const std::uint64_t resolved_map =
        (bootstrap_map_id != 0u) ? bootstrap_map_id : config_.default_map_id;
    auto session = std::make_unique<ChironGcmSession>(
        key, hmac_key, local_peer_id, resolved_map);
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
        if (r < 0) {
            break;
        }
        if (r < static_cast<int>(codec::v24919::GCM_HEADER_SIZE)) {
            std::fprintf(stderr, "[Chiron] UDP short datagram (%dB) ignored:", r);
            for (int bi = 0; bi < r && bi < 32; ++bi) {
                std::fprintf(stderr, " %02X", rx_buf[static_cast<std::size_t>(bi)]);
            }
            std::fprintf(stderr, "\n");
            std::fflush(stderr);
            continue;
        }

        codec::v24919::NativeGCMUdpHeader hdr{};
        std::memcpy(&hdr, rx_buf.data(), sizeof(hdr));
        const std::uint32_t token = hdr.session_token();

        ChironGcmSession* session = find_session(token);
        if (!session) {
            std::fprintf(stderr,
                         "[Chiron] UDP datagram (%dB) unknown session token=0x%07X type=%u flags=0x%02X seq=%u ack=%u\n",
                         r,
                         token,
                         static_cast<unsigned>(hdr.packet_type()),
                         static_cast<unsigned>(hdr.control_flags),
                         hdr.seq_num,
                         hdr.ack_num);
            std::fflush(stderr);
            continue;
        }

        std::vector<std::uint8_t> immediate_reply;
        if (!session->on_datagram_received(
                std::span<const std::uint8_t>(rx_buf.data(), static_cast<std::size_t>(r)),
                immediate_reply)) {
            std::fprintf(stderr,
                         "[Chiron] UDP datagram (%dB) rejected for token=0x%07X state=%u type=%u flags=0x%02X seq=%u ack=%u raw=",
                         r,
                         token,
                         static_cast<unsigned>(session->state()),
                         static_cast<unsigned>(hdr.packet_type()),
                         static_cast<unsigned>(hdr.control_flags),
                         hdr.seq_num,
                         hdr.ack_num);
            const int hex_n = (r < 40) ? r : 40;
            for (int i = 0; i < hex_n; ++i) {
                std::fprintf(stderr, "%s%02X", (i == 0 ? "" : " "), rx_buf[static_cast<std::size_t>(i)]);
            }
            if (r > hex_n) std::fprintf(stderr, " ...");
            std::fprintf(stderr, "\n");
            std::fflush(stderr);
            continue;
        }
        {
            ++processed;

            const bool first_endpoint = !peer_endpoints_[token].has_endpoint;
            PeerEndpoint ep{};
            std::memcpy(ep.sockaddr_storage.data(), &from_addr, sizeof(from_addr));
            ep.sockaddr_len = static_cast<int>(sizeof(from_addr));
            ep.has_endpoint = true;
            peer_endpoints_[token] = ep;
            if (first_endpoint) {
                char addr_buf[INET_ADDRSTRLEN]{};
                (void)::inet_ntop(AF_INET, &from_addr.sin_addr, addr_buf, sizeof(addr_buf));
                std::fprintf(stderr,
                             "[Chiron] Bound peer endpoint token=0x%07X -> %s:%u\n",
                             token,
                             addr_buf,
                             static_cast<unsigned>(ntohs(from_addr.sin_port)));
                std::fflush(stderr);
            }

            // Match Flow: Auto-spawn player + Practice Range bots once MapReady + HeroSelect complete
            if (session->client_map_ready() &&
                session->selected_hero_id() != 0u &&
                !session->match_actors_spawned()) {
                session->set_match_actors_spawned(true);
                if (config_.auto_spawn_on_hero_select) {
                    if (session->player_entity_id() == 0u) {
                        const EntityId pid = world_.spawn_combat_actor(
                            session->selected_hero_id(),
                            0u,
                            false,
                            0.0f,
                            0.0f,
                            0.0f,
                            200.0f);
                        session->set_player_entity_id(pid);

                        if (world_.active_entities().size() == 1u) {
                            for (std::uint8_t b = 0; b < config_.practice_range_bot_count; ++b) {
                                const float bx = static_cast<float>(b) * 4.0f;
                                (void)world_.spawn_combat_actor(
                                    SimOpcodes::kDefaultTrainingBotHeroId,
                                    1u,
                                    true,
                                    bx,
                                    0.0f,
                                    12.0f,
                                    200.0f);
                            }
                        }
                    }
                    (void)session->queue_sim_jam_message(
                        SimOpcodes::kClientInCombat_GameSetup_0x61A8,
                        build_0x61A8_game_setup(1u),
                        true);
                    (void)session->queue_sim_jam_message(
                        SimOpcodes::kClientInCombat_RoundState_0x61B1,
                        build_0x61B1_round_state(session->player_entity_id(), "PracticeRange"),
                        true);
                }
            }

            // Apply inbound Sub-Channel 3 SimUserCmds into the player's NetInputC15
            const auto new_cmds = session->consume_pending_user_cmds();
            if (!new_cmds.empty() && session->player_entity_id() != 0u) {
                if (NetInputC15* inp = world_.inputs().find(session->player_entity_id())) {
                    std::uint32_t latched_buttons = 0u;
                    for (const codec::v24919::SimUserCmd& cmd : new_cmds) {
                        inp->client_cmd_frame = cmd.command_frame;
                        inp->aim_yaw          = codec::v24919::dequantize_angle_i16(cmd.aim_yaw_q16);
                        inp->aim_pitch        = codec::v24919::dequantize_angle_i16(cmd.aim_pitch_q16);
                        inp->strafe_move      = static_cast<float>(cmd.move_right) / 127.0f;
                        inp->forward_move     = static_cast<float>(cmd.move_forward) / 127.0f;
                        inp->button_mask      = cmd.buttons;
                        latched_buttons      |= cmd.buttons;
                    }
                    inp->button_mask |= latched_buttons;
                }
            }

            if (!immediate_reply.empty()) {
#if defined(_WIN32)
                const int reply_sent = ::sendto(
                    s,
                    reinterpret_cast<const char*>(immediate_reply.data()),
                    static_cast<int>(immediate_reply.size()),
                    0,
                    reinterpret_cast<const sockaddr*>(&from_addr),
                    from_len);
                const int send_err = (reply_sent == SOCKET_ERROR) ? WSAGetLastError() : 0;
#else
                const ssize_t reply_sent = ::sendto(
                    s,
                    immediate_reply.data(),
                    immediate_reply.size(),
                    0,
                    reinterpret_cast<const sockaddr*>(&from_addr),
                    from_len);
                const int send_err = (reply_sent < 0) ? errno : 0;
#endif
                if (reply_sent != static_cast<decltype(reply_sent)>(immediate_reply.size())) {
                    std::fprintf(stderr,
                                 "[Chiron] TX immediate reply FAILED (%lld/%zuB err=%d)\n",
                                 static_cast<long long>(reply_sent),
                                 immediate_reply.size(),
                                 send_err);
                    std::fflush(stderr);
                } else {
                    char addr_buf[INET_ADDRSTRLEN]{};
                    (void)::inet_ntop(AF_INET, &from_addr.sin_addr, addr_buf, sizeof(addr_buf));
                    std::fprintf(stderr,
                                 "[Chiron] TX immediate reply (%zuB) -> %s:%u\n",
                                 immediate_reply.size(),
                                 addr_buf,
                                 static_cast<unsigned>(ntohs(from_addr.sin_port)));
                    std::fflush(stderr);
                }
            }
        }
    }

    return processed;
}

std::size_t ChironServer::step_tick() {
    ++current_command_frame_;
    world_.step_physics(config_.fixed_dt_seconds(), current_command_frame_);
    const auto tick_events = world_.drain_combat_events();

    for (auto& [token, session] : sessions_) {
        if (!session || session->state() != codec::v24919::GCMSessionState::Established) {
            continue;
        }
        for (const CombatEventRecord& ev : tick_events) {
            switch (ev.kind) {
                case CombatEventKind::Damage:
                    (void)session->queue_sim_jam_message(
                        SimOpcodes::kClientInCombat_Damage_0x61A9,
                        build_0x61A9_damage(ev),
                        true);
                    break;
                case CombatEventKind::HealRespawn:
                    (void)session->queue_sim_jam_message(
                        SimOpcodes::kClientInCombat_HealRespawn_0x61AA,
                        build_0x61AA_heal_respawn(ev),
                        true);
                    break;
                case CombatEventKind::Elimination:
                    (void)session->queue_sim_jam_message(
                        SimOpcodes::kClientInCombat_Elimination_0x61AB,
                        build_0x61AB_elimination(ev),
                        true);
                    break;
                case CombatEventKind::ShotFired:
                    break;
            }
        }
    }

    world_.record_snapshot(current_command_frame_);

    const NativeSocket s = static_cast<NativeSocket>(udp_socket_);
    std::size_t sent_datagrams = 0u;

    for (auto& [token, session] : sessions_) {
        if (!session || session->state() != codec::v24919::GCMSessionState::Established) {
            continue;
        }

        auto ep_it = peer_endpoints_.find(token);
        if (s == kInvalidSocket || ep_it == peer_endpoints_.end() || !ep_it->second.has_endpoint) {
            continue;
        }

        const std::vector<std::uint8_t> dgram =
            session->build_simulation_datagram(current_command_frame_, world_, tick_events);

#if defined(_WIN32)
        const int sent = ::sendto(
            s,
            reinterpret_cast<const char*>(dgram.data()),
            static_cast<int>(dgram.size()),
            0,
            reinterpret_cast<const sockaddr*>(ep_it->second.sockaddr_storage.data()),
            ep_it->second.sockaddr_len);
        const int send_err = (sent == SOCKET_ERROR) ? WSAGetLastError() : 0;
#else
        const ssize_t sent = ::sendto(
            s,
            dgram.data(),
            dgram.size(),
            0,
            reinterpret_cast<const sockaddr*>(ep_it->second.sockaddr_storage.data()),
            static_cast<socklen_t>(ep_it->second.sockaddr_len));
        const int send_err = (sent < 0) ? errno : 0;
#endif
        if (sent == static_cast<decltype(sent)>(dgram.size())) {
            ++sent_datagrams;
        } else {
            std::fprintf(stderr,
                         "[Chiron] TX step_tick FAILED token=0x%07X (%lld/%zuB err=%d)\n",
                         token,
                         static_cast<long long>(sent),
                         dgram.size(),
                         send_err);
            std::fflush(stderr);
        }
    }

    return sent_datagrams;
}

} // namespace olympus::chiron
