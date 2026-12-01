#pragma once

#include <cstdint>
#include <vector>

#include "olympus/codec/v24919/bitstream.hpp"
#include "olympus/codec/v24919/jam_transport_framing.hpp"

namespace olympus::codec::v24919 {

// ------------------------------------------------------------------------------
// Varint, Fixed-Width, & Delta Primitives (Verified in GameClientApp.exe)
//   - +0x10707E0 : varint_8_16_32  (prefix 0 -> 8b, 10 -> 16b, 11 -> 32b)
//   - +0x1070590 : varint_16_24_32 (prefix 0 -> 16b, 10 -> 24b, 11 -> 32b)
//   - +0xF10E40  : IEEE-754 float32 (32b)
//   - +0x1027F00 : delta_u32 (1b changed -> 1b is_full -> i8 delta or u32)
//   - +0x102EF60 : quantized delta float (1b changed -> zig-zag signed varint)
// ------------------------------------------------------------------------------
[[nodiscard]] bool write_varint_8_16_32(BitStreamWriter& writer, std::uint32_t value) noexcept;
[[nodiscard]] bool read_varint_8_16_32(BitStreamReader& reader, std::uint32_t& out_value) noexcept;

[[nodiscard]] bool write_varint_16_24_32(BitStreamWriter& writer, std::uint32_t value) noexcept;
[[nodiscard]] bool read_varint_16_24_32(BitStreamReader& reader, std::uint32_t& out_value) noexcept;

[[nodiscard]] bool write_signed_varint_delta(BitStreamWriter& writer, std::int32_t value) noexcept;
[[nodiscard]] bool read_signed_varint_delta(BitStreamReader& reader, std::int32_t& out_value) noexcept;

[[nodiscard]] bool write_u8(BitStreamWriter& writer, std::uint8_t value) noexcept;
[[nodiscard]] bool read_u8(BitStreamReader& reader, std::uint8_t& out_value) noexcept;
[[nodiscard]] bool write_i8(BitStreamWriter& writer, std::int8_t value) noexcept;
[[nodiscard]] bool read_i8(BitStreamReader& reader, std::int8_t& out_value) noexcept;

[[nodiscard]] bool write_u16(BitStreamWriter& writer, std::uint16_t value) noexcept;
[[nodiscard]] bool read_u16(BitStreamReader& reader, std::uint16_t& out_value) noexcept;
[[nodiscard]] bool write_i16(BitStreamWriter& writer, std::int16_t value) noexcept;
[[nodiscard]] bool read_i16(BitStreamReader& reader, std::int16_t& out_value) noexcept;

[[nodiscard]] bool write_u32(BitStreamWriter& writer, std::uint32_t value) noexcept;
[[nodiscard]] bool read_u32(BitStreamReader& reader, std::uint32_t& out_value) noexcept;
[[nodiscard]] bool write_u64(BitStreamWriter& writer, std::uint64_t value) noexcept;
[[nodiscard]] bool read_u64(BitStreamReader& reader, std::uint64_t& out_value) noexcept;

[[nodiscard]] bool write_f32(BitStreamWriter& writer, float value) noexcept;
[[nodiscard]] bool read_f32(BitStreamReader& reader, float& out_value) noexcept;

[[nodiscard]] bool write_delta_u32(BitStreamWriter& writer, std::uint32_t current, std::uint32_t baseline) noexcept;
[[nodiscard]] bool read_delta_u32(BitStreamReader& reader, std::uint32_t baseline, std::uint32_t& out_value) noexcept;

[[nodiscard]] bool write_delta_quantized_f32(
    BitStreamWriter& writer,
    float current,
    float baseline,
    float scale) noexcept;
[[nodiscard]] bool read_delta_quantized_f32(
    BitStreamReader& reader,
    float baseline,
    float scale,
    float& out_value) noexcept;

// ------------------------------------------------------------------------------
// C2S Sub-Channel 3 (Sys36 vt[+0x28] +0xC25E00 -> +0xC25260 -> +0x100F1C0): UserCmd
// ------------------------------------------------------------------------------
namespace UserCmdButtons {
    constexpr std::uint16_t kPrimaryFire   = 0x0001u;
    constexpr std::uint16_t kSecondaryFire = 0x0002u;
    constexpr std::uint16_t kJump          = 0x0004u;
    constexpr std::uint16_t kAbility1      = 0x0008u;
    constexpr std::uint16_t kAbility2      = 0x0010u;
    constexpr std::uint16_t kUltimate      = 0x0020u;
    constexpr std::uint16_t kReload        = 0x0040u;
} // namespace UserCmdButtons

[[nodiscard]] std::int16_t quantize_angle_i16(float radians) noexcept;
[[nodiscard]] float        dequantize_angle_i16(std::int16_t quantized) noexcept;

struct SimUserCmd {
    std::uint32_t command_frame{0};
    std::uint8_t  delta_flags{0};
    std::int16_t  aim_yaw_q16{0};
    std::int16_t  aim_pitch_q16{0};
    std::int8_t   move_right{0};
    std::int8_t   move_forward{0};
    std::uint16_t buttons{0};
    std::uint8_t  action_flags{0};
    std::uint16_t checksum_or_seq{0};
};

struct SimUserCmdBatch {
    bool                    has_payload{false};
    std::uint16_t           subtick_time_offset{0};
    std::vector<SimUserCmd> cmds{};
};

[[nodiscard]] bool write_subchannel3_usercmd_batch(
    BitStreamWriter& writer,
    const SimUserCmdBatch& batch) noexcept;
[[nodiscard]] bool read_subchannel3_usercmd_batch(
    BitStreamReader& reader,
    SimUserCmdBatch& out_batch) noexcept;

// ------------------------------------------------------------------------------
// S2C Phase 3 Sub-Channel 1 (Sys38 +0xC30110 -> +0xD16770): Statescript Mirror
// ------------------------------------------------------------------------------
struct SubCh1StatescriptDelta {
    bool                      has_update{false};
    std::uint32_t             tick0{0};
    std::uint32_t             delta_tick{0};
    bool                      has_owner{false};
    std::uint16_t             owner_id{0};
    bool                      owner_flag{false};
    std::uint32_t             payload_bit_length{0};
    std::vector<std::uint8_t> payload_bytes{};
};

[[nodiscard]] bool write_subchannel1_delta(
    BitStreamWriter& writer,
    const SubCh1StatescriptDelta& delta) noexcept;
[[nodiscard]] bool read_subchannel1_delta(
    BitStreamReader& reader,
    SubCh1StatescriptDelta& out_delta) noexcept;

// ------------------------------------------------------------------------------
// S2C Phase 3 Sub-Channel 2 (Sys37 +0xC34B70):
//   - SubCh 2A (+0xD41E90 -> +0x1080490): Projectile & Hitscan Event Chain
//   - SubCh 2B (+0xD36540 -> +0x10755E0): Component_27 Cooldown & Ammo Mirror
// ------------------------------------------------------------------------------
struct SubCh2ProjectileEvent {
    std::uint32_t event_entity_id{0};
    std::uint8_t  event_type{0};
    std::uint32_t target_entity_id{0};
    float         origin_x{0.0f};
    float         origin_y{0.0f};
    float         origin_z{0.0f};
    float         dir_x{0.0f};
    float         dir_y{0.0f};
    float         dir_z{1.0f};
    std::uint32_t tick{0};
};

struct SubCh2Comp27State {
    std::uint32_t ability_flags{0};
    float         cooldown_remaining_sec{0.0f};
    std::uint16_t ammo_count{0};
    std::uint16_t max_ammo{0};
};

struct SubCh2Delta {
    bool                               has_events{false};
    std::vector<SubCh2ProjectileEvent> events{};
    bool                               has_comp27{false};
    SubCh2Comp27State                  comp27{};
};

[[nodiscard]] bool write_subchannel2_delta(
    BitStreamWriter& writer,
    const SubCh2Delta& delta) noexcept;
[[nodiscard]] bool read_subchannel2_delta(
    BitStreamReader& reader,
    SubCh2Delta& out_delta) noexcept;

// ------------------------------------------------------------------------------
// S2C Phase 3 Sub-Channel 3 (Sys36 +0xC259B0 -> +0xC26CE0 -> +0x102ABA0): Movement Delta
// ------------------------------------------------------------------------------
struct MovementWireState {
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
    std::uint32_t command_frame{0};
};

struct SubCh3MovementDelta {
    bool              has_movstate{false};
    bool              has_baseline_tick{false};
    std::uint32_t     baseline_tick{0};
    MovementWireState state{};
};

constexpr float kPosVelQuantScale = 1.0f / 1024.0f;
constexpr float kRotQuantScale    = 1.0f / 4096.0f;

[[nodiscard]] bool write_subchannel3_movement_delta(
    BitStreamWriter& writer,
    const SubCh3MovementDelta& delta,
    const MovementWireState& baseline) noexcept;
[[nodiscard]] bool read_subchannel3_movement_header(
    BitStreamReader& reader,
    bool& out_has_movstate,
    bool& out_has_baseline_tick,
    std::uint32_t& out_baseline_tick) noexcept;
[[nodiscard]] bool read_subchannel3_movement_fields(
    BitStreamReader& reader,
    const MovementWireState& baseline,
    MovementWireState& out_state) noexcept;
[[nodiscard]] bool read_subchannel3_movement_delta(
    BitStreamReader& reader,
    const MovementWireState& baseline,
    SubCh3MovementDelta& out_delta) noexcept;

// ------------------------------------------------------------------------------
// S2C Phase 3 Sub-Channel 4 (Sys39 +0xC202E0 -> +0xC1FF40): Spawn / Component Sync / Delete
// ------------------------------------------------------------------------------
enum class SubCh4EntityMode : std::uint8_t {
    None          = 0u,
    Spawn         = 1u,
    ComponentSync = 2u,
    Delete        = 3u,
};

namespace SubCh4SpawnMetaFlags {
    constexpr std::uint8_t kHasOwnerOrSkin  = 0x01u;
    constexpr std::uint8_t kHasRotQuat      = 0x02u;
    constexpr std::uint8_t kHasVelVec3      = 0x04u;
    constexpr std::uint8_t kHasPosVec3      = 0x08u;
    constexpr std::uint8_t kHasActorSummary = 0x10u;
    constexpr std::uint8_t kMask7           = 0x7Fu;
} // namespace SubCh4SpawnMetaFlags

enum class SubCh4ComponentSlot : std::uint8_t {
    FilterHero   = 0x10u,
    Transform    = 0x12u,
    NetInput     = 0x15u,
    CombatHealth = 0x28u,
};

struct SubCh4SpawnData {
    bool              has_preset_idx{false};
    std::uint32_t     preset_idx{0};
    std::uint64_t     entity_def_guid{0x0400000000000001ULL};
    std::uint8_t      meta_flags{
        SubCh4SpawnMetaFlags::kHasRotQuat |
        SubCh4SpawnMetaFlags::kHasVelVec3 |
        SubCh4SpawnMetaFlags::kHasPosVec3 |
        SubCh4SpawnMetaFlags::kHasActorSummary};
    std::uint32_t     owner_or_skin_id{0};
    MovementWireState initial_movement{};
    std::uint64_t     hero_stu_id{0};
    std::uint8_t      team_id{0};
    float             health{200.0f};
    float             max_health{200.0f};
    float             armor{0.0f};
    float             max_armor{0.0f};
    float             shields{0.0f};
    float             max_shields{0.0f};
};

struct SubCh4ComponentSyncData {
    std::uint8_t  slot_idx{0};
    // Slot 0x10: Filter / Hero
    std::uint8_t  team_id{0};
    std::uint32_t filter_bits{0x00800001u};
    std::uint64_t hero_stu_id{0};
    // Slot 0x12: Transform
    float         pos_x{0.0f};
    float         pos_y{0.0f};
    float         pos_z{0.0f};
    float         vel_x{0.0f};
    float         vel_y{0.0f};
    float         vel_z{0.0f};
    float         rot_x{0.0f};
    float         rot_y{0.0f};
    float         rot_z{0.0f};
    float         rot_w{1.0f};
    // Slot 0x15: NetInput
    std::uint32_t last_cmd_frame{0};
    std::uint16_t buttons{0};
    // Slot 0x28: CombatHealth
    float         health{200.0f};
    float         max_health{200.0f};
    float         armor{0.0f};
    float         max_armor{0.0f};
    float         shields{0.0f};
    float         max_shields{0.0f};
    bool          alive{true};
};

struct SubCh4Delta {
    SubCh4EntityMode                     mode{SubCh4EntityMode::None};
    SubCh4SpawnData                      spawn{};
    std::vector<SubCh4ComponentSyncData> component_slots{};
};

[[nodiscard]] bool write_subchannel4_delta(
    BitStreamWriter& writer,
    const SubCh4Delta& delta) noexcept;
[[nodiscard]] bool read_subchannel4_delta(
    BitStreamReader& reader,
    SubCh4Delta& out_delta) noexcept;

} // namespace olympus::codec::v24919
