#include "olympus/codec/v24919/sim_subchannels.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace olympus::codec::v24919 {

namespace {

constexpr float kPiFloat = 3.14159265358979323846f;

[[nodiscard]] constexpr std::uint8_t compute_usercmd_delta_mask(
    const SimUserCmd& cur,
    const SimUserCmd& prev) noexcept {
    std::uint8_t mask = 0u;
    if (cur.aim_yaw_q16 != prev.aim_yaw_q16)         mask |= 0x01u;
    if (cur.aim_pitch_q16 != prev.aim_pitch_q16)     mask |= 0x02u;
    if (cur.move_right != prev.move_right)           mask |= 0x04u;
    if (cur.move_forward != prev.move_forward)       mask |= 0x08u;
    if (cur.buttons != prev.buttons)                 mask |= 0x10u;
    if (cur.action_flags != prev.action_flags)       mask |= 0x20u;
    if (cur.checksum_or_seq != prev.checksum_or_seq) mask |= 0x40u;
    return mask;
}

[[nodiscard]] bool append_writer_bits(BitStreamWriter& dst, const BitStreamWriter& src) noexcept {
    const std::size_t total_bits = src.bit_offset();
    const auto bytes             = src.bytes();
    for (std::size_t i = 0; i < total_bits; ++i) {
        const std::size_t byte_idx = i >> 3u;
        const std::size_t bit_idx  = i & 7u;
        const bool bit             = (byte_idx < bytes.size()) && (((bytes[byte_idx] >> bit_idx) & 1u) != 0u);
        if (!dst.write_bit(bit)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool skip_bits(BitStreamReader& reader, std::size_t count) noexcept {
    if (reader.remaining_bits() < count) {
        return false;
    }
    for (std::size_t i = 0; i < count; ++i) {
        bool dummy = false;
        if (!reader.read_bit(dummy)) {
            return false;
        }
    }
    return true;
}

} // namespace

bool write_varint_8_16_32(BitStreamWriter& writer, std::uint32_t value) noexcept {
    if (value <= 0xFFu) {
        return writer.write_bit(false) && writer.write_bits(value, 8u);
    }
    if (value <= 0xFFFFu) {
        return writer.write_bit(true) && writer.write_bit(false) && writer.write_bits(value, 16u);
    }
    return writer.write_bit(true) && writer.write_bit(true) && writer.write_bits(value, 32u);
}

bool read_varint_8_16_32(BitStreamReader& reader, std::uint32_t& out_value) noexcept {
    bool flag0 = false;
    if (!reader.read_bit(flag0)) {
        return false;
    }
    std::uint64_t raw = 0;
    if (!flag0) {
        if (!reader.read_bits(8u, raw)) {
            return false;
        }
        out_value = static_cast<std::uint32_t>(raw);
        return true;
    }
    bool flag1 = false;
    if (!reader.read_bit(flag1)) {
        return false;
    }
    const std::uint32_t width = flag1 ? 32u : 16u;
    if (!reader.read_bits(width, raw)) {
        return false;
    }
    out_value = static_cast<std::uint32_t>(raw);
    return true;
}

bool write_varint_16_24_32(BitStreamWriter& writer, std::uint32_t value) noexcept {
    if (value <= 0xFFFFu) {
        return writer.write_bit(false) && writer.write_bits(value, 16u);
    }
    if (value <= 0xFFFFFFu) {
        return writer.write_bit(true) && writer.write_bit(false) && writer.write_bits(value, 24u);
    }
    return writer.write_bit(true) && writer.write_bit(true) && writer.write_bits(value, 32u);
}

bool read_varint_16_24_32(BitStreamReader& reader, std::uint32_t& out_value) noexcept {
    bool flag0 = false;
    if (!reader.read_bit(flag0)) {
        return false;
    }
    std::uint64_t raw = 0;
    if (!flag0) {
        if (!reader.read_bits(16u, raw)) {
            return false;
        }
        out_value = static_cast<std::uint32_t>(raw);
        return true;
    }
    bool flag1 = false;
    if (!reader.read_bit(flag1)) {
        return false;
    }
    const std::uint32_t width = flag1 ? 32u : 24u;
    if (!reader.read_bits(width, raw)) {
        return false;
    }
    out_value = static_cast<std::uint32_t>(raw);
    return true;
}

bool write_signed_varint_delta(BitStreamWriter& writer, std::int32_t value) noexcept {
    const std::uint32_t uval = static_cast<std::uint32_t>(value);
    const std::uint32_t sign = (value < 0) ? 0xFFFFFFFFu : 0u;
    const std::uint32_t zz   = (uval << 1u) ^ sign;
    return write_varint_8_16_32(writer, zz);
}

bool read_signed_varint_delta(BitStreamReader& reader, std::int32_t& out_value) noexcept {
    std::uint32_t zz = 0;
    if (!read_varint_8_16_32(reader, zz)) {
        return false;
    }
    const std::uint32_t mag = zz >> 1u;
    out_value               = ((zz & 1u) != 0u)
                                  ? static_cast<std::int32_t>(~mag)
                                  : static_cast<std::int32_t>(mag);
    return true;
}

bool write_u8(BitStreamWriter& writer, std::uint8_t value) noexcept {
    return writer.write_bits(value, 8u);
}

bool read_u8(BitStreamReader& reader, std::uint8_t& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(8u, raw)) {
        return false;
    }
    out_value = static_cast<std::uint8_t>(raw);
    return true;
}

bool write_i8(BitStreamWriter& writer, std::int8_t value) noexcept {
    return writer.write_bits(static_cast<std::uint8_t>(value), 8u);
}

bool read_i8(BitStreamReader& reader, std::int8_t& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(8u, raw)) {
        return false;
    }
    out_value = static_cast<std::int8_t>(static_cast<std::uint8_t>(raw));
    return true;
}

bool write_u16(BitStreamWriter& writer, std::uint16_t value) noexcept {
    return writer.write_bits(value, 16u);
}

bool read_u16(BitStreamReader& reader, std::uint16_t& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(16u, raw)) {
        return false;
    }
    out_value = static_cast<std::uint16_t>(raw);
    return true;
}

bool write_i16(BitStreamWriter& writer, std::int16_t value) noexcept {
    return writer.write_bits(static_cast<std::uint16_t>(value), 16u);
}

bool read_i16(BitStreamReader& reader, std::int16_t& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(16u, raw)) {
        return false;
    }
    out_value = static_cast<std::int16_t>(static_cast<std::uint16_t>(raw));
    return true;
}

bool write_u32(BitStreamWriter& writer, std::uint32_t value) noexcept {
    return writer.write_bits(value, 32u);
}

bool read_u32(BitStreamReader& reader, std::uint32_t& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(32u, raw)) {
        return false;
    }
    out_value = static_cast<std::uint32_t>(raw);
    return true;
}

bool write_u64(BitStreamWriter& writer, std::uint64_t value) noexcept {
    return writer.write_bits(value, 64u);
}

bool read_u64(BitStreamReader& reader, std::uint64_t& out_value) noexcept {
    return reader.read_bits(64u, out_value);
}

bool write_f32(BitStreamWriter& writer, float value) noexcept {
    std::uint32_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    return writer.write_bits(bits, 32u);
}

bool read_f32(BitStreamReader& reader, float& out_value) noexcept {
    std::uint64_t raw = 0;
    if (!reader.read_bits(32u, raw)) {
        return false;
    }
    const std::uint32_t bits = static_cast<std::uint32_t>(raw);
    std::memcpy(&out_value, &bits, sizeof(out_value));
    return true;
}

bool write_delta_u32(BitStreamWriter& writer, std::uint32_t current, std::uint32_t baseline) noexcept {
    if (current == baseline) {
        return writer.write_bit(false);
    }
    if (!writer.write_bit(true)) {
        return false;
    }
    const std::int64_t diff = static_cast<std::int64_t>(current) - static_cast<std::int64_t>(baseline);
    if (diff >= -128 && diff <= 127) {
        return writer.write_bit(false) && write_i8(writer, static_cast<std::int8_t>(diff));
    }
    return writer.write_bit(true) && write_u32(writer, current);
}

bool read_delta_u32(BitStreamReader& reader, std::uint32_t baseline, std::uint32_t& out_value) noexcept {
    bool changed = false;
    if (!reader.read_bit(changed)) {
        return false;
    }
    if (!changed) {
        out_value = baseline;
        return true;
    }
    bool is_full = false;
    if (!reader.read_bit(is_full)) {
        return false;
    }
    if (!is_full) {
        std::int8_t delta = 0;
        if (!read_i8(reader, delta)) {
            return false;
        }
        out_value = static_cast<std::uint32_t>(
            static_cast<std::int64_t>(baseline) + static_cast<std::int64_t>(delta));
        return true;
    }
    return read_u32(reader, out_value);
}

bool write_delta_quantized_f32(
    BitStreamWriter& writer,
    float current,
    float baseline,
    float scale) noexcept {
    if (current == baseline) {
        return writer.write_bit(false);
    }
    if (!writer.write_bit(true)) {
        return false;
    }
    if (scale > 0.0f && std::isfinite(current) && std::isfinite(baseline)) {
        const double steps_f = std::round(
            static_cast<double>(current - baseline) / static_cast<double>(scale));
        if (std::isfinite(steps_f) && steps_f != 0.0 &&
            steps_f >= -1000000000.0 && steps_f <= 1000000000.0) {
            return writer.write_bit(false) &&
                   write_signed_varint_delta(writer, static_cast<std::int32_t>(steps_f));
        }
    }
    return writer.write_bit(true) && write_f32(writer, current);
}

bool read_delta_quantized_f32(
    BitStreamReader& reader,
    float baseline,
    float scale,
    float& out_value) noexcept {
    bool changed = false;
    if (!reader.read_bit(changed)) {
        return false;
    }
    if (!changed) {
        out_value = baseline;
        return true;
    }
    bool is_full = false;
    if (!reader.read_bit(is_full)) {
        return false;
    }
    if (is_full) {
        return read_f32(reader, out_value);
    }
    std::int32_t steps = 0;
    if (!read_signed_varint_delta(reader, steps)) {
        return false;
    }
    out_value = baseline + static_cast<float>(static_cast<double>(steps) * static_cast<double>(scale));
    return true;
}

std::int16_t quantize_angle_i16(float radians) noexcept {
    if (!std::isfinite(radians)) {
        return 0;
    }
    float wrapped = std::fmod(radians, 2.0f * kPiFloat);
    if (wrapped > kPiFloat) {
        wrapped -= 2.0f * kPiFloat;
    } else if (wrapped < -kPiFloat) {
        wrapped += 2.0f * kPiFloat;
    }
    const long q = std::lround((wrapped / kPiFloat) * 32767.0f);
    return static_cast<std::int16_t>(std::clamp<long>(q, -32767L, 32767L));
}

float dequantize_angle_i16(std::int16_t quantized) noexcept {
    return (static_cast<float>(quantized) / 32767.0f) * kPiFloat;
}

bool write_subchannel3_usercmd_batch(
    BitStreamWriter& writer,
    const SimUserCmdBatch& batch) noexcept {
    if (!batch.has_payload || batch.cmds.empty()) {
        return writer.write_bit(false);
    }
    if (batch.cmds.size() > 255u) {
        return false;
    }

    // Matches +0xC253D0 -> (+0x100F1C0 -> +0x100EE90):
    //   u16 subtick_time_offset
    //   u8  count
    //   for i in 0..count-1:
    //     u32 command_frame (always 32 bits, no is_next bit)
    //     if i == 0: no delta_flags byte; all 7 fields written via +0x100EE90 + u16 checksum_or_seq
    //     if i >  0: u8 delta_flags, then only fields whose mask bit (0x01..0x40) differs from prev
    BitStreamWriter inner_writer(1302u);
    if (!write_u16(inner_writer, batch.subtick_time_offset) ||
        !write_u8(inner_writer, static_cast<std::uint8_t>(batch.cmds.size()))) {
        return false;
    }

    for (std::size_t i = 0; i < batch.cmds.size(); ++i) {
        const SimUserCmd& cmd = batch.cmds[i];
        if (!write_u32(inner_writer, cmd.command_frame)) {
            return false;
        }
        if (i == 0u) {
            if (!write_i16(inner_writer, cmd.aim_yaw_q16) ||
                !write_i16(inner_writer, cmd.aim_pitch_q16) ||
                !write_i8(inner_writer, cmd.move_right) ||
                !write_i8(inner_writer, cmd.move_forward) ||
                !write_u16(inner_writer, cmd.buttons) ||
                !write_u8(inner_writer, cmd.action_flags) ||
                !write_u16(inner_writer, cmd.checksum_or_seq)) {
                return false;
            }
        } else {
            const std::uint8_t mask = compute_usercmd_delta_mask(cmd, batch.cmds[i - 1u]);
            if (!write_u8(inner_writer, mask)) {
                return false;
            }
            if ((mask & 0x01u) != 0u && !write_i16(inner_writer, cmd.aim_yaw_q16)) return false;
            if ((mask & 0x02u) != 0u && !write_i16(inner_writer, cmd.aim_pitch_q16)) return false;
            if ((mask & 0x04u) != 0u && !write_i8(inner_writer, cmd.move_right)) return false;
            if ((mask & 0x08u) != 0u && !write_i8(inner_writer, cmd.move_forward)) return false;
            if ((mask & 0x10u) != 0u && !write_u16(inner_writer, cmd.buttons)) return false;
            if ((mask & 0x20u) != 0u && !write_u8(inner_writer, cmd.action_flags)) return false;
            if ((mask & 0x40u) != 0u && !write_u16(inner_writer, cmd.checksum_or_seq)) return false;
        }
    }

    const std::uint32_t bit_len = static_cast<std::uint32_t>(inner_writer.bit_offset());
    return writer.write_bit(true) &&
           write_u32(writer, bit_len) &&
           append_writer_bits(writer, inner_writer);
}

bool read_subchannel3_usercmd_batch(
    BitStreamReader& reader,
    SimUserCmdBatch& out_batch) noexcept {
    out_batch = SimUserCmdBatch{};
    bool has_payload = false;
    if (!reader.read_bit(has_payload)) {
        return false;
    }
    if (!has_payload) {
        return true;
    }

    std::uint32_t bit_len = 0;
    if (!read_u32(reader, bit_len) || bit_len > reader.remaining_bits()) {
        return false;
    }
    out_batch.has_payload = true;

    const std::size_t start_bit = reader.bit_offset();
    const std::size_t end_bit   = start_bit + static_cast<std::size_t>(bit_len);

    std::uint8_t count = 0;
    if (!read_u16(reader, out_batch.subtick_time_offset) || !read_u8(reader, count)) {
        return false;
    }

    out_batch.cmds.reserve(count);
    for (std::uint8_t i = 0; i < count; ++i) {
        SimUserCmd cmd = (i == 0u) ? SimUserCmd{} : out_batch.cmds.back();
        if (!read_u32(reader, cmd.command_frame)) {
            return false;
        }
        if (i == 0u) {
            cmd.delta_flags = 0x7Fu;
            if (!read_i16(reader, cmd.aim_yaw_q16) ||
                !read_i16(reader, cmd.aim_pitch_q16) ||
                !read_i8(reader, cmd.move_right) ||
                !read_i8(reader, cmd.move_forward) ||
                !read_u16(reader, cmd.buttons) ||
                !read_u8(reader, cmd.action_flags) ||
                !read_u16(reader, cmd.checksum_or_seq)) {
                return false;
            }
        } else {
            if (!read_u8(reader, cmd.delta_flags)) {
                return false;
            }
            if ((cmd.delta_flags & 0x01u) != 0u && !read_i16(reader, cmd.aim_yaw_q16)) return false;
            if ((cmd.delta_flags & 0x02u) != 0u && !read_i16(reader, cmd.aim_pitch_q16)) return false;
            if ((cmd.delta_flags & 0x04u) != 0u && !read_i8(reader, cmd.move_right)) return false;
            if ((cmd.delta_flags & 0x08u) != 0u && !read_i8(reader, cmd.move_forward)) return false;
            if ((cmd.delta_flags & 0x10u) != 0u && !read_u16(reader, cmd.buttons)) return false;
            if ((cmd.delta_flags & 0x20u) != 0u && !read_u8(reader, cmd.action_flags)) return false;
            if ((cmd.delta_flags & 0x40u) != 0u && !read_u16(reader, cmd.checksum_or_seq)) return false;
        }
        out_batch.cmds.push_back(cmd);
    }

    if (reader.bit_offset() > end_bit) {
        return false;
    }
    return skip_bits(reader, end_bit - reader.bit_offset());
}

bool write_subchannel1_delta(
    BitStreamWriter& writer,
    const SubCh1StatescriptDelta& delta) noexcept {
    if (!delta.has_update) {
        return writer.write_bit(false);
    }
    const std::uint32_t bit_len = (delta.payload_bit_length > 0u)
                                      ? delta.payload_bit_length
                                      : static_cast<std::uint32_t>(delta.payload_bytes.size() * 8u);
    if (!writer.write_bit(true) ||
        !writer.write_bit(false) || // pad bit (+0xD16770)
        !write_varint_16_24_32(writer, delta.tick0) ||
        !write_varint_8_16_32(writer, delta.delta_tick) ||
        !writer.write_bit(delta.has_owner)) {
        return false;
    }
    if (delta.has_owner) {
        if (!write_u16(writer, delta.owner_id) || !writer.write_bit(delta.owner_flag)) {
            return false;
        }
    }
    if (!write_varint_8_16_32(writer, bit_len)) {
        return false;
    }
    for (std::uint32_t i = 0; i < bit_len; ++i) {
        const std::size_t byte_idx = i >> 3u;
        const std::size_t bit_idx  = i & 7u;
        const bool bit = (byte_idx < delta.payload_bytes.size()) &&
                         (((delta.payload_bytes[byte_idx] >> bit_idx) & 1u) != 0u);
        if (!writer.write_bit(bit)) {
            return false;
        }
    }
    return true;
}

bool read_subchannel1_delta(
    BitStreamReader& reader,
    SubCh1StatescriptDelta& out_delta) noexcept {
    out_delta = SubCh1StatescriptDelta{};
    bool has_update = false;
    if (!reader.read_bit(has_update)) {
        return false;
    }
    if (!has_update) {
        return true;
    }
    out_delta.has_update = true;

    bool pad = false;
    if (!reader.read_bit(pad) ||
        !read_varint_16_24_32(reader, out_delta.tick0) ||
        !read_varint_8_16_32(reader, out_delta.delta_tick) ||
        !reader.read_bit(out_delta.has_owner)) {
        return false;
    }
    if (out_delta.has_owner) {
        if (!read_u16(reader, out_delta.owner_id) || !reader.read_bit(out_delta.owner_flag)) {
            return false;
        }
    }
    if (!read_varint_8_16_32(reader, out_delta.payload_bit_length)) {
        return false;
    }
    if (out_delta.payload_bit_length > reader.remaining_bits()) {
        return false;
    }
    out_delta.payload_bytes.assign((out_delta.payload_bit_length + 7u) / 8u, 0u);
    for (std::uint32_t i = 0; i < out_delta.payload_bit_length; ++i) {
        bool bit = false;
        if (!reader.read_bit(bit)) {
            return false;
        }
        if (bit) {
            out_delta.payload_bytes[i >> 3u] |= static_cast<std::uint8_t>(1u << (i & 7u));
        }
    }
    return true;
}

bool write_subchannel2_delta(
    BitStreamWriter& writer,
    const SubCh2Delta& delta) noexcept {
    const bool has_events = delta.has_events && !delta.events.empty();
    if (!writer.write_bit(has_events)) {
        return false;
    }
    if (has_events) {
        for (const SubCh2ProjectileEvent& ev : delta.events) {
            if (!writer.write_bit(true) ||
                !write_replicated_entity_id(writer, ev.event_entity_id) ||
                !write_u8(writer, ev.event_type) ||
                !write_replicated_entity_id(writer, ev.target_entity_id) ||
                !write_f32(writer, ev.origin_x) ||
                !write_f32(writer, ev.origin_y) ||
                !write_f32(writer, ev.origin_z) ||
                !write_f32(writer, ev.dir_x) ||
                !write_f32(writer, ev.dir_y) ||
                !write_f32(writer, ev.dir_z) ||
                !write_varint_18_24_32(writer, ev.tick)) {
                return false;
            }
        }
        if (!writer.write_bit(false)) {
            return false;
        }
    }

    if (!writer.write_bit(delta.has_comp27)) {
        return false;
    }
    if (delta.has_comp27) {
        if (!write_u32(writer, delta.comp27.ability_flags) ||
            !write_f32(writer, delta.comp27.cooldown_remaining_sec) ||
            !write_u16(writer, delta.comp27.ammo_count) ||
            !write_u16(writer, delta.comp27.max_ammo)) {
            return false;
        }
    }
    return true;
}

bool read_subchannel2_delta(
    BitStreamReader& reader,
    SubCh2Delta& out_delta) noexcept {
    out_delta = SubCh2Delta{};
    if (!reader.read_bit(out_delta.has_events)) {
        return false;
    }
    if (out_delta.has_events) {
        while (true) {
            bool more = false;
            if (!reader.read_bit(more)) {
                return false;
            }
            if (!more) {
                break;
            }
            SubCh2ProjectileEvent ev{};
            if (!read_replicated_entity_id(reader, ev.event_entity_id) ||
                !read_u8(reader, ev.event_type) ||
                !read_replicated_entity_id(reader, ev.target_entity_id) ||
                !read_f32(reader, ev.origin_x) ||
                !read_f32(reader, ev.origin_y) ||
                !read_f32(reader, ev.origin_z) ||
                !read_f32(reader, ev.dir_x) ||
                !read_f32(reader, ev.dir_y) ||
                !read_f32(reader, ev.dir_z) ||
                !read_varint_18_24_32(reader, ev.tick)) {
                return false;
            }
            out_delta.events.push_back(ev);
        }
    }

    if (!reader.read_bit(out_delta.has_comp27)) {
        return false;
    }
    if (out_delta.has_comp27) {
        if (!read_u32(reader, out_delta.comp27.ability_flags) ||
            !read_f32(reader, out_delta.comp27.cooldown_remaining_sec) ||
            !read_u16(reader, out_delta.comp27.ammo_count) ||
            !read_u16(reader, out_delta.comp27.max_ammo)) {
            return false;
        }
    }
    return true;
}

bool write_subchannel3_movement_delta(
    BitStreamWriter& writer,
    const SubCh3MovementDelta& delta,
    const MovementWireState& baseline) noexcept {
    if (!delta.has_movstate) {
        return writer.write_bit(false);
    }
    if (!writer.write_bit(true) || !writer.write_bit(delta.has_baseline_tick)) {
        return false;
    }
    if (delta.has_baseline_tick && !write_varint_18_24_32(writer, delta.baseline_tick)) {
        return false;
    }

    const MovementWireState& s = delta.state;
    return write_delta_quantized_f32(writer, s.pos_x, baseline.pos_x, kPosVelQuantScale) &&
           write_delta_quantized_f32(writer, s.pos_y, baseline.pos_y, kPosVelQuantScale) &&
           write_delta_quantized_f32(writer, s.pos_z, baseline.pos_z, kPosVelQuantScale) &&
           write_delta_quantized_f32(writer, s.rot_x, baseline.rot_x, kRotQuantScale) &&
           write_delta_quantized_f32(writer, s.rot_y, baseline.rot_y, kRotQuantScale) &&
           write_delta_quantized_f32(writer, s.rot_z, baseline.rot_z, kRotQuantScale) &&
           write_delta_quantized_f32(writer, s.rot_w, baseline.rot_w, kRotQuantScale) &&
           write_delta_quantized_f32(writer, s.vel_x, baseline.vel_x, kPosVelQuantScale) &&
           write_delta_quantized_f32(writer, s.vel_y, baseline.vel_y, kPosVelQuantScale) &&
           write_delta_quantized_f32(writer, s.vel_z, baseline.vel_z, kPosVelQuantScale) &&
           write_delta_u32(writer, s.move_flags, baseline.move_flags) &&
           write_delta_u32(writer, s.command_frame, baseline.command_frame);
}

bool read_subchannel3_movement_header(
    BitStreamReader& reader,
    bool& out_has_movstate,
    bool& out_has_baseline_tick,
    std::uint32_t& out_baseline_tick) noexcept {
    out_has_movstate      = false;
    out_has_baseline_tick = false;
    out_baseline_tick     = 0;
    if (!reader.read_bit(out_has_movstate)) {
        return false;
    }
    if (!out_has_movstate) {
        return true;
    }
    if (!reader.read_bit(out_has_baseline_tick)) {
        return false;
    }
    if (out_has_baseline_tick && !read_varint_18_24_32(reader, out_baseline_tick)) {
        return false;
    }
    return true;
}

bool read_subchannel3_movement_fields(
    BitStreamReader& reader,
    const MovementWireState& baseline,
    MovementWireState& out_state) noexcept {
    out_state = MovementWireState{};
    return read_delta_quantized_f32(reader, baseline.pos_x, kPosVelQuantScale, out_state.pos_x) &&
           read_delta_quantized_f32(reader, baseline.pos_y, kPosVelQuantScale, out_state.pos_y) &&
           read_delta_quantized_f32(reader, baseline.pos_z, kPosVelQuantScale, out_state.pos_z) &&
           read_delta_quantized_f32(reader, baseline.rot_x, kRotQuantScale, out_state.rot_x) &&
           read_delta_quantized_f32(reader, baseline.rot_y, kRotQuantScale, out_state.rot_y) &&
           read_delta_quantized_f32(reader, baseline.rot_z, kRotQuantScale, out_state.rot_z) &&
           read_delta_quantized_f32(reader, baseline.rot_w, kRotQuantScale, out_state.rot_w) &&
           read_delta_quantized_f32(reader, baseline.vel_x, kPosVelQuantScale, out_state.vel_x) &&
           read_delta_quantized_f32(reader, baseline.vel_y, kPosVelQuantScale, out_state.vel_y) &&
           read_delta_quantized_f32(reader, baseline.vel_z, kPosVelQuantScale, out_state.vel_z) &&
           read_delta_u32(reader, baseline.move_flags, out_state.move_flags) &&
           read_delta_u32(reader, baseline.command_frame, out_state.command_frame);
}

bool read_subchannel3_movement_delta(
    BitStreamReader& reader,
    const MovementWireState& baseline,
    SubCh3MovementDelta& out_delta) noexcept {
    out_delta = SubCh3MovementDelta{};
    if (!read_subchannel3_movement_header(
            reader,
            out_delta.has_movstate,
            out_delta.has_baseline_tick,
            out_delta.baseline_tick)) {
        return false;
    }
    if (!out_delta.has_movstate) {
        return true;
    }
    return read_subchannel3_movement_fields(reader, baseline, out_delta.state);
}

namespace {

[[nodiscard]] bool write_subch4_spawn_payload(
    BitStreamWriter& w,
    const SubCh4SpawnData& sp) noexcept {
    if (!w.write_bit(sp.has_preset_idx)) {
        return false;
    }
    if (sp.has_preset_idx) {
        if (!write_u32(w, sp.preset_idx)) {
            return false;
        }
    } else {
        const std::uint32_t low32  = static_cast<std::uint32_t>(sp.entity_def_guid & 0xFFFFFFFFu);
        const std::uint32_t high32 = static_cast<std::uint32_t>(sp.entity_def_guid >> 32u);
        const bool custom_high     = (high32 != 0x04000000u);
        if (!write_varint_18_24_32(w, low32) || !w.write_bit(custom_high)) {
            return false;
        }
        if (custom_high && !write_u32(w, high32)) {
            return false;
        }
    }

    const std::uint8_t flags = sp.meta_flags & SubCh4SpawnMetaFlags::kMask7;
    if (!w.write_bits(flags, 7u)) {
        return false;
    }
    if ((flags & SubCh4SpawnMetaFlags::kHasOwnerOrSkin) != 0u) {
        if (!write_varint_18_24_32(w, sp.owner_or_skin_id)) {
            return false;
        }
    }
    if ((flags & SubCh4SpawnMetaFlags::kHasPosVec3) != 0u) {
        if (!write_f32(w, sp.initial_movement.pos_x) ||
            !write_f32(w, sp.initial_movement.pos_y) ||
            !write_f32(w, sp.initial_movement.pos_z)) {
            return false;
        }
    }
    if ((flags & SubCh4SpawnMetaFlags::kHasRotQuat) != 0u) {
        if (!write_f32(w, sp.initial_movement.rot_x) ||
            !write_f32(w, sp.initial_movement.rot_y) ||
            !write_f32(w, sp.initial_movement.rot_z) ||
            !write_f32(w, sp.initial_movement.rot_w)) {
            return false;
        }
    }
    if ((flags & SubCh4SpawnMetaFlags::kHasVelVec3) != 0u) {
        if (!write_f32(w, sp.initial_movement.vel_x) ||
            !write_f32(w, sp.initial_movement.vel_y) ||
            !write_f32(w, sp.initial_movement.vel_z)) {
            return false;
        }
    }
    if ((flags & SubCh4SpawnMetaFlags::kHasActorSummary) != 0u) {
        if (!write_u64(w, sp.hero_stu_id) ||
            !write_u8(w, sp.team_id) ||
            !write_f32(w, sp.health) ||
            !write_f32(w, sp.max_health) ||
            !write_f32(w, sp.armor) ||
            !write_f32(w, sp.max_armor) ||
            !write_f32(w, sp.shields) ||
            !write_f32(w, sp.max_shields)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool read_subch4_spawn_payload(
    BitStreamReader& r,
    SubCh4SpawnData& sp) noexcept {
    if (!r.read_bit(sp.has_preset_idx)) {
        return false;
    }
    if (sp.has_preset_idx) {
        if (!read_u32(r, sp.preset_idx)) {
            return false;
        }
    } else {
        std::uint32_t low32 = 0;
        bool custom_high    = false;
        if (!read_varint_18_24_32(r, low32) || !r.read_bit(custom_high)) {
            return false;
        }
        std::uint32_t high32 = 0x04000000u;
        if (custom_high && !read_u32(r, high32)) {
            return false;
        }
        sp.entity_def_guid = (static_cast<std::uint64_t>(high32) << 32u) | low32;
    }

    std::uint64_t flags_raw = 0;
    if (!r.read_bits(7u, flags_raw)) {
        return false;
    }
    sp.meta_flags = static_cast<std::uint8_t>(flags_raw);

    if ((sp.meta_flags & SubCh4SpawnMetaFlags::kHasOwnerOrSkin) != 0u) {
        if (!read_varint_18_24_32(r, sp.owner_or_skin_id)) {
            return false;
        }
    }
    if ((sp.meta_flags & SubCh4SpawnMetaFlags::kHasPosVec3) != 0u) {
        if (!read_f32(r, sp.initial_movement.pos_x) ||
            !read_f32(r, sp.initial_movement.pos_y) ||
            !read_f32(r, sp.initial_movement.pos_z)) {
            return false;
        }
    }
    if ((sp.meta_flags & SubCh4SpawnMetaFlags::kHasRotQuat) != 0u) {
        if (!read_f32(r, sp.initial_movement.rot_x) ||
            !read_f32(r, sp.initial_movement.rot_y) ||
            !read_f32(r, sp.initial_movement.rot_z) ||
            !read_f32(r, sp.initial_movement.rot_w)) {
            return false;
        }
    }
    if ((sp.meta_flags & SubCh4SpawnMetaFlags::kHasVelVec3) != 0u) {
        if (!read_f32(r, sp.initial_movement.vel_x) ||
            !read_f32(r, sp.initial_movement.vel_y) ||
            !read_f32(r, sp.initial_movement.vel_z)) {
            return false;
        }
    }
    if ((sp.meta_flags & SubCh4SpawnMetaFlags::kHasActorSummary) != 0u) {
        if (!read_u64(r, sp.hero_stu_id) ||
            !read_u8(r, sp.team_id) ||
            !read_f32(r, sp.health) ||
            !read_f32(r, sp.max_health) ||
            !read_f32(r, sp.armor) ||
            !read_f32(r, sp.max_armor) ||
            !read_f32(r, sp.shields) ||
            !read_f32(r, sp.max_shields)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool write_subch4_component_slots(
    BitStreamWriter& w,
    const std::vector<SubCh4ComponentSyncData>& slots) noexcept {
    if (slots.size() > 255u) {
        return false;
    }
    if (!write_u8(w, static_cast<std::uint8_t>(slots.size()))) {
        return false;
    }
    for (const SubCh4ComponentSyncData& s : slots) {
        if (!write_u8(w, s.slot_idx)) {
            return false;
        }
        switch (static_cast<SubCh4ComponentSlot>(s.slot_idx)) {
            case SubCh4ComponentSlot::FilterHero:
                if (!write_u8(w, s.team_id) ||
                    !write_u32(w, s.filter_bits) ||
                    !write_u64(w, s.hero_stu_id)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::Transform:
                if (!write_f32(w, s.pos_x) || !write_f32(w, s.pos_y) || !write_f32(w, s.pos_z) ||
                    !write_f32(w, s.vel_x) || !write_f32(w, s.vel_y) || !write_f32(w, s.vel_z) ||
                    !write_f32(w, s.rot_x) || !write_f32(w, s.rot_y) || !write_f32(w, s.rot_z) ||
                    !write_f32(w, s.rot_w)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::NetInput:
                if (!write_varint_18_24_32(w, s.last_cmd_frame) ||
                    !write_u16(w, s.buttons)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::CombatHealth:
                if (!write_f32(w, s.health) || !write_f32(w, s.max_health) ||
                    !write_f32(w, s.armor) || !write_f32(w, s.max_armor) ||
                    !write_f32(w, s.shields) || !write_f32(w, s.max_shields) ||
                    !w.write_bit(s.alive)) {
                    return false;
                }
                break;
            default:
                return false;
        }
    }
    return true;
}

[[nodiscard]] bool read_subch4_component_slots(
    BitStreamReader& r,
    std::vector<SubCh4ComponentSyncData>& out_slots) noexcept {
    std::uint8_t count = 0;
    if (!read_u8(r, count)) {
        return false;
    }
    out_slots.reserve(count);
    for (std::uint8_t i = 0; i < count; ++i) {
        SubCh4ComponentSyncData s{};
        if (!read_u8(r, s.slot_idx)) {
            return false;
        }
        switch (static_cast<SubCh4ComponentSlot>(s.slot_idx)) {
            case SubCh4ComponentSlot::FilterHero:
                if (!read_u8(r, s.team_id) ||
                    !read_u32(r, s.filter_bits) ||
                    !read_u64(r, s.hero_stu_id)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::Transform:
                if (!read_f32(r, s.pos_x) || !read_f32(r, s.pos_y) || !read_f32(r, s.pos_z) ||
                    !read_f32(r, s.vel_x) || !read_f32(r, s.vel_y) || !read_f32(r, s.vel_z) ||
                    !read_f32(r, s.rot_x) || !read_f32(r, s.rot_y) || !read_f32(r, s.rot_z) ||
                    !read_f32(r, s.rot_w)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::NetInput:
                if (!read_varint_18_24_32(r, s.last_cmd_frame) ||
                    !read_u16(r, s.buttons)) {
                    return false;
                }
                break;
            case SubCh4ComponentSlot::CombatHealth:
                if (!read_f32(r, s.health) || !read_f32(r, s.max_health) ||
                    !read_f32(r, s.armor) || !read_f32(r, s.max_armor) ||
                    !read_f32(r, s.shields) || !read_f32(r, s.max_shields) ||
                    !r.read_bit(s.alive)) {
                    return false;
                }
                break;
            default:
                return false;
        }
        out_slots.push_back(s);
    }
    return true;
}

} // namespace

bool write_subchannel4_delta(
    BitStreamWriter& writer,
    const SubCh4Delta& delta) noexcept {
    const std::uint8_t mode_val = static_cast<std::uint8_t>(delta.mode);
    if (!writer.write_bits(mode_val, 2u)) {
        return false;
    }
    if (delta.mode == SubCh4EntityMode::None || delta.mode == SubCh4EntityMode::Delete) {
        // Verified at +0xC20030..+0xC202E0 / +0xC20CA0: mode 3 Delete carries NO 14-bit bit_length.
        return true;
    }

    BitStreamWriter inner_writer(1302u);
    const bool ok = (delta.mode == SubCh4EntityMode::Spawn)
                        ? write_subch4_spawn_payload(inner_writer, delta.spawn)
                        : write_subch4_component_slots(inner_writer, delta.component_slots);
    if (!ok) {
        return false;
    }

    const std::size_t bit_len = inner_writer.bit_offset();
    if (bit_len > 0x3FFFu) {
        return false;
    }
    return writer.write_bits(bit_len, 14u) && append_writer_bits(writer, inner_writer);
}

bool read_subchannel4_delta(
    BitStreamReader& reader,
    SubCh4Delta& out_delta) noexcept {
    out_delta = SubCh4Delta{};
    std::uint64_t mode_raw = 0;
    if (!reader.read_bits(2u, mode_raw)) {
        return false;
    }
    out_delta.mode = static_cast<SubCh4EntityMode>(mode_raw);
    if (out_delta.mode == SubCh4EntityMode::None ||
        out_delta.mode == SubCh4EntityMode::Delete) {
        return true;
    }

    std::uint64_t bit_len = 0;
    if (!reader.read_bits(14u, bit_len) || bit_len > reader.remaining_bits()) {
        return false;
    }

    const std::size_t start_bit = reader.bit_offset();
    const std::size_t end_bit   = start_bit + static_cast<std::size_t>(bit_len);

    const bool ok = (out_delta.mode == SubCh4EntityMode::Spawn)
                        ? read_subch4_spawn_payload(reader, out_delta.spawn)
                        : read_subch4_component_slots(reader, out_delta.component_slots);
    if (!ok || reader.bit_offset() > end_bit) {
        return false;
    }
    return skip_bits(reader, end_bit - reader.bit_offset());
}

} // namespace olympus::codec::v24919
