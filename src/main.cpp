#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include "olympus/athena/athena_server.hpp"
#include "olympus/chiron/chiron_server.hpp"
#include "olympus/codec/v24919/gcm_udp_header.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#endif

namespace {

const char* athena_state_name(olympus::athena::AthenaSessionState s) noexcept {
    using olympus::athena::AthenaSessionState;
    switch (s) {
    case AthenaSessionState::AwaitingPeerHello_0x0002:    return "AwaitingBaseHello(0x0002)";
    case AthenaSessionState::AwaitingPeerReady_0x0003:    return "AwaitingBaseReady(0x0003)";
    case AthenaSessionState::AwaitingLobbyConnect_0x5528: return "AwaitingLobbyConnect(0x5528)";
    case AthenaSessionState::LobbyConnected:              return "LobbyConnected(0x5014/0x5015)";
    case AthenaSessionState::InstanceHandedOff:           return "InstanceHandedOff(0x5078)";
    case AthenaSessionState::Disconnected:                return "Disconnected";
    }
    return "Unknown";
}

struct PeerMonitor {
    bool                                  encrypted{false};
    olympus::athena::AthenaSessionState   state{olympus::athena::AthenaSessionState::AwaitingPeerHello_0x0002};
};

struct ChironSessionMonitor {
    std::uint32_t                             token{0};
    olympus::codec::v24919::GCMSessionState   state{olympus::codec::v24919::GCMSessionState::Listen};
    bool                                      map_ready{false};
    std::uint64_t                             hero_id{0};
    olympus::chiron::EntityId                 player_ent{0};
};

bool equals_icase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

std::uint64_t parse_map_arg(const char* arg) noexcept {
    if (!arg || !*arg) return 0u;
    if (equals_icase(arg, "tutorial"))  return olympus::chiron::SimOpcodes::kDefaultTutorialMapId;
    if (equals_icase(arg, "hanamura"))  return olympus::chiron::SimOpcodes::kDefaultHanamuraMapId;
    if (equals_icase(arg, "anubis"))    return 0x080000000000005BULL;
    if (equals_icase(arg, "kingsrow"))  return 0x08000000000000D4ULL;
    if (equals_icase(arg, "gibraltar")) return 0x0800000000000184ULL;
    if (equals_icase(arg, "numbani"))   return 0x08000000000001D4ULL;
    if (equals_icase(arg, "volskaya"))  return 0x08000000000001DBULL;
    if (equals_icase(arg, "hollywood")) return 0x08000000000002AFULL;
    if (equals_icase(arg, "dorado"))    return 0x08000000000002C3ULL;
    const unsigned long long val = std::strtoull(arg, nullptr, 16);
    if (val != 0ULL && val < 0x10000ULL) {
        return 0x0800000000000000ULL | val;
    }
    return static_cast<std::uint64_t>(val);
}

std::atomic<bool> g_stop_requested{false};
std::atomic<bool> g_shutdown_done{false};

std::filesystem::path resolve_default_log_dir(const char* argv0) {
    std::filesystem::path exe_path;
#ifdef _WIN32
    char buf[MAX_PATH]{};
    const DWORD len = ::GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (len > 0u && len < MAX_PATH) {
        exe_path = std::filesystem::path(buf);
    }
#endif
    if (exe_path.empty() && argv0 && *argv0) {
        exe_path = std::filesystem::path(argv0);
    }
    std::filesystem::path exe_dir = exe_path.has_parent_path()
        ? exe_path.parent_path()
        : std::filesystem::current_path();
    const std::string leaf = exe_dir.filename().string();
    const std::string parent_leaf = exe_dir.parent_path().filename().string();
    if (equals_icase(parent_leaf.c_str(), "build") &&
        (equals_icase(leaf.c_str(), "Release") ||
         equals_icase(leaf.c_str(), "Debug") ||
         equals_icase(leaf.c_str(), "RelWithDebInfo") ||
         equals_icase(leaf.c_str(), "MinSizeRel"))) {
        return exe_dir.parent_path().parent_path() / "logs";
    }
    return exe_dir / "logs";
}

std::string format_timestamp_for_filename() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_local{};
#ifdef _WIN32
    ::localtime_s(&tm_local, &tt);
#else
    ::localtime_r(&tt, &tm_local);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d_%02d%02d%02d",
                  tm_local.tm_year + 1900, tm_local.tm_mon + 1, tm_local.tm_mday,
                  tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec);
    return std::string(buf);
}

std::string format_timestamp_prefix() {
    const auto now = std::chrono::system_clock::now();
    const auto ms_total = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    const long long ms = (ms_total % 1000LL + 1000LL) % 1000LL;
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_local{};
#ifdef _WIN32
    ::localtime_s(&tm_local, &tt);
#else
    ::localtime_r(&tt, &tm_local);
#endif
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "[%04d-%02d-%02d %02d:%02d:%02d.%03lld] ",
                  tm_local.tm_year + 1900, tm_local.tm_mon + 1, tm_local.tm_mday,
                  tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec, ms);
    return std::string(buf);
}

class ServerLogTee {
public:
    ServerLogTee() = default;
    ~ServerLogTee() { stop(); }

    ServerLogTee(const ServerLogTee&) = delete;
    ServerLogTee& operator=(const ServerLogTee&) = delete;

    bool start(const std::filesystem::path& primary_path,
               const std::filesystem::path& latest_path) {
#ifdef _WIN32
        std::error_code ec;
        if (primary_path.has_parent_path()) {
            std::filesystem::create_directories(primary_path.parent_path(), ec);
        }
        if (!latest_path.empty() && latest_path.has_parent_path()) {
            std::filesystem::create_directories(latest_path.parent_path(), ec);
        }

        primary_file_ = std::fopen(primary_path.string().c_str(), "wb");
        if (!latest_path.empty()) {
            latest_file_ = std::fopen(latest_path.string().c_str(), "wb");
        }
        if (!primary_file_ && !latest_file_) {
            return false;
        }

        int pipe_fds[2]{-1, -1};
        if (::_pipe(pipe_fds, 65536, _O_BINARY) != 0) {
            close_files();
            return false;
        }
        read_fd_     = pipe_fds[0];
        orig_stdout_ = ::_dup(1);
        orig_stderr_ = ::_dup(2);

        std::fflush(stdout);
        std::fflush(stderr);
        if (::_dup2(pipe_fds[1], 1) != 0 || ::_dup2(pipe_fds[1], 2) != 0) {
            ::_close(pipe_fds[1]);
            restore_fds();
            ::_close(read_fd_);
            read_fd_ = -1;
            close_files();
            return false;
        }
        ::_close(pipe_fds[1]);

        (void)std::setvbuf(stdout, nullptr, _IONBF, 0);
        (void)std::setvbuf(stderr, nullptr, _IONBF, 0);

        primary_path_ = primary_path;
        latest_path_  = latest_path;
        active_       = true;
        tee_thread_   = std::thread([this]() { run_reader(); });
        return true;
#else
        (void)primary_path;
        (void)latest_path;
        return false;
#endif
    }

    void stop() {
#ifdef _WIN32
        if (!active_) {
            return;
        }
        active_ = false;
        std::fflush(stdout);
        std::fflush(stderr);
        restore_fds();
        if (tee_thread_.joinable()) {
            tee_thread_.join();
        }
        if (read_fd_ >= 0) {
            ::_close(read_fd_);
            read_fd_ = -1;
        }
        close_files();
#endif
    }

    [[nodiscard]] const std::filesystem::path& primary_path() const noexcept { return primary_path_; }
    [[nodiscard]] const std::filesystem::path& latest_path() const noexcept { return latest_path_; }

private:
#ifdef _WIN32
    void write_to_fd(int fd, const char* data, std::size_t len) noexcept {
        if (fd < 0 || !data || len == 0u) return;
        std::size_t off = 0u;
        while (off < len) {
            const unsigned int chunk = static_cast<unsigned int>(
                (len - off) > 32768u ? 32768u : (len - off));
            const int written = ::_write(fd, data + off, chunk);
            if (written <= 0) break;
            off += static_cast<std::size_t>(written);
        }
    }

    void write_line_bytes_to_files(const char* data, int len) {
        if (!primary_file_ && !latest_file_) return;
        for (int i = 0; i < len; ++i) {
            const char ch = data[i];
            if (ch == '\r') continue;
            if (at_line_start_) {
                const std::string ts = format_timestamp_prefix();
                if (primary_file_) std::fwrite(ts.data(), 1u, ts.size(), primary_file_);
                if (latest_file_)  std::fwrite(ts.data(), 1u, ts.size(), latest_file_);
                at_line_start_ = false;
            }
            if (ch == '\n') {
                if (primary_file_) std::fputc('\n', primary_file_);
                if (latest_file_)  std::fputc('\n', latest_file_);
                at_line_start_ = true;
            } else {
                if (primary_file_) std::fputc(ch, primary_file_);
                if (latest_file_)  std::fputc(ch, latest_file_);
            }
        }
        if (primary_file_) std::fflush(primary_file_);
        if (latest_file_)  std::fflush(latest_file_);
    }

    void run_reader() {
        char buf[4096];
        for (;;) {
            const int n = ::_read(read_fd_, buf, sizeof(buf));
            if (n <= 0) break;
            write_to_fd(orig_stdout_, buf, static_cast<std::size_t>(n));
            write_line_bytes_to_files(buf, n);
        }
    }

    void restore_fds() noexcept {
        if (orig_stdout_ >= 0) {
            (void)::_dup2(orig_stdout_, 1);
            (void)::_close(orig_stdout_);
            orig_stdout_ = -1;
        }
        if (orig_stderr_ >= 0) {
            (void)::_dup2(orig_stderr_, 2);
            (void)::_close(orig_stderr_);
            orig_stderr_ = -1;
        }
    }

    void close_files() noexcept {
        if (primary_file_) { std::fclose(primary_file_); primary_file_ = nullptr; }
        if (latest_file_)  { std::fclose(latest_file_);  latest_file_  = nullptr; }
    }

    bool                  active_{false};
    bool                  at_line_start_{true};
    int                   read_fd_{-1};
    int                   orig_stdout_{-1};
    int                   orig_stderr_{-1};
    FILE*                 primary_file_{nullptr};
    FILE*                 latest_file_{nullptr};
    std::filesystem::path primary_path_{};
    std::filesystem::path latest_path_{};
    std::thread           tee_thread_{};
#endif
};

#ifdef _WIN32
BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) noexcept {
    if (ctrl_type == CTRL_C_EVENT ||
        ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT ||
        ctrl_type == CTRL_SHUTDOWN_EVENT) {
        g_stop_requested.store(true, std::memory_order_release);
        if (ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
            for (int i = 0; i < 40 && !g_shutdown_done.load(std::memory_order_acquire); ++i) {
                ::Sleep(25);
            }
        }
        return TRUE;
    }
    return FALSE;
}
#endif

} // namespace

int main(int argc, char** argv) {
    olympus::athena::AthenaConfig athena_cfg{};
    athena_cfg.jam_lobby_port           = 3724u;
    athena_cfg.enable_pre_jam_handshake = true;

    olympus::chiron::ChironConfig chiron_cfg{};

    bool run_daemon = false;
    bool map_overridden = false;
    bool log_explicit = false;
    bool no_log = false;
    std::filesystem::path custom_log_dir{};
    std::filesystem::path custom_log_file{};
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--serve") == 0) {
            run_daemon = true;
        } else if (std::strcmp(argv[i], "--no-prejam") == 0) {
            athena_cfg.enable_pre_jam_handshake = false;
        } else if (std::strcmp(argv[i], "--auto-handoff") == 0) {
            athena_cfg.auto_handoff_to_chiron = true;
        } else if (std::strcmp(argv[i], "--no-log") == 0) {
            no_log = true;
        } else if (std::strcmp(argv[i], "--log-dir") == 0 && i + 1 < argc) {
            custom_log_dir = argv[++i];
            log_explicit = true;
        } else if (std::strcmp(argv[i], "--log-file") == 0 && i + 1 < argc) {
            custom_log_file = argv[++i];
            log_explicit = true;
        } else if (std::strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            athena_cfg.bind_address = argv[++i];
            chiron_cfg.bind_address = athena_cfg.bind_address;
        } else if (std::strcmp(argv[i], "--lobby-port") == 0 && i + 1 < argc) {
            athena_cfg.jam_lobby_port = static_cast<std::uint16_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--chiron-port") == 0 && i + 1 < argc) {
            chiron_cfg.udp_port        = static_cast<std::uint16_t>(std::strtoul(argv[++i], nullptr, 10));
            athena_cfg.chiron_udp_port = chiron_cfg.udp_port;
        } else if (std::strcmp(argv[i], "--map") == 0 && i + 1 < argc) {
            if (const std::uint64_t m = parse_map_arg(argv[++i]); m != 0u) {
                chiron_cfg.default_map_id      = m;
                athena_cfg.default_instance_id = m;
                map_overridden = true;
            }
        } else if (std::strcmp(argv[i], "--pow-bits") == 0 && i + 1 < argc) {
            athena_cfg.pre_jam_pow_difficulty_bits =
                static_cast<std::uint8_t>(std::strtoul(argv[++i], nullptr, 10));
        }
    }

    ServerLogTee log_tee;
    const bool enable_file_log = !no_log && (run_daemon || log_explicit);
    if (enable_file_log) {
        std::filesystem::path primary_path;
        std::filesystem::path latest_path;
        if (!custom_log_file.empty()) {
            primary_path = custom_log_file;
        } else {
            const std::filesystem::path log_dir = custom_log_dir.empty()
                ? resolve_default_log_dir(argc > 0 ? argv[0] : nullptr)
                : custom_log_dir;
            primary_path = log_dir / ("olympus_" + format_timestamp_for_filename() + ".log");
            latest_path  = log_dir / "olympus_latest.log";
        }
        if (log_tee.start(primary_path, latest_path)) {
            std::printf("[Olympus] Auto-logging active -> %s", log_tee.primary_path().string().c_str());
            if (!log_tee.latest_path().empty()) {
                std::printf(" (latest: %s)", log_tee.latest_path().string().c_str());
            }
            std::printf("\n");
        } else {
            std::fprintf(stderr, "[Olympus] Warning: could not open automatic log file at %s\n",
                         primary_path.string().c_str());
        }
    }

#ifdef _WIN32
    if (run_daemon) {
        (void)::SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    }
#endif

    olympus::athena::AthenaServer athena(athena_cfg);
    olympus::chiron::ChironServer chiron(chiron_cfg);

    // Spawn initial training bots in Chiron's Sparse-Set ECS world
    const auto bot1 = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 12.0f, 0.0f, 4.0f, 200.0f);
    const auto bot2 = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 18.0f, 0.0f, 4.0f, 200.0f);

    // Pre-register the default Athena->Chiron handoff session token in Chiron
    (void)chiron.register_expected_session(
        athena.config().default_session_token_28bit,
        athena.config().default_hmac_key,
        1u,
        chiron.config().default_map_id);

    std::printf("[Olympus] Sovereign Dedicated Server Suite (Target: Overwatch 0.8.0.24919)\n");
    std::printf("[Athena]  Control Plane %s:%u (PreJAM=%s, PoW=%u bits, AutoHandoff=%s, ClientHost=%s:%u)\n",
                athena.config().bind_address.c_str(),
                athena.config().jam_lobby_port,
                athena.config().enable_pre_jam_handshake ? "HELLO PRO + Panama" : "Raw JAM",
                static_cast<unsigned>(athena.config().pre_jam_pow_difficulty_bits),
                athena.config().auto_handoff_to_chiron ? "on(0x5078)" : "off(MainMenu)",
                athena.config().chiron_public_ip.c_str(),
                athena.config().chiron_udp_port);
    std::printf("[Chiron]  Simulation Plane UDP %s:%u (Tickrate: %.1f Hz, dt = %.4fs, Map: 0x%016llX, ECS entities: %zu [bots: 0x%08X, 0x%08X])\n",
                chiron.config().bind_address.c_str(),
                chiron.config().udp_port,
                chiron.config().tick_rate_hz,
                chiron.config().fixed_dt_seconds(),
                static_cast<unsigned long long>(chiron.config().default_map_id),
                chiron.world().active_entities().size(),
                bot1,
                bot2);

    if (run_daemon) {
        if (!athena.start_listening() || !chiron.start_listening()) {
            std::fprintf(stderr, "[Olympus] Failed to bind Athena TCP (%u) or Chiron UDP (%u) sockets.\n",
                         athena.config().jam_lobby_port, chiron.config().udp_port);
            return 1;
        }
        std::printf("[Olympus] Listening live on TCP %u (Athena) and UDP %u (Chiron)...\n",
                    athena.bound_port(), chiron.bound_port());
        std::fflush(stdout);

        std::vector<PeerMonitor> peer_monitors;
        std::vector<ChironSessionMonitor> chiron_monitors{
            ChironSessionMonitor{ athena.config().default_session_token_28bit }
        };
        std::vector<olympus::athena::IssuedInstanceHandoff> handoffs;

        const auto tick_duration = std::chrono::microseconds(
            static_cast<long long>(1000000.0 / chiron.config().tick_rate_hz));
        while (!g_stop_requested.load(std::memory_order_acquire)) {
            const auto start = std::chrono::steady_clock::now();
            athena.poll_once();

            // Monitor Athena peer transitions
            const std::size_t peer_count = athena.active_session_count();
            while (peer_monitors.size() < peer_count) {
                const std::size_t idx = peer_monitors.size();
                auto* sess = athena.session_at(idx);
                PeerMonitor mon{};
                mon.encrypted = athena.is_session_encrypted(idx);
                mon.state     = sess ? sess->state() : olympus::athena::AthenaSessionState::Disconnected;
                peer_monitors.push_back(mon);
                std::printf("[Athena]  Peer #%zu connected (state=%s)\n",
                            idx, athena_state_name(mon.state));
                std::fflush(stdout);
            }
            for (std::size_t i = 0; i < peer_count; ++i) {
                auto& mon = peer_monitors[i];
                const bool enc_now = athena.is_session_encrypted(i);
                if (enc_now && !mon.encrypted) {
                    mon.encrypted = true;
                    std::printf("[Athena]  Peer #%zu HELLO PRO complete -> Panama stream active\n", i);
                    std::fflush(stdout);
                }
                if (auto* sess = athena.session_at(i)) {
                    const auto st = sess->state();
                    if (st != mon.state) {
                        mon.state = st;
                        if (sess->client_identity().has_value()) {
                            std::printf("[Athena]  Peer #%zu -> %s (tag='%s', build=%u)\n",
                                        i,
                                        athena_state_name(st),
                                        sess->client_identity()->battle_tag.c_str(),
                                        sess->client_identity()->build_version);
                        } else {
                            std::printf("[Athena]  Peer #%zu -> %s\n", i, athena_state_name(st));
                        }
                        std::fflush(stdout);
                    }
                }
            }

            // Register newly issued 0x5078 handoffs with Chiron
            handoffs.clear();
            athena.drain_issued_handoffs(handoffs);
            for (const auto& h : handoffs) {
                const std::uint64_t effective_map =
                    (!map_overridden && h.map_id != 0u) ? h.map_id : chiron.config().default_map_id;
                (void)chiron.register_expected_session(
                    h.session_token_28bit, h.hmac_key, 1u, effective_map);
                bool found = false;
                for (auto& cm : chiron_monitors) {
                    if (cm.token == h.session_token_28bit) {
                        cm = ChironSessionMonitor{ h.session_token_28bit };
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    chiron_monitors.push_back(ChironSessionMonitor{ h.session_token_28bit });
                }
                std::printf("[Athena->Chiron] Provisioned 0x5078 handoff: instance=0x%016llX token=0x%07X udp=%u map=0x%016llX\n",
                            static_cast<unsigned long long>(h.instance_id),
                            h.session_token_28bit,
                            chiron.bound_port(),
                            static_cast<unsigned long long>(effective_map));
                std::fflush(stdout);
            }

            chiron.poll_once();
            chiron.step_tick();

            // Monitor Chiron UDP session milestones
            for (auto& cm : chiron_monitors) {
                auto* cs = chiron.find_session(cm.token);
                if (!cs) continue;
                if (cs->state() != cm.state) {
                    cm.state = cs->state();
                    std::printf("[Chiron]  Session 0x%07X state -> %u\n",
                                cm.token, static_cast<unsigned>(cm.state));
                    std::fflush(stdout);
                }
                if (cs->client_map_ready() && !cm.map_ready) {
                    cm.map_ready = true;
                    std::printf("[Chiron]  Session 0x%07X client map loaded!\n", cm.token);
                    std::fflush(stdout);
                }
                if (cs->selected_hero_id() != cm.hero_id) {
                    cm.hero_id = cs->selected_hero_id();
                    std::printf("[Chiron]  Session 0x%07X hero selected: 0x%016llX\n",
                                cm.token, static_cast<unsigned long long>(cm.hero_id));
                    std::fflush(stdout);
                }
                if (cs->player_entity_id() != cm.player_ent && cs->player_entity_id() != 0) {
                    cm.player_ent = cs->player_entity_id();
                    std::printf("[Chiron]  Session 0x%07X spawned player entity 0x%08X\n",
                                cm.token, cm.player_ent);
                    std::fflush(stdout);
                }
            }

            const auto elapsed = std::chrono::steady_clock::now() - start;
            if (elapsed < tick_duration) {
                std::this_thread::sleep_for(tick_duration - elapsed);
            }
        }
        std::printf("[Olympus] Shutdown signal received, flushing logs...\n");
        std::fflush(stdout);
        athena.stop();
        chiron.stop();
    }

    log_tee.stop();
    g_shutdown_done.store(true, std::memory_order_release);
    return 0;
}
