#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#include "olympus/athena/athena_server.hpp"
#include "olympus/chiron/chiron_server.hpp"
#include "olympus/codec/v24919/gcm_udp_header.hpp"

int main(int argc, char** argv) {
    olympus::athena::AthenaServer athena{};
    olympus::chiron::ChironServer chiron{};

    // Spawn initial Practice Range training bots in Chiron's Sparse-Set ECS world
    const auto bot1 = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 12.0f, 0.0f, 4.0f, 200.0f);
    const auto bot2 = chiron.world().spawn_combat_actor(0x02E0000000000079ULL, 1u, true, 18.0f, 0.0f, 4.0f, 200.0f);

    // Pre-register the default Athena->Chiron handoff session token in Chiron
    (void)chiron.register_expected_session(
        athena.config().default_session_token_28bit,
        athena.config().default_hmac_key,
        1u);

    std::printf("[Olympus] Sovereign Dedicated Server Suite (Target: Overwatch 0.8.0.24919)\n");
    std::printf("[Athena]  Control Plane configured on BGS TCP+TLS %s:%u | JAM Lobby TCP %s:%u (Client JAMListener: %s:%u)\n",
                athena.config().bind_address.c_str(),
                athena.config().bgs_tls_port,
                athena.config().bind_address.c_str(),
                athena.config().jam_lobby_port,
                athena.config().client_jam_listener_host.c_str(),
                athena.config().client_jam_listener_port);
    std::printf("[Chiron]  Simulation Plane configured on UDP %s:%u (Tickrate: %.1f Hz, dt = %.4fs, ECS entities: %zu [bots: 0x%08X, 0x%08X])\n",
                chiron.config().bind_address.c_str(),
                chiron.config().udp_port,
                chiron.config().tick_rate_hz,
                chiron.config().fixed_dt_seconds(),
                chiron.world().active_entities().size(),
                bot1,
                bot2);

    bool run_daemon = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--serve") == 0) {
            run_daemon = true;
        }
    }

    if (run_daemon) {
        if (!athena.start_listening() || !chiron.start_listening()) {
            std::fprintf(stderr, "[Olympus] Failed to bind Athena TCP (%u) or Chiron UDP (%u) sockets.\n",
                         athena.config().jam_lobby_port, chiron.config().udp_port);
            return 1;
        }
        std::printf("[Olympus] Listening live on TCP %u (Athena) and UDP %u (Chiron)...\n",
                    athena.bound_port(), chiron.bound_port());

        const auto tick_duration = std::chrono::microseconds(
            static_cast<long long>(1000000.0 / chiron.config().tick_rate_hz));
        while (true) {
            const auto start = std::chrono::steady_clock::now();
            athena.poll_once();
            chiron.poll_once();
            chiron.step_tick();
            const auto elapsed = std::chrono::steady_clock::now() - start;
            if (elapsed < tick_duration) {
                std::this_thread::sleep_for(tick_duration - elapsed);
            }
        }
    }

    return 0;
}
