#include <catch2/catch_test_macros.hpp>
#include "../src/modules/config_module.hpp"
#include "../src/console/inner_tunnel_policy.hpp"
#include "../src/console/traffic_shaping_policy.hpp"
#include "../src/modules/external_tunnel_process.hpp"
#include <algorithm>
#include <fstream>
#include <cstdio>
#include <filesystem>

static std::string temp_config_path(const char* name) {
    return (std::filesystem::temp_directory_path() / name).string();
}

TEST_CASE("Config loading valid", "[config]") {
    // Use a path relative to the project root so it works regardless of execution dir
    const std::string config_path = temp_config_path("pqvpn_test_config_valid.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "security": {
                "strict_sig_verify": true,
                "kdf": {
                    "time_cost": 5,
                    "memory_cost_kib": 131072
                }
            },
            "network": {
                "port": 9090,
                "bind_address": "127.0.0.1"
            }
        })";
    }

    auto result = pqvpn::config::load_config(config_path);
    REQUIRE(result.has_value());
    const auto& cfg = result.value();
    CHECK(cfg.network.port == 9090);
    CHECK(cfg.network.bind_address == "127.0.0.1");
    CHECK(cfg.security.kdf.time_cost == 5);
    CHECK_FALSE(cfg.tunnel.enabled);

    std::remove(config_path.c_str());
}

TEST_CASE("Relay-only and full-tunnel profiles validate before startup", "[config][tunnel]") {
    pqvpn::config::Config relay;
    CHECK_FALSE(relay.tunnel.enabled);
    CHECK_FALSE(pqvpn::config::validate_config(relay).has_value());

    pqvpn::config::Config incomplete;
    incomplete.tunnel.enabled = true;
    auto missing = pqvpn::config::validate_config(incomplete);
    REQUIRE(missing.has_value());
    CHECK(missing->message.find("interface_name") != std::string::npos);

    incomplete.tunnel.interface_name = "pqvpn0";
    missing = pqvpn::config::validate_config(incomplete);
    REQUIRE(missing.has_value());
    CHECK(missing->message.find("exit_host") != std::string::npos);

    pqvpn::config::Config client;
    client.tunnel.enabled = true;
    client.tunnel.interface_name = "pqvpn0";
    client.tunnel.exit_host = "45.248.37.87";
    client.tunnel.exit_port = 9090;
    CHECK_FALSE(pqvpn::config::validate_config(client).has_value());

    const std::string incomplete_path = temp_config_path("pqvpn_test_incomplete_tunnel.json");
    {
        std::ofstream output(incomplete_path);
        output << R"({"network":{"port":9090},"tunnel":{}})";
    }
    CHECK_FALSE(pqvpn::config::load_config(incomplete_path).has_value());
    std::remove(incomplete_path.c_str());
}

TEST_CASE("Config loading invalid port", "[config]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_invalid_port.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "network": {
                "port": -1
            }
        })";
    }

    auto result = pqvpn::config::load_config(config_path);
    REQUIRE_FALSE(result.has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("Network exposure enforces the declared listener boundary", "[config][network]") {
    pqvpn::config::Config config;

    config.network.exposure = "lan";
    config.network.bind_address = "0.0.0.0";
    REQUIRE(pqvpn::config::validate_config(config).has_value());

    config.network.bind_address = "192.168.50.166";
    CHECK_FALSE(pqvpn::config::validate_config(config).has_value());

    config.network.bind_address = "8.8.8.8";
    REQUIRE(pqvpn::config::validate_config(config).has_value());

    config.network.exposure = "loopback";
    config.network.bind_address = "127.0.0.1";
    CHECK_FALSE(pqvpn::config::validate_config(config).has_value());

    config.network.exposure = "public";
    REQUIRE(pqvpn::config::validate_config(config).has_value());
}

TEST_CASE("Config loading file not found", "[config]") {
    auto result = pqvpn::config::load_config("tests/non_existent_file.json");
    REQUIRE_FALSE(result.has_value());
}

TEST_CASE("Config loading malformed JSON", "[config]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_malformed.json");
    {
        std::ofstream ofs_real(config_path);
        ofs_real << R"({ \"network\": { \"port\": 8080 )";
    }

    auto result = pqvpn::config::load_config(config_path);
    REQUIRE_FALSE(result.has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("Config validation kdf zero", "[config]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_kdf_zero.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            \"security\": {
                \"kdf\": {
                    \"time_cost\": 0
                }
            }
        })";
    }

    auto result = pqvpn::config::load_config(config_path);
    REQUIRE_FALSE(result.has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("Config loads adaptive UDP TCP policy", "[config][transport]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_adaptive.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "network": {"port": 9090},
            "adaptive_transport": {
                "enabled": true,
                "mode": "auto",
                "loss_switch_percent": 8.5,
                "jitter_switch_ms": 30.0,
                "failure_switch_count": 2,
                "recovery_probe_count": 5,
                "minimum_dwell_ms": 2500
            }
        })";
    }

    auto result = pqvpn::config::load_config(config_path);
    REQUIRE(result.has_value());
    CHECK(result->adaptive_transport.enabled);
    CHECK(result->adaptive_transport.mode == pqvpn::transport::Mode::Auto);
    CHECK(result->adaptive_transport.loss_switch_percent == 8.5);
    CHECK(result->adaptive_transport.failure_switch_count == 2);
    std::remove(config_path.c_str());
}

TEST_CASE("Config rejects invalid adaptive policy", "[config][transport]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_adaptive_invalid.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "network": {"port": 9090},
            "adaptive_transport": {"enabled": true, "mode": "sctp"}
        })";
    }

    CHECK_FALSE(pqvpn::config::load_config(config_path).has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("Config selects a shared traffic shaping policy", "[config][traffic]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_shaping.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "network": {"port": 9090},
            "traffic_shaping": {"enabled": true, "mode": "blockchain",
                "max_padding_bytes": 512, "max_delay_ms": 10}
        })";
    }
    auto result = pqvpn::config::load_config(config_path);
    REQUIRE(result.has_value());
    CHECK(result->traffic_shaping.mode == pqvpn::traffic::ShapingMode::BlockchainPolicy);
    CHECK(nlohmann::json(*result)["traffic_shaping"]["mode"] == "blockchain");
    std::remove(config_path.c_str());
}

TEST_CASE("Config rejects an unknown traffic shaping policy", "[config][traffic]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_shaping_invalid.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({"network":{"port":9090},"traffic_shaping":{"mode":"oracle"}})";
    }
    CHECK_FALSE(pqvpn::config::load_config(config_path).has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("CLI TUI and GUI shaping values share one bounded override policy", "[config][traffic][ui]") {
    pqvpn::console::TrafficShapingOverride override;
    REQUIRE(pqvpn::console::parse_shaping_argument("--shaping", "on", override));
    REQUIRE(pqvpn::console::parse_shaping_argument("--shaping-mode", "ai_blockchain", override));
    REQUIRE(pqvpn::console::parse_shaping_argument("--shaping-padding", "768", override));
    REQUIRE(pqvpn::console::parse_shaping_argument("--shaping-delay", "15", override));
    CHECK_FALSE(pqvpn::console::parse_shaping_argument("--shaping-padding", "4097", override));
    CHECK_FALSE(pqvpn::console::parse_shaping_argument("--shaping-delay", "-1", override));

    pqvpn::config::Config config;
    pqvpn::console::apply_traffic_shaping_override(config, override);
    CHECK(config.traffic_shaping.enabled);
    CHECK(config.traffic_shaping.mode == pqvpn::traffic::ShapingMode::ConsensusGuidedAI);
    CHECK(config.traffic_shaping.max_padding_bytes == 768);
    CHECK(config.traffic_shaping.max_delay_ms == 15);
    const auto first = nlohmann::json(config);
    pqvpn::console::apply_traffic_shaping_override(config, override);
    CHECK(nlohmann::json(config) == first);

    std::vector<std::string> arguments;
    pqvpn::console::append_traffic_shaping_arguments(arguments, config.traffic_shaping);
    CHECK(arguments == std::vector<std::string>{"--shaping", "on", "--shaping-mode",
        "ai_blockchain", "--shaping-padding", "768", "--shaping-delay", "15"});
}

TEST_CASE("Config bounds replay memory per session", "[config][security]") {
    const std::string config_path = temp_config_path("pqvpn_test_config_replay_limit.json");
    {
        std::ofstream ofs(config_path);
        ofs << R"({
            "network": {"port": 9090},
            "tuning": {"replay_window_size": 65537}
        })";
    }

    CHECK_FALSE(pqvpn::config::load_config(config_path).has_value());
    std::remove(config_path.c_str());
}

TEST_CASE("Legacy external tunnel plugin migrates to an inner tunnel", "[config][transport]") {
    for(const std::string backend:{"wireguard","openvpn"}) {
        pqvpn::config::Config original;
        original.tunnel.enabled=true;
        original.tunnel.interface_name="pqvpn0";
        original.tunnel.exit_host="127.0.0.1";
        original.tunnel.exit_port=9090;
        original.tunnel.plugin=backend;
        original.tunnel.config_path="/operator/client.conf";
        const nlohmann::json normalized=original;
        REQUIRE(normalized.contains("tunnel"));
        CHECK(normalized.at("tunnel").at("plugin")==backend);
        const auto restored=normalized.get<pqvpn::config::Config>();
        CHECK(restored.tunnel.plugin=="pqvpn");
        CHECK(restored.tunnel.enabled);
        CHECK(restored.inner_tunnel.enabled);
        CHECK(restored.inner_tunnel.backend==(backend=="openvpn"?"openvpn3":backend));
        CHECK(restored.inner_tunnel.config_path==original.tunnel.config_path);
    }
}

TEST_CASE("Inner tunnel policy is canonical and idempotent", "[config][transport]") {
    pqvpn::config::Config config;
    config.tunnel.enabled=true;
    config.tunnel.interface_name="pqvpn0";
    config.tunnel.exit_host="127.0.0.1";
    config.tunnel.exit_port=9090;
    pqvpn::console::InnerTunnelOverride request;
    request.backend="wireguard";
    request.config_path="/operator/wg.conf";
    CHECK_FALSE(pqvpn::console::apply_inner_tunnel_override(config,request).has_value());
    const nlohmann::json once=config;
    CHECK_FALSE(pqvpn::console::apply_inner_tunnel_override(config,request).has_value());
    const nlohmann::json twice=config;
    CHECK(once==twice);
    CHECK(std::string(pqvpn::console::inner_tunnel_label(config.inner_tunnel))=="WireGuard inside PQVPN");
}

TEST_CASE("Inner tunnel requires the native outer tunnel", "[config][transport]") {
    pqvpn::config::Config config;
    config.inner_tunnel={true,"openvpn3","/operator/client.ovpn"};
    const auto error=pqvpn::config::validate_config(config);
    REQUIRE(error.has_value());
    CHECK(error->message=="inner_tunnel requires the native PQVPN full tunnel");
}

TEST_CASE("External tunnel commands have symmetric lifecycle", "[config][transport]") {
    const auto path=std::filesystem::temp_directory_path()/"pqvpn-inner-tunnel.conf";
    { std::ofstream file(path); file << "test"; }
    const auto wireguard=pqvpn::tunnel::make_external_process_spec(pqvpn::tunnel::Backend::WireGuard,path.string());
    CHECK(wireguard.argv()==std::vector<std::string>{"wg-quick","up",path.string()});
    CHECK(wireguard.stop_argv()==std::vector<std::string>{"wg-quick","down",path.string()});
    CHECK_FALSE(wireguard.persistent());
    const auto openvpn=pqvpn::tunnel::make_external_process_spec(pqvpn::tunnel::Backend::OpenVPN3,path.string());
    CHECK(openvpn.argv()==std::vector<std::string>{"openvpn3","session-start","--config",path.string()});
    CHECK(openvpn.stop_argv()==std::vector<std::string>{"openvpn3","session-manage","--config",path.string(),"--disconnect"});
    CHECK_FALSE(openvpn.persistent());
    std::filesystem::remove(path);
}

TEST_CASE("Shipped config is the editable experimental mainnet profile", "[config][mainnet]") {
    const auto source_root=std::filesystem::path(__FILE__).parent_path().parent_path();
    const auto config_path=source_root/"config.json";
    const auto registry_path=source_root/"site/mainnet/peers.json";
    const auto profile=pqvpn::config::load_config(config_path.string());
    REQUIRE(profile.has_value());
    CHECK(profile->security.strict_sig_verify);
    CHECK(profile->security.tofu);
    CHECK(profile->security.known_peers_file=="known_peers.json");
    REQUIRE_FALSE(profile->bootstrap.empty());
    CHECK(profile->tunnel.enabled);
    CHECK(profile->tunnel.interface_name=="pqvpn0");
    CHECK(profile->tunnel.exit_host=="65.108.251.110");
    CHECK(profile->tunnel.exit_port==9090);
    // The shipped mainnet profile must declare its listener boundary
    // explicitly instead of relying on the unenforced "legacy" default.
    CHECK(profile->network.exposure=="public");
    CHECK_FALSE(pqvpn::config::validate_config(*profile).has_value());

    std::ifstream registry_file(registry_path);
    REQUIRE(registry_file.good());
    const auto registry=nlohmann::json::parse(registry_file);
    CHECK(registry.at("network")=="pqvpn-mainnet-alpha");
    const auto endpoint=profile->bootstrap.front().host+":"+std::to_string(profile->bootstrap.front().port);
    const auto& peers=registry.at("peers");
    const auto published=std::find_if(peers.begin(),peers.end(),[&](const auto& peer){
        return peer.value("endpoint",std::string{})==endpoint &&
               std::find(peer.at("roles").begin(),peer.at("roles").end(),"bootstrap")!=peer.at("roles").end();
    });
    CHECK(published!=peers.end());
    const auto exit_endpoint=profile->tunnel.exit_host+":"+std::to_string(profile->tunnel.exit_port);
    const auto published_exit=std::find_if(peers.begin(),peers.end(),[&](const auto& peer){
        return peer.value("endpoint",std::string{})==exit_endpoint &&
               std::find(peer.at("roles").begin(),peer.at("roles").end(),"egress")!=peer.at("roles").end();
    });
    CHECK(published_exit!=peers.end());
}

TEST_CASE("load_config reports the concrete validation failure", "[config][errors]") {
    std::string error;

    error.clear();
    CHECK_FALSE(pqvpn::config::load_config("", error).has_value());
    CHECK(error == "configuration path is empty");

    error.clear();
    CHECK_FALSE(pqvpn::config::load_config(temp_config_path("pqvpn_missing_profile.json"), error).has_value());
    CHECK(error.find("cannot open configuration file") != std::string::npos);

    const std::string invalid_port = temp_config_path("pqvpn_test_error_invalid_port.json");
    { std::ofstream ofs(invalid_port); ofs << R"({"network":{"port":-1}})"; }
    error.clear();
    CHECK_FALSE(pqvpn::config::load_config(invalid_port, error).has_value());
    CHECK(error.find("Invalid network port") != std::string::npos);
    std::remove(invalid_port.c_str());

    const std::string malformed = temp_config_path("pqvpn_test_error_malformed.json");
    { std::ofstream ofs(malformed); ofs << R"({ "network": { "port": 8080 )"; }
    error.clear();
    CHECK_FALSE(pqvpn::config::load_config(malformed, error).has_value());
    CHECK_FALSE(error.empty());
    std::remove(malformed.c_str());

    const std::string valid = temp_config_path("pqvpn_test_error_valid.json");
    { std::ofstream ofs(valid); ofs << R"({"network":{"port":9090,"bind_address":"127.0.0.1"}})"; }
    error.clear();
    CHECK(pqvpn::config::load_config(valid, error).has_value());
    CHECK(error.empty());
    std::remove(valid.c_str());
}

TEST_CASE("Shipped udp2raw profile declares a loopback boundary", "[config][transport]") {
    const auto source_root=std::filesystem::path(__FILE__).parent_path().parent_path();
    const auto profile=pqvpn::config::load_config((source_root/"config.udp2raw.json").string());
    REQUIRE(profile.has_value());
    CHECK(profile->network.exposure=="loopback");
    CHECK(profile->network.bind_address=="127.0.0.1");
}
