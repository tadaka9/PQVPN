#ifndef PQVPN_CONFIG_HPP
#define PQVPN_CONFIG_HPP

#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <optional>
#include <fstream>
#include <map>
#include <nlohmann/json.hpp>
#include <string_view>
#include "ml_traffic_shaper.hpp"
#include "external_transport.hpp"
#include "adaptive_transport.hpp"
#include "tunnel_plugin.hpp"

namespace pqvpn::config {
    struct KDFConfig {
        int time_cost = 3;
        int memory_cost_kib = 65536;
        int parallelism = 4;

        friend void from_json(const nlohmann::json& j, KDFConfig& value) {
            value.time_cost = j.value("time_cost", value.time_cost);
            value.memory_cost_kib = j.value("memory_cost_kib", value.memory_cost_kib);
            value.parallelism = j.value("parallelism", value.parallelism);
        }
        friend void to_json(nlohmann::json& j, const KDFConfig& value) {
            j = {{"time_cost", value.time_cost}, {"memory_cost_kib", value.memory_cost_kib}, {"parallelism", value.parallelism}};
        }
    };

    struct NetworkConfig {
        int port = 8080;
        std::string bind_address = "0.0.0.0";
        // legacy preserves existing profiles. New profiles should declare one
        // of: loopback, lan, public. The validator then makes the exposure
        // contract enforceable instead of treating a UI label as protection.
        std::string exposure = "legacy";

        friend void from_json(const nlohmann::json& j, NetworkConfig& value) {
            value.port = j.value("port", value.port);
            value.bind_address = j.value("bind_address", value.bind_address);
            value.exposure = j.value("exposure", value.exposure);
        }
        friend void to_json(nlohmann::json& j, const NetworkConfig& value) {
            j = {{"port", value.port}, {"bind_address", value.bind_address},
                 {"exposure", value.exposure}};
        }
    };

    inline bool is_lan_address(const asio::ip::address& address) {
        if (address.is_v4()) {
            const auto bytes = address.to_v4().to_bytes();
            return bytes[0] == 10 ||
                   (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                   (bytes[0] == 192 && bytes[1] == 168) ||
                   (bytes[0] == 169 && bytes[1] == 254);
        }
        const auto bytes = address.to_v6().to_bytes();
        return (bytes[0] & 0xfe) == 0xfc ||
               (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
    }

    struct SecurityConfig {
        bool strict_sig_verify = false;
        bool tofu = true;
        std::vector<std::string> allowlist;
        std::string known_peers_file = "known_peers.yaml";
        std::optional<std::string> known_peers_passphrase;
        std::string identity_file; // Empty retains node_keys.json beside the configuration.
        KDFConfig kdf;

        friend void from_json(const nlohmann::json& j, SecurityConfig& value) {
            value.strict_sig_verify = j.value("strict_sig_verify", value.strict_sig_verify);
            value.tofu = j.value("tofu", value.tofu);
            value.allowlist = j.value("allowlist", value.allowlist);
            value.known_peers_file = j.value("known_peers_file", value.known_peers_file);
            value.identity_file = j.value("identity_file", value.identity_file);
            if (j.contains("known_peers_passphrase") && j.at("known_peers_passphrase").is_string())
                value.known_peers_passphrase = j.at("known_peers_passphrase").get<std::string>();
            if (j.contains("kdf")) value.kdf = j.at("kdf").get<KDFConfig>();
        }
        friend void to_json(nlohmann::json& j, const SecurityConfig& value) {
            j = {{"strict_sig_verify", value.strict_sig_verify}, {"tofu", value.tofu},
                 {"allowlist", value.allowlist}, {"known_peers_file", value.known_peers_file}, {"kdf", value.kdf}};
            if (!value.identity_file.empty()) j["identity_file"] = value.identity_file;
            if (value.known_peers_passphrase) j["known_peers_passphrase"] = *value.known_peers_passphrase;
        }
    };

    // A bootstrap peer the node actively contacts at startup (and until a
    // session with it is established): either "host:port" or {"host","port"}.
    struct BootstrapPeer {
        std::string host;
        int port = 0;

        friend void from_json(const nlohmann::json& j, BootstrapPeer& value) {
            if (j.is_string()) {
                const auto text = j.get<std::string>();
                const auto pos = text.rfind(':');
                if (pos == std::string::npos || pos == 0 || pos + 1 >= text.size()) {
                    throw std::runtime_error("bootstrap entry must be host:port");
                }
                value.host = text.substr(0, pos);
                value.port = std::stoi(text.substr(pos + 1));
            } else if (j.is_object()) {
                value.host = j.value("host", std::string{});
                value.port = j.value("port", 0);
            } else {
                throw std::runtime_error("bootstrap entry must be a string or object");
            }
        }
        friend void to_json(nlohmann::json& j, const BootstrapPeer& value) {
            j = {{"host", value.host}, {"port", value.port}};
        }
    };

    // Optional runtime tuning. Every field is optional; an omitted (or null)
    // field keeps the node's built-in protocol default, so existing configs
    // behave exactly as before. Present values must be positive.
    struct TuningConfig {
        std::optional<double> session_timeout_seconds;
        std::optional<double> keepalive_interval_seconds;
        std::optional<double> liveness_window_seconds;
        std::optional<double> handshake_timeout_seconds;
        std::optional<int> replay_window_size;
        std::optional<double> bootstrap_retry_seconds;

        friend void from_json(const nlohmann::json& j, TuningConfig& value) {
            auto opt_double = [](const nlohmann::json& obj, const char* key) -> std::optional<double> {
                if (obj.contains(key) && !obj.at(key).is_null() && obj.at(key).is_number()) {
                    return obj.at(key).get<double>();
                }
                return std::nullopt;
            };
            value.session_timeout_seconds = opt_double(j, "session_timeout_seconds");
            value.keepalive_interval_seconds = opt_double(j, "keepalive_interval_seconds");
            value.liveness_window_seconds = opt_double(j, "liveness_window_seconds");
            value.handshake_timeout_seconds = opt_double(j, "handshake_timeout_seconds");
            if (j.contains("replay_window_size") && !j.at("replay_window_size").is_null() &&
                j.at("replay_window_size").is_number_integer()) {
                value.replay_window_size = j.at("replay_window_size").get<int>();
            }
            value.bootstrap_retry_seconds = opt_double(j, "bootstrap_retry_seconds");
        }
        friend void to_json(nlohmann::json& j, const TuningConfig& value) {
            auto put_opt = [&j](const char* key, const std::optional<double>& v) {
                if (v.has_value()) j[key] = *v;
            };
            put_opt("session_timeout_seconds", value.session_timeout_seconds);
            put_opt("keepalive_interval_seconds", value.keepalive_interval_seconds);
            put_opt("liveness_window_seconds", value.liveness_window_seconds);
            put_opt("handshake_timeout_seconds", value.handshake_timeout_seconds);
            if (value.replay_window_size.has_value()) j["replay_window_size"] = *value.replay_window_size;
            put_opt("bootstrap_retry_seconds", value.bootstrap_retry_seconds);
        }
    };

    // Tunnel device selection. interface_name is platform-specific: a TUN
    // name on Linux or a TAP GUID on Windows. Full-tunnel profiles require a
    // concrete value; CLI flags still take precedence where they exist.
    struct TunnelConfig {
        // A profile with no tunnel section is a relay-only profile.  When the
        // section exists, full-tunnel mode remains the backwards-compatible
        // default; operators can also state "enabled": false explicitly.
        bool enabled = false;
        std::string interface_name;
        // Client traffic is allowed to leave through this exact peer only.
        // When configured, absence of a live session to this endpoint is a
        // hard failure: bootstrap/relay peers are never used as an implicit
        // exit.
        std::string exit_host;
        int exit_port = 0;
        // Native backend selector. wireguard/openvpn are accepted only as a
        // compatibility input and migrated to Config::inner_tunnel; new
        // profiles must use the explicit inner_tunnel section.
        std::string plugin = "pqvpn";
        std::string config_path;

        friend void from_json(const nlohmann::json& j, TunnelConfig& value) {
            value.enabled = j.value("enabled", true);
            if (j.contains("interface_name") && j.at("interface_name").is_string()) {
                value.interface_name = j.at("interface_name").get<std::string>();
            }
            value.plugin = j.value("plugin", value.plugin);
            value.config_path = j.value("config_path", value.config_path);
            value.exit_host = j.value("exit_host", value.exit_host);
            value.exit_port = j.value("exit_port", value.exit_port);
            if (value.plugin != "pqvpn" && value.plugin != "wireguard" && value.plugin != "openvpn") {
                throw std::invalid_argument("tunnel.plugin must be pqvpn, wireguard or openvpn");
            }
            if ((value.plugin == "wireguard" || value.plugin == "openvpn") && value.config_path.empty()) {
                throw std::invalid_argument("external tunnel plugins require tunnel.config_path");
            }
            if (value.exit_host.empty() != (value.exit_port == 0) || value.exit_port < 0 || value.exit_port > 65535) {
                throw std::invalid_argument("tunnel.exit_host and tunnel.exit_port must define one valid endpoint together");
            }
        }
        friend void to_json(nlohmann::json& j, const TunnelConfig& value) {
            j = {{"enabled", value.enabled}, {"interface_name", value.interface_name}, {"plugin", value.plugin}};
            if (!value.config_path.empty()) j["config_path"] = value.config_path;
            if (!value.exit_host.empty()) {
                j["exit_host"] = value.exit_host;
                j["exit_port"] = value.exit_port;
            }
        }
    };

    // Optional VPN layered *inside* the native PQVPN full tunnel.  The outer
    // PQVPN adapter and fail-closed routing are established first; only then
    // is the selected client started.  This is deliberately separate from
    // external_transport, which changes how PQVPN packets reach a peer.
    struct InnerTunnelConfig {
        bool enabled = false;
        std::string backend = "wireguard";
        std::string config_path;

        friend void from_json(const nlohmann::json& j, InnerTunnelConfig& value) {
            value.enabled = j.value("enabled", value.enabled);
            value.backend = j.value("backend", value.backend);
            value.config_path = j.value("config_path", value.config_path);
            if (value.backend == "openvpn") value.backend = "openvpn3";
            if (value.backend != "wireguard" && value.backend != "openvpn3")
                throw std::invalid_argument("inner_tunnel.backend must be wireguard or openvpn3");
            if (value.enabled && value.config_path.empty())
                throw std::invalid_argument("enabled inner_tunnel requires config_path");
        }
        friend void to_json(nlohmann::json& j, const InnerTunnelConfig& value) {
            j = {{"enabled", value.enabled}, {"backend", value.backend}};
            if (!value.config_path.empty()) j["config_path"] = value.config_path;
        }
    };

    // User-space egress (OpenVPN-server style NAT): decrypted adapter frames
    // are terminated with real outbound sockets on this host instead of being
    // written to a local TAP segment. Runs without elevation because it only
    // performs outbound connect() calls (see src/modules/egress_forwarder.hpp).
    struct EgressConfig {
        bool enabled = false;
        bool allow_private_destinations = false;
        bool manage_dns_shield = true;

        friend void from_json(const nlohmann::json& j, EgressConfig& value) {
            value.enabled = j.value("enabled", value.enabled);
            value.allow_private_destinations = j.value("allow_private_destinations", value.allow_private_destinations);
            value.manage_dns_shield = j.value("manage_dns_shield", value.manage_dns_shield);
        }
        friend void to_json(nlohmann::json& j, const EgressConfig& value) {
            j = {{"enabled", value.enabled},
                 {"allow_private_destinations", value.allow_private_destinations},
                 {"manage_dns_shield", value.manage_dns_shield}};
        }
    };

    struct Config {
        struct DnsShieldConfig {
            std::string profile = "off";
            std::vector<std::string> custom_blocklist_files;
            std::vector<std::string> custom_rules;
            friend void from_json(const nlohmann::json& j, DnsShieldConfig& value) {
                value.profile = j.value("profile", value.profile);
                value.custom_blocklist_files = j.value("custom_blocklist_files", value.custom_blocklist_files);
                value.custom_rules = j.value("custom_rules", value.custom_rules);
                static const std::vector<std::string> allowed{"off", "custom", "dnscrypt", "privacy", "security", "family", "maximum"};
                if (std::find(allowed.begin(), allowed.end(), value.profile) == allowed.end())
                    throw std::invalid_argument("dns_shield.profile must be off, custom, dnscrypt, privacy, security, family or maximum");
                if (value.custom_blocklist_files.size() > 8 || value.custom_rules.size() > 512)
                    throw std::invalid_argument("dns_shield custom limits exceeded");
            }
            friend void to_json(nlohmann::json& j, const DnsShieldConfig& value) {
                j = {{"profile", value.profile}};
                if (!value.custom_blocklist_files.empty()) j["custom_blocklist_files"] = value.custom_blocklist_files;
                if (!value.custom_rules.empty()) j["custom_rules"] = value.custom_rules;
            }
        };
        SecurityConfig security;
        NetworkConfig network;
        std::vector<BootstrapPeer> bootstrap;
        TuningConfig tuning;
        TunnelConfig tunnel;
        InnerTunnelConfig inner_tunnel;
        EgressConfig egress;
        DnsShieldConfig dns_shield;
        transport::AdaptiveConfig adaptive_transport;
        traffic::ShapingConfig traffic_shaping;
        std::optional<ExternalTransport> external_transport;

        friend void from_json(const nlohmann::json& j, Config& value) {
            if (j.contains("external_transport")) value.external_transport = j.at("external_transport").get<ExternalTransport>();
            if (j.contains("security")) value.security = j.at("security").get<SecurityConfig>();
            if (j.contains("network")) value.network = j.at("network").get<NetworkConfig>();
            if (j.contains("bootstrap") && j.at("bootstrap").is_array()) {
                for (const auto& entry : j.at("bootstrap")) {
                    value.bootstrap.push_back(entry.get<BootstrapPeer>());
                }
            }
            if (j.contains("tuning")) value.tuning = j.at("tuning").get<TuningConfig>();
            if (j.contains("tunnel")) value.tunnel = j.at("tunnel").get<TunnelConfig>();
            if (j.contains("inner_tunnel")) value.inner_tunnel = j.at("inner_tunnel").get<InnerTunnelConfig>();
            // Compatibility with the short-lived external tunnel.plugin
            // schema: migrate it to the explicit nested layer in memory.
            if (value.tunnel.plugin == "wireguard" || value.tunnel.plugin == "openvpn") {
                if (j.contains("inner_tunnel"))
                    throw std::invalid_argument("define either legacy tunnel.plugin or inner_tunnel, not both");
                value.inner_tunnel = {true, value.tunnel.plugin == "openvpn" ? "openvpn3" : value.tunnel.plugin,
                                      value.tunnel.config_path};
                value.tunnel.plugin = "pqvpn";
                value.tunnel.config_path.clear();
            }
            if (j.contains("egress")) value.egress = j.at("egress").get<EgressConfig>();
            if (j.contains("dns_shield")) value.dns_shield = j.at("dns_shield").get<DnsShieldConfig>();
            if (j.contains("adaptive_transport")) {
                const auto& adaptive = j.at("adaptive_transport");
                value.adaptive_transport.enabled = adaptive.value("enabled", false);
                const auto mode = transport::mode_from_string(adaptive.value("mode", std::string{"auto"}));
                if (!mode) throw std::runtime_error("adaptive_transport.mode must be auto, udp or tcp");
                value.adaptive_transport.mode = *mode;
                value.adaptive_transport.loss_switch_percent = adaptive.value("loss_switch_percent", 12.0);
                value.adaptive_transport.jitter_switch_ms = adaptive.value("jitter_switch_ms", 45.0);
                value.adaptive_transport.failure_switch_count = adaptive.value("failure_switch_count", 3u);
                value.adaptive_transport.recovery_probe_count = adaptive.value("recovery_probe_count", 4u);
                value.adaptive_transport.minimum_dwell_ms = adaptive.value("minimum_dwell_ms", 5000u);
            }
            if (j.contains("traffic_shaping")) {
                const auto& shape = j.at("traffic_shaping");
                value.traffic_shaping.enabled = shape.value("enabled", false);
                const auto shaping_mode = traffic::shaping_mode_from_string(shape.value("mode", std::string{"ai"}));
                if (!shaping_mode) throw std::runtime_error("traffic_shaping.mode must be ai, blockchain or ai_blockchain");
                value.traffic_shaping.mode = *shaping_mode;
                value.traffic_shaping.max_padding_bytes = shape.value("max_padding_bytes", std::size_t{1024});
                value.traffic_shaping.max_delay_ms = shape.value("max_delay_ms", 20);
                value.traffic_shaping.max_queue_packets = shape.value("max_queue_packets", std::size_t{256});
                value.traffic_shaping.max_queue_bytes = shape.value("max_queue_bytes", std::size_t{524288});
            }
        }
        friend void to_json(nlohmann::json& j, const Config& value) {
            j = {{"security", value.security}, {"network", value.network}, {"bootstrap", value.bootstrap}};
            if (value.external_transport) j["external_transport"] = *value.external_transport;
            if (value.tuning.session_timeout_seconds || value.tuning.keepalive_interval_seconds ||
                value.tuning.liveness_window_seconds || value.tuning.handshake_timeout_seconds ||
                value.tuning.replay_window_size || value.tuning.bootstrap_retry_seconds) {
                j["tuning"] = value.tuning;
            }
            if (value.tunnel.enabled || !value.tunnel.interface_name.empty() || value.tunnel.plugin != "pqvpn" ||
                !value.tunnel.config_path.empty() || !value.tunnel.exit_host.empty()) j["tunnel"] = value.tunnel;
            if (value.inner_tunnel.enabled || !value.inner_tunnel.config_path.empty())
                j["inner_tunnel"] = value.inner_tunnel;
            // Emitted only when non-default so existing configs serialize
            // byte-identically to before this section existed.
            if (value.egress.enabled) j["egress"] = value.egress;
            if (value.dns_shield.profile != "off") j["dns_shield"] = value.dns_shield;
            if (value.adaptive_transport.enabled || value.adaptive_transport.mode != transport::Mode::Auto) {
                const auto& adaptive = value.adaptive_transport;
                j["adaptive_transport"] = {{"enabled", adaptive.enabled}, {"mode", transport::to_string(adaptive.mode)},
                    {"loss_switch_percent", adaptive.loss_switch_percent},
                    {"jitter_switch_ms", adaptive.jitter_switch_ms},
                    {"failure_switch_count", adaptive.failure_switch_count},
                    {"recovery_probe_count", adaptive.recovery_probe_count},
                    {"minimum_dwell_ms", adaptive.minimum_dwell_ms}};
            }
            if (value.traffic_shaping.enabled) {
                const auto& shape = value.traffic_shaping;
                j["traffic_shaping"] = {{"enabled", shape.enabled}, {"mode", traffic::to_string(shape.mode)}, {"max_padding_bytes", shape.max_padding_bytes},
                    {"max_delay_ms", shape.max_delay_ms}, {"max_queue_packets", shape.max_queue_packets},
                    {"max_queue_bytes", shape.max_queue_bytes}};
            }
        }
    };

    struct ConfigError {
        std::string message;
    };

    inline std::optional<ConfigError> validate_config(const Config& cfg) {
        if (cfg.tunnel.enabled && cfg.tunnel.plugin == "pqvpn") {
            if (cfg.tunnel.interface_name.empty())
                return ConfigError{"full tunnel mode requires tunnel.interface_name"};
            if (cfg.tunnel.exit_host.empty() || cfg.tunnel.exit_port <= 0 || cfg.tunnel.exit_port > 65535)
                return ConfigError{"full tunnel mode requires tunnel.exit_host and a valid tunnel.exit_port"};
            asio::error_code address_error;
            (void)asio::ip::make_address(cfg.tunnel.exit_host, address_error);
            if (address_error)
                return ConfigError{"full tunnel mode requires a numeric tunnel.exit_host"};
        } else if (!cfg.tunnel.interface_name.empty() || !cfg.tunnel.exit_host.empty() ||
                   cfg.tunnel.exit_port != 0 || cfg.tunnel.plugin != "pqvpn" ||
                   !cfg.tunnel.config_path.empty()) {
            return ConfigError{"relay-only mode cannot define local tunnel fields"};
        }
        if (cfg.inner_tunnel.enabled) {
            if (!cfg.tunnel.enabled || cfg.tunnel.plugin != "pqvpn")
                return ConfigError{"inner_tunnel requires the native PQVPN full tunnel"};
            if (cfg.inner_tunnel.backend != "wireguard" && cfg.inner_tunnel.backend != "openvpn3")
                return ConfigError{"inner_tunnel.backend must be wireguard or openvpn3"};
            try {
                (void)tunnel::validate_config_path(
                    tunnel::backend_from_string(cfg.inner_tunnel.backend),
                    cfg.inner_tunnel.config_path);
            } catch (const std::exception& error) { return ConfigError{error.what()}; }
        }
        if (cfg.external_transport) {
            try {
                const auto endpoint = cfg.external_transport->endpoint();
                if (!asio::ip::make_address(cfg.network.bind_address).is_loopback())
                    return ConfigError{"external transport requires a loopback listener"};
                if (cfg.bootstrap.size() != 1 || cfg.bootstrap.front().host != endpoint.address().to_string() ||
                    cfg.bootstrap.front().port != endpoint.port())
                    return ConfigError{"external transport requires exactly its local endpoint as bootstrap"};
            } catch (const std::exception& error) { return ConfigError{error.what()}; }
        }
        const auto& shape = cfg.traffic_shaping;
        if (shape.max_padding_bytes > 4096 || shape.max_delay_ms < 0 || shape.max_delay_ms > 100 ||
            shape.max_queue_packets == 0 || shape.max_queue_packets > 4096 ||
            shape.max_queue_bytes < 1200 || shape.max_queue_bytes > 16 * 1024 * 1024)
            return ConfigError{"traffic_shaping limits are out of range"};
        const auto& adaptive = cfg.adaptive_transport;
        if (adaptive.loss_switch_percent <= 0.0 || adaptive.loss_switch_percent > 100.0 ||
            adaptive.jitter_switch_ms <= 0.0 || adaptive.jitter_switch_ms > 5000.0 ||
            adaptive.failure_switch_count == 0 || adaptive.failure_switch_count > 100 ||
            adaptive.recovery_probe_count == 0 || adaptive.recovery_probe_count > 100 ||
            adaptive.minimum_dwell_ms > 600000) {
            return ConfigError{"adaptive_transport limits are out of range"};
        }
        if (cfg.network.port <= 0 || cfg.network.port > 65535) {
            return ConfigError{"Invalid network port: " + std::to_string(cfg.network.port)};
        }
        if (cfg.network.bind_address.empty()) {
            return ConfigError{"Bind address cannot be empty"};
        }
        if (cfg.network.exposure != "legacy" && cfg.network.exposure != "loopback" &&
            cfg.network.exposure != "lan" && cfg.network.exposure != "public") {
            return ConfigError{"network.exposure must be loopback, lan, or public"};
        }
        asio::error_code bind_error;
        const auto bind_address = asio::ip::make_address(cfg.network.bind_address, bind_error);
        if (bind_error) return ConfigError{"network.bind_address must be a numeric address"};
        if (cfg.network.exposure == "loopback" && !bind_address.is_loopback())
            return ConfigError{"loopback exposure requires a loopback bind_address"};
        if (cfg.network.exposure == "lan" && !is_lan_address(bind_address))
            return ConfigError{"lan exposure requires an explicit private or link-local bind_address"};
        if (cfg.network.exposure == "public" && bind_address.is_loopback())
            return ConfigError{"public exposure cannot use a loopback bind_address"};
        if (cfg.security.kdf.time_cost <= 0) {
            return ConfigError{"KDF time_cost must be positive"};
        }
        if (cfg.security.kdf.memory_cost_kib <= 0) {
            return ConfigError{"KDF memory_cost_kib must be positive"};
        }
        // Tuning overrides are validated below; omitted fields keep defaults.
        const auto tuning_positive = [](const std::optional<double>& value, const char* name) -> bool {
            (void)name;
            return !value.has_value() || *value > 0.0;
        };
        if (!tuning_positive(cfg.tuning.session_timeout_seconds, "session_timeout_seconds")) {
            return ConfigError{"tuning.session_timeout_seconds must be positive"};
        }
        if (!tuning_positive(cfg.tuning.keepalive_interval_seconds, "keepalive_interval_seconds")) {
            return ConfigError{"tuning.keepalive_interval_seconds must be positive"};
        }
        if (!tuning_positive(cfg.tuning.liveness_window_seconds, "liveness_window_seconds")) {
            return ConfigError{"tuning.liveness_window_seconds must be positive"};
        }
        if (!tuning_positive(cfg.tuning.handshake_timeout_seconds, "handshake_timeout_seconds")) {
            return ConfigError{"tuning.handshake_timeout_seconds must be positive"};
        }
        if (!tuning_positive(cfg.tuning.bootstrap_retry_seconds, "bootstrap_retry_seconds")) {
            return ConfigError{"tuning.bootstrap_retry_seconds must be positive"};
        }
        if (cfg.tuning.replay_window_size.has_value() &&
            (*cfg.tuning.replay_window_size < 2 || *cfg.tuning.replay_window_size > 65536)) {
            return ConfigError{"tuning.replay_window_size must be between 2 and 65536"};
        }
        // A liveness window that reaches the prune horizon would make every
        // session both "silent" and unprunable — reject the combination.
        if (cfg.tuning.liveness_window_seconds && cfg.tuning.session_timeout_seconds &&
            *cfg.tuning.liveness_window_seconds >= *cfg.tuning.session_timeout_seconds) {
            return ConfigError{"tuning.liveness_window_seconds must be smaller than tuning.session_timeout_seconds"};
        }
        return std::nullopt;
    }

    // Parses and validates the file at `path`, reporting why loading failed.
    // The single-argument overload keeps the historical fail-closed contract
    // for callers that only need success/failure.
    inline std::optional<Config> load_config(std::string_view path, std::string& error) {
        if (path.empty()) {
            error = "configuration path is empty";
            return std::nullopt;
        }

        std::ifstream file((std::string(path)));
        if (!file.is_open()) {
            error = "cannot open configuration file: " + std::string(path);
            return std::nullopt;
        }

        try {
            nlohmann::json j;
            file >> j;

            Config cfg = j.get<Config>();

            auto validation_error = validate_config(cfg);
            if (validation_error) {
                error = validation_error->message;
                return std::nullopt;
            }

            return cfg;
        } catch (const std::exception& e) {
            error = e.what();
            return std::nullopt;
        }
    }

    inline std::optional<Config> load_config(std::string_view path) {
        std::string ignored_error;
        return load_config(path, ignored_error);
    }
} // namespace pqvpn::config

#endif // PQVPN_CONFIG_HPP
