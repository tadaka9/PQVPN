#ifndef PQVPN_NETWORK_HPP
#define PQVPN_NETWORK_HPP

#ifdef __linux__
#include <sys/socket.h>
#endif
#include <string>
#include <string_view>
#include <memory>
#include <vector>
#include <expected>
#include <array>
#include <functional>
#include <asio.hpp>
#include <spdlog/spdlog.h>
#include "config_module.hpp"

namespace pqvpn::network {

enum class NetworkError {
    SocketCreationFailed,
    BindFailed,
    ListenFailed,
    ReceiveFailed,
    SendFailed,
    AddressInvalid,
    Unknown
};

class NetworkModule {
public:
    virtual ~NetworkModule() = default;
    virtual std::expected<void, NetworkError> start() = 0;
    virtual void stop() = 0;
};

// A UDP listener using Asio.
class UdpListener : public NetworkModule {
public:
    using ReceiveHandler = std::function<void(std::vector<uint8_t>, const asio::ip::udp::endpoint&)>;

    UdpListener(asio::io_context& io_context, uint16_t port)
        : io_context_(io_context),
          port_(port),
          socket_(io_context) {}

    UdpListener(asio::io_context& io_context, const config::NetworkConfig& config)
        : io_context_(io_context), port_(config.port),
          bind_address_(config.bind_address), socket_(io_context) {}

    explicit UdpListener(const config::NetworkConfig& config)
        : owned_io_(std::make_shared<asio::io_context>()),
          io_context_(*owned_io_), port_(config.port),
          bind_address_(config.bind_address), socket_(io_context_) {}

    std::expected<void, NetworkError> start() override {
        try {
            if (port_ == 0) return std::unexpected(NetworkError::AddressInvalid);
            std::error_code address_error;
            const auto address = asio::ip::make_address(bind_address_, address_error);
            if (address_error) return std::unexpected(NetworkError::AddressInvalid);
            asio::ip::udp::endpoint endpoint(address, port_);
            socket_.open(endpoint.protocol());
            socket_.bind(endpoint);

            // Absorb short high-throughput bursts instead of dropping frames
            // while the event loop performs AEAD work. Kernels may clamp these
            // requests to their sysctl limits; failure is non-fatal because the
            // default buffers remain valid and the negotiated tunnel still
            // provides authentication/replay protection.
            asio::error_code buffer_error;
            socket_.set_option(asio::socket_base::receive_buffer_size(kSocketBufferBytes),
                               buffer_error);
            if (buffer_error)
                spdlog::warn("Could not enlarge UDP receive buffer: {}", buffer_error.message());
            buffer_error.clear();
            socket_.set_option(asio::socket_base::send_buffer_size(kSocketBufferBytes),
                               buffer_error);
            if (buffer_error)
                spdlog::warn("Could not enlarge UDP send buffer: {}", buffer_error.message());
            receive_next();
            spdlog::info("UDP Listener started on port {}", port_);
            return {};
        } catch (const std::exception& e) {
            spdlog::error("Failed to start UDP listener: {}", e.what());
            return std::unexpected(NetworkError::BindFailed);
        }
    }

    void stop() override {
        if (socket_.is_open()) {
            std::error_code ec;
            socket_.shutdown(asio::ip::udp::socket::shutdown_both, ec);
            socket_.close(ec);
            spdlog::info("UDP Listener stopped.");
        }
    }

    bool is_running() const { return socket_.is_open(); }
    asio::ip::udp::socket& socket() { return socket_; }
    const asio::ip::udp::socket& socket() const { return socket_; }
    void set_receive_handler(ReceiveHandler handler) { receive_handler_ = std::move(handler); }

private:
    void receive_next() {
        socket_.async_receive_from(asio::buffer(receive_buffer_), remote_endpoint_,
            [this](const asio::error_code& error, const std::size_t bytes_received) {
                if (!error) {
                    if (receive_handler_) {
                        receive_handler_(
                            std::vector<uint8_t>(receive_buffer_.begin(), receive_buffer_.begin() + bytes_received),
                            remote_endpoint_);
                    }
                    drain_queued();
                    receive_next();
                } else if (error != asio::error::operation_aborted) {
                    spdlog::error("UDP receive failed: {}", error.message());
                    receive_next();
                }
            });
    }

    // A busy sender emits long bursts per I/O turn. Reading only one datagram
    // per turn then starves the receive path until the socket buffer overflows
    // (lost ACKs), so take what is already queued, within a bound.
    void drain_queued() {
        for (int count = 0; count < kReceiveBatch && socket_.is_open(); ++count) {
#ifdef __linux__
            auto length = static_cast<socklen_t>(remote_endpoint_.capacity());
            const auto received = ::recvfrom(socket_.native_handle(), receive_buffer_.data(),
                receive_buffer_.size(), MSG_DONTWAIT, remote_endpoint_.data(), &length);
            if (received < 0) return;
            remote_endpoint_.resize(length);
            const auto bytes = static_cast<std::size_t>(received);
#else
            asio::error_code error;
            if (socket_.available(error) == 0 || error) return;
            const auto bytes = socket_.receive_from(asio::buffer(receive_buffer_), remote_endpoint_, 0, error);
            if (error) return;
#endif
            if (receive_handler_) {
                receive_handler_(
                    std::vector<uint8_t>(receive_buffer_.begin(), receive_buffer_.begin() + bytes),
                    remote_endpoint_);
            }
        }
    }

    static constexpr int kReceiveBatch = 128;

    // Maximum IPv4 UDP datagram size (65535 bytes on the wire). The buffer is
    // deliberately sized to the protocol maximum and NOT configurable: a
    // smaller buffer would silently truncate valid frames, and larger is
    // impossible for IPv4 UDP.
    static constexpr std::size_t kMaxUdpDatagramBytes = 65536;
    static constexpr int kSocketBufferBytes = 4 * 1024 * 1024;

    std::shared_ptr<asio::io_context> owned_io_;
    asio::io_context& io_context_;
    uint16_t port_;
    // Fallback for the convenience (io, port) constructor; production always
    // supplies bind_address via NetworkConfig.
    std::string bind_address_ = "0.0.0.0";
    asio::ip::udp::socket socket_;
    std::array<uint8_t, kMaxUdpDatagramBytes> receive_buffer_{};
    asio::ip::udp::endpoint remote_endpoint_;
    ReceiveHandler receive_handler_;
};

using UDPListener = UdpListener;

} // namespace pqvpn::network

#endif // PQVPN_NETWORK_HPP
