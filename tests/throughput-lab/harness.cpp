// Lab harness: a real Linux TCP stack (client netns, behind a TUN) talks to
// PQVPN's EgressForwarder exactly as it would through the tunnel. The harness
// emulates the tunnel itself: one-way delay in each direction and optional
// random loss. Upstream sockets of the egress reach a local iperf3 server.
#include "modules/egress_forwarder.hpp"
#include "platform/linux_tun_framing.hpp"

#include <asio.hpp>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <deque>
#include <iostream>
#include <random>

using clk = std::chrono::steady_clock;

struct DelayLine {
    asio::steady_timer timer;
    std::deque<std::pair<clk::time_point, std::vector<uint8_t>>> q;
    std::chrono::microseconds delay;
    std::function<void(std::vector<uint8_t>&)> out;
    bool armed = false;
    DelayLine(asio::io_context& io, std::chrono::microseconds d) : timer(io), delay(d) {}
    void push(std::vector<uint8_t> p) {
        if (delay.count() == 0) { out(p); return; }
        q.emplace_back(clk::now() + delay, std::move(p));
        arm();
    }
    void arm() {
        if (armed || q.empty()) return;
        armed = true;
        timer.expires_at(q.front().first);
        timer.async_wait([this](const asio::error_code&) {
            armed = false;
            const auto now = clk::now();
            while (!q.empty() && q.front().first <= now) { out(q.front().second); q.pop_front(); }
            arm();
        });
    }
};

int main(int argc, char** argv) {
    const char* name = argc > 1 ? argv[1] : "tlab";
    const int one_way_us = argc > 2 ? std::atoi(argv[2]) : 0;
    const double loss = argc > 3 ? std::atof(argv[3]) : 0.0;
    int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0) { perror("tun"); return 1; }
    ifreq req{};
    req.ifr_flags = IFF_TUN | IFF_NO_PI;
    std::strncpy(req.ifr_name, name, IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &req) < 0) { perror("TUNSETIFF"); return 1; }
    std::cout << "TUN " << req.ifr_name << " ready" << std::endl;

    asio::io_context io;
    asio::posix::stream_descriptor tun(io, fd);
    pqvpn::egress::EgressForwarder eg(io);
    eg.set_allow_private_destinations(true);
    std::mt19937 rng(42);
    std::uniform_real_distribution<double> u(0, 1);
    std::uint64_t up_pkts = 0, down_pkts = 0, dropped = 0;

    DelayLine to_client(io, std::chrono::microseconds(one_way_us));
    DelayLine to_exit(io, std::chrono::microseconds(one_way_us));
    to_client.out = [&](std::vector<uint8_t>& frame) {
        auto pkt = pqvpn::platform::ethernet_to_tun_packet(frame);
        if (pkt) { ++down_pkts; (void)::write(fd, pkt->data(), pkt->size()); }
    };
    std::vector<uint8_t> empty;
    to_exit.out = [&](std::vector<uint8_t>& frame) {
        ++up_pkts;
        eg.handle_frame(frame.data(), frame.size(), std::vector<uint8_t>{1});
    };
    eg.set_sender([&](const std::vector<uint8_t>& frame, const std::vector<uint8_t>&) {
        if (loss > 0 && u(rng) < loss) { ++dropped; return true; }
        to_client.push(frame);
        return true;
    });

    std::vector<uint8_t> buf(65536);
    std::function<void()> rd = [&] {
        tun.async_wait(asio::posix::stream_descriptor::wait_read, [&](const asio::error_code& ec) {
            if (ec) return;
            for (;;) {
                ssize_t n = ::read(fd, buf.data(), buf.size());
                if (n <= 0) break;
                auto eth = pqvpn::platform::tun_packet_to_ethernet(
                    std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)));
                if (!eth) continue;
                if (loss > 0 && u(rng) < loss) { ++dropped; continue; }
                to_exit.push(std::move(*eth));
            }
            rd();
        });
    };
    rd();
    asio::steady_timer stats(io);
    std::function<void()> tick = [&] {
        stats.expires_after(std::chrono::seconds(5));
        stats.async_wait([&](const asio::error_code& ec) {
            if (ec) return;
            std::cerr << "stats up=" << up_pkts << " down=" << down_pkts << " dropped=" << dropped
                      << " flows=" << eg.flow_count() << std::endl;
            tick();
        });
    };
    tick();
    io.run();
}
