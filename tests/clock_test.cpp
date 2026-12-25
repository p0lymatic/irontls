#include "irontls/clock.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace irontls;

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x))                                                                                  \
            throw std::runtime_error(std::string("CHECK failed: ") + #x);                          \
    } while (0)

namespace {

void write_be32(uint8_t *p, uint32_t v) {
    p[0] = uint8_t((v >> 24) & 0xffu);
    p[1] = uint8_t((v >> 16) & 0xffu);
    p[2] = uint8_t((v >> 8) & 0xffu);
    p[3] = uint8_t(v & 0xffu);
}

struct FakeNtpServer {
    int fd = -1;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::thread thread;

    FakeNtpServer(uint32_t tx_ntp_sec, uint8_t stratum = 2, bool corrupt_orig = false) {
        fd = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(fd >= 0);
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        CHECK(bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
        socklen_t len = sizeof(addr);
        CHECK(getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0);
        port = ntohs(addr.sin_port);
        struct timeval tv {};
        tv.tv_usec = 50000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        thread = std::thread([this, tx_ntp_sec, stratum, corrupt_orig] {
            while (!stop) {
                uint8_t req[64] = {};
                struct sockaddr_in cli {};
                socklen_t clen = sizeof(cli);
                ssize_t n = recvfrom(fd, req, sizeof(req), 0,
                                     reinterpret_cast<struct sockaddr *>(&cli), &clen);
                if (n < 48)
                    continue;
                uint8_t resp[48] = {};
                resp[0] = 0x24; // LI=0, VN=4, Mode=4 (server)
                resp[1] = stratum;
                std::memcpy(resp + 24, req + 40, 8);
                if (corrupt_orig)
                    resp[24] ^= 0xff;
                write_be32(resp + 40, tx_ntp_sec);
                write_be32(resp + 44, 0);
                sendto(fd, resp, sizeof(resp), 0, reinterpret_cast<struct sockaddr *>(&cli), clen);
            }
        });
    }
    ~FakeNtpServer() {
        stop = true;
        if (thread.joinable())
            thread.join();
        if (fd >= 0)
            close(fd);
    }
};

struct FakeHttpDateServer {
    int fd = -1;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::thread thread;

    explicit FakeHttpDateServer(std::string date_header) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        CHECK(bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
        CHECK(listen(fd, 8) == 0);
        socklen_t len = sizeof(addr);
        CHECK(getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0);
        port = ntohs(addr.sin_port);
        struct timeval tv {};
        tv.tv_usec = 50000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        thread = std::thread([this, date_header = std::move(date_header)] {
            while (!stop) {
                int c = accept(fd, nullptr, nullptr);
                if (c < 0)
                    continue;
                char req[512] = {};
                (void)recv(c, req, sizeof(req), 0);
                std::string resp = "HTTP/1.1 204 No Content\r\nDate: " + date_header +
                                   "\r\nConnection: close\r\n\r\n";
                (void)send(c, resp.data(), resp.size(), 0);
                close(c);
            }
        });
    }
    ~FakeHttpDateServer() {
        stop = true;
        if (thread.joinable())
            thread.join();
        if (fd >= 0)
            close(fd);
    }
};

} // namespace

int main() {
    try {
        auto d1 = NetClock::parse_http_date("Sat, 26 Dec 2026 00:19:21 GMT");
        CHECK(d1 && *d1 == 1798244361LL);
        auto d2 = NetClock::parse_http_date("Saturday, 26-Dec-26 00:19:21 GMT");
        CHECK(d2 && *d2 == 1798244361LL);
        auto d3 = NetClock::parse_http_date("Sat Dec 26 00:19:21 2026");
        CHECK(d3 && *d3 == 1798244361LL);
        CHECK(NetClock::parse_http_date("Tue, 29 Feb 2028 12:00:00 GMT").has_value());
        CHECK(!NetClock::parse_http_date("Sun, 29 Feb 2026 12:00:00 GMT").has_value());
        CHECK(!NetClock::parse_http_date("Thu, 01 Jan 2009 00:00:00 GMT").has_value());
        CHECK(!NetClock::parse_http_date("garbage").has_value());

        {
            uint8_t pkt[48] = {};
            pkt[0] = 0x24;
            pkt[1] = 2;
            write_be32(pkt + 24, 0x11223344u);
            write_be32(pkt + 28, 0x55667788u);
            uint32_t ntp_2026 = uint32_t(1798244361ULL + 2208988800ULL);
            write_be32(pkt + 40, ntp_2026);
            auto parsed = NetClock::parse_ntp_packet(pkt, sizeof(pkt), 0x11223344u, 0x55667788u);
            CHECK(parsed && *parsed == 1798244361LL);

            CHECK(!NetClock::parse_ntp_packet(pkt, sizeof(pkt), 0xdeadbeefu, 0x55667788u).has_value());
            pkt[1] = 0;
            CHECK(!NetClock::parse_ntp_packet(pkt, sizeof(pkt), 0x11223344u, 0x55667788u).has_value());
            pkt[1] = 2;
            pkt[0] = 0xe4;
            CHECK(!NetClock::parse_ntp_packet(pkt, sizeof(pkt), 0x11223344u, 0x55667788u).has_value());
            pkt[0] = 0x24;
            uint64_t unix_2040 = 2208988800ULL;
            uint32_t ntp_2040 = uint32_t((unix_2040 + 2208988800ULL) & 0xffffffffULL);
            write_be32(pkt + 40, ntp_2040);
            auto era1 = NetClock::parse_ntp_packet(pkt, sizeof(pkt), 0x11223344u, 0x55667788u);
            CHECK(era1 && *era1 == int64_t(unix_2040));
        }

        {
            uint32_t ntp_target = uint32_t(1798244361ULL + 2208988800ULL);
            FakeNtpServer s1(ntp_target, 2, false);
            FakeNtpServer s2(ntp_target + 1, 2, false);
            FakeNtpServer rogue(ntp_target + 99999, 0, false);
            FakeNtpServer spoof(ntp_target + 99999, 2, true);
            NetClockEndpoints ep;
            ep.ntp_servers = {
                "127.0.0.1:" + std::to_string(rogue.port),
                "127.0.0.1:" + std::to_string(spoof.port),
                "127.0.0.1:" + std::to_string(s1.port),
                "127.0.0.1:" + std::to_string(s2.port),
            };
            ep.timeout_ms = 1200;
            NetClock clock(ep);
            CHECK(clock.ensure_synced(2500));
            auto snap = clock.snapshot();
            CHECK(snap.synced && snap.source == NetClockSource::Ntp);
            CHECK(snap.utc_sec >= 1798244361LL && snap.utc_sec <= 1798244365LL);
        }

        {
            FakeHttpDateServer h1("Sat, 26 Dec 2026 00:19:21 GMT");
            FakeHttpDateServer h2("Sat, 26 Dec 2026 00:19:22 GMT");
            NetClockEndpoints ep;
            ep.http_urls = {
                "http://127.0.0.1:" + std::to_string(h1.port) + "/generate_204",
                "http://127.0.0.1:" + std::to_string(h2.port) + "/generate_204",
            };
            ep.timeout_ms = 1200;
            NetClock clock(ep);
            CHECK(clock.ensure_synced(3000));
            auto snap = clock.snapshot();
            CHECK(snap.synced && snap.source == NetClockSource::HttpDate);
            CHECK(snap.utc_sec >= 1798244361LL && snap.utc_sec <= 1798244365LL);
        }

        {
            NetClock clock(NetClockEndpoints{});
            clock.set_manual_time(1800000000LL, "test");
            CHECK(clock.has_trusted_time());
            CHECK(*clock.trusted_utc() >= 1800000000LL);
            clock.reset();
            CHECK(!clock.has_trusted_time());
        }

        std::cout << "irontls/clock: HTTP Date parsing, SNTP v4 validation, NTP consensus, HTTP fallback OK\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
