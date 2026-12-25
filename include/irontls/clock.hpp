#pragma once
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace irontls {

struct NetClockEndpoints {
    std::vector<std::string> ntp_servers; // "host" or "host:port" (default UDP/123)
    std::vector<std::string> http_urls;   // Plain http:// URLs for Date: header fallback
    int timeout_ms = 1800;                // Per-tier network timeout
    std::string user_agent = "irontls/0.1.0";
};

enum class NetClockSource { Unsynced, Ntp, HttpDate, Manual };

struct NetClockSnapshot {
    bool synced = false;
    int64_t utc_sec = 0;
    NetClockSource source = NetClockSource::Unsynced;
    std::string provider;
};

// Network-backed UTC clock (SNTP v4 + plain HTTP Date fallback) anchored to CLOCK_MONOTONIC.
// Prevents TLS certificate verification failures on devices with dead, reset, or drifted RTC
// clocks (for example Nokia N900 running Maemo 5 Fremantle or Maemo Leste, or embedded Linux).
class NetClock {
    NetClockEndpoints endpoints_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::thread worker_;
    std::atomic<bool> stop_{false};
    bool syncing_ = false;
    bool synced_ = false;
    int64_t anchor_utc_sec_ = 0;
    int64_t anchor_mono_ms_ = 0;
    int64_t last_attempt_mono_ms_ = 0;
    NetClockSource source_ = NetClockSource::Unsynced;
    std::string provider_;

    void launch_locked();
    void run_sync();
    bool try_ntp(int64_t &utc_out, std::string &provider_out);
    bool try_http_date(int64_t &utc_out, std::string &provider_out);

  public:
    static NetClock &instance();
    static NetClockEndpoints default_endpoints();
    static int64_t monotonic_ms();
    static int64_t realtime_sec();

    NetClock();
    explicit NetClock(NetClockEndpoints endpoints);
    ~NetClock();
    NetClock(const NetClock &) = delete;
    NetClock &operator=(const NetClock &) = delete;

    // Trigger non-blocking background synchronization. Safe to call on UI threads.
    void start_background_sync(bool force = false);

    // Ensure clock is synchronized (safe to call on worker threads; bounded by timeout_ms).
    bool ensure_synced(int timeout_ms = 3000, bool force = false);

    bool syncing() const;
    bool has_trusted_time() const;
    std::optional<int64_t> trusted_utc() const;
    int64_t now_utc() const;
    NetClockSnapshot snapshot() const;

    // Explicit time anchor for deterministic tests.
    void set_manual_time(int64_t utc_sec, std::string provider = "manual");
    void reset();

    // Pure protocol parsers (public for unit testing).
    static std::optional<int64_t> parse_http_date(const std::string &value);
    static std::optional<int64_t> parse_ntp_packet(const uint8_t *buf, size_t len,
                                                   uint32_t expected_orig_sec,
                                                   uint32_t expected_orig_frac);
};

} // namespace irontls
