#include "irontls/clock.hpp"
#include <curl/curl.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <iostream>
#include <netdb.h>
#include <poll.h>
#include <random>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

namespace irontls {
namespace {

constexpr int64_t kMinValidEpoch = 1735689600LL; // 2025-01-01 00:00:00 UTC
constexpr int64_t kMaxValidEpoch = 4102444800LL; // 2100-01-01 00:00:00 UTC
constexpr int64_t kRefreshTtlMs = 6LL * 3600LL * 1000LL;
constexpr int64_t kRetryCooldownMs = 15000LL;
constexpr uint64_t kNtpUnixEpochDelta = 2208988800ULL;

int open_ro_cloexec(const char *path) {
#ifdef O_CLOEXEC
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFD);
        if (fl >= 0)
            fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        return fd;
    }
    if (errno != EINVAL)
        return -1;
#endif
    int fd2 = open(path, O_RDONLY);
    if (fd2 >= 0) {
        int fl = fcntl(fd2, F_GETFD);
        if (fl >= 0)
            fcntl(fd2, F_SETFD, fl | FD_CLOEXEC);
    }
    return fd2;
}

uint32_t read_be32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void write_be32(uint8_t *p, uint32_t v) {
    p[0] = uint8_t((v >> 24) & 0xffu);
    p[1] = uint8_t((v >> 16) & 0xffu);
    p[2] = uint8_t((v >> 8) & 0xffu);
    p[3] = uint8_t(v & 0xffu);
}

bool valid_network_epoch(int64_t sec) {
    return sec >= kMinValidEpoch && sec <= kMaxValidEpoch;
}

bool is_leap_year(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

int days_in_month(int y, int m) {
    static const int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m < 1 || m > 12)
        return 0;
    if (m == 2 && is_leap_year(y))
        return 29;
    return kDays[m - 1];
}

// Howard Hinnant's civil-to-days algorithm (exact UTC, no timezone/locale/time_t overflow).
int64_t civil_to_unix(int y, int m, int d, int hh, int mm, int ss) {
    int64_t yr = y - (m <= 2 ? 1 : 0);
    int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
    int64_t yoe = yr - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400LL + int64_t(hh) * 3600LL + int64_t(mm) * 60LL + int64_t(ss);
}

int parse_month(const std::string &s) {
    if (s.size() != 3)
        return 0;
    std::string lo = s;
    for (char &c : lo)
        c = char(std::tolower(static_cast<unsigned char>(c)));
    static const char *kMonths[12] = {"jan", "feb", "mar", "apr", "may", "jun",
                                      "jul", "aug", "sep", "oct", "nov", "dec"};
    for (int i = 0; i < 12; ++i)
        if (lo == kMonths[i])
            return i + 1;
    return 0;
}

bool parse_uint(const std::string &s, int &out) {
    if (s.empty() || s.size() > 6)
        return false;
    int v = 0;
    for (char c : s) {
        if (c < '0' || c > '9')
            return false;
        v = v * 10 + (c - '0');
    }
    out = v;
    return true;
}

bool parse_hms(const std::string &s, int &hh, int &mm, int &ss) {
    if (s.size() != 8 || s[2] != ':' || s[5] != ':')
        return false;
    return parse_uint(s.substr(0, 2), hh) && parse_uint(s.substr(3, 2), mm) &&
           parse_uint(s.substr(6, 2), ss) && hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59 &&
           ss >= 0 && ss <= 60;
}

void split_host_port(const std::string &spec, std::string &host, std::string &port,
                     const char *default_port) {
    host = spec;
    port = default_port;
    if (spec.empty())
        return;
    if (spec.front() == '[') {
        auto close = spec.find(']');
        if (close != std::string::npos) {
            host = spec.substr(1, close - 1);
            if (close + 1 < spec.size() && spec[close + 1] == ':')
                port = spec.substr(close + 2);
            return;
        }
    }
    auto first_colon = spec.find(':');
    auto last_colon = spec.rfind(':');
    if (first_colon != std::string::npos && first_colon == last_colon) {
        host = spec.substr(0, last_colon);
        port = spec.substr(last_colon + 1);
    }
}

uint32_t random_u32() {
    uint32_t v = 0;
    int fd = open_ro_cloexec("/dev/urandom");
    bool ok = false;
    if (fd >= 0) {
        ok = read(fd, &v, sizeof(v)) == ssize_t(sizeof(v));
        close(fd);
    }
    if (!ok) {
        try {
            std::random_device rd;
            v = rd();
        } catch (...) {
            v = static_cast<uint32_t>(NetClock::monotonic_ms() ^ (int64_t(getpid()) << 16));
        }
    }
    return v ? v : 0x5a3c9e11u;
}

bool is_loopback_http_url(const std::string &url) {
    return url.rfind("http://127.0.0.1:", 0) == 0 || url.rfind("http://127.0.0.1/", 0) == 0 ||
           url.rfind("http://localhost:", 0) == 0 || url.rfind("http://[::1]:", 0) == 0;
}

} // namespace

int64_t NetClock::monotonic_ms() {
#if defined(CLOCK_MONOTONIC)
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return int64_t(ts.tv_sec) * 1000LL + int64_t(ts.tv_nsec) / 1000000LL;
#endif
    struct timeval tv {};
    gettimeofday(&tv, nullptr);
    return int64_t(tv.tv_sec) * 1000LL + int64_t(tv.tv_usec) / 1000LL;
}

int64_t NetClock::realtime_sec() {
#if defined(CLOCK_REALTIME)
    struct timespec ts {};
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0)
        return int64_t(ts.tv_sec);
#endif
    return int64_t(std::time(nullptr));
}

NetClockEndpoints NetClock::default_endpoints() {
    NetClockEndpoints ep;
    ep.ntp_servers = {
        "time.cloudflare.com:123",
        "pool.ntp.org:123",
        "time.google.com:123",
        "0.pool.ntp.org:123",
    };
    ep.http_urls = {
        "http://connectivitycheck.gstatic.com/generate_204",
        "http://detectportal.firefox.com/canonical.html",
        "http://clients3.google.com/generate_204",
        "http://example.com/",
    };
    ep.timeout_ms = 1800;
    ep.user_agent = "irontls/0.1.0";
    return ep;
}

NetClock &NetClock::instance() {
    static NetClock global_clock;
    return global_clock;
}

NetClock::NetClock() : endpoints_(default_endpoints()) {}

NetClock::NetClock(NetClockEndpoints endpoints) : endpoints_(std::move(endpoints)) {}

NetClock::~NetClock() {
    stop_ = true;
    std::thread to_join;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        to_join = std::move(worker_);
    }
    if (to_join.joinable())
        to_join.join();
}

void NetClock::launch_locked() {
    if (syncing_ || stop_)
        return;
    if (worker_.joinable())
        worker_.join();
    syncing_ = true;
    last_attempt_mono_ms_ = monotonic_ms();
    worker_ = std::thread([this] { run_sync(); });
}

void NetClock::start_background_sync(bool force) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (stop_ || syncing_)
        return;
    int64_t now = monotonic_ms();
    if (source_ == NetClockSource::Manual && !force)
        return;
    if (synced_ && !force && (now - anchor_mono_ms_) < kRefreshTtlMs)
        return;
    if (last_attempt_mono_ms_ != 0 && (now - last_attempt_mono_ms_) < kRetryCooldownMs)
        return;
    launch_locked();
}

bool NetClock::ensure_synced(int timeout_ms, bool force) {
    std::unique_lock<std::mutex> lk(mutex_);
    if (stop_)
        return synced_;
    int64_t now = monotonic_ms();
    if (source_ == NetClockSource::Manual && !force)
        return true;
    bool fresh = synced_ && !force && (now - anchor_mono_ms_) < kRefreshTtlMs;
    if (fresh)
        return true;
    bool cooled = last_attempt_mono_ms_ == 0 || (now - last_attempt_mono_ms_) >= kRetryCooldownMs;
    if (!syncing_ && cooled)
        launch_locked();
    if (syncing_ && timeout_ms > 0) {
        cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                     [this] { return !syncing_ || stop_.load(); });
    }
    return synced_;
}

bool NetClock::syncing() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return syncing_;
}

bool NetClock::has_trusted_time() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return synced_;
}

std::optional<int64_t> NetClock::trusted_utc() const {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!synced_)
        return std::nullopt;
    int64_t elapsed = std::max<int64_t>(0, (monotonic_ms() - anchor_mono_ms_) / 1000LL);
    return anchor_utc_sec_ + elapsed;
}

int64_t NetClock::now_utc() const {
    if (auto t = trusted_utc())
        return *t;
    return realtime_sec();
}

NetClockSnapshot NetClock::snapshot() const {
    std::lock_guard<std::mutex> lk(mutex_);
    NetClockSnapshot s;
    s.synced = synced_;
    s.source = source_;
    s.provider = provider_;
    if (synced_) {
        int64_t elapsed = std::max<int64_t>(0, (monotonic_ms() - anchor_mono_ms_) / 1000LL);
        s.utc_sec = anchor_utc_sec_ + elapsed;
    } else {
        s.utc_sec = realtime_sec();
    }
    return s;
}

void NetClock::set_manual_time(int64_t utc_sec, std::string provider) {
    std::lock_guard<std::mutex> lk(mutex_);
    synced_ = true;
    anchor_utc_sec_ = utc_sec;
    anchor_mono_ms_ = monotonic_ms();
    source_ = NetClockSource::Manual;
    provider_ = std::move(provider);
    cv_.notify_all();
}

void NetClock::reset() {
    std::thread to_join;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
        to_join = std::move(worker_);
    }
    if (to_join.joinable())
        to_join.join();
    std::lock_guard<std::mutex> lk(mutex_);
    stop_ = false;
    syncing_ = false;
    synced_ = false;
    anchor_utc_sec_ = 0;
    anchor_mono_ms_ = 0;
    last_attempt_mono_ms_ = 0;
    source_ = NetClockSource::Unsynced;
    provider_.clear();
}

std::optional<int64_t> NetClock::parse_ntp_packet(const uint8_t *buf, size_t len,
                                                  uint32_t expected_orig_sec,
                                                  uint32_t expected_orig_frac) {
    if (!buf || len < 48)
        return std::nullopt;
    uint8_t li = uint8_t((buf[0] >> 6) & 0x03u);
    uint8_t mode = uint8_t(buf[0] & 0x07u);
    uint8_t stratum = buf[1];
    if (li == 3 || mode != 4 || stratum == 0 || stratum > 15)
        return std::nullopt;
    uint32_t orig_sec = read_be32(buf + 24);
    uint32_t orig_frac = read_be32(buf + 28);
    if (orig_sec != expected_orig_sec || orig_frac != expected_orig_frac)
        return std::nullopt;
    uint32_t tx_sec = read_be32(buf + 40);
    uint32_t tx_frac = read_be32(buf + 44);
    if (tx_sec == 0)
        return std::nullopt;
    // Handle NTP era 0 (1900..2036) and era 1 (2036..2172) seamlessly.
    uint64_t ntp_sec_full = tx_sec;
    if (ntp_sec_full < kNtpUnixEpochDelta)
        ntp_sec_full += 4294967296ULL;
    int64_t unix_sec = int64_t(ntp_sec_full - kNtpUnixEpochDelta);
    if (tx_frac >= 0x80000000u)
        unix_sec += 1;
    if (!valid_network_epoch(unix_sec))
        return std::nullopt;
    return unix_sec;
}

std::optional<int64_t> NetClock::parse_http_date(const std::string &raw) {
    std::string s = raw;
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())))
        s.erase(0, 1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())))
        s.pop_back();
    if (s.empty() || s.size() > 80)
        return std::nullopt;

    std::vector<std::string> tok;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ')
            ++i;
        size_t j = i;
        while (j < s.size() && s[j] != ' ')
            ++j;
        if (j > i)
            tok.push_back(s.substr(i, j - i));
        i = j;
    }

    int day = 0, mon = 0, year = 0, hh = 0, mm = 0, ss = 0;
    // RFC 7231 IMF-fixdate: "Sat, 26 Dec 2026 00:19:21 GMT"
    if (tok.size() == 6 && !tok[0].empty() && tok[0].back() == ',') {
        if (tok[5] != "GMT" && tok[5] != "UTC")
            return std::nullopt;
        if (!parse_uint(tok[1], day) || !(mon = parse_month(tok[2])) || !parse_uint(tok[3], year) ||
            !parse_hms(tok[4], hh, mm, ss))
            return std::nullopt;
    }
    // RFC 850: "Saturday, 26-Dec-26 00:19:21 GMT"
    else if (tok.size() == 4 && !tok[0].empty() && tok[0].back() == ',') {
        if (tok[3] != "GMT" && tok[3] != "UTC")
            return std::nullopt;
        const std::string &dmy = tok[1];
        auto d1 = dmy.find('-');
        auto d2 = d1 == std::string::npos ? std::string::npos : dmy.find('-', d1 + 1);
        if (d1 == std::string::npos || d2 == std::string::npos)
            return std::nullopt;
        if (!parse_uint(dmy.substr(0, d1), day) ||
            !(mon = parse_month(dmy.substr(d1 + 1, d2 - d1 - 1))) ||
            !parse_uint(dmy.substr(d2 + 1), year) || !parse_hms(tok[2], hh, mm, ss))
            return std::nullopt;
        if (year < 100)
            year += (year >= 70 ? 1900 : 2000);
    }
    // ANSI C asctime(): "Sat Dec 26 00:19:21 2026"
    else if (tok.size() == 5) {
        if (!(mon = parse_month(tok[1])) || !parse_uint(tok[2], day) ||
            !parse_hms(tok[3], hh, mm, ss) || !parse_uint(tok[4], year))
            return std::nullopt;
    } else {
        return std::nullopt;
    }

    if (year < 1970 || year > 2100 || mon < 1 || mon > 12)
        return std::nullopt;
    if (day < 1 || day > days_in_month(year, mon))
        return std::nullopt;
    int64_t unix_sec = civil_to_unix(year, mon, day, hh, mm, ss);
    if (!valid_network_epoch(unix_sec))
        return std::nullopt;
    return unix_sec;
}

bool NetClock::try_ntp(int64_t &utc_out, std::string &provider_out) {
    struct Probe {
        int fd = -1;
        uint32_t nonce_sec = 0;
        uint32_t nonce_frac = 0;
        std::string server;
        bool done = false;
    };
    std::vector<Probe> probes;
    auto cleanup = [&] {
        for (auto &p : probes)
            if (p.fd >= 0)
                close(p.fd);
    };

    for (const auto &spec : endpoints_.ntp_servers) {
        if (stop_)
            break;
        std::string host, port;
        split_host_port(spec, host, port, "123");
        if (host.empty())
            continue;
        struct addrinfo hints {};
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_family = AF_UNSPEC;
        struct addrinfo *res = nullptr;
        if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res)
            continue;
        int fd = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (s < 0)
                continue;
            int fl = fcntl(s, F_GETFD);
            if (fl >= 0)
                fcntl(s, F_SETFD, fl | FD_CLOEXEC);
            int nfl = fcntl(s, F_GETFL);
            if (nfl >= 0)
                fcntl(s, F_SETFL, nfl | O_NONBLOCK);
            if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
                fd = s;
                break;
            }
            close(s);
        }
        freeaddrinfo(res);
        if (fd < 0)
            continue;

        uint8_t req[48] = {};
        req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
        uint32_t nsec = random_u32();
        uint32_t nfrac = random_u32();
        write_be32(req + 40, nsec);
        write_be32(req + 44, nfrac);
        if (send(fd, req, sizeof(req), 0) != ssize_t(sizeof(req))) {
            close(fd);
            continue;
        }
        probes.push_back(Probe{fd, nsec, nfrac, spec, false});
        if (probes.size() >= 4)
            break;
    }

    if (probes.empty())
        return false;

    std::vector<std::pair<int64_t, std::string>> samples;
    int64_t deadline = monotonic_ms() + std::max(300, endpoints_.timeout_ms);
    while (!stop_) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0)
            break;
        std::vector<struct pollfd> pfds;
        std::vector<size_t> indices;
        for (size_t i = 0; i < probes.size(); ++i) {
            if (!probes[i].done && probes[i].fd >= 0) {
                pfds.push_back({probes[i].fd, POLLIN, 0});
                indices.push_back(i);
            }
        }
        if (pfds.empty())
            break;
        int pr = poll(pfds.data(), nfds_t(pfds.size()), int(std::min<int64_t>(rem, 150)));
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        for (size_t k = 0; k < pfds.size(); ++k) {
            if (!(pfds[k].revents & (POLLIN | POLLERR | POLLHUP)))
                continue;
            auto &p = probes[indices[k]];
            uint8_t resp[96] = {};
            ssize_t n = recv(p.fd, resp, sizeof(resp), 0);
            p.done = true;
            if (n >= 48) {
                if (auto ts = parse_ntp_packet(resp, size_t(n), p.nonce_sec, p.nonce_frac))
                    samples.push_back({*ts, p.server});
            }
        }
        if (samples.size() >= 2) {
            std::sort(samples.begin(), samples.end(),
                      [](const auto &a, const auto &b) { return a.first < b.first; });
            for (size_t i = 0; i + 1 < samples.size(); ++i) {
                if (std::abs(samples[i + 1].first - samples[i].first) <= 60) {
                    cleanup();
                    utc_out = samples[i].first;
                    provider_out = "ntp:" + samples[i].second;
                    return true;
                }
            }
        }
    }

    cleanup();
    if (samples.empty())
        return false;
    std::sort(samples.begin(), samples.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });
    auto &chosen = samples[samples.size() / 2];
    utc_out = chosen.first;
    provider_out = "ntp:" + chosen.second;
    return true;
}

bool NetClock::try_http_date(int64_t &utc_out, std::string &provider_out) {
    static const auto global = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (global != CURLE_OK)
        return false;

    std::vector<std::pair<int64_t, std::string>> samples;
    int per_req_ms = std::max(500, endpoints_.timeout_ms);
    const std::string ua = endpoints_.user_agent.empty() ? "irontls/0.1.0" : endpoints_.user_agent;

    for (const auto &url : endpoints_.http_urls) {
        if (stop_)
            break;
        if (url.rfind("http://", 0) != 0)
            continue;
        CURL *e = curl_easy_init();
        if (!e)
            continue;
        std::string date_header;
        auto on_header = +[](char *data, size_t sz, size_t count, void *ptr) -> size_t {
            size_t n = sz * count;
            auto *out = static_cast<std::string *>(ptr);
            if (n > 5 && (data[0] == 'd' || data[0] == 'D') &&
                (data[1] == 'a' || data[1] == 'A') && (data[2] == 't' || data[2] == 'T') &&
                (data[3] == 'e' || data[3] == 'E') && data[4] == ':') {
                *out = std::string(data + 5, n - 5);
            }
            return n;
        };
        auto on_write = +[](char *, size_t sz, size_t count, void *) -> size_t { return sz * count; };
        curl_easy_setopt(e, CURLOPT_URL, url.c_str());
        curl_easy_setopt(e, CURLOPT_USERAGENT, ua.c_str());
        curl_easy_setopt(e, CURLOPT_NOBODY, 1L);
        curl_easy_setopt(e, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_setopt(e, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(e, CURLOPT_CONNECTTIMEOUT_MS, long(per_req_ms));
        curl_easy_setopt(e, CURLOPT_TIMEOUT_MS, long(per_req_ms));
        curl_easy_setopt(e, CURLOPT_HEADERFUNCTION, on_header);
        curl_easy_setopt(e, CURLOPT_HEADERDATA, &date_header);
        curl_easy_setopt(e, CURLOPT_WRITEFUNCTION, on_write);
        if (is_loopback_http_url(url))
            curl_easy_setopt(e, CURLOPT_NOPROXY, "127.0.0.1,localhost");
#if LIBCURL_VERSION_NUM >= 0x075500
        curl_easy_setopt(e, CURLOPT_PROTOCOLS_STR, "http");
#elif LIBCURL_VERSION_NUM >= 0x071304
        curl_easy_setopt(e, CURLOPT_PROTOCOLS, long(CURLPROTO_HTTP));
#endif
#if LIBCURL_VERSION_NUM >= 0x072000
        curl_easy_setopt(e, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(
            e, CURLOPT_XFERINFOFUNCTION,
            +[](void *p, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
                return static_cast<std::atomic<bool> *>(p)->load() ? 1 : 0;
            });
        curl_easy_setopt(e, CURLOPT_XFERINFODATA, &stop_);
#else
        curl_easy_setopt(e, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(
            e, CURLOPT_PROGRESSFUNCTION,
            +[](void *p, double, double, double, double) -> int {
                return static_cast<std::atomic<bool> *>(p)->load() ? 1 : 0;
            });
        curl_easy_setopt(e, CURLOPT_PROGRESSDATA, &stop_);
#endif
        CURLcode rc = curl_easy_perform(e);
        curl_easy_cleanup(e);
        if (rc == CURLE_OK && !date_header.empty()) {
            if (auto ts = parse_http_date(date_header)) {
                samples.push_back({*ts, url});
                if (samples.size() >= 2 &&
                    std::abs(samples[0].first - samples[1].first) <= 60) {
                    utc_out = samples[0].first;
                    provider_out = "http:" + samples[0].second;
                    return true;
                }
            }
        }
    }

    if (samples.empty())
        return false;
    std::sort(samples.begin(), samples.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });
    auto &chosen = samples[samples.size() / 2];
    utc_out = chosen.first;
    provider_out = "http:" + chosen.second;
    return true;
}

void NetClock::run_sync() {
    int64_t utc = 0;
    std::string provider;
    NetClockSource src = NetClockSource::Unsynced;
    if (!stop_ && try_ntp(utc, provider)) {
        src = NetClockSource::Ntp;
    } else if (!stop_ && try_http_date(utc, provider)) {
        src = NetClockSource::HttpDate;
    }

    std::lock_guard<std::mutex> lk(mutex_);
    if (src != NetClockSource::Unsynced && source_ != NetClockSource::Manual) {
        synced_ = true;
        anchor_utc_sec_ = utc;
        anchor_mono_ms_ = monotonic_ms();
        source_ = src;
        provider_ = provider;
        int64_t sys = realtime_sec();
        int64_t drift = utc - sys;
        if (std::abs(drift) > 60) {
            std::cerr << "[irontls/clock] synced (" << provider
                      << "): system clock drift " << drift << "s\n";
        }
    }
    syncing_ = false;
    cv_.notify_all();
}

} // namespace irontls
