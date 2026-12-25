#include "irontls/tls.hpp"
#include <curl/curl.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace irontls;

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x))                                                                                  \
            throw std::runtime_error(std::string("CHECK failed: ") + #x);                          \
    } while (0)

namespace {

std::string read_file(const std::string &p) {
    std::ifstream in(p, std::ios::binary);
    CHECK(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

struct FetchResult {
    CURLcode rc = CURLE_OK;
    long status = 0;
    std::string body;
    std::string err;
    TlsHandleState state;
};

FetchResult https_get(const std::string &url, const TlsOptions &opts) {
    FetchResult res;
    CURL *e = curl_easy_init();
    CHECK(e != nullptr);
    char errbuf[CURL_ERROR_SIZE] = {};
    curl_easy_setopt(e, CURLOPT_ERRORBUFFER, errbuf);
    curl_easy_setopt(e, CURLOPT_URL, url.c_str());
    curl_easy_setopt(e, CURLOPT_CONNECTTIMEOUT_MS, 4000L);
    curl_easy_setopt(e, CURLOPT_TIMEOUT_MS, 5000L);
    curl_easy_setopt(
        e, CURLOPT_WRITEFUNCTION,
        +[](char *d, size_t a, size_t b, void *p) -> size_t {
            static_cast<std::string *>(p)->append(d, a * b);
            return a * b;
        });
    curl_easy_setopt(e, CURLOPT_WRITEDATA, &res.body);
    apply_curl_hardening(e, url, opts, res.state);
    res.rc = curl_easy_perform(e);
    curl_easy_getinfo(e, CURLINFO_RESPONSE_CODE, &res.status);
    res.err = errbuf;
    curl_easy_cleanup(e);
    return res;
}

} // namespace

int main(int argc, char **argv) {
    try {
        CHECK(argc == 5);
        CHECK(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
        const std::string url_2026 = argv[1];
        const std::string url_2032 = argv[2];
        const std::string good_ca_pem = read_file(argv[3]);
        const std::string expired_sys_ca_path = argv[4];

        std::string bundled = load_bundled_ca_pem();
        CHECK(bundled.find("-----BEGIN CERTIFICATE-----") != std::string::npos);

        NetClock clock(NetClockEndpoints{});

        // 1. Valid 2026 cert succeeds with bundled CA priority and stale 2009 system CA filtered out.
        clock.set_manual_time(1798244361LL, "test-2026");
        {
            TlsOptions opts;
            opts.clock = &clock;
            opts.extra_ca_pem = good_ca_pem;
            opts.system_ca_path_override = expired_sys_ca_path;
            opts.include_system_fallback = true;
            auto r = https_get(url_2026, opts);
            CHECK(r.rc == CURLE_OK);
            CHECK(r.status == 200 && r.body == "ok-2026");
            CHECK(r.state.used_trusted_clock);
            CHECK(r.state.bundled_certs_loaded >= 100);
            CHECK(r.state.system_certs_skipped_expired >= 1);
            CHECK(r.state.system_certs_loaded == 0);
        }

        // 2. NetClock set to 2009 rejects the 2026 cert (proving OpenSSL uses NetClock).
        clock.set_manual_time(1230768000LL, "test-2009");
        {
            TlsOptions opts;
            opts.clock = &clock;
            opts.extra_ca_pem = good_ca_pem;
            opts.include_system_fallback = false;
            auto r = https_get(url_2026, opts);
            CHECK(r.rc != CURLE_OK);
            CHECK(is_tls_cert_or_time_error(r.rc));
        }

        // 3. Future cert (valid ONLY 2031..2033) fails at 2026, succeeds when NetClock is 2032!
        clock.set_manual_time(1798244361LL, "test-2026");
        {
            TlsOptions opts;
            opts.clock = &clock;
            opts.extra_ca_pem = good_ca_pem;
            opts.include_system_fallback = false;
            auto r = https_get(url_2032, opts);
            CHECK(r.rc != CURLE_OK);
            CHECK(is_tls_cert_or_time_error(r.rc));
        }
        clock.set_manual_time(1972339200LL, "test-2032");
        {
            TlsOptions opts;
            opts.clock = &clock;
            opts.extra_ca_pem = good_ca_pem;
            opts.include_system_fallback = false;
            auto r = https_get(url_2032, opts);
            CHECK(r.rc == CURLE_OK);
            CHECK(r.status == 200 && r.body == "ok-2032");
            CHECK(r.state.used_trusted_clock);
        }

        // 4. Untrusted cert without test CA is strictly rejected.
        clock.set_manual_time(1798244361LL, "test-2026");
        {
            TlsOptions opts;
            opts.clock = &clock;
            opts.include_system_fallback = false;
            auto r = https_get(url_2026, opts);
            CHECK(r.rc != CURLE_OK);
            CHECK(is_tls_cert_or_time_error(r.rc));
        }

        std::cout << "irontls/tls: bundled CA priority, expired system CA filtering, "
                     "OpenSSL NetClock time override, strict verification OK\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
