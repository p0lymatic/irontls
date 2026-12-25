#pragma once
#include "clock.hpp"
#include <curl/curl.h>
#include <atomic>
#include <cstddef>
#include <string>

namespace irontls {

struct TlsOptions {
    // Clock used to validate X.509 notBefore/notAfter instead of OS system time.
    // Defaults to NetClock::instance().
    NetClock *clock = nullptr;
    // Allow HTTP in addition to HTTPS (only for loopback test fixtures).
    bool allow_http = false;
    // Only HTTP (loopback fixture without HTTPS).
    bool http_only = false;
    // Optional extra PEM CA bundle (loaded at highest priority, e.g. private or test CA).
    std::string extra_ca_pem;
    // Optional application-provided path to a bundled cacert.pem file on disk.
    std::string bundled_ca_path_override;
    // Optional system CA bundle path override (used by tests to simulate stale system stores).
    std::string system_ca_path_override;
    // Whether to append non-expired system CAs as lower-priority fallback after bundled roots.
    bool include_system_fallback = true;
    // Enable TCP keepalive (recommended for long-lived streams and mobile networks).
    bool tcp_keepalive = true;
    // Optional cancellation flag wired to libcurl progress callback.
    std::atomic<bool> *cancel_flag = nullptr;
};

// Lifetime-bound context attached to a CURL* handle via CURLOPT_SSL_CTX_DATA.
// Keep alive until curl_easy_cleanup(easy) completes!
struct TlsHandleState {
    NetClock *clock = nullptr;
    std::string extra_ca_pem;
    std::string bundled_ca_path_override;
    std::string system_ca_path_override;
    bool include_system_fallback = true;
    std::atomic<bool> *cancel_flag = nullptr;
    int bundled_certs_loaded = 0;
    int system_certs_loaded = 0;
    int system_certs_skipped_expired = 0;
    int64_t verified_at_utc = 0;
    bool used_trusted_clock = false;
};

// Locate bundled cacert.pem on disk (IRONTLS_CA_BUNDLE, extra_path, installed or source dir).
std::string bundled_ca_file_path(const std::string &extra_path = {});

// Return bundled PEM bytes (disk file if present, otherwise compiled-in Mozilla CA bundle).
std::string load_bundled_ca_pem(const std::string &extra_path = {});

// Configure a CURL easy handle with:
//  - bundled fresh Mozilla CA roots prioritized above system CAs
//  - expired system CAs filtered out at trusted network time
//  - OpenSSL X509_VERIFY_PARAM_set_time() driven by NetClock (NTP / HTTP Date)
//  - TLS >= 1.2, strict peer/host verification, TCP keepalive, protocol allowlist, cancel hook
void apply_curl_hardening(CURL *easy, const std::string &url, const TlsOptions &opts,
                          TlsHandleState &state);

bool is_https_url(const std::string &url);
bool is_loopback_url(const std::string &url);
bool is_tls_cert_or_time_error(CURLcode rc);
bool is_transient_network_error(CURLcode rc);

} // namespace irontls
