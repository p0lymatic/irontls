#include "irontls/irontls.hpp"
#include <curl/curl.h>
#include <iostream>
#include <string>

int main(int argc, char **argv) {
    std::string url = argc > 1 ? argv[1] : "https://lichess.org/api/account";
    if (!irontls::is_https_url(url)) {
        std::cerr << "Usage: " << argv[0] << " https://...\n";
        return 2;
    }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    // Sync trusted UTC time via NTP (UDP/123) with HTTP Date (TCP/80) fallback.
    irontls::NetClock::instance().ensure_synced(3000);
    auto snap = irontls::NetClock::instance().snapshot();
    std::cerr << "Clock synced=" << (snap.synced ? "yes" : "no")
              << " provider=" << (snap.provider.empty() ? "system" : snap.provider)
              << " utc=" << snap.utc_sec << "\n";

    CURL *curl = curl_easy_init();
    std::string body;
    irontls::TlsHandleState tls_state;
    irontls::TlsOptions opts;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "irontls-example/0.1.0");
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 8000L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 20000L);
    curl_easy_setopt(
        curl, CURLOPT_WRITEFUNCTION,
        +[](char *d, size_t sz, size_t n, void *p) -> size_t {
            static_cast<std::string *>(p)->append(d, sz * n);
            return sz * n;
        });
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
    irontls::apply_curl_hardening(curl, url, opts, tls_state);

    CURLcode rc = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);
    curl_global_cleanup();

    if (rc != CURLE_OK) {
        std::cerr << "Request failed: " << curl_easy_strerror(rc) << "\n";
        return 1;
    }
    std::cout << "HTTP " << status << " (" << body.size() << " bytes; bundled CAs="
              << tls_state.bundled_certs_loaded << ")\n";
    return 0;
}
