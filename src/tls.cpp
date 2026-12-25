#include "irontls/tls.hpp"
#include "irontls_ca_bundle_data.hpp"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace irontls {
namespace {

#if OPENSSL_VERSION_NUMBER < 0x10100000L
inline const ASN1_TIME *cert_not_before(X509 *x) { return X509_get_notBefore(x); }
inline const ASN1_TIME *cert_not_after(X509 *x) { return X509_get_notAfter(x); }
#else
inline const ASN1_TIME *cert_not_before(const X509 *x) { return X509_get0_notBefore(x); }
inline const ASN1_TIME *cert_not_after(const X509 *x) { return X509_get0_notAfter(x); }
#endif

bool readable_regular_file(const std::string &path) {
    if (path.empty())
        return false;
    struct stat st {};
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
           access(path.c_str(), R_OK) == 0;
}

std::string read_small_file(const std::string &path, size_t max_bytes = 2 * 1024 * 1024) {
    if (!readable_regular_file(path))
        return {};
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string data = ss.str();
    if (data.size() > max_bytes)
        return {};
    return data;
}

std::string default_system_ca_path() {
    static const char *kPaths[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    };
    for (const char *p : kPaths) {
        if (readable_regular_file(p))
            return p;
    }
    return {};
}

bool curl_uses_openssl() {
    const curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
    if (!info || !info->ssl_version)
        return false;
    std::string v(info->ssl_version);
    return v.find("OpenSSL") != std::string::npos || v.find("LibreSSL") != std::string::npos ||
           v.find("BoringSSL") != std::string::npos;
}

// Compare an ASN1_TIME against check_time without OpenSSL 4.0 deprecation warnings.
// Returns <0 if asn1 < check_time, >0 if asn1 > check_time, 0 if equal/error.
int compare_asn1_time(const ASN1_TIME *asn1, const ASN1_TIME *ref_asn1, time_t check_time) {
    if (!asn1)
        return 0;
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
    (void)check_time;
    if (ref_asn1) {
        int days = 0, secs = 0;
        if (ASN1_TIME_diff(&days, &secs, ref_asn1, asn1)) {
            if (days < 0 || secs < 0)
                return -1;
            if (days > 0 || secs > 0)
                return 1;
            return 0;
        }
    }
    return 0;
#else
    (void)ref_asn1;
    return X509_cmp_time(asn1, &check_time);
#endif
}

// Parse PEM certificates from memory into X509_STORE.
// When filter_expired is true, skips certs that are expired or not yet valid at check_time.
void load_pem_into_store(X509_STORE *store, const char *pem_data, size_t pem_size,
                         bool filter_expired, time_t check_time, int &loaded_count,
                         int &skipped_expired_count) {
    if (!store || !pem_data || pem_size == 0)
        return;
    BIO *bio = BIO_new_mem_buf(pem_data, int(pem_size));
    if (!bio)
        return;
    ASN1_TIME *ref_asn1 =
        (filter_expired && check_time > 0) ? ASN1_TIME_adj(nullptr, check_time, 0, 0) : nullptr;
    while (X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
        bool accept = true;
        if (filter_expired && check_time > 0) {
            const ASN1_TIME *na = cert_not_after(cert);
            const ASN1_TIME *nb = cert_not_before(cert);
            if (na && compare_asn1_time(na, ref_asn1, check_time) <= 0) {
                accept = false;
                ++skipped_expired_count;
            } else if (nb && compare_asn1_time(nb, ref_asn1, check_time) > 0) {
                accept = false;
                ++skipped_expired_count;
            }
        }
        if (accept) {
            if (X509_STORE_add_cert(store, cert) == 1) {
                ++loaded_count;
            } else {
                // Duplicates (already present from higher-priority bundled store) are expected.
                ERR_clear_error();
            }
        }
        X509_free(cert);
    }
    if (ref_asn1)
        ASN1_TIME_free(ref_asn1);
    ERR_clear_error();
    BIO_free(bio);
}

CURLcode ssl_ctx_callback(CURL *, void *sslctx, void *userptr) {
    if (!sslctx || !userptr)
        return CURLE_OK;
    SSL_CTX *ctx = static_cast<SSL_CTX *>(sslctx);
    auto *state = static_cast<TlsHandleState *>(userptr);

    NetClock &clock = state->clock ? *state->clock : NetClock::instance();
    auto trusted = clock.trusted_utc();
    int64_t effective_utc = trusted ? *trusted : NetClock::realtime_sec();
    time_t check_time = static_cast<time_t>(effective_utc);
    state->verified_at_utc = effective_utc;
    state->used_trusted_clock = trusted.has_value();

    // Build a clean X509_STORE where fresh bundled roots ALWAYS take precedence over system roots.
    X509_STORE *store = X509_STORE_new();
    if (!store)
        return CURLE_OUT_OF_MEMORY;

    int bundled_loaded = 0, bundled_skipped = 0;
    // Priority 1: Explicit extra CA PEM (e.g., private CA or unit tests).
    if (!state->extra_ca_pem.empty()) {
        load_pem_into_store(store, state->extra_ca_pem.data(), state->extra_ca_pem.size(), false,
                            check_time, bundled_loaded, bundled_skipped);
    }
    // Priority 2: Fresh bundled Mozilla CA store (disk cacert.pem or compiled-in fallback).
    std::string bundled_pem = load_bundled_ca_pem(state->bundled_ca_path_override);
    load_pem_into_store(store, bundled_pem.data(), bundled_pem.size(), false, check_time,
                        bundled_loaded, bundled_skipped);
    state->bundled_certs_loaded = bundled_loaded;

    // Priority 3: Valid (non-expired at trusted check_time) system CA certs as fallback only.
    int sys_loaded = 0, sys_skipped = 0;
    if (state->include_system_fallback) {
        std::string sys_path = !state->system_ca_path_override.empty()
                                   ? state->system_ca_path_override
                                   : default_system_ca_path();
        if (!sys_path.empty()) {
            std::string sys_pem = read_small_file(sys_path);
            if (!sys_pem.empty()) {
                load_pem_into_store(store, sys_pem.data(), sys_pem.size(), true, check_time,
                                    sys_loaded, sys_skipped);
            }
        }
    }
    state->system_certs_loaded = sys_loaded;
    state->system_certs_skipped_expired = sys_skipped;

    // Replace default store on SSL_CTX (transfers ownership of `store` to `ctx`).
    SSL_CTX_set_cert_store(ctx, store);

    // Override verification time with trusted NetClock UTC time and prefer trusted roots first.
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
    X509_VERIFY_PARAM *param = SSL_CTX_get0_param(ctx);
    if (param) {
        X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_TRUSTED_FIRST);
        if (trusted)
            X509_VERIFY_PARAM_set_time(param, check_time);
        X509_STORE_set1_param(store, param);
    }
#else
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    if (param) {
        if (trusted)
            X509_VERIFY_PARAM_set_time(param, check_time);
        X509_STORE_set1_param(store, param);
        X509_VERIFY_PARAM_free(param);
    }
#endif
    return CURLE_OK;
}

} // namespace

std::string bundled_ca_file_path(const std::string &extra_path) {
    if (const char *env = std::getenv("IRONTLS_CA_BUNDLE"); env && *env) {
        if (readable_regular_file(env))
            return env;
    }
    if (!extra_path.empty() && readable_regular_file(extra_path))
        return extra_path;
#ifdef IRONTLS_DATA_DIR
    {
        std::string installed = std::string(IRONTLS_DATA_DIR) + "/certs/cacert.pem";
        if (readable_regular_file(installed))
            return installed;
    }
#endif
#ifdef IRONTLS_SOURCE_DATA_DIR
    {
        std::string source = std::string(IRONTLS_SOURCE_DATA_DIR) + "/cacert.pem";
        if (readable_regular_file(source))
            return source;
    }
#endif
    if (readable_regular_file("/usr/share/irontls/certs/cacert.pem"))
        return "/usr/share/irontls/certs/cacert.pem";
    if (readable_regular_file("certs/cacert.pem"))
        return "certs/cacert.pem";
    return {};
}

std::string load_bundled_ca_pem(const std::string &extra_path) {
    std::string path = bundled_ca_file_path(extra_path);
    if (!path.empty()) {
        std::string file_pem = read_small_file(path);
        if (file_pem.find("-----BEGIN CERTIFICATE-----") != std::string::npos)
            return file_pem;
    }
    return std::string(reinterpret_cast<const char *>(kEmbeddedCaBundleBytes), kEmbeddedCaBundleSize);
}

bool is_https_url(const std::string &url) { return url.rfind("https://", 0) == 0; }

bool is_loopback_url(const std::string &url) {
    return url.rfind("http://127.0.0.1:", 0) == 0 || url.rfind("https://127.0.0.1:", 0) == 0 ||
           url.rfind("http://localhost:", 0) == 0 || url.rfind("https://localhost:", 0) == 0 ||
           url.rfind("http://[::1]:", 0) == 0 || url.rfind("https://[::1]:", 0) == 0;
}

bool is_tls_cert_or_time_error(CURLcode rc) {
    switch (rc) {
    case CURLE_PEER_FAILED_VERIFICATION:
#if defined(CURLE_SSL_CACERT) && CURLE_SSL_CACERT != CURLE_PEER_FAILED_VERIFICATION
    case CURLE_SSL_CACERT:
#endif
    case CURLE_SSL_CERTPROBLEM:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_CONNECT_ERROR:
        return true;
    default:
        return false;
    }
}

bool is_transient_network_error(CURLcode rc) {
    switch (rc) {
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
    case CURLE_COULDNT_CONNECT:
    case CURLE_OPERATION_TIMEDOUT:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_GOT_NOTHING:
    case CURLE_PARTIAL_FILE:
#ifdef CURLE_HTTP2
    case CURLE_HTTP2:
#endif
#ifdef CURLE_HTTP2_STREAM
    case CURLE_HTTP2_STREAM:
#endif
    case CURLE_AGAIN:
        return true;
    default:
        return false;
    }
}

void apply_curl_hardening(CURL *easy, const std::string &url, const TlsOptions &opts,
                          TlsHandleState &state) {
    state.clock = opts.clock ? opts.clock : &NetClock::instance();
    state.extra_ca_pem = opts.extra_ca_pem;
    state.bundled_ca_path_override = opts.bundled_ca_path_override;
    state.system_ca_path_override = opts.system_ca_path_override;
    state.include_system_fallback = opts.include_system_fallback;
    state.cancel_flag = opts.cancel_flag;
    state.bundled_certs_loaded = 0;
    state.system_certs_loaded = 0;
    state.system_certs_skipped_expired = 0;
    state.verified_at_utc = 0;
    state.used_trusted_clock = false;

    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(easy, CURLOPT_DNS_CACHE_TIMEOUT, 60L);

#ifdef CURL_SSLVERSION_TLSv1_2
    curl_easy_setopt(easy, CURLOPT_SSLVERSION, long(CURL_SSLVERSION_TLSv1_2));
#endif

    if (opts.tcp_keepalive) {
#ifdef CURLOPT_TCP_KEEPALIVE
        curl_easy_setopt(easy, CURLOPT_TCP_KEEPALIVE, 1L);
#endif
#ifdef CURLOPT_TCP_KEEPIDLE
        curl_easy_setopt(easy, CURLOPT_TCP_KEEPIDLE, 15L);
#endif
#ifdef CURLOPT_TCP_KEEPINTVL
        curl_easy_setopt(easy, CURLOPT_TCP_KEEPINTVL, 10L);
#endif
    }

    if (is_loopback_url(url)) {
        curl_easy_setopt(easy, CURLOPT_NOPROXY, "127.0.0.1,localhost");
    }

#if LIBCURL_VERSION_NUM >= 0x075500
    const char *protos = opts.http_only ? "http" : (opts.allow_http ? "http,https" : "https");
    curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, protos);
#elif LIBCURL_VERSION_NUM >= 0x071304
    long protos = opts.http_only ? long(CURLPROTO_HTTP)
                                 : (opts.allow_http ? long(CURLPROTO_HTTP | CURLPROTO_HTTPS)
                                                    : long(CURLPROTO_HTTPS));
    curl_easy_setopt(easy, CURLOPT_PROTOCOLS, protos);
#endif

    if (is_https_url(url)) {
        const bool openssl_backend = curl_uses_openssl();
        if (openssl_backend) {
            curl_easy_setopt(easy, CURLOPT_CAINFO, nullptr);
            curl_easy_setopt(easy, CURLOPT_CAPATH, nullptr);
            curl_easy_setopt(easy, CURLOPT_SSL_CTX_FUNCTION, &ssl_ctx_callback);
            curl_easy_setopt(easy, CURLOPT_SSL_CTX_DATA, &state);
        } else {
#if LIBCURL_VERSION_NUM >= 0x074d00
            std::string pem = state.extra_ca_pem + "\n" +
                              load_bundled_ca_pem(state.bundled_ca_path_override);
            struct curl_blob blob {};
            blob.data = const_cast<char *>(pem.data());
            blob.len = pem.size();
            blob.flags = CURL_BLOB_COPY;
            curl_easy_setopt(easy, CURLOPT_CAINFO_BLOB, &blob);
#else
            std::string ca_path = bundled_ca_file_path(state.bundled_ca_path_override);
            if (!ca_path.empty())
                curl_easy_setopt(easy, CURLOPT_CAINFO, ca_path.c_str());
#endif
        }
    }

    if (opts.cancel_flag) {
        curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
#if LIBCURL_VERSION_NUM >= 0x072000
        curl_easy_setopt(
            easy, CURLOPT_XFERINFOFUNCTION,
            +[](void *p, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
                auto *s = static_cast<TlsHandleState *>(p);
                return s->cancel_flag && s->cancel_flag->load() ? 1 : 0;
            });
        curl_easy_setopt(easy, CURLOPT_XFERINFODATA, &state);
#else
        curl_easy_setopt(
            easy, CURLOPT_PROGRESSFUNCTION,
            +[](void *p, double, double, double, double) -> int {
                auto *s = static_cast<TlsHandleState *>(p);
                return s->cancel_flag && s->cancel_flag->load() ? 1 : 0;
            });
        curl_easy_setopt(easy, CURLOPT_PROGRESSDATA, &state);
#endif
    }
}

} // namespace irontls
