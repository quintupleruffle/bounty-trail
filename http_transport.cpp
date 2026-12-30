#include "http_transport.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

#include <curl/curl.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>

using namespace std;

namespace {

struct Prefix {
    uint32_t address;
    int bits;
};

bool in_prefix(uint32_t address, const Prefix& prefix) {
    const uint32_t mask = prefix.bits == 0 ? 0 :
        numeric_limits<uint32_t>::max() << (32 - prefix.bits);
    return (address & mask) == (prefix.address & mask);
}

string canonical_url(const ScopeTarget& target) {
    if (target.method != "GET" && target.method != "HEAD")
        throw runtime_error("Only GET and HEAD are supported");
    const string url = target.scheme + "://" + target.host + ":" +
                       to_string(target.port) + target.path +
                       (target.query.empty() ? "" : "?" + target.query);
    const ScopeTarget parsed = parse_scope_target(target.method, url);
    if (parsed.scheme != target.scheme || parsed.host != target.host ||
        parsed.port != target.port || parsed.path != target.path ||
        parsed.query != target.query)
        throw runtime_error("Target is not canonical");
    return url;
}

struct BodyBuffer {
    string body;
    size_t limit;
    bool truncated = false;
};

struct HeaderCounter {
    size_t bytes = 0;
};

struct PinnedEndpoint {
    in_addr address;
    int port;
};

curl_socket_t open_pinned_socket(void* context, curlsocktype purpose,
                                 curl_sockaddr* address) {
    const auto* pinned = static_cast<const PinnedEndpoint*>(context);
    if (purpose != CURLSOCKTYPE_IPCXN || address == nullptr ||
        address->family != AF_INET || address->addrlen < sizeof(sockaddr_in))
        return CURL_SOCKET_BAD;
    sockaddr_in destination{};
    memcpy(&destination, &address->addr, sizeof(destination));
    if (destination.sin_addr.s_addr != pinned->address.s_addr ||
        ntohs(destination.sin_port) != pinned->port)
        return CURL_SOCKET_BAD;
    return socket(address->family, address->socktype, address->protocol);
}

size_t collect_body(char* data, size_t size, size_t count, void* context) {
    auto* buffer = static_cast<BodyBuffer*>(context);
    if (size != 0 && count > numeric_limits<size_t>::max() / size) return 0;
    const size_t length = size * count;
    if (length > buffer->limit - buffer->body.size()) {
        buffer->body.append(data, buffer->limit - buffer->body.size());
        buffer->truncated = true;
        return 0;
    }
    buffer->body.append(data, length);
    return length;
}

size_t count_headers(char*, size_t size, size_t count, void* context) {
    auto* counter = static_cast<HeaderCounter*>(context);
    if (size != 0 && count > numeric_limits<size_t>::max() / size) return 0;
    const size_t length = size * count;
    if (length > 16384 - counter->bytes) return 0;
    counter->bytes += length;
    return length;
}

void init_curl() {
    static once_flag flag;
    static bool ready = false;
    call_once(flag, [] { ready = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK; });
    if (!ready) throw runtime_error("Could not initialize HTTP transport");
}

template <typename T>
void set_option(CURL* handle, CURLoption option, T value) {
    if (curl_easy_setopt(handle, option, value) != CURLE_OK)
        throw runtime_error("Could not configure HTTP transport");
}

}  // namespace

bool public_ipv4_address(const string& address) {
    in_addr parsed{};
    if (inet_pton(AF_INET, address.c_str(), &parsed) != 1) return false;
    const uint32_t value = ntohl(parsed.s_addr);

    // Block private, special-purpose, multicast, and reserved destinations.
    static const array<Prefix, 14> excluded = {{
        {0x00000000u, 8}, {0x0a000000u, 8}, {0x64400000u, 10},
        {0x7f000000u, 8}, {0xa9fe0000u, 16}, {0xac100000u, 12},
        {0xc0000000u, 24}, {0xc0000200u, 24}, {0xc0586300u, 24},
        {0xc0a80000u, 16}, {0xc6120000u, 15}, {0xc6336400u, 24},
        {0xcb007100u, 24}, {0xe0000000u, 4}
    }};
    for (const Prefix& prefix : excluded)
        if (in_prefix(value, prefix)) return false;
    return (value & 0xf0000000u) != 0xf0000000u;
}

string resolve_public_ipv4(const string& host) {
    // Validate the hostname locally before DNS. Numeric and DNS names use
    // the same public-address test below.
    const ScopeTarget parsed = parse_scope_target("GET", "https://" + host + "/");
    if (parsed.host != host || parsed.port != 443 || parsed.path != "/" ||
        !parsed.query.empty())
        throw runtime_error("Invalid target host");

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* raw = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &raw) != 0)
        throw runtime_error("Could not resolve target host");
    unique_ptr<addrinfo, decltype(&freeaddrinfo)> results(raw, freeaddrinfo);

    string selected;
    size_t count = 0;
    for (const addrinfo* item = results.get(); item != nullptr; item = item->ai_next) {
        if (++count > 32) throw runtime_error("Too many target addresses");
        if (item->ai_family != AF_INET || item->ai_addr == nullptr ||
            item->ai_addrlen < sizeof(sockaddr_in))
            throw runtime_error("Unexpected target address");
        char address[INET_ADDRSTRLEN]{};
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
        if (inet_ntop(AF_INET, &ipv4->sin_addr, address, sizeof(address)) == nullptr ||
            !public_ipv4_address(address))
            throw runtime_error("Target resolves to a non-public IPv4 address");
        if (selected.empty()) selected = address;
    }
    if (selected.empty()) throw runtime_error("No IPv4 address for target");
    return selected;
}

namespace {

HttpResponse fetch_pinned_http(const ScopeTarget& target, const string& url,
                               const string& pinned_ip, size_t max_body_bytes) {
    PinnedEndpoint endpoint{};
    endpoint.port = target.port;
    if (inet_pton(AF_INET, pinned_ip.c_str(), &endpoint.address) != 1)
        throw runtime_error("Invalid pinned target address");
    init_curl();

    unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(),
                                                         curl_easy_cleanup);
    if (!handle) throw runtime_error("Could not create HTTP transport");
    const string pin = target.host + ":" + to_string(target.port) + ":" + pinned_ip;
    curl_slist* raw = curl_slist_append(nullptr, pin.c_str());
    if (!raw) throw runtime_error("Could not pin target address");
    unique_ptr<curl_slist, decltype(&curl_slist_free_all)> resolved(raw,
                                                                    curl_slist_free_all);
    BodyBuffer body{{}, max_body_bytes};
    HeaderCounter headers;

    set_option(handle.get(), CURLOPT_URL, url.c_str());
    set_option(handle.get(), CURLOPT_RESOLVE, resolved.get());
    set_option(handle.get(), CURLOPT_OPENSOCKETFUNCTION, open_pinned_socket);
    set_option(handle.get(), CURLOPT_OPENSOCKETDATA, &endpoint);
    set_option(handle.get(), CURLOPT_IPRESOLVE, static_cast<long>(CURL_IPRESOLVE_V4));
    set_option(handle.get(), CURLOPT_PROTOCOLS_STR, "http,https");
    set_option(handle.get(), CURLOPT_FOLLOWLOCATION, 0L);
    set_option(handle.get(), CURLOPT_MAXREDIRS, 0L);
    set_option(handle.get(), CURLOPT_PROXY, "");
    set_option(handle.get(), CURLOPT_NOPROXY, "*");
    set_option(handle.get(), CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED));
    set_option(handle.get(), CURLOPT_SSL_VERIFYPEER, 1L);
    set_option(handle.get(), CURLOPT_SSL_VERIFYHOST, 2L);
    set_option(handle.get(), CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    set_option(handle.get(), CURLOPT_TIMEOUT_MS, 10000L);
    set_option(handle.get(), CURLOPT_PATH_AS_IS, 1L);
    set_option(handle.get(), CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    set_option(handle.get(), CURLOPT_HTTP09_ALLOWED, 0L);
    set_option(handle.get(), CURLOPT_WRITEFUNCTION, collect_body);
    set_option(handle.get(), CURLOPT_WRITEDATA, &body);
    set_option(handle.get(), CURLOPT_HEADERFUNCTION, count_headers);
    set_option(handle.get(), CURLOPT_HEADERDATA, &headers);
    if (target.method == "HEAD") set_option(handle.get(), CURLOPT_NOBODY, 1L);
    else set_option(handle.get(), CURLOPT_HTTPGET, 1L);

    const CURLcode result = curl_easy_perform(handle.get());
    if (result != CURLE_OK && !(result == CURLE_WRITE_ERROR && body.truncated))
        throw runtime_error(string("HTTP request failed: ") + curl_easy_strerror(result));

    char* peer = nullptr;
    long status = 0;
    char* content_type = nullptr;
    if (curl_easy_getinfo(handle.get(), CURLINFO_PRIMARY_IP, &peer) != CURLE_OK ||
        peer == nullptr || pinned_ip != peer ||
        curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK ||
        curl_easy_getinfo(handle.get(), CURLINFO_CONTENT_TYPE, &content_type) != CURLE_OK)
        throw runtime_error("HTTP response could not be verified");
    if (status < 100 || status > 999)
        throw runtime_error("HTTP response has no valid status");
    return {status, pinned_ip, content_type == nullptr ? "" : content_type,
            std::move(body.body), body.truncated};
}

}  // namespace

HttpResponse fetch_read_only_http(const ScopeTarget& target, size_t max_body_bytes) {
    const string url = canonical_url(target);
    if (max_body_bytes == 0 || max_body_bytes > 65536)
        throw runtime_error("Invalid response size limit");
    return fetch_pinned_http(target, url, resolve_public_ipv4(target.host),
                             max_body_bytes);
}
