#include "../http_transport.cpp"

#include <cassert>
#include <stdexcept>
#include <unistd.h>

using namespace std;

int main() {
    assert(public_ipv4_address("1.1.1.1"));
    assert(public_ipv4_address("8.8.8.8"));
    assert(!public_ipv4_address("127.0.0.1"));
    assert(!public_ipv4_address("10.1.2.3"));
    assert(!public_ipv4_address("100.64.0.1"));
    assert(!public_ipv4_address("169.254.169.254"));
    assert(!public_ipv4_address("172.31.255.255"));
    assert(!public_ipv4_address("192.168.1.1"));
    assert(!public_ipv4_address("198.18.0.1"));
    assert(!public_ipv4_address("192.0.2.1"));
    assert(!public_ipv4_address("203.0.113.1"));
    assert(!public_ipv4_address("224.0.0.1"));
    assert(!public_ipv4_address("255.255.255.255"));
    assert(!public_ipv4_address("::1"));
    assert(!public_ipv4_address("8.8.8.8x"));

    PinnedEndpoint pinned{};
    pinned.port = 443;
    assert(inet_pton(AF_INET, "8.8.8.8", &pinned.address) == 1);
    curl_sockaddr candidate{};
    candidate.family = AF_INET;
    candidate.socktype = SOCK_STREAM;
    candidate.addrlen = sizeof(sockaddr_in);
    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_port = htons(443);
    assert(inet_pton(AF_INET, "127.0.0.1", &destination.sin_addr) == 1);
    memcpy(&candidate.addr, &destination, sizeof(destination));
    assert(open_pinned_socket(&pinned, CURLSOCKTYPE_IPCXN, &candidate) ==
           CURL_SOCKET_BAD);
    assert(inet_pton(AF_INET, "8.8.8.8", &destination.sin_addr) == 1);
    destination.sin_port = htons(80);
    memcpy(&candidate.addr, &destination, sizeof(destination));
    assert(open_pinned_socket(&pinned, CURLSOCKTYPE_IPCXN, &candidate) ==
           CURL_SOCKET_BAD);
    destination.sin_port = htons(443);
    memcpy(&candidate.addr, &destination, sizeof(destination));
    const curl_socket_t opened = open_pinned_socket(&pinned, CURLSOCKTYPE_IPCXN,
                                                     &candidate);
    assert(opened != CURL_SOCKET_BAD);
    close(opened);

    BodyBuffer body{{}, 4};
    char first[] = "abcd";
    char extra[] = "e";
    assert(collect_body(first, 1, 4, &body) == 4);
    assert(body.body == "abcd");
    assert(collect_body(extra, 1, 1, &body) == 0);
    assert(body.truncated && body.body == "abcd");
    HeaderCounter headers;
    char header_byte[] = "h";
    assert(count_headers(header_byte, 1, 1, &headers) == 1);
    headers.bytes = 16384;
    assert(count_headers(header_byte, 1, 1, &headers) == 0);

    bool blocked = false;
    try { resolve_public_ipv4("127.0.0.1"); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);

    blocked = false;
    try { resolve_public_ipv4("example.com:443"); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);

    blocked = false;
    try { fetch_read_only_http(parse_scope_target("GET", "http://127.0.0.1/")); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);

    blocked = false;
    try { fetch_read_only_http(parse_scope_target("POST", "https://8.8.8.8/")); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);

    blocked = false;
    try { fetch_read_only_http(parse_scope_target("GET", "https://8.8.8.8/"), 65537); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);
}
