#ifndef BOUNTY_TRAIL_HTTP_TRANSPORT_HPP
#define BOUNTY_TRAIL_HTTP_TRANSPORT_HPP

#include "scope_gate.hpp"

#include <cstddef>
#include <string>

struct HttpResponse {
    long status;
    std::string peer_ip;
    std::string content_type;
    std::string body;
    bool truncated;
};

bool public_ipv4_address(const std::string& address);
std::string resolve_public_ipv4(const std::string& host);

// Only the broker should call this, after its current scope and budget checks.
HttpResponse fetch_read_only_http(const ScopeTarget& target,
                                  std::size_t max_body_bytes = 65536);

#endif
