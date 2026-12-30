#include "../http_transport.cpp"

#include <cassert>
#include <stdexcept>
#include <string>

using namespace std;

int main(int argc, char* argv[]) {
    assert(argc == 2);
    const int port = stoi(argv[1]);
    auto target = [&](const string& method, const string& path) {
        return parse_scope_target(method, "http://127.0.0.1:" +
                                         to_string(port) + path);
    };
    auto request = [&](const string& method, const string& path,
                       size_t limit = 64) {
        const ScopeTarget parsed = target(method, path);
        return fetch_pinned_http(parsed, canonical_url(parsed), "127.0.0.1", limit);
    };

    const HttpResponse get = request("GET", "/ok");
    assert(get.status == 200 && get.body == "local fixture");
    assert(get.peer_ip == "127.0.0.1" && get.content_type == "text/plain");
    assert(!get.truncated);

    const HttpResponse head = request("HEAD", "/ok");
    assert(head.status == 200 && head.body.empty());
    assert(!head.truncated);

    const HttpResponse redirect = request("GET", "/redirect");
    assert(redirect.status == 302 && redirect.body == "redirect only");

    const HttpResponse large = request("GET", "/large", 32);
    assert(large.status == 200 && large.body == string(32, 'x'));
    assert(large.truncated);

    bool blocked = false;
    try { request("GET", "/large-header"); }
    catch (const runtime_error&) { blocked = true; }
    assert(blocked);
}
