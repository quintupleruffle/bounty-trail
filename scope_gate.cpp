#include "scope_gate.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>

using namespace std;

namespace {

struct Origin {
    string scheme;
    string host;
    int port;
    bool wildcard;
};

string lower_ascii(string value) {
    transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(tolower(ch));
    });
    return value;
}

bool known_method(const string& method) {
    static const set<string> methods = {
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
    };
    return methods.count(method) != 0;
}

bool valid_host(const string& host) {
    if (host.empty() || host.size() > 253 || host.front() == '.' ||
        host.back() == '.') return false;
    size_t start = 0;
    while (start < host.size()) {
        const size_t end = host.find('.', start);
        const size_t stop = end == string::npos ? host.size() : end;
        const size_t length = stop - start;
        if (length == 0 || length > 63 || host[start] == '-' ||
            host[stop - 1] == '-') return false;
        for (size_t i = start; i < stop; ++i) {
            const unsigned char ch = static_cast<unsigned char>(host[i]);
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                  ch == '-')) return false;
        }
        if (end == string::npos) break;
        start = end + 1;
    }
    if (host.find('.') == string::npos) return false;
    bool numeric = true;
    start = 0;
    while (start < host.size()) {
        const size_t end = host.find('.', start);
        const string part = host.substr(start, end == string::npos
                                               ? string::npos : end - start);
        const bool decimal = all_of(part.begin(), part.end(), [](unsigned char ch) {
            return ch >= '0' && ch <= '9';
        });
        const bool hexadecimal = part.size() > 2 && part.rfind("0x", 0) == 0 &&
            all_of(part.begin() + 2, part.end(), [](unsigned char ch) {
                return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
            });
        if (!decimal && !hexadecimal) numeric = false;
        if (end == string::npos) break;
        start = end + 1;
    }
    if (!numeric) return true;
    int parts = 0;
    start = 0;
    while (start < host.size()) {
        const size_t end = host.find('.', start);
        const string part = host.substr(start, end == string::npos
                                               ? string::npos : end - start);
        if (part.empty() || part.size() > 3 ||
            (part.size() > 1 && part.front() == '0') || stoi(part) > 255)
            return false;
        ++parts;
        if (end == string::npos) break;
        start = end + 1;
    }
    return parts == 4;
}

int parse_port(const string& text) {
    if (text.empty() || text.size() > 5 ||
        !all_of(text.begin(), text.end(), [](unsigned char ch) {
            return ch >= '0' && ch <= '9';
        })) throw runtime_error("Invalid URL port");
    const int port = stoi(text);
    if (port < 1 || port > 65535) throw runtime_error("Invalid URL port");
    return port;
}

Origin parse_origin(const string& scheme_input, const string& authority,
                    bool allow_wildcard) {
    const string scheme = lower_ascii(scheme_input);
    if (scheme != "http" && scheme != "https")
        throw runtime_error("Only HTTP and HTTPS origins are supported");
    if (authority.empty() || authority.find('@') != string::npos ||
        authority.find('[') != string::npos || authority.find(']') != string::npos)
        throw runtime_error("Invalid URL authority");
    string host = authority;
    int port = scheme == "https" ? 443 : 80;
    const size_t colon = authority.find(':');
    if (colon != string::npos) {
        if (authority.find(':', colon + 1) != string::npos)
            throw runtime_error("Invalid URL authority");
        host = authority.substr(0, colon);
        port = parse_port(authority.substr(colon + 1));
    }
    bool wildcard = false;
    if (host.rfind("*.", 0) == 0) {
        if (!allow_wildcard) throw runtime_error("Wildcard target URL is not allowed");
        wildcard = true;
        host.erase(0, 2);
    }
    host = lower_ascii(host);
    if (!valid_host(host)) throw runtime_error("Invalid URL host");
    return {scheme, host, port, wildcard};
}

int hex_value(unsigned char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

void validate_url_chars(const string& value) {
    for (unsigned char ch : value)
        if (ch <= 32 || ch >= 127 || ch == '\\')
            throw runtime_error("URL has unsupported characters");
}

void validate_percent(const string& value, bool path) {
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') continue;
        if (i + 2 >= value.size()) throw runtime_error("Invalid percent encoding");
        const int high = hex_value(static_cast<unsigned char>(value[i + 1]));
        const int low = hex_value(static_cast<unsigned char>(value[i + 2]));
        if (high < 0 || low < 0) throw runtime_error("Invalid percent encoding");
        const int decoded = high * 16 + low;
        if (path && (decoded <= 32 || decoded >= 127 || decoded == '/' ||
                     decoded == '\\' || decoded == '.' || decoded == '%' ||
                     decoded == '?' || decoded == '#' || decoded == ';'))
            throw runtime_error("Ambiguous path encoding");
        i += 2;
    }
}

void validate_path(const string& path, bool policy_prefix) {
    if (path.empty() || path.front() != '/' || path.find("//") != string::npos)
        throw runtime_error("Invalid URL path");
    if (path.find(';') != string::npos)
        throw runtime_error("Path parameters are not supported");
    if (policy_prefix && path.size() > 1 && path.back() == '/')
        throw runtime_error("Path prefix must not end in a slash");
    validate_url_chars(path);
    if (policy_prefix && path.find('%') != string::npos)
        throw runtime_error("Encoded scope path prefix is not supported");
    validate_percent(path, true);
    size_t start = 1;
    while (start <= path.size()) {
        const size_t end = path.find('/', start);
        const string segment = path.substr(start, end == string::npos
                                                   ? string::npos : end - start);
        if (segment == "." || segment == "..")
            throw runtime_error("Path traversal is not supported");
        if (end == string::npos) break;
        start = end + 1;
    }
}

bool valid_date(const string& date) {
    if (date.size() != 10 || date[4] != '-' || date[7] != '-') return false;
    for (size_t i = 0; i < date.size(); ++i)
        if (i != 4 && i != 7 && (date[i] < '0' || date[i] > '9')) return false;
    const int year = stoi(date.substr(0, 4));
    const int month = stoi(date.substr(5, 2));
    const int day = stoi(date.substr(8, 2));
    if (year < 2000 || month < 1 || month > 12 || day < 1) return false;
    const int days[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int last = days[month];
    if (month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0))
        ++last;
    return day <= last;
}

bool rule_method_matches(const string& list, const string& method) {
    if (list == "*") return known_method(method);
    size_t start = 0;
    while (start < list.size()) {
        const size_t end = list.find('|', start);
        if (list.substr(start, end == string::npos ? string::npos : end - start)
            == method) return true;
        if (end == string::npos) break;
        start = end + 1;
    }
    return false;
}

bool host_matches(const Origin& origin, const string& host) {
    if (!origin.wildcard) return origin.host == host;
    return host.size() > origin.host.size() + 1 &&
           host.compare(host.size() - origin.host.size(), origin.host.size(),
                        origin.host) == 0 &&
           host[host.size() - origin.host.size() - 1] == '.';
}

bool path_matches(const string& prefix, const string& path) {
    return prefix == "/" || path == prefix ||
           (path.size() > prefix.size() && path.compare(0, prefix.size(), prefix) == 0 &&
            path[prefix.size()] == '/');
}

bool rule_matches(const ScopeRule& rule, const ScopeTarget& target) {
    const size_t marker = rule.origin.find("://");
    const Origin origin = parse_origin(rule.origin.substr(0, marker),
                                       rule.origin.substr(marker + 3), true);
    return origin.scheme == target.scheme && origin.port == target.port &&
           host_matches(origin, target.host) &&
           path_matches(rule.path_prefix, target.path) &&
           rule_method_matches(rule.methods, target.method);
}

}  // namespace

ScopeTarget parse_scope_target(const string& method, const string& url) {
    if (!known_method(method)) throw runtime_error("Unsupported HTTP method");
    validate_url_chars(url);
    if (url.find('#') != string::npos) throw runtime_error("URL fragments are not supported");
    const size_t marker = url.find("://");
    if (marker == string::npos) throw runtime_error("URL needs an HTTP(S) scheme");
    const size_t start = marker + 3;
    const size_t end = url.find_first_of("/?", start);
    const string authority = url.substr(start, end == string::npos
                                               ? string::npos : end - start);
    const Origin origin = parse_origin(url.substr(0, marker), authority, false);
    string path = "/";
    string query;
    if (end != string::npos) {
        if (url[end] == '?') query = url.substr(end + 1);
        else {
            const size_t question = url.find('?', end);
            path = url.substr(end, question == string::npos
                                    ? string::npos : question - end);
            if (question != string::npos) query = url.substr(question + 1);
        }
    }
    validate_path(path, false);
    validate_percent(query, false);
    return {origin.scheme, origin.host, path, query, origin.port, method};
}

void validate_scope_rule(const ScopeRule& rule) {
    if (rule.effect != "allow" && rule.effect != "deny")
        throw runtime_error("Scope effect must be allow or deny");
    validate_url_chars(rule.origin);
    const size_t marker = rule.origin.find("://");
    if (marker == string::npos ||
        rule.origin.find_first_of("/?#", marker + 3) != string::npos)
        throw runtime_error("Scope origin must contain only scheme and host");
    parse_origin(rule.origin.substr(0, marker), rule.origin.substr(marker + 3), true);
    validate_path(rule.path_prefix, true);
    if (rule.methods != "*") {
        set<string> seen;
        size_t start = 0;
        do {
            const size_t end = rule.methods.find('|', start);
            const string method = rule.methods.substr(start, end == string::npos
                                                     ? string::npos : end - start);
            if (!known_method(method) || !seen.insert(method).second)
                throw runtime_error("Invalid or repeated method in scope rule");
            if (end == string::npos) break;
            start = end + 1;
        } while (start <= rule.methods.size());
    }
    if (rule.source.empty() || rule.source.size() > 500 ||
        any_of(rule.source.begin(), rule.source.end(), [](unsigned char ch) {
            return ch < 32 || ch == 127;
        })) throw runtime_error("Scope rule needs a source");
    if (!valid_date(rule.reviewed_on) || !valid_date(rule.expires_on) ||
        rule.reviewed_on > rule.expires_on)
        throw runtime_error("Scope rule dates are invalid");
}

ScopeDecision evaluate_scope(const vector<ScopeRule>& rules,
                             const ScopeTarget& target, const string& today) {
    if (!valid_date(today)) return {false, "invalid current date", 0};
    if (rules.empty()) return {false, "no imported scope policy", 0};
    if (!known_method(target.method) || !valid_host(target.host) ||
        (target.scheme != "http" && target.scheme != "https") ||
        target.port < 1 || target.port > 65535)
        return {false, "invalid target", 0};
    try {
        validate_path(target.path, false);
        validate_percent(target.query, false);
        for (const ScopeRule& rule : rules) {
            validate_scope_rule(rule);
            if (rule.reviewed_on > today)
                return {false, "policy review date is in the future", rule.id};
            if (rule.expires_on < today)
                return {false, "policy expired", rule.id};
        }
    } catch (const exception&) {
        return {false, "invalid policy or target", 0};
    }
    int allow = 0;
    int deny = 0;
    bool has_allow = false;
    bool has_deny = false;
    size_t allow_length = 0;
    size_t deny_length = 0;
    for (const ScopeRule& rule : rules) {
        if (!rule_matches(rule, target)) continue;
        if (rule.effect == "deny" && (!has_deny || rule.path_prefix.size() > deny_length)) {
            has_deny = true;
            deny = rule.id;
            deny_length = rule.path_prefix.size();
        } else if (rule.effect == "allow" &&
                   (!has_allow || rule.path_prefix.size() > allow_length)) {
            has_allow = true;
            allow = rule.id;
            allow_length = rule.path_prefix.size();
        }
    }
    if (has_deny) return {false, "matched an exclusion", deny};
    if (has_allow) return {true, "matched an allow rule", allow};
    return {false, "no matching allow rule", 0};
}
