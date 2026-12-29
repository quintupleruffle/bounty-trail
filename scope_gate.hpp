#ifndef BOUNTY_TRAIL_SCOPE_GATE_HPP
#define BOUNTY_TRAIL_SCOPE_GATE_HPP

#include <string>
#include <vector>

struct ScopeRule {
    int id;
    std::string effect;
    std::string origin;
    std::string path_prefix;
    std::string methods;
    std::string source;
    std::string reviewed_on;
    std::string expires_on;
};

struct ScopeTarget {
    std::string scheme;
    std::string host;
    std::string path;
    std::string query;
    int port;
    std::string method;
};

struct ScopeDecision {
    bool allowed;
    std::string reason;
    int rule_id;
};

ScopeTarget parse_scope_target(const std::string& method, const std::string& url);
bool valid_scope_date(const std::string& date);
void validate_scope_rule(const ScopeRule& rule);
ScopeDecision evaluate_scope(const std::vector<ScopeRule>& rules,
                             const ScopeTarget& target, const std::string& today);

#endif
