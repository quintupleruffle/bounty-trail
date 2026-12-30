#ifndef BOUNTY_TRAIL_BROKER_HPP
#define BOUNTY_TRAIL_BROKER_HPP

#include "scope_gate.hpp"

#include <functional>
#include <string>
#include <vector>

struct BrokerAction {
    int assignment_id;
    std::string worker;
    int policy_version;
    std::string method;
    std::string url;
};

struct BrokerContext {
    int assignment_id;
    std::string assigned_worker;
    bool assignment_active;
    bool capability_valid;
    int policy_version;
    bool scope_confirmed;
    bool budget_active;
    int requests_remaining;
    int rate_remaining;
    std::vector<ScopeRule> rules;
    std::string today;
};

struct BrokerAudit {
    int assignment_id;
    std::string worker;
    int policy_version;
    std::string method;
    std::string target_without_query;
    bool allowed;
    std::string reason;
    int rule_id;
};

struct BrokerResult {
    bool allowed;
    std::string reason;
    int rule_id;
    bool transport_called;
};

using AuditWriter = std::function<void(const BrokerAudit&)>;
using CheckedTransport = std::function<void(const ScopeTarget&)>;

BrokerResult run_broker_action(const BrokerAction& action,
                               const BrokerContext& context,
                               const AuditWriter& audit,
                               const CheckedTransport& transport);

std::string base64_encode(const std::string& input);

#endif
