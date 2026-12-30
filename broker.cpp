#include "broker.hpp"

#include <stdexcept>

using namespace std;

namespace {

string target_without_query(const ScopeTarget& target) {
    return target.scheme + "://" + target.host + ":" + to_string(target.port) +
           target.path;
}

}  // namespace

BrokerResult run_broker_action(const BrokerAction& action,
                               const BrokerContext& context,
                               const AuditWriter& audit,
                               const CheckedTransport& transport) {
    BrokerResult result{false, "action denied", 0, false};
    ScopeTarget target{};
    bool parsed = false;

    if (action.assignment_id <= 0 || !context.assignment_active ||
        context.assignment_id != action.assignment_id) {
        result.reason = "assignment is not active";
    } else if (action.worker != context.assigned_worker) {
        result.reason = "worker does not own assignment";
    } else if (!context.capability_valid) {
        result.reason = "worker capability missing or invalid";
    } else if (action.policy_version <= 0 ||
               action.policy_version != context.policy_version) {
        result.reason = "policy version changed";
    } else if (!context.scope_confirmed) {
        result.reason = "scope review missing or expired";
    } else if (!context.budget_active || context.requests_remaining <= 0) {
        result.reason = "request budget is missing or exhausted";
    } else if (context.rate_remaining <= 0) {
        result.reason = "rate limit reached";
    } else if (action.method != "GET" && action.method != "HEAD") {
        result.reason = "only read requests are supported";
    } else {
        try {
            target = parse_scope_target(action.method, action.url);
            parsed = true;
            const ScopeDecision decision = evaluate_scope(context.rules, target,
                                                          context.today);
            result.allowed = decision.allowed;
            result.reason = decision.reason;
            result.rule_id = decision.rule_id;
        } catch (const exception&) {
            result.reason = "invalid target";
        }
    }

    const BrokerAudit record{
        action.assignment_id, action.worker, context.policy_version,
        action.method.size() <= 16 ? action.method : "<invalid>",
        parsed ? target_without_query(target) : "<invalid>",
        result.allowed, result.reason, result.rule_id
    };
    audit(record);  // A failed audit stops the action before any transport runs.
    if (result.allowed) {
        transport(target);
        result.transport_called = true;
    }
    return result;
}

string base64_encode(const string& input) {
    static const char digits[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    string output;
    output.reserve(((input.size() + 2) / 3) * 4);
    for (size_t i = 0; i < input.size(); i += 3) {
        const unsigned int first = static_cast<unsigned char>(input[i]);
        const unsigned int second = i + 1 < input.size()
            ? static_cast<unsigned char>(input[i + 1]) : 0;
        const unsigned int third = i + 2 < input.size()
            ? static_cast<unsigned char>(input[i + 2]) : 0;
        const unsigned int bits = (first << 16) | (second << 8) | third;
        output += digits[(bits >> 18) & 63];
        output += digits[(bits >> 12) & 63];
        output += i + 1 < input.size() ? digits[(bits >> 6) & 63] : '=';
        output += i + 2 < input.size() ? digits[bits & 63] : '=';
    }
    return output;
}
