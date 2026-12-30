#include "../broker.hpp"

#include <cassert>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;

int main() {
    assert(base64_encode("").empty());
    assert(base64_encode("f") == "Zg==");
    assert(base64_encode("fo") == "Zm8=");
    assert(base64_encode("foo") == "Zm9v");
    assert(base64_encode(string("\0\xff", 2)) == "AP8=");
    const vector<ScopeRule> rules = {
        {1, "allow", "https://demo.example.test", "/api", "GET|HEAD",
         "synthetic brief", "2026-12-12", "2099-12-31"},
        {2, "deny", "https://demo.example.test", "/api/admin", "GET|HEAD",
         "synthetic brief", "2026-12-12", "2099-12-31"}
    };
    BrokerContext context{4, "worker_one", true, true, 7, true, true, 2, 2, rules,
                          "2026-12-12"};
    BrokerAction action{4, "worker_one", 7, "GET",
                        "https://demo.example.test/api/list?token=secret"};
    vector<BrokerAudit> records;
    int transport_calls = 0;
    const AuditWriter audit = [&](const BrokerAudit& record) {
        records.push_back(record);
    };
    const CheckedTransport transport = [&](const ScopeTarget&) {
        ++transport_calls;
    };

    BrokerResult result = run_broker_action(action, context, audit, transport);
    assert(result.allowed && result.transport_called && transport_calls == 1);
    assert(records.size() == 1 && records.back().allowed);
    assert(records.back().target_without_query.find("secret") == string::npos);

    action.worker = "other_worker";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && !result.transport_called && transport_calls == 1);
    assert(!records.back().allowed);

    action.worker = "worker_one";
    context.capability_valid = false;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && result.reason == "worker capability missing or invalid" &&
           transport_calls == 1);
    context.capability_valid = true;
    action.policy_version = 6;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    action.policy_version = 7;
    context.scope_confirmed = false;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && result.reason == "scope review missing or expired" &&
           transport_calls == 1);
    context.scope_confirmed = true;
    action.method = "POST";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    action.method = "GET";
    action.url = "https://demo.example.test/api/admin/users";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && result.rule_id == 2 && transport_calls == 1);

    action.url = "https://demo.example.test/api/%2e%2e/admin";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    action.url = "https://demo.example.test/api/ADMIN/users";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    action.url = "https://demo.example.test/api/%61dmin";
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    action.url = "https://demo.example.test/api/list";
    context.assignment_active = false;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    context.assignment_active = true;
    context.requests_remaining = 0;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && transport_calls == 1);

    context.requests_remaining = 1;
    context.rate_remaining = 0;
    result = run_broker_action(action, context, audit, transport);
    assert(!result.allowed && result.reason == "rate limit reached" &&
           transport_calls == 1);

    context.rate_remaining = 1;
    const AuditWriter broken_audit = [](const BrokerAudit&) {
        throw runtime_error("audit store unavailable");
    };
    bool audit_failed = false;
    try {
        run_broker_action(action, context, broken_audit, transport);
    } catch (const runtime_error&) {
        audit_failed = true;
    }
    assert(audit_failed && transport_calls == 1);
}
