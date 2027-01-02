#include <sqlite3.h>
#include "broker.hpp"
#include "broker_socket.hpp"
#include "http_transport.hpp"
#include "scope_gate.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <climits>
#include <ctime>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace std;
namespace fs = filesystem;

struct Item {
    int id;
    string kind;
    int parent;
    string status;
    string text;
    string detail;
    string created;
};

struct Work {
    int id;
    int question;
    int priority;
    int accounts;
    string state;
    string task;
    string why;
    string blocker;
};

struct Assignment {
    int id;
    int work;
    string worker;
    string state;
    string outcome;
    string summary;
    string evidence;
};

class Statement {
public:
    Statement(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK)
            throw runtime_error(sqlite3_errmsg(db));
    }
    ~Statement() { sqlite3_finalize(stmt_); }
    sqlite3_stmt* get() const { return stmt_; }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
private:
    sqlite3_stmt* stmt_ = nullptr;
};

class Database {
public:
    Database(const fs::path& path, bool create) {
        if (fs::is_symlink(path.parent_path()) || fs::is_symlink(path))
            throw runtime_error("Project storage cannot be a symlink");
        fs::permissions(path.parent_path(), fs::perms::owner_all,
                        fs::perm_options::replace);
        const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW |
                          (create ? SQLITE_OPEN_CREATE : 0);
        if (sqlite3_open_v2(path.string().c_str(), &db_, flags, nullptr) != SQLITE_OK) {
            const string message = db_ ? sqlite3_errmsg(db_) : "Could not open database";
            if (db_) sqlite3_close(db_);
            throw runtime_error(message);
        }
        try {
        fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write,
                        fs::perm_options::replace);
        sqlite3_busy_timeout(db_, 5000);
        execute("PRAGMA foreign_keys = ON");
        if (create) {
            execute(
                "CREATE TABLE IF NOT EXISTS items ("
                "id INTEGER PRIMARY KEY, "
                "kind TEXT NOT NULL CHECK(kind IN "
                "('scope','observation','question','test','result')), "
                "parent INTEGER REFERENCES items(id), "
                "status TEXT NOT NULL, "
                "text TEXT NOT NULL, "
                "detail TEXT NOT NULL DEFAULT '', "
                "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
                "CREATE UNIQUE INDEX IF NOT EXISTS one_result_per_test "
                "ON items(parent) WHERE kind = 'result';"
            );
        }
        execute(
            "CREATE TABLE IF NOT EXISTS work_items ("
            "id INTEGER PRIMARY KEY, "
            "question INTEGER NOT NULL REFERENCES items(id), "
            "priority INTEGER NOT NULL CHECK(priority BETWEEN 1 AND 5), "
            "accounts INTEGER NOT NULL CHECK(accounts BETWEEN 0 AND 2), "
            "state TEXT NOT NULL DEFAULT 'ready' CHECK(state IN "
            "('ready','assigned','review','blocked','done')), "
            "task TEXT NOT NULL, why TEXT NOT NULL, blocker TEXT NOT NULL DEFAULT '', "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE UNIQUE INDEX IF NOT EXISTS work_once "
            "ON work_items(question,task);"
            "CREATE TABLE IF NOT EXISTS assignments ("
            "id INTEGER PRIMARY KEY, "
            "work INTEGER NOT NULL REFERENCES work_items(id), "
            "worker TEXT NOT NULL, "
            "state TEXT NOT NULL CHECK(state IN ('active','finished','released')), "
            "outcome TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', "
            "evidence TEXT NOT NULL DEFAULT '', "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, finished TEXT);"
            "CREATE UNIQUE INDEX IF NOT EXISTS one_active_assignment "
            "ON assignments(work) WHERE state='active';"
            "CREATE UNIQUE INDEX IF NOT EXISTS one_active_worker "
            "ON assignments(worker) WHERE state='active';"
            "CREATE TABLE IF NOT EXISTS work_events ("
            "id INTEGER PRIMARY KEY, work INTEGER NOT NULL REFERENCES work_items(id), "
            "action TEXT NOT NULL, detail TEXT NOT NULL, "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS scope_rules ("
            "id INTEGER PRIMARY KEY, effect TEXT NOT NULL, origin TEXT NOT NULL, "
            "path_prefix TEXT NOT NULL, methods TEXT NOT NULL, source TEXT NOT NULL, "
            "reviewed_on TEXT NOT NULL, expires_on TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS scope_policy_meta ("
            "id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL DEFAULT 0, "
            "imported_at TEXT);"
            "INSERT OR IGNORE INTO scope_policy_meta(id,version) VALUES(1,0);"
            "CREATE TABLE IF NOT EXISTS scope_confirmations ("
            "policy_version INTEGER PRIMARY KEY, source_reference TEXT NOT NULL, "
            "expires_on TEXT NOT NULL, "
            "confirmed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS observed_assets ("
            "id INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN "
            "('host','route','repository','other')), locator TEXT NOT NULL, "
            "source TEXT NOT NULL, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "UNIQUE(kind,locator));"
            "CREATE TABLE IF NOT EXISTS asset_sources ("
            "asset INTEGER NOT NULL REFERENCES observed_assets(id), "
            "source TEXT NOT NULL, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "PRIMARY KEY(asset,source));"
            "CREATE TABLE IF NOT EXISTS asset_observations ("
            "asset INTEGER NOT NULL REFERENCES observed_assets(id), "
            "observation INTEGER NOT NULL REFERENCES items(id), "
            "PRIMARY KEY(asset,observation));"
            "INSERT OR IGNORE INTO asset_sources(asset,source) "
            "SELECT id,source FROM observed_assets;"
            "CREATE TABLE IF NOT EXISTS broker_audit ("
            "id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL, "
            "worker TEXT NOT NULL, policy_version INTEGER NOT NULL, "
            "method TEXT NOT NULL, target_without_query TEXT NOT NULL, "
            "allowed INTEGER NOT NULL CHECK(allowed IN (0,1)), "
            "reason TEXT NOT NULL, rule_id INTEGER NOT NULL, "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS broker_transport_outcomes ("
            "audit_id INTEGER PRIMARY KEY REFERENCES broker_audit(id), "
            "state TEXT NOT NULL CHECK(state IN ('simulated','completed','failed')), "
            "http_status INTEGER, error TEXT NOT NULL DEFAULT '', "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS broker_limits ("
            "assignment_id INTEGER PRIMARY KEY REFERENCES assignments(id), "
            "policy_version INTEGER NOT NULL, "
            "max_requests INTEGER NOT NULL CHECK(max_requests BETWEEN 1 AND 10000), "
            "used_requests INTEGER NOT NULL DEFAULT 0 CHECK(used_requests>=0), "
            "max_per_minute INTEGER NOT NULL CHECK(max_per_minute BETWEEN 1 AND 120));"
            "CREATE TABLE IF NOT EXISTS broker_request_log ("
            "id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL "
            "REFERENCES assignments(id), sent_epoch INTEGER NOT NULL);"
            "CREATE INDEX IF NOT EXISTS broker_request_recent "
            "ON broker_request_log(assignment_id,sent_epoch);"
            "CREATE TABLE IF NOT EXISTS broker_capabilities ("
            "assignment_id INTEGER PRIMARY KEY REFERENCES assignments(id), "
            "policy_version INTEGER NOT NULL, token TEXT NOT NULL UNIQUE, "
            "revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)), "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS broker_live_authorizations ("
            "assignment_id INTEGER PRIMARY KEY REFERENCES assignments(id), "
            "policy_version INTEGER NOT NULL, token TEXT NOT NULL UNIQUE, "
            "source_reference TEXT NOT NULL, expires_on TEXT NOT NULL, "
            "revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)), "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS broker_audit_modes ("
            "audit_id INTEGER PRIMARY KEY REFERENCES broker_audit(id), "
            "execution_mode TEXT NOT NULL CHECK(execution_mode IN ('simulated','live')));"
            "CREATE TABLE IF NOT EXISTS broker_protocol_audit ("
            "id INTEGER PRIMARY KEY, reason TEXT NOT NULL, "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS worker_reports ("
            "id INTEGER PRIMARY KEY, assignment_id INTEGER NOT NULL "
            "REFERENCES assignments(id), worker TEXT NOT NULL, "
            "policy_version INTEGER NOT NULL, note TEXT NOT NULL, "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE INDEX IF NOT EXISTS reports_by_assignment "
            "ON worker_reports(assignment_id,id);"
            "CREATE TABLE IF NOT EXISTS worker_report_modes ("
            "report_id INTEGER PRIMARY KEY REFERENCES worker_reports(id), "
            "execution_mode TEXT NOT NULL CHECK(execution_mode IN ('simulated','live')));"
            "CREATE TABLE IF NOT EXISTS report_promotions ("
            "report_id INTEGER PRIMARY KEY REFERENCES worker_reports(id), "
            "observation_id INTEGER NOT NULL UNIQUE REFERENCES items(id), "
            "reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);"
            "CREATE TABLE IF NOT EXISTS dispatch_receipts ("
            "request_key TEXT PRIMARY KEY, assignment_id INTEGER NOT NULL UNIQUE "
            "REFERENCES assignments(id), worker TEXT NOT NULL, accounts INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS followup_proposals ("
            "id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL UNIQUE REFERENCES worker_reports(id), "
            "question TEXT NOT NULL, task TEXT NOT NULL, why TEXT NOT NULL, "
            "accounts INTEGER NOT NULL CHECK(accounts BETWEEN 0 AND 2), "
            "state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','accepted','rejected')), "
            "review_reference TEXT NOT NULL DEFAULT '', reviewed_observation TEXT NOT NULL DEFAULT '', "
            "priority INTEGER, reviewed_accounts INTEGER, "
            "child_work INTEGER UNIQUE REFERENCES work_items(id), "
            "created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT);"
        );
        } catch (...) {
            sqlite3_close(db_);
            db_ = nullptr;
            throw;
        }
    }
    ~Database() { if (db_) sqlite3_close(db_); }
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    void execute(const string& sql) {
        char* error = nullptr;
        if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &error) != SQLITE_OK) {
            const string message = error ? error : sqlite3_errmsg(db_);
            sqlite3_free(error);
            throw runtime_error(message);
        }
    }

    int add(const string& kind, int parent, const string& status,
            const string& text, const string& detail = "") {
        Statement query(db_,
            "INSERT INTO items(kind,parent,status,text,detail) VALUES(?,?,?,?,?)");
        sqlite3_bind_text(query.get(), 1, kind.c_str(), -1, SQLITE_TRANSIENT);
        if (parent == 0) sqlite3_bind_null(query.get(), 2);
        else sqlite3_bind_int(query.get(), 2, parent);
        sqlite3_bind_text(query.get(), 3, status.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(query.get(), 4, text.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(query.get(), 5, detail.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(query.get()) != SQLITE_DONE)
            throw runtime_error(sqlite3_errmsg(db_));
        return static_cast<int>(sqlite3_last_insert_rowid(db_));
    }

    vector<Item> items() {
        Statement query(db_,
            "SELECT id,kind,parent,status,text,detail,created FROM items ORDER BY id");
        vector<Item> result;
        int step = SQLITE_OK;
        while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
            result.push_back({
                sqlite3_column_int(query.get(), 0),
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 1)),
                sqlite3_column_type(query.get(), 2) == SQLITE_NULL
                    ? 0 : sqlite3_column_int(query.get(), 2),
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 3)),
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 4)),
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 5)),
                reinterpret_cast<const char*>(sqlite3_column_text(query.get(), 6))
            });
        }
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db_));
        return result;
    }
    sqlite3* raw() const { return db_; }
private:
    sqlite3* db_ = nullptr;
};

bool valid_name(const string& name) {
    if (name.empty() || name.size() > 64) return false;
    return all_of(name.begin(), name.end(), [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    });
}

size_t utf8_length(const string& value, size_t pos) {
    const auto byte = [&](size_t offset) {
        return static_cast<unsigned char>(value[pos + offset]);
    };
    const unsigned char first = byte(0);
    if (first < 0x80) return 1;
    size_t length = 0;
    if (first >= 0xc2 && first <= 0xdf) length = 2;
    else if (first >= 0xe0 && first <= 0xef) length = 3;
    else if (first >= 0xf0 && first <= 0xf4) length = 4;
    else return 0;
    if (pos + length > value.size()) return 0;
    for (size_t i = 1; i < length; ++i)
        if (byte(i) < 0x80 || byte(i) > 0xbf) return 0;
    const unsigned char second = byte(1);
    if (first == 0xe0 && second < 0xa0) return 0;
    if (first == 0xed && second > 0x9f) return 0;
    if (first == 0xf0 && second < 0x90) return 0;
    if (first == 0xf4 && second > 0x8f) return 0;
    return length;
}

bool valid_text(const string& value, size_t limit = 1000) {
    if (value.empty() || value.size() > limit) return false;
    for (size_t i = 0; i < value.size();) {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        if (ch < 32 || ch == 127) return false;
        const size_t length = utf8_length(value, i);
        if (!length) return false;
        i += length;
    }
    return true;
}

bool valid_host(const string& host) {
    if (host.empty() || host.size() > 253 || host.front() == '.' ||
        host.back() == '.' || host.find("..") != string::npos) return false;
    return all_of(host.begin(), host.end(), [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9') || ch == '.' || ch == '-';
    });
}

string lowercase(string value) {
    transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(tolower(ch));
    });
    return value;
}

char prefix(const string& kind) {
    if (kind == "observation") return 'O';
    if (kind == "question") return 'Q';
    if (kind == "test") return 'T';
    if (kind == "result") return 'R';
    return 'S';
}

string label(const Item& item) {
    return string(1, prefix(item.kind)) + to_string(item.id);
}

const Item& require_item(const vector<Item>& items, const string& input,
                         const string& kind) {
    string digits = input;
    if (!digits.empty() && toupper(static_cast<unsigned char>(digits[0])) == prefix(kind))
        digits.erase(0, 1);
    if (digits.empty() || !all_of(digits.begin(), digits.end(), [](unsigned char ch) {
        return ch >= '0' && ch <= '9';
    })) throw runtime_error("Invalid item ID: " + input);
    int id = 0;
    try {
        const long long parsed = stoll(digits);
        if (parsed < 1 || parsed > INT_MAX) throw out_of_range("ID");
        id = static_cast<int>(parsed);
    } catch (const exception&) {
        throw runtime_error("Invalid item ID: " + input);
    }
    for (const Item& item : items)
        if (item.id == id && item.kind == kind) return item;
    throw runtime_error("No " + kind + " found with ID " + input);
}

const Item* find_item(const vector<Item>& items, int id) {
    for (const Item& item : items)
        if (item.id == id) return &item;
    return nullptr;
}

int import_legacy(Database& db, const fs::path& path) {
    ifstream input(path);
    if (!input) return 0;
    string line, section;
    int count = 0;
    while (getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.rfind("## ", 0) == 0) {
            section = line.substr(3);
            continue;
        }
        if (line.empty() || line.rfind("# ", 0) == 0) continue;
        if (line.rfind("- ", 0) == 0) line.erase(0, 2);
        if (!valid_text(line)) continue;
        if (section == "Scope and rules")
            db.add("scope", 0, "noted", line, "legacy journal");
        else
            db.add("observation", 0, "noted", line,
                   section.empty() ? "legacy journal" : "legacy " + section);
        ++count;
    }
    return count;
}

string question_state(const Item& question, const vector<Item>& items) {
    bool has_test = false, incomplete = false, blocked = false, unexpected = false;
    for (const Item& test : items) {
        if (test.kind != "test" || test.parent != question.id) continue;
        has_test = true;
        const Item* result = nullptr;
        for (const Item& candidate : items)
            if (candidate.kind == "result" && candidate.parent == test.id)
                result = &candidate;
        if (!result || result->status == "inconclusive") incomplete = true;
        else if (result->status == "blocked") blocked = true;
        else if (result->status == "unexpected") unexpected = true;
    }
    if (!has_test) return "untested";
    if (unexpected) return "investigate";
    if (blocked) return "blocked";
    if (incomplete) return "in progress";
    return "checked";
}

string json_escape(const string& input) {
    const char* hex = "0123456789abcdef";
    string output = "\"";
    for (size_t i = 0; i < input.size();) {
        const unsigned char ch = static_cast<unsigned char>(input[i]);
        if (ch == '"' || ch == '\\') {
            output += '\\';
            output += static_cast<char>(ch);
            ++i;
        } else if (ch < 32) {
            output += "\\u00";
            output += hex[ch >> 4];
            output += hex[ch & 15];
            ++i;
        } else if (ch >= 128) {
            const size_t length = utf8_length(input, i);
            if (length) output.append(input, i, length);
            else output += "\\ufffd";
            i += length ? length : 1;
        } else {
            output += static_cast<char>(ch);
            ++i;
        }
    }
    return output + '"';
}

int number_arg(const string& value, int low, int high, const string& name) {
    if (value.empty() || !all_of(value.begin(), value.end(), [](unsigned char ch) {
        return ch >= '0' && ch <= '9';
    })) throw runtime_error("Invalid " + name + ": " + value);
    try {
        const long long parsed = stoll(value);
        if (parsed >= low && parsed <= high) return static_cast<int>(parsed);
    } catch (const exception&) {}
    throw runtime_error("Invalid " + name + ": " + value);
}

int record_id(const string& input, char prefix) {
    string digits = input;
    if (!digits.empty() && toupper(static_cast<unsigned char>(digits[0])) == prefix)
        digits.erase(0, 1);
    return number_arg(digits, 1, INT_MAX, "ID");
}

string column_text(sqlite3_stmt* query, int column) {
    const unsigned char* value = sqlite3_column_text(query, column);
    return value ? reinterpret_cast<const char*>(value) : "";
}

void bind_text(sqlite3_stmt* query, int column, const string& value) {
    sqlite3_bind_text(query, column, value.c_str(), -1, SQLITE_TRANSIENT);
}

void done(Database& db, sqlite3_stmt* query) {
    if (sqlite3_step(query) != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
}

Work read_work(sqlite3_stmt* query) {
    return {sqlite3_column_int(query, 0), sqlite3_column_int(query, 1),
            sqlite3_column_int(query, 2), sqlite3_column_int(query, 3),
            column_text(query, 4), column_text(query, 5),
            column_text(query, 6), column_text(query, 7)};
}

Assignment read_assignment(sqlite3_stmt* query) {
    return {sqlite3_column_int(query, 0), sqlite3_column_int(query, 1),
            column_text(query, 2), column_text(query, 3),
            column_text(query, 4), column_text(query, 5), column_text(query, 6)};
}

Work require_work(Database& db, int id) {
    Statement query(db.raw(),
        "SELECT id,question,priority,accounts,state,task,why,blocker "
        "FROM work_items WHERE id=?");
    sqlite3_bind_int(query.get(), 1, id);
    const int step = sqlite3_step(query.get());
    if (step == SQLITE_ROW) return read_work(query.get());
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    throw runtime_error("No work item found with ID W" + to_string(id));
}

Assignment require_assignment(Database& db, int id) {
    Statement query(db.raw(),
        "SELECT id,work,worker,state,outcome,summary,evidence "
        "FROM assignments WHERE id=?");
    sqlite3_bind_int(query.get(), 1, id);
    const int step = sqlite3_step(query.get());
    if (step == SQLITE_ROW) return read_assignment(query.get());
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    throw runtime_error("No assignment found with ID A" + to_string(id));
}

class Transaction {
public:
    explicit Transaction(Database& db) : db_(db) { db_.execute("BEGIN IMMEDIATE"); }
    ~Transaction() {
        if (active_) {
            try { db_.execute("ROLLBACK"); } catch (...) {}
        }
    }
    void commit() { db_.execute("COMMIT"); active_ = false; }
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
private:
    Database& db_;
    bool active_ = true;
};

void add_event(Database& db, int work, const string& action, const string& detail) {
    Statement query(db.raw(),
        "INSERT INTO work_events(work,action,detail) VALUES(?,?,?)");
    sqlite3_bind_int(query.get(), 1, work);
    bind_text(query.get(), 2, action);
    bind_text(query.get(), 3, detail);
    done(db, query.get());
}

int queue_work_locked(Database& db, int question, int priority, int accounts,
                      const string& task, const string& why) {
    Statement query(db.raw(),
        "INSERT INTO work_items(question,priority,accounts,task,why) "
        "VALUES(?,?,?,?,?)");
    sqlite3_bind_int(query.get(), 1, question);
    sqlite3_bind_int(query.get(), 2, priority);
    sqlite3_bind_int(query.get(), 3, accounts);
    bind_text(query.get(), 4, task);
    bind_text(query.get(), 5, why);
    done(db, query.get());
    const int id = static_cast<int>(sqlite3_last_insert_rowid(db.raw()));
    add_event(db, id, "queued", "Q" + to_string(question));
    return id;
}

int queue_work(Database& db, int question, int priority, int accounts,
               const string& task, const string& why) {
    Transaction transaction(db);
    const int id = queue_work_locked(db, question, priority, accounts, task, why);
    transaction.commit();
    return id;
}

void print_backlog(Database& db, const vector<Item>& items) {
    Statement query(db.raw(),
        "SELECT id,question,priority,accounts,state,task,why,blocker "
        "FROM work_items ORDER BY priority DESC,id ASC");
    int step = SQLITE_OK;
    bool any = false;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        any = true;
        const Work work = read_work(query.get());
        const Item* question = find_item(items, work.question);
        cout << "W" << work.id << " [" << work.state << ",p" << work.priority
             << ",accounts=" << work.accounts << "] Q" << work.question
             << " " << work.task << '\n';
        if (question && question->kind == "question")
            cout << "  Question: " << question->text << " ["
                 << question_state(*question, items) << "]\n";
        cout << "  Why: " << work.why << '\n';
        if (!work.blocker.empty()) cout << "  Blocker: " << work.blocker << '\n';
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    if (!any) cout << "No work queued.\n";
}

void dispatch_work(Database& db, const string& worker, int accounts,
                   const string& request_key = "") {
    Transaction transaction(db);
    if (!request_key.empty()) {
        Statement receipt(db.raw(),
            "SELECT assignment_id,worker,accounts FROM dispatch_receipts WHERE request_key=?");
        bind_text(receipt.get(), 1, request_key);
        const int step = sqlite3_step(receipt.get());
        if (step == SQLITE_ROW) {
            if (column_text(receipt.get(), 1) != worker ||
                sqlite3_column_int(receipt.get(), 2) != accounts)
                throw runtime_error("Dispatch key already has different settings");
            const int id = sqlite3_column_int(receipt.get(), 0);
            transaction.commit();
            cout << "A" << id << " already reserved for this dispatch key\n";
            return;
        }
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    {
        Statement query(db.raw(),
            "SELECT id FROM assignments WHERE worker=? AND state='active' LIMIT 1");
        bind_text(query.get(), 1, worker);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW)
            throw runtime_error("Worker already has active assignment A" +
                                to_string(sqlite3_column_int(query.get(), 0)));
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    int work = 0;
    {
        Statement query(db.raw(),
            "SELECT id FROM work_items WHERE state='ready' AND accounts<=? "
            "ORDER BY priority DESC,id ASC LIMIT 1");
        sqlite3_bind_int(query.get(), 1, accounts);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) work = sqlite3_column_int(query.get(), 0);
        else if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    if (!work) {
        throw runtime_error("No ready work for " + to_string(accounts) +
                            " available accounts");
    }
    {
        Statement query(db.raw(),
            "UPDATE work_items SET state='assigned',updated=CURRENT_TIMESTAMP "
            "WHERE id=? AND state='ready'");
        sqlite3_bind_int(query.get(), 1, work);
        done(db, query.get());
        if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Work was assigned elsewhere");
    }
    Statement assignment(db.raw(),
        "INSERT INTO assignments(work,worker,state) VALUES(? ,?,'active')");
    sqlite3_bind_int(assignment.get(), 1, work);
    bind_text(assignment.get(), 2, worker);
    done(db, assignment.get());
    const int id = static_cast<int>(sqlite3_last_insert_rowid(db.raw()));
    if (!request_key.empty()) {
        Statement receipt(db.raw(),
            "INSERT INTO dispatch_receipts(request_key,assignment_id,worker,accounts) VALUES(?,?,?,?)");
        bind_text(receipt.get(), 1, request_key);
        sqlite3_bind_int(receipt.get(), 2, id);
        bind_text(receipt.get(), 3, worker);
        sqlite3_bind_int(receipt.get(), 4, accounts);
        done(db, receipt.get());
    }
    add_event(db, work, "assigned", "A" + to_string(id) + " to " + worker);
    transaction.commit();
    cout << "A" << id << " assigned W" << work << " to " << worker << '\n';
}

void print_observed_asset_links(Database& db, int observation, ostream& output) {
    Statement query(db.raw(),
        "SELECT a.id,a.kind,a.locator FROM asset_observations l "
        "JOIN observed_assets a ON a.id=l.asset "
        "WHERE l.observation=? ORDER BY a.id");
    sqlite3_bind_int(query.get(), 1, observation);
    output << '[';
    int step = SQLITE_OK;
    bool first = true;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        if (!first) output << ',';
        first = false;
        output << "{\"id\":" << sqlite3_column_int(query.get(), 0)
               << ",\"kind\":" << json_escape(column_text(query.get(), 1))
               << ",\"locator\":" << json_escape(column_text(query.get(), 2))
               << '}';
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    output << ']';
}

void print_followup_source(Database& db, int work, ostream& output) {
    Statement query(db.raw(),
        "SELECT f.id,f.report_id,r.assignment_id,f.review_reference,COALESCE(m.execution_mode,'legacy') "
        "FROM followup_proposals f JOIN worker_reports r ON r.id=f.report_id "
        "LEFT JOIN worker_report_modes m ON m.report_id=r.id WHERE f.child_work=? AND f.state='accepted'");
    sqlite3_bind_int(query.get(), 1, work);
    const int step = sqlite3_step(query.get());
    if (step == SQLITE_DONE) { output << "null"; return; }
    if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
    output << "{\"proposal_id\":" << sqlite3_column_int(query.get(), 0)
           << ",\"report_id\":" << sqlite3_column_int(query.get(), 1)
           << ",\"assignment_id\":" << sqlite3_column_int(query.get(), 2)
           << ",\"review_reference\":" << json_escape(column_text(query.get(), 3))
           << ",\"execution_mode\":" << json_escape(column_text(query.get(), 4)) << '}';
}

void print_packet(Database& db, const vector<Item>& items, int assignment_id) {
    const Assignment assignment = require_assignment(db, assignment_id);
    if (assignment.state != "active") throw runtime_error("Assignment is no longer active");
    const Work work = require_work(db, assignment.work);
    const Item* question = find_item(items, work.question);
    if (!question || question->kind != "question") throw runtime_error("Work question is missing");
    const Item* observation = find_item(items, question->parent);
    cout << "{\"offline_only\":true,\"launches_agent\":false,"
            "\"scope_enforced\":false,\"recorded_content_untrusted\":true,"
            "\"recorded_scope_notes_unverified\":[";
    bool first = true;
    for (const Item& item : items) {
        if (item.kind != "scope") continue;
        if (!first) cout << ',';
        first = false;
        cout << json_escape(item.text);
    }
    cout << "],\"followup_source\":";
    print_followup_source(db, work.id, cout);
    cout << ",\"assignment\":{\"id\":" << assignment.id
         << ",\"worker\":" << json_escape(assignment.worker)
         << ",\"state\":" << json_escape(assignment.state)
         << "},\"work\":{\"id\":" << work.id
         << ",\"priority\":" << work.priority
         << ",\"accounts_needed\":" << work.accounts
         << ",\"state\":" << json_escape(work.state)
         << ",\"task\":" << json_escape(work.task)
         << ",\"why\":" << json_escape(work.why)
         << "},\"question\":{\"id\":" << question->id
         << ",\"text\":" << json_escape(question->text)
         << ",\"state\":" << json_escape(question_state(*question, items))
         << "},\"observation\":{";
    if (observation && observation->kind == "observation")
        cout << "\"id\":" << observation->id
             << ",\"text\":" << json_escape(observation->text)
             << ",\"source\":" << json_escape(observation->detail);
    cout << "},\"observed_assets_unverified\":";
    print_observed_asset_links(db, observation &&
                                  observation->kind == "observation"
                                  ? observation->id : 0, cout);
    cout << ",\"tests\":[";
    first = true;
    for (const Item& test : items) {
        if (test.kind != "test" || test.parent != question->id) continue;
        if (!first) cout << ',';
        first = false;
        cout << "{\"id\":" << test.id
             << ",\"plan\":" << json_escape(test.text)
             << ",\"expected\":" << json_escape(test.detail)
             << ",\"result\":";
        const Item* result = nullptr;
        for (const Item& candidate : items)
            if (candidate.kind == "result" && candidate.parent == test.id)
                result = &candidate;
        if (result)
            cout << "{\"id\":" << result->id
                 << ",\"status\":" << json_escape(result->status)
                 << ",\"note\":" << json_escape(result->text)
                 << ",\"evidence\":" << json_escape(result->detail) << '}';
        else cout << "null";
        cout << '}';
    }
    cout << "]}\n";
}

void finish_work(Database& db, const vector<Item>& items, int id,
                 const string& outcome, const string& summary, const string& evidence) {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, id);
    if (assignment.state != "active") throw runtime_error("Assignment is no longer active");
    const Work work = require_work(db, assignment.work);
    if (work.state != "assigned") throw runtime_error("Work is not assigned");
    const Item* question = find_item(items, work.question);
    if (outcome == "done" && (!question || question_state(*question, items) != "checked"))
        throw runtime_error("A checked question is required before marking work done");
    {
        Statement query(db.raw(),
            "UPDATE assignments SET state='finished',outcome=?,summary=?,evidence=?,"
            "finished=CURRENT_TIMESTAMP WHERE id=? AND state='active'");
        bind_text(query.get(), 1, outcome);
        bind_text(query.get(), 2, summary);
        bind_text(query.get(), 3, evidence);
        sqlite3_bind_int(query.get(), 4, id);
        done(db, query.get());
        if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Assignment changed");
    }
    {
        Statement query(db.raw(),
            "UPDATE work_items SET state=?,blocker=?,updated=CURRENT_TIMESTAMP "
            "WHERE id=? AND state='assigned'");
        bind_text(query.get(), 1, outcome);
        bind_text(query.get(), 2, outcome == "blocked" ? summary : "");
        sqlite3_bind_int(query.get(), 3, work.id);
        done(db, query.get());
        if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Work changed");
    }
    add_event(db, work.id, outcome, "A" + to_string(id) + ": " + summary);
    transaction.commit();
    cout << "W" << work.id << " marked " << outcome << '\n';
}

void release_work(Database& db, int id, const string& reason) {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, id);
    if (assignment.state != "active") throw runtime_error("Assignment is no longer active");
    const Work work = require_work(db, assignment.work);
    if (work.state != "assigned") throw runtime_error("Work is not assigned");
    {
        Statement query(db.raw(),
            "UPDATE assignments SET state='released',summary=?,finished=CURRENT_TIMESTAMP "
            "WHERE id=? AND state='active'");
        bind_text(query.get(), 1, reason);
        sqlite3_bind_int(query.get(), 2, id);
        done(db, query.get());
        if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Assignment changed");
    }
    {
        Statement query(db.raw(),
            "UPDATE work_items SET state='ready',updated=CURRENT_TIMESTAMP "
            "WHERE id=? AND state='assigned'");
        sqlite3_bind_int(query.get(), 1, work.id);
        done(db, query.get());
        if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Work changed");
    }
    add_event(db, work.id, "released", "A" + to_string(id) + ": " + reason);
    transaction.commit();
    cout << "W" << work.id << " ready again\n";
}

void requeue_work(Database& db, int id, const string& reason) {
    Transaction transaction(db);
    const Work work = require_work(db, id);
    if (work.state == "ready" || work.state == "assigned")
        throw runtime_error("Only review, blocked, or done work can be requeued");
    Statement query(db.raw(),
        "UPDATE work_items SET state='ready',blocker='',updated=CURRENT_TIMESTAMP "
        "WHERE id=? AND state IN ('review','blocked','done')");
    sqlite3_bind_int(query.get(), 1, id);
    done(db, query.get());
    if (sqlite3_changes(db.raw()) != 1) throw runtime_error("Work changed");
    add_event(db, id, "requeued", reason);
    transaction.commit();
    cout << "W" << id << " ready again\n";
}

void print_history(Database& db, int id) {
    require_work(db, id);
    Statement query(db.raw(),
        "SELECT action,detail,created FROM work_events WHERE work=? ORDER BY id");
    sqlite3_bind_int(query.get(), 1, id);
    int step = SQLITE_OK;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW)
        cout << column_text(query.get(), 2) << " " << column_text(query.get(), 0)
             << ": " << column_text(query.get(), 1) << '\n';
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
}

vector<vector<string>> read_csv(const fs::path& path) {
    if (fs::file_size(path) > 5 * 1024 * 1024)
        throw runtime_error("CSV is too large (5 MB limit)");
    ifstream input(path, ios::binary);
    if (!input) throw runtime_error("Could not open CSV");
    const string data((istreambuf_iterator<char>(input)), istreambuf_iterator<char>());
    if (input.bad()) throw runtime_error("Could not read CSV");
    vector<vector<string>> rows;
    vector<string> row;
    string cell;
    bool quoted = false;
    for (size_t i = 0; i < data.size(); ++i) {
        const char ch = data[i];
        if (quoted) {
            if (ch == '"' && i + 1 < data.size() && data[i + 1] == '"') {
                cell += '"';
                ++i;
            } else if (ch == '"') {
                quoted = false;
            } else cell += ch;
        } else if (ch == '"' && cell.empty()) {
            quoted = true;
        } else if (ch == ',') {
            row.push_back(cell);
            cell.clear();
        } else if (ch == '\n') {
            row.push_back(cell);
            cell.clear();
            rows.push_back(row);
            row.clear();
            if (rows.size() > 10001) throw runtime_error("CSV has too many rows");
        } else if (ch == '\r' && i + 1 < data.size() && data[i + 1] == '\n') {
            continue;
        } else {
            cell += ch;
        }
    }
    if (quoted) throw runtime_error("CSV has an unclosed quote");
    if (!cell.empty() || !row.empty()) {
        row.push_back(cell);
        rows.push_back(row);
    }
    return rows;
}

int save_asset(Database& db, const string& kind, const string& locator,
               const string& source) {
    db.execute("SAVEPOINT asset_write");
    try {
        {
            Statement insert(db.raw(),
                "INSERT INTO observed_assets(kind,locator,source) VALUES(?,?,?) "
                "ON CONFLICT(kind,locator) DO UPDATE SET last_seen=CURRENT_TIMESTAMP");
            bind_text(insert.get(), 1, kind);
            bind_text(insert.get(), 2, locator);
            bind_text(insert.get(), 3, source);
            done(db, insert.get());
        }
        int id = 0;
        {
            Statement select(db.raw(),
                "SELECT id FROM observed_assets WHERE kind=? AND locator=?");
            bind_text(select.get(), 1, kind);
            bind_text(select.get(), 2, locator);
            if (sqlite3_step(select.get()) != SQLITE_ROW)
                throw runtime_error("Could not read observed asset");
            id = sqlite3_column_int(select.get(), 0);
        }
        {
            Statement insert(db.raw(),
                "INSERT INTO asset_sources(asset,source) VALUES(?,?) "
                "ON CONFLICT(asset,source) DO UPDATE SET last_seen=CURRENT_TIMESTAMP");
            sqlite3_bind_int(insert.get(), 1, id);
            bind_text(insert.get(), 2, source);
            done(db, insert.get());
        }
        db.execute("RELEASE asset_write");
        return id;
    } catch (...) {
        db.execute("ROLLBACK TO asset_write");
        db.execute("RELEASE asset_write");
        throw;
    }
}

void link_asset_observation(Database& db, int asset, int observation) {
    {
        Statement query(db.raw(), "SELECT id FROM observed_assets WHERE id=?");
        sqlite3_bind_int(query.get(), 1, asset);
        if (sqlite3_step(query.get()) != SQLITE_ROW)
            throw runtime_error("No observed asset found with ID X" + to_string(asset));
    }
    Statement insert(db.raw(),
        "INSERT OR IGNORE INTO asset_observations(asset,observation) VALUES(?,?)");
    sqlite3_bind_int(insert.get(), 1, asset);
    sqlite3_bind_int(insert.get(), 2, observation);
    done(db, insert.get());
}

void print_assets(Database& db) {
    Statement query(db.raw(),
        "SELECT a.id,a.kind,a.locator,"
        "(SELECT group_concat(source,'; ') FROM asset_sources WHERE asset=a.id) "
        "FROM observed_assets a ORDER BY a.id");
    int step = SQLITE_OK;
    bool any = false;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        any = true;
        cout << "X" << sqlite3_column_int(query.get(), 0) << " [observed:"
             << column_text(query.get(), 1) << "] " << column_text(query.get(), 2)
             << " (sources: " << column_text(query.get(), 3) << ")\n";
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    if (!any) cout << "No observed assets.\n";
}

void print_asset_map(Database& db, const vector<Item>& items) {
    Statement assets(db.raw(),
        "SELECT id,kind,locator FROM observed_assets ORDER BY id");
    cout << "{\"scope_authorized_by_map\":false,\"assets\":[";
    int asset_step = SQLITE_OK;
    bool first_asset = true;
    while ((asset_step = sqlite3_step(assets.get())) == SQLITE_ROW) {
        if (!first_asset) cout << ',';
        first_asset = false;
        const int asset = sqlite3_column_int(assets.get(), 0);
        cout << "{\"id\":" << asset
             << ",\"kind\":" << json_escape(column_text(assets.get(), 1))
             << ",\"locator\":" << json_escape(column_text(assets.get(), 2))
             << ",\"sources\":[";
        {
            Statement sources(db.raw(),
                "SELECT source FROM asset_sources WHERE asset=? ORDER BY source");
            sqlite3_bind_int(sources.get(), 1, asset);
            int step = SQLITE_OK;
            bool first = true;
            while ((step = sqlite3_step(sources.get())) == SQLITE_ROW) {
                if (!first) cout << ',';
                first = false;
                cout << json_escape(column_text(sources.get(), 0));
            }
            if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
        }
        cout << "],\"observations\":[";
        {
            Statement links(db.raw(),
                "SELECT observation FROM asset_observations "
                "WHERE asset=? ORDER BY observation");
            sqlite3_bind_int(links.get(), 1, asset);
            int step = SQLITE_OK;
            bool first_observation = true;
            while ((step = sqlite3_step(links.get())) == SQLITE_ROW) {
                if (!first_observation) cout << ',';
                first_observation = false;
                const int observation_id = sqlite3_column_int(links.get(), 0);
                const Item* observation = find_item(items, observation_id);
                if (!observation || observation->kind != "observation")
                    throw runtime_error("Asset link has an invalid observation");
                cout << "{\"id\":" << observation_id
                     << ",\"text\":" << json_escape(observation->text)
                     << ",\"questions\":[";
                bool first_question = true;
                for (const Item& question : items) {
                    if (question.kind != "question" ||
                        question.parent != observation_id) continue;
                    if (!first_question) cout << ',';
                    first_question = false;
                    cout << "{\"id\":" << question.id
                         << ",\"text\":" << json_escape(question.text)
                         << ",\"state\":"
                         << json_escape(question_state(question, items))
                         << ",\"tests\":[";
                    bool first_test = true;
                    for (const Item& test : items) {
                        if (test.kind != "test" || test.parent != question.id)
                            continue;
                        if (!first_test) cout << ',';
                        first_test = false;
                        cout << "{\"id\":" << test.id
                             << ",\"plan\":" << json_escape(test.text)
                             << ",\"result\":";
                        const Item* result = nullptr;
                        for (const Item& candidate : items)
                            if (candidate.kind == "result" &&
                                candidate.parent == test.id) result = &candidate;
                        if (result)
                            cout << "{\"id\":" << result->id
                                 << ",\"status\":" << json_escape(result->status)
                                 << ",\"note\":" << json_escape(result->text)
                                 << '}';
                        else cout << "null";
                        cout << '}';
                    }
                    cout << "]}";
                }
                cout << "]}";
            }
            if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
        }
        cout << "]}";
    }
    if (asset_step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    cout << "]}\n";
}

void print_asset_gaps(Database& db, const vector<Item>& items) {
    Statement assets(db.raw(),
        "SELECT id,kind,locator FROM observed_assets ORDER BY id");
    cout << "{\"scope_authorized_by_gaps\":false,\"assets\":[";
    int asset_step = SQLITE_OK;
    bool first_asset = true;
    while ((asset_step = sqlite3_step(assets.get())) == SQLITE_ROW) {
        const int asset = sqlite3_column_int(assets.get(), 0);
        int observations = 0;
        int questions = 0;
        int tests = 0;
        int results = 0;
        bool question_needed = false;
        bool test_needed = false;
        bool result_needed = false;
        bool followup_needed = false;
        {
            Statement links(db.raw(),
                "SELECT observation FROM asset_observations WHERE asset=?");
            sqlite3_bind_int(links.get(), 1, asset);
            int step = SQLITE_OK;
            while ((step = sqlite3_step(links.get())) == SQLITE_ROW) {
                ++observations;
                const int observation = sqlite3_column_int(links.get(), 0);
                int local_questions = 0;
                for (const Item& question : items) {
                    if (question.kind != "question" ||
                        question.parent != observation) continue;
                    ++questions;
                    ++local_questions;
                    int local_tests = 0;
                    for (const Item& test : items) {
                        if (test.kind != "test" || test.parent != question.id)
                            continue;
                        ++tests;
                        ++local_tests;
                        bool has_result = false;
                        for (const Item& result : items)
                            if (result.kind == "result" &&
                                result.parent == test.id) {
                                has_result = true;
                                if (result.status != "expected")
                                    followup_needed = true;
                            }
                        if (has_result) ++results;
                        else result_needed = true;
                    }
                    if (!local_tests) test_needed = true;
                }
                if (!local_questions) question_needed = true;
            }
            if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
        }
        string gap;
        if (!observations) gap = "observation_needed";
        else if (question_needed) gap = "question_needed";
        else if (test_needed) gap = "test_plan_needed";
        else if (result_needed) gap = "result_needed";
        else if (followup_needed) gap = "followup_needed";
        if (gap.empty()) continue;
        if (!first_asset) cout << ',';
        first_asset = false;
        cout << "{\"id\":" << asset
             << ",\"kind\":" << json_escape(column_text(assets.get(), 1))
             << ",\"locator\":" << json_escape(column_text(assets.get(), 2))
             << ",\"gap\":" << json_escape(gap)
             << ",\"counts\":{\"observations\":" << observations
             << ",\"questions\":" << questions
             << ",\"tests\":" << tests
             << ",\"results\":" << results << "}}";
    }
    if (asset_step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    cout << "]}\n";
}

vector<ScopeRule> load_scope_rules(Database& db) {
    Statement query(db.raw(),
        "SELECT id,effect,origin,path_prefix,methods,source,reviewed_on,expires_on "
        "FROM scope_rules ORDER BY id");
    vector<ScopeRule> rules;
    int step = SQLITE_OK;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW)
        rules.push_back({sqlite3_column_int(query.get(), 0),
                         column_text(query.get(), 1), column_text(query.get(), 2),
                         column_text(query.get(), 3), column_text(query.get(), 4),
                         column_text(query.get(), 5), column_text(query.get(), 6),
                         column_text(query.get(), 7)});
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    return rules;
}

int scope_policy_version(Database& db) {
    Statement query(db.raw(), "SELECT version FROM scope_policy_meta WHERE id=1");
    if (sqlite3_step(query.get()) != SQLITE_ROW)
        throw runtime_error("Scope policy metadata is missing");
    return sqlite3_column_int(query.get(), 0);
}

int import_scope_policy(Database& db, const fs::path& path) {
    const auto rows = read_csv(path);
    const vector<string> header = {"effect", "origin", "path_prefix", "methods",
                                   "source", "reviewed_on", "expires_on"};
    if (rows.size() < 2 || rows[0] != header)
        throw runtime_error("Scope CSV needs the exact 7-column header and at least one rule");
    vector<ScopeRule> rules;
    for (size_t i = 1; i < rows.size(); ++i) {
        if (rows[i].size() != header.size())
            throw runtime_error("Invalid scope CSV row " + to_string(i + 1));
        for (const string& value : rows[i])
            if (!valid_text(value, 500))
                throw runtime_error("Invalid scope CSV text on row " + to_string(i + 1));
        ScopeRule rule{0, rows[i][0], rows[i][1], rows[i][2], rows[i][3],
                       rows[i][4], rows[i][5], rows[i][6]};
        validate_scope_rule(rule);
        rules.push_back(rule);
    }
    Transaction transaction(db);
    db.execute("DELETE FROM scope_rules");
    for (const ScopeRule& rule : rules) {
        Statement query(db.raw(),
            "INSERT INTO scope_rules(effect,origin,path_prefix,methods,source,"
            "reviewed_on,expires_on) VALUES(?,?,?,?,?,?,?)");
        bind_text(query.get(), 1, rule.effect);
        bind_text(query.get(), 2, rule.origin);
        bind_text(query.get(), 3, rule.path_prefix);
        bind_text(query.get(), 4, rule.methods);
        bind_text(query.get(), 5, rule.source);
        bind_text(query.get(), 6, rule.reviewed_on);
        bind_text(query.get(), 7, rule.expires_on);
        done(db, query.get());
    }
    db.execute("UPDATE scope_policy_meta SET version=version+1,"
               "imported_at=CURRENT_TIMESTAMP WHERE id=1");
    transaction.commit();
    return static_cast<int>(rules.size());
}

string local_date_offset(int days) {
    const time_t now = time(nullptr);
    if (now == static_cast<time_t>(-1))
        throw runtime_error("Could not read local date");
    const tm* local = localtime(&now);
    if (!local) throw runtime_error("Could not read local date");
    tm shifted = *local;
    shifted.tm_mday += days;
    shifted.tm_isdst = -1;
    if (mktime(&shifted) == static_cast<time_t>(-1))
        throw runtime_error("Could not calculate local date");
    char date[11];
    if (strftime(date, sizeof(date), "%Y-%m-%d", &shifted) == 0)
        throw runtime_error("Could not format local date");
    return date;
}

string today_local() { return local_date_offset(0); }

bool scope_confirmation_current(Database& db, int version,
                                const string& today) {
    if (version <= 0) return false;
    Statement query(db.raw(),
        "SELECT expires_on FROM scope_confirmations WHERE policy_version=?");
    sqlite3_bind_int(query.get(), 1, version);
    const int step = sqlite3_step(query.get());
    if (step == SQLITE_DONE) return false;
    if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
    const string expires = column_text(query.get(), 0);
    return valid_scope_date(expires) && expires >= today;
}

void confirm_scope_policy(Database& db, int version,
                          const string& source_reference,
                          const string& expires_on) {
    const string today = today_local();
    if (!valid_scope_date(expires_on) || expires_on < today)
        throw runtime_error("Scope confirmation expiry is invalid or past");
    if (expires_on > local_date_offset(7))
        throw runtime_error("Scope confirmation cannot last more than seven days");
    Transaction transaction(db);
    if (version != scope_policy_version(db))
        throw runtime_error("Scope policy version changed");
    const vector<ScopeRule> rules = load_scope_rules(db);
    if (rules.empty()) throw runtime_error("No scope policy to confirm");
    for (const ScopeRule& rule : rules) {
        validate_scope_rule(rule);
        if (rule.reviewed_on > today || rule.expires_on < expires_on)
            throw runtime_error("Confirmation outlasts a scope rule or predates its review");
    }
    Statement insert(db.raw(),
        "INSERT INTO scope_confirmations(policy_version,source_reference,"
        "expires_on) VALUES(?,?,?) "
        "ON CONFLICT(policy_version) DO UPDATE SET "
        "source_reference=excluded.source_reference, "
        "expires_on=excluded.expires_on, confirmed_at=CURRENT_TIMESTAMP");
    sqlite3_bind_int(insert.get(), 1, version);
    bind_text(insert.get(), 2, source_reference);
    bind_text(insert.get(), 3, expires_on);
    done(db, insert.get());
    transaction.commit();
    cout << "Scope policy " << version << " confirmed through " << expires_on << '\n';
}

void print_scope_status(Database& db) {
    const int version = scope_policy_version(db);
    const bool current = scope_confirmation_current(db, version, today_local());
    string source_reference;
    string expires_on;
    string confirmed_at;
    bool confirmed = false;
    {
        Statement query(db.raw(),
            "SELECT source_reference,expires_on,confirmed_at "
            "FROM scope_confirmations WHERE policy_version=?");
        sqlite3_bind_int(query.get(), 1, version);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            confirmed = true;
            source_reference = column_text(query.get(), 0);
            expires_on = column_text(query.get(), 1);
            confirmed_at = column_text(query.get(), 2);
        } else if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    cout << "{\"policy_version\":" << version
         << ",\"rule_count\":" << load_scope_rules(db).size()
         << ",\"confirmed\":" << (confirmed ? "true" : "false")
         << ",\"current\":" << (current ? "true" : "false")
         << ",\"source_reference\":" << json_escape(source_reference)
         << ",\"expires_on\":" << json_escape(expires_on)
         << ",\"confirmed_at\":" << json_escape(confirmed_at)
         << ",\"network_request_sent\":false}\n";
}

void print_scope_rules(Database& db) {
    const vector<ScopeRule> rules = load_scope_rules(db);
    cout << "{\"policy_version\":" << scope_policy_version(db)
         << ",\"rules\":[";
    for (size_t i = 0; i < rules.size(); ++i) {
        const ScopeRule& rule = rules[i];
        if (i) cout << ',';
        cout << "{\"id\":" << rule.id
             << ",\"effect\":" << json_escape(rule.effect)
             << ",\"origin\":" << json_escape(rule.origin)
             << ",\"path_prefix\":" << json_escape(rule.path_prefix)
             << ",\"methods\":" << json_escape(rule.methods)
             << ",\"source\":" << json_escape(rule.source)
             << ",\"reviewed_on\":" << json_escape(rule.reviewed_on)
             << ",\"expires_on\":" << json_escape(rule.expires_on) << '}';
    }
    cout << "],\"network_request_sent\":false}\n";
}

bool print_scope_check(Database& db, const string& method, const string& url) {
    const vector<ScopeRule> rules = load_scope_rules(db);
    ScopeDecision decision{false, "invalid target", 0};
    try {
        const ScopeTarget target = parse_scope_target(method, url);
        decision = evaluate_scope(rules, target, today_local());
    } catch (const exception& error) {
        decision.reason = error.what();
    }
    cout << "{\"allowed\":" << (decision.allowed ? "true" : "false")
         << ",\"reason\":" << json_escape(decision.reason)
         << ",\"policy_version\":" << scope_policy_version(db)
         << ",\"rule\":";
    const ScopeRule* matched = nullptr;
    for (const ScopeRule& rule : rules)
        if (rule.id == decision.rule_id) matched = &rule;
    if (matched) {
        cout << "{\"id\":" << matched->id
             << ",\"effect\":" << json_escape(matched->effect)
             << ",\"origin\":" << json_escape(matched->origin)
             << ",\"path_prefix\":" << json_escape(matched->path_prefix)
             << ",\"methods\":" << json_escape(matched->methods)
             << ",\"source\":" << json_escape(matched->source)
             << ",\"reviewed_on\":" << json_escape(matched->reviewed_on)
             << ",\"expires_on\":" << json_escape(matched->expires_on) << '}';
    } else cout << "null";
    cout << ",\"network_request_sent\":false}\n";
    return decision.allowed;
}

bool print_scope_batch(Database& db, const fs::path& path) {
    if (fs::file_size(path) > 2 * 1024 * 1024)
        throw runtime_error("Scope batch file is too large");
    const auto rows = read_csv(path);
    if (rows.empty() || rows[0].size() != 2 ||
        rows[0][0] != "method" || rows[0][1] != "url")
        throw runtime_error("Scope batch needs method,url columns");
    if (rows.size() < 2 || rows.size() > 1001)
        throw runtime_error("Scope batch needs 1 to 1000 requests");
    const vector<ScopeRule> rules = load_scope_rules(db);
    const int version = scope_policy_version(db);
    const string today = today_local();
    bool all_allowed = true;
    cout << "{\"offline_only\":true,\"policy_version\":" << version
         << ",\"decisions\":[";
    for (size_t i = 1; i < rows.size(); ++i) {
        if (i > 1) cout << ',';
        const auto& row = rows[i];
        const string method = row.size() == 2 && row[0].size() <= 16
            ? row[0] : "<invalid>";
        ScopeDecision decision{false, "invalid row", 0};
        string target_without_query = "<invalid>";
        if (row.size() == 2 && row[0].size() <= 16 &&
            row[1].size() <= 2048) {
            try {
                const ScopeTarget target = parse_scope_target(row[0], row[1]);
                target_without_query = target.scheme + "://" + target.host +
                    ":" + to_string(target.port) + target.path;
                decision = evaluate_scope(rules, target, today);
            } catch (const exception&) {
                decision.reason = "invalid target";
            }
        }
        if (!decision.allowed) all_allowed = false;
        cout << "{\"row\":" << i + 1
             << ",\"method\":" << json_escape(method)
             << ",\"target_without_query\":"
             << json_escape(target_without_query)
             << ",\"allowed\":" << (decision.allowed ? "true" : "false")
             << ",\"reason\":" << json_escape(decision.reason)
             << ",\"rule_id\":" << decision.rule_id << '}';
    }
    cout << "]}\n";
    return all_allowed;
}

string new_capability_token() {
    ifstream entropy("/dev/urandom", ios::binary);
    array<unsigned char, 32> bytes{};
    entropy.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    if (!entropy) throw runtime_error("Could not generate worker capability");
    const char* digits = "0123456789abcdef";
    string token;
    token.reserve(bytes.size() * 2);
    for (unsigned char byte : bytes) {
        token += digits[byte >> 4];
        token += digits[byte & 15];
    }
    return token;
}

bool same_capability(const string& expected, const string& supplied) {
    if (expected.size() != 64 || supplied.size() != 64) return false;
    unsigned int difference = 0;
    for (size_t i = 0; i < 64; ++i)
        difference |= static_cast<unsigned char>(expected[i] ^ supplied[i]);
    return difference == 0;
}

bool valid_live_capability(Database& db, int assignment_id, int version,
                           const string& token, const string& today) {
    Statement query(db.raw(),
        "SELECT policy_version,token,revoked,expires_on "
        "FROM broker_live_authorizations WHERE assignment_id=?");
    sqlite3_bind_int(query.get(), 1, assignment_id);
    const int step = sqlite3_step(query.get());
    if (step == SQLITE_DONE) return false;
    if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
    const string expiry = column_text(query.get(), 3);
    return sqlite3_column_int(query.get(), 0) == version &&
           sqlite3_column_int(query.get(), 2) == 0 &&
           valid_scope_date(expiry) && expiry >= today &&
           same_capability(column_text(query.get(), 1), token);
}

void set_broker_budget(Database& db, int assignment_id, int max_requests,
                       int max_per_minute) {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, assignment_id);
    const Work work = require_work(db, assignment.work);
    if (assignment.state != "active" || work.state != "assigned")
        throw runtime_error("Assignment is not active");
    const int version = scope_policy_version(db);
    if (version <= 0) throw runtime_error("Import scope before setting a budget");
    if (!scope_confirmation_current(db, version, today_local()))
        throw runtime_error("Confirm current scope before setting a budget");
    Statement insert(db.raw(),
        "INSERT INTO broker_limits(assignment_id,policy_version,max_requests,"
        "max_per_minute) VALUES(?,?,?,?)");
    sqlite3_bind_int(insert.get(), 1, assignment_id);
    sqlite3_bind_int(insert.get(), 2, version);
    sqlite3_bind_int(insert.get(), 3, max_requests);
    sqlite3_bind_int(insert.get(), 4, max_per_minute);
    done(db, insert.get());
    Statement capability(db.raw(),
        "INSERT INTO broker_capabilities(assignment_id,policy_version,token) "
        "VALUES(?,?,?)");
    sqlite3_bind_int(capability.get(), 1, assignment_id);
    sqlite3_bind_int(capability.get(), 2, version);
    bind_text(capability.get(), 3, new_capability_token());
    done(db, capability.get());
    transaction.commit();
    cout << "A" << assignment_id << " budget set to " << max_requests
         << " broker requests, " << max_per_minute << " per minute under policy "
         << version << '\n';
}

void revoke_broker_capability(Database& db, int assignment_id,
                              const string& reason) {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, assignment_id);
    Statement update(db.raw(),
        "UPDATE broker_capabilities SET revoked=1 "
        "WHERE assignment_id=? AND revoked=0");
    sqlite3_bind_int(update.get(), 1, assignment_id);
    done(db, update.get());
    int revoked = sqlite3_changes(db.raw());
    Statement live_update(db.raw(),
        "UPDATE broker_live_authorizations SET revoked=1 "
        "WHERE assignment_id=? AND revoked=0");
    sqlite3_bind_int(live_update.get(), 1, assignment_id);
    done(db, live_update.get());
    revoked += sqlite3_changes(db.raw());
    if (revoked == 0)
        throw runtime_error("No active worker capability to revoke");
    add_event(db, assignment.work, "capability_revoked", reason);
    transaction.commit();
    cout << "A" << assignment_id << " worker capability revoked\n";
}

void private_directory(const fs::path& path) {
    if (fs::is_symlink(path))
        throw runtime_error("Private directory cannot be a symlink");
    fs::create_directories(path);
    fs::permissions(path, fs::perms::owner_all, fs::perm_options::replace);
}

void write_private_file(const fs::path& path, const string& data) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
                        0600);
    if (fd < 0) throw runtime_error("Could not create private file: " + path.string());
    bool open_now = true;
    try {
        size_t written = 0;
        while (written < data.size()) {
            const ssize_t count = write(fd, data.data() + written,
                                        data.size() - written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) throw runtime_error("Could not write private file");
            written += static_cast<size_t>(count);
        }
        if (fsync(fd) != 0) throw runtime_error("Could not sync private file");
        const int close_result = close(fd);
        open_now = false;
        if (close_result != 0) throw runtime_error("Could not close private file");
    } catch (...) {
        if (open_now) close(fd);
        unlink(path.c_str());
        throw;
    }
}

void save_broker_packet(Database& db, const string& program, int assignment_id,
                         bool live = false, int approved_version = 0,
                         const string& reference = "", const string& expires_on = "") {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, assignment_id);
    const Work work = require_work(db, assignment.work);
    if (assignment.state != "active" || work.state != "assigned")
        throw runtime_error("Assignment is not active");
    int version = 0;
    string token;
    {
        Statement query(db.raw(),
            "SELECT policy_version,token,revoked FROM broker_capabilities "
            "WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        if (sqlite3_step(query.get()) != SQLITE_ROW)
            throw runtime_error("Set a broker budget before writing its packet");
        version = sqlite3_column_int(query.get(), 0);
        token = column_text(query.get(), 1);
        if (sqlite3_column_int(query.get(), 2) != 0)
            throw runtime_error("Assignment capability was revoked");
    }
    if (version != scope_policy_version(db))
        throw runtime_error("Assignment capability uses an old policy");
    if (!scope_confirmation_current(db, version, today_local()))
        throw runtime_error("Scope review is missing or expired");
    int max_requests = 0;
    int requests_used = 0;
    int per_minute = 0;
    {
        Statement budget(db.raw(),
            "SELECT max_requests,used_requests,max_per_minute "
            "FROM broker_limits WHERE assignment_id=? AND policy_version=?");
        sqlite3_bind_int(budget.get(), 1, assignment_id);
        sqlite3_bind_int(budget.get(), 2, version);
        if (sqlite3_step(budget.get()) != SQLITE_ROW)
            throw runtime_error("Current request budget is missing");
        max_requests = sqlite3_column_int(budget.get(), 0);
        requests_used = sqlite3_column_int(budget.get(), 1);
        per_minute = sqlite3_column_int(budget.get(), 2);
    }
    string review_expires_on;
    {
        Statement review(db.raw(),
            "SELECT expires_on FROM scope_confirmations WHERE policy_version=?");
        sqlite3_bind_int(review.get(), 1, version);
        if (sqlite3_step(review.get()) != SQLITE_ROW)
            throw runtime_error("Scope review is missing");
        review_expires_on = column_text(review.get(), 0);
    }
    const vector<ScopeRule> rules = load_scope_rules(db);
    if (rules.empty()) throw runtime_error("Scope policy has no rules");
    for (const ScopeRule& rule : rules) validate_scope_rule(rule);
    if (live) {
        const string today = today_local();
        if (approved_version != version)
            throw runtime_error("Live authorization policy version changed");
        if (!valid_text(reference, 500) || !valid_scope_date(expires_on) ||
            expires_on < today || expires_on > local_date_offset(7) ||
            expires_on > review_expires_on)
            throw runtime_error("Live authorization reference or expiry is invalid");
        if (requests_used >= max_requests)
            throw runtime_error("Live authorization requires remaining request budget");
        for (const ScopeRule& rule : rules)
            if (rule.reviewed_on > today || rule.expires_on < expires_on)
                throw runtime_error("Live authorization outlasts a scope rule");
        token = new_capability_token();
        Statement insert(db.raw(),
            "INSERT INTO broker_live_authorizations(assignment_id,policy_version,"
            "token,source_reference,expires_on) VALUES(?,?,?,?,?)");
        sqlite3_bind_int(insert.get(), 1, assignment_id);
        sqlite3_bind_int(insert.get(), 2, version);
        bind_text(insert.get(), 3, token);
        bind_text(insert.get(), 4, reference);
        bind_text(insert.get(), 5, expires_on);
        done(db, insert.get());
        add_event(db, assignment.work, "live_authorized", reference + "; expires " + expires_on);
    }
    const fs::path packet_directory = fs::path(".data") /
        (live ? "live_packets" : "packets");
    const fs::path capability_directory = fs::path(".data") /
        (live ? "live_capabilities" : "capabilities");
    private_directory(packet_directory);
    private_directory(capability_directory);
    const string stem = program + "-A" + to_string(assignment_id);
    const fs::path packet_path = packet_directory / (stem + ".json");
    const fs::path capability_path = capability_directory / (stem + ".token");
    int observation_id = 0;
    string question_text;
    {
        Statement question(db.raw(),
            "SELECT parent,text FROM items WHERE id=? AND kind='question'");
        sqlite3_bind_int(question.get(), 1, work.question);
        if (sqlite3_step(question.get()) != SQLITE_ROW)
            throw runtime_error("Work question is missing");
        observation_id = sqlite3_column_int(question.get(), 0);
        question_text = column_text(question.get(), 1);
    }
    string observation_text;
    string observation_source;
    {
        Statement observation(db.raw(),
            "SELECT text,detail FROM items WHERE id=? AND kind='observation'");
        sqlite3_bind_int(observation.get(), 1, observation_id);
        if (sqlite3_step(observation.get()) != SQLITE_ROW)
            throw runtime_error("Source observation is missing");
        observation_text = column_text(observation.get(), 0);
        observation_source = column_text(observation.get(), 1);
    }
    ostringstream packet;
    packet << "{\"offline_only\":" << (live ? "false" : "true")
           << ",\"execution_mode\":" << json_escape(live ? "live" : "simulated")
           << ",\"recorded_content_untrusted\":true,"
              "\"scope_rules_guidance_only\":true,\"assignment_id\":" << assignment_id
           << ",\"worker\":" << json_escape(assignment.worker)
           << ",\"policy_version\":" << version
           << ",\"scope_review_expires_on\":" << json_escape(review_expires_on)
           << ",\"broker_supported_methods\":[\"GET\",\"HEAD\"]"
           << ",\"request_budget\":{\"max_requests\":" << max_requests
           << ",\"used_requests\":" << requests_used
           << ",\"per_minute\":" << per_minute << '}'
           << ",\"task\":" << json_escape(work.task)
           << ",\"why\":" << json_escape(work.why)
           << ",\"question\":{\"id\":" << work.question
           << ",\"text\":" << json_escape(question_text)
           << "},\"observation\":{\"id\":" << observation_id
           << ",\"text\":" << json_escape(observation_text)
           << ",\"source\":" << json_escape(observation_source)
           << "}"
           << (live ? ",\"live_authorization\":{\"reference\":" + json_escape(reference) +
                      ",\"expires_on\":" + json_escape(expires_on) + "}" : "")
           << ",\"observed_assets_unverified\":";
    print_observed_asset_links(db, observation_id, packet);
    packet << ",\"tests\":[";
    {
        Statement tests(db.raw(),
            "SELECT t.id,t.text,t.detail,r.id,r.status,r.text,r.detail "
            "FROM items t LEFT JOIN items r ON r.parent=t.id AND r.kind='result' "
            "WHERE t.kind='test' AND t.parent=? ORDER BY t.id");
        sqlite3_bind_int(tests.get(), 1, work.question);
        bool first = true;
        int step = SQLITE_OK;
        while ((step = sqlite3_step(tests.get())) == SQLITE_ROW) {
            if (!first) packet << ',';
            first = false;
            packet << "{\"id\":" << sqlite3_column_int(tests.get(), 0)
                   << ",\"plan\":" << json_escape(column_text(tests.get(), 1))
                   << ",\"expected\":" << json_escape(column_text(tests.get(), 2))
                   << ",\"result\":";
            if (sqlite3_column_type(tests.get(), 3) == SQLITE_NULL) packet << "null";
            else packet << "{\"id\":" << sqlite3_column_int(tests.get(), 3)
                        << ",\"status\":" << json_escape(column_text(tests.get(), 4))
                        << ",\"note\":" << json_escape(column_text(tests.get(), 5))
                        << ",\"evidence\":" << json_escape(column_text(tests.get(), 6))
                        << '}';
            packet << '}';
        }
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    packet << "],\"followup_source\":";
    print_followup_source(db, work.id, packet);
    packet << ",\"scope_rules\":[";
    for (size_t i = 0; i < rules.size(); ++i) {
        const ScopeRule& rule = rules[i];
        if (i) packet << ',';
        packet << "{\"effect\":" << json_escape(rule.effect)
               << ",\"origin\":" << json_escape(rule.origin)
               << ",\"path_prefix\":" << json_escape(rule.path_prefix)
               << ",\"methods\":" << json_escape(rule.methods)
               << ",\"source\":" << json_escape(rule.source)
               << ",\"expires_on\":" << json_escape(rule.expires_on)
               << '}';
    }
    packet << "]}\n";
    const string packet_text = packet.str();
    if (packet_text.size() > 64 * 1024)
        throw runtime_error("Worker packet is too large");
    write_private_file(packet_path, packet_text);
    bool capability_written = false;
    try {
        write_private_file(capability_path, token + '\n');
        capability_written = true;
        transaction.commit();
    } catch (...) {
        unlink(packet_path.c_str());
        if (capability_written) unlink(capability_path.c_str());
        throw;
    }
    cout << "Saved private packet " << packet_path << '\n';
}

bool execute_broker_action(Database& db, int assignment_id,
                           const string& worker, int policy_version,
                           const string& method, const string& url,
                           const string& capability, bool require_capability,
                           bool live, ostream& output) {
    Transaction transaction(db);
    BrokerContext context{assignment_id, "", false, !require_capability,
                          scope_policy_version(db), false, false, 0, 0,
                          load_scope_rules(db), today_local()};
    context.scope_confirmed = scope_confirmation_current(
        db, context.policy_version, context.today);
    const time_t now = time(nullptr);
    if (now == static_cast<time_t>(-1))
        throw runtime_error("Could not read current time");
    {
        if (require_capability) {
            if (live) {
                context.capability_valid = valid_live_capability(
                    db, assignment_id, context.policy_version, capability, context.today);
            } else {
                Statement query(db.raw(),
                    "SELECT policy_version,token,revoked FROM broker_capabilities "
                    "WHERE assignment_id=?");
                sqlite3_bind_int(query.get(), 1, assignment_id);
                const int step = sqlite3_step(query.get());
                if (step == SQLITE_ROW) {
                    context.capability_valid =
                        sqlite3_column_int(query.get(), 0) == context.policy_version &&
                        sqlite3_column_int(query.get(), 2) == 0 &&
                        same_capability(column_text(query.get(), 1), capability);
                } else if (step != SQLITE_DONE) {
                    throw runtime_error(sqlite3_errmsg(db.raw()));
                }
            }
        }
    }
    {
        Statement query(db.raw(),
            "SELECT a.worker,a.state,w.state FROM assignments a "
            "JOIN work_items w ON w.id=a.work WHERE a.id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            context.assigned_worker = column_text(query.get(), 0);
            context.assignment_active =
                column_text(query.get(), 1) == "active" &&
                column_text(query.get(), 2) == "assigned";
        } else if (step != SQLITE_DONE) {
            throw runtime_error(sqlite3_errmsg(db.raw()));
        }
    }
    {
        Statement query(db.raw(),
            "SELECT policy_version,max_requests-used_requests,max_per_minute "
            "FROM broker_limits WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            context.budget_active = sqlite3_column_int(query.get(), 0) ==
                                    context.policy_version;
            context.requests_remaining = sqlite3_column_int(query.get(), 1);
            context.rate_remaining = sqlite3_column_int(query.get(), 2);
        } else if (step != SQLITE_DONE) {
            throw runtime_error(sqlite3_errmsg(db.raw()));
        }
    }
    {
        Statement query(db.raw(),
            "SELECT COUNT(*) FROM broker_request_log WHERE assignment_id=? "
            "AND sent_epoch>?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        sqlite3_bind_int64(query.get(), 2,
                           static_cast<sqlite3_int64>(now) - 60);
        if (sqlite3_step(query.get()) != SQLITE_ROW)
            throw runtime_error(sqlite3_errmsg(db.raw()));
        context.rate_remaining -= sqlite3_column_int(query.get(), 0);
    }
    const BrokerAction action{assignment_id, worker, policy_version, method, url};
    int fake_calls = 0;
    int audit_id = 0;
    optional<HttpResponse> http_response;
    string transport_error;
    const BrokerResult result = run_broker_action(action, context,
        [&](const BrokerAudit& record) {
            if (record.allowed) {
                Statement update(db.raw(),
                    "UPDATE broker_limits SET used_requests=used_requests+1 "
                    "WHERE assignment_id=? AND policy_version=? "
                    "AND used_requests<max_requests");
                sqlite3_bind_int(update.get(), 1, assignment_id);
                sqlite3_bind_int(update.get(), 2, context.policy_version);
                done(db, update.get());
                if (sqlite3_changes(db.raw()) != 1)
                    throw runtime_error("Request budget changed");
                Statement rate_log(db.raw(),
                    "INSERT INTO broker_request_log(assignment_id,sent_epoch) "
                    "VALUES(?,?)");
                sqlite3_bind_int(rate_log.get(), 1, assignment_id);
                sqlite3_bind_int64(rate_log.get(), 2,
                                   static_cast<sqlite3_int64>(now));
                done(db, rate_log.get());
            }
            Statement insert(db.raw(),
                "INSERT INTO broker_audit(assignment_id,worker,policy_version,"
                "method,target_without_query,allowed,reason,rule_id) "
                "VALUES(?,?,?,?,?,?,?,?)");
            sqlite3_bind_int(insert.get(), 1, record.assignment_id);
            bind_text(insert.get(), 2, record.worker);
            sqlite3_bind_int(insert.get(), 3, record.policy_version);
            bind_text(insert.get(), 4, record.method);
            bind_text(insert.get(), 5, record.target_without_query);
            sqlite3_bind_int(insert.get(), 6, record.allowed ? 1 : 0);
            bind_text(insert.get(), 7, record.reason);
            sqlite3_bind_int(insert.get(), 8, record.rule_id);
            done(db, insert.get());
            audit_id = static_cast<int>(sqlite3_last_insert_rowid(db.raw()));
            Statement mode(db.raw(),
                "INSERT INTO broker_audit_modes(audit_id,execution_mode) VALUES(?,?)");
            sqlite3_bind_int(mode.get(), 1, audit_id);
            bind_text(mode.get(), 2, live ? "live" : "simulated");
            done(db, mode.get());
            transaction.commit();
        },
        [&](const ScopeTarget& target) {
            if (!live) { ++fake_calls; return; }
            try { http_response = fetch_read_only_http(target, 4096); }
            catch (const exception& error) { transport_error = error.what(); }
        });
    if (result.allowed) {
        Transaction outcome_transaction(db);
        Statement insert(db.raw(),
            "INSERT INTO broker_transport_outcomes(audit_id,state,http_status,error) "
            "VALUES(?,?,?,?)");
        sqlite3_bind_int(insert.get(), 1, audit_id);
        bind_text(insert.get(), 2, !live ? "simulated" :
                  (http_response ? "completed" : "failed"));
        if (http_response) sqlite3_bind_int(insert.get(), 3,
                                            static_cast<int>(http_response->status));
        else sqlite3_bind_null(insert.get(), 3);
        bind_text(insert.get(), 4, live && !http_response
                  ? transport_error.substr(0, 200) : "");
        done(db, insert.get());
        outcome_transaction.commit();
    }
    output << "{\"allowed\":" << (result.allowed ? "true" : "false")
           << ",\"reason\":" << json_escape(result.reason)
           << ",\"execution_mode\":" << json_escape(live ? "live" : "simulated")
           << ",\"policy_version\":" << context.policy_version
           << ",\"audit_id\":" << audit_id
           << ",\"rule_id\":" << result.rule_id
           << ",\"fake_transport_called\":" << (fake_calls ? "true" : "false");
    if (!live) {
        output << ",\"network_request_sent\":false}\n";
        return result.allowed;
    }
    output << ",\"transport_status\":"
           << json_escape(!result.allowed ? "not_run" :
                          (http_response ? "completed" : "failed"));
    if (http_response) {
        output << ",\"http_status\":" << http_response->status
               << ",\"peer_ip\":" << json_escape(http_response->peer_ip)
               << ",\"content_type\":"
               << json_escape(http_response->content_type.substr(0, 128))
               << ",\"body_base64\":" << json_escape(base64_encode(http_response->body))
               << ",\"body_bytes\":" << http_response->body.size()
               << ",\"truncated\":" << (http_response->truncated ? "true" : "false")
               << ",\"network_request_sent\":true}\n";
    } else if (result.allowed) {
        output << ",\"transport_error\":"
               << json_escape(transport_error.empty() ? "HTTP transport failed" :
                              transport_error.substr(0, 200))
               << ",\"network_request_sent\":null}\n";
    } else {
        output << ",\"network_request_sent\":false}\n";
    }
    return result.allowed && http_response.has_value();
}

struct SocketProposal {
    BrokerAction action;
    string capability;
};

vector<string> socket_fields(const string& line) {
    vector<string> fields;
    size_t start = 0;
    while (true) {
        const size_t separator = line.find('\t', start);
        fields.push_back(line.substr(start, separator == string::npos
                                           ? string::npos : separator - start));
        if (separator == string::npos) break;
        start = separator + 1;
        if (fields.size() > 6) break;
    }
    if (fields.size() != 6)
        throw runtime_error("Invalid broker message fields");
    return fields;
}

SocketProposal parse_socket_action(const string& line) {
    const vector<string> fields = socket_fields(line);
    if (!valid_name(fields[1]))
        throw runtime_error("Invalid broker action fields");
    return {{record_id(fields[0], 'A'), fields[1],
             number_arg(fields[2], 0, INT_MAX, "policy version"),
             fields[3], fields[4]}, fields[5]};
}

string save_worker_report(Database& db, const string& line, bool live) {
    const vector<string> fields = socket_fields(line);
    if (fields[0] != "REPORT" || !valid_name(fields[2]) ||
        !valid_text(fields[4], 500))
        throw runtime_error("Invalid worker report fields");
    const int assignment_id = record_id(fields[1], 'A');
    const int version = number_arg(fields[3], 1, INT_MAX, "policy version");
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, assignment_id);
    const Work work = require_work(db, assignment.work);
    string reason;
    int report_id = 0;
    if (assignment.state != "active" || work.state != "assigned")
        reason = "assignment is not active";
    else if (assignment.worker != fields[2])
        reason = "worker does not own assignment";
    else if (version != scope_policy_version(db))
        reason = "policy version changed";
    else if (live && !scope_confirmation_current(db, version, today_local()))
        reason = "scope review missing or expired";
    else if (live) {
        if (!valid_live_capability(db, assignment_id, version, fields[5], today_local()))
            reason = "live worker authorization missing, expired, or invalid";
    }
    else {
        Statement capability(db.raw(),
            "SELECT policy_version,token,revoked FROM broker_capabilities "
            "WHERE assignment_id=?");
        sqlite3_bind_int(capability.get(), 1, assignment_id);
        const int step = sqlite3_step(capability.get());
        if (step == SQLITE_DONE) reason = "worker capability missing or invalid";
        else if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
        else if (sqlite3_column_int(capability.get(), 0) != version ||
                 sqlite3_column_int(capability.get(), 2) != 0 ||
                 !same_capability(column_text(capability.get(), 1), fields[5]))
            reason = "worker capability missing or invalid";
    }
    if (reason.empty()) {
        Statement count(db.raw(),
            "SELECT COUNT(*) FROM worker_reports WHERE assignment_id=?");
        sqlite3_bind_int(count.get(), 1, assignment_id);
        if (sqlite3_step(count.get()) != SQLITE_ROW)
            throw runtime_error(sqlite3_errmsg(db.raw()));
        if (sqlite3_column_int(count.get(), 0) >= 50)
            reason = "worker report limit reached";
    }
    if (reason.empty()) {
        Statement insert(db.raw(),
            "INSERT INTO worker_reports(assignment_id,worker,policy_version,note) "
            "VALUES(?,?,?,?)");
        sqlite3_bind_int(insert.get(), 1, assignment_id);
        bind_text(insert.get(), 2, fields[2]);
        sqlite3_bind_int(insert.get(), 3, version);
        bind_text(insert.get(), 4, fields[4]);
        done(db, insert.get());
        report_id = static_cast<int>(sqlite3_last_insert_rowid(db.raw()));
        Statement mode(db.raw(),
            "INSERT INTO worker_report_modes(report_id,execution_mode) VALUES(?,?)");
        sqlite3_bind_int(mode.get(), 1, report_id);
        bind_text(mode.get(), 2, live ? "live" : "simulated");
        done(db, mode.get());
    }
    transaction.commit();
    return string("{\"saved\":") + (reason.empty() ? "true" : "false") +
           (report_id ? ",\"report_id\":" + to_string(report_id) : "") +
           ",\"reason\":" + json_escape(reason.empty() ? "report saved" : reason) +
           ",\"execution_mode\":" + json_escape(live ? "live" : "simulated") +
           ",\"network_request_sent\":false}\n";
}

void serve_broker(Database& db, int max_actions, int idle_seconds, bool live) {
    private_directory(".data/broker_socket");
    serve_broker_actions(".data/broker_socket/bounty-trail-broker.sock", max_actions,
        idle_seconds,
        [&](const string& line) {
            const bool simulated_only = line.rfind("SIMULATED\t", 0) == 0;
            const bool live_only = line.rfind("LIVE\t", 0) == 0;
            if ((live && !live_only) || (!live && live_only))
                throw runtime_error("Worker execution mode does not match broker transport");
            const string action = simulated_only ? line.substr(10) :
                                  (live_only ? line.substr(5) : line);
            if (action.rfind("REPORT\t", 0) == 0)
                return save_worker_report(db, action, live);
            const SocketProposal proposal = parse_socket_action(action);
            ostringstream response;
            execute_broker_action(db, proposal.action.assignment_id,
                                  proposal.action.worker,
                                  proposal.action.policy_version,
                                  proposal.action.method, proposal.action.url,
                                  proposal.capability, true, live, response);
            return response.str();
        },
        [&]() {
            Statement insert(db.raw(),
                "INSERT INTO broker_protocol_audit(reason) "
                "VALUES('invalid or failed broker request')");
            done(db, insert.get());
        });
}

void promote_worker_report(Database& db, int report_id,
                           const string& reviewed_observation) {
    Transaction transaction(db);
    int assignment_id = 0;
    int question_id = 0;
    {
        Statement report(db.raw(),
            "SELECT r.assignment_id,w.question FROM worker_reports r "
            "JOIN assignments a ON a.id=r.assignment_id "
            "JOIN work_items w ON w.id=a.work WHERE r.id=?");
        sqlite3_bind_int(report.get(), 1, report_id);
        const int step = sqlite3_step(report.get());
        if (step == SQLITE_DONE)
            throw runtime_error("Worker report was not found");
        if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
        assignment_id = sqlite3_column_int(report.get(), 0);
        question_id = sqlite3_column_int(report.get(), 1);
    }
    {
        Statement existing(db.raw(),
            "SELECT observation_id FROM report_promotions WHERE report_id=?");
        sqlite3_bind_int(existing.get(), 1, report_id);
        const int step = sqlite3_step(existing.get());
        if (step == SQLITE_ROW)
            throw runtime_error("Worker report was already promoted");
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    int source_observation = 0;
    {
        Statement question(db.raw(),
            "SELECT parent FROM items WHERE id=? AND kind='question'");
        sqlite3_bind_int(question.get(), 1, question_id);
        const int step = sqlite3_step(question.get());
        if (step == SQLITE_DONE)
            throw runtime_error("Worker report question is missing");
        if (step != SQLITE_ROW) throw runtime_error(sqlite3_errmsg(db.raw()));
        source_observation = sqlite3_column_int(question.get(), 0);
    }
    const string source = "reviewed worker report P" + to_string(report_id) +
                          " from A" + to_string(assignment_id);
    const int observation = db.add("observation", 0, "noted",
                                    reviewed_observation, source);
    {
        Statement promotion(db.raw(),
            "INSERT INTO report_promotions(report_id,observation_id) VALUES(?,?)");
        sqlite3_bind_int(promotion.get(), 1, report_id);
        sqlite3_bind_int(promotion.get(), 2, observation);
        done(db, promotion.get());
    }
    {
        Statement links(db.raw(),
            "INSERT OR IGNORE INTO asset_observations(asset,observation) "
            "SELECT asset,? FROM asset_observations WHERE observation=?");
        sqlite3_bind_int(links.get(), 1, observation);
        sqlite3_bind_int(links.get(), 2, source_observation);
        done(db, links.get());
    }
    transaction.commit();
    cout << "O" << observation << " added from worker report P"
         << report_id << '\n';
}

void print_followups(Database& db, int assignment_id = 0) {
    Statement query(db.raw(),
        "SELECT f.id,f.report_id,r.assignment_id,f.question,f.task,f.why,f.accounts,"
        "f.state,f.review_reference,f.child_work,COALESCE(m.execution_mode,'legacy'),r.note "
        "FROM followup_proposals f JOIN worker_reports r ON r.id=f.report_id "
        "LEFT JOIN worker_report_modes m ON m.report_id=r.id "
        "WHERE (?=0 OR r.assignment_id=?) ORDER BY f.id");
    sqlite3_bind_int(query.get(), 1, assignment_id);
    sqlite3_bind_int(query.get(), 2, assignment_id);
    cout << '[';
    bool first = true;
    int step = SQLITE_OK;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        if (!first) cout << ',';
        first = false;
        cout << "{\"id\":" << sqlite3_column_int(query.get(), 0)
             << ",\"report_id\":" << sqlite3_column_int(query.get(), 1)
             << ",\"assignment_id\":" << sqlite3_column_int(query.get(), 2)
             << ",\"question\":" << json_escape(column_text(query.get(), 3))
             << ",\"task\":" << json_escape(column_text(query.get(), 4))
             << ",\"why\":" << json_escape(column_text(query.get(), 5))
             << ",\"accounts_needed\":" << sqlite3_column_int(query.get(), 6)
             << ",\"state\":" << json_escape(column_text(query.get(), 7))
             << ",\"review_reference\":" << json_escape(column_text(query.get(), 8))
             << ",\"child_work\":";
        if (sqlite3_column_type(query.get(), 9) == SQLITE_NULL) cout << "null";
        else cout << sqlite3_column_int(query.get(), 9);
        cout << ",\"execution_mode\":" << json_escape(column_text(query.get(), 10))
             << ",\"source_note\":" << json_escape(column_text(query.get(), 11))
             << ",\"content_untrusted\":true}";
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    cout << "]\n";
}

void propose_followup(Database& db, int report_id, const string& question,
                      const string& task, const string& why, int accounts) {
    Transaction transaction(db);
    Statement source(db.raw(), "SELECT id FROM worker_reports WHERE id=?");
    sqlite3_bind_int(source.get(), 1, report_id);
    if (sqlite3_step(source.get()) != SQLITE_ROW)
        throw runtime_error("Worker report was not found");
    Statement existing(db.raw(),
        "SELECT id,question,task,why,accounts FROM followup_proposals WHERE report_id=?");
    sqlite3_bind_int(existing.get(), 1, report_id);
    const int step = sqlite3_step(existing.get());
    int id = 0;
    if (step == SQLITE_ROW) {
        if (column_text(existing.get(), 1) != question || column_text(existing.get(), 2) != task ||
            column_text(existing.get(), 3) != why || sqlite3_column_int(existing.get(), 4) != accounts)
            throw runtime_error("That report already has a different follow-up proposal");
        id = sqlite3_column_int(existing.get(), 0);
    } else {
        if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
        Statement insert(db.raw(),
            "INSERT INTO followup_proposals(report_id,question,task,why,accounts) VALUES(?,?,?,?,?)");
        sqlite3_bind_int(insert.get(), 1, report_id);
        bind_text(insert.get(), 2, question);
        bind_text(insert.get(), 3, task);
        bind_text(insert.get(), 4, why);
        sqlite3_bind_int(insert.get(), 5, accounts);
        done(db, insert.get());
        id = static_cast<int>(sqlite3_last_insert_rowid(db.raw()));
    }
    transaction.commit();
    cout << "F" << id << " saved for review\n";
}

void accept_followup(Database& db, int id, const string& reference,
                     const string& observation, int priority, int accounts) {
    Transaction transaction(db);
    Statement proposal(db.raw(),
        "SELECT f.report_id,f.question,f.task,f.why,f.state,f.review_reference,"
        "f.reviewed_observation,f.priority,f.reviewed_accounts,f.child_work,"
        "r.assignment_id FROM followup_proposals f JOIN worker_reports r ON r.id=f.report_id "
        "WHERE f.id=?");
    sqlite3_bind_int(proposal.get(), 1, id);
    if (sqlite3_step(proposal.get()) != SQLITE_ROW)
        throw runtime_error("Follow-up proposal was not found");
    const string state = column_text(proposal.get(), 4);
    if (state == "accepted") {
        if (column_text(proposal.get(), 5) != reference ||
            column_text(proposal.get(), 6) != observation ||
            sqlite3_column_int(proposal.get(), 7) != priority ||
            sqlite3_column_int(proposal.get(), 8) != accounts)
            throw runtime_error("Follow-up was already accepted with different review settings");
        cout << "W" << sqlite3_column_int(proposal.get(), 9) << " already queued from F" << id << '\n';
        transaction.commit();
        return;
    }
    if (state != "pending") throw runtime_error("Follow-up is no longer pending");
    const int report = sqlite3_column_int(proposal.get(), 0);
    const Assignment parent = require_assignment(db, sqlite3_column_int(proposal.get(), 10));
    if (parent.state != "finished")
        throw runtime_error("Finish the source assignment for review before accepting a follow-up");
    const Work parent_work = require_work(db, parent.work);
    const vector<Item> items = db.items();
    const Item* parent_question = find_item(items, parent_work.question);
    if (!parent_question) throw runtime_error("Source question is missing");
    const int noted = db.add("observation", 0, "noted", observation,
        "reviewed follow-up F" + to_string(id) + " from P" + to_string(report) + "; " + reference);
    const int question = db.add("question", noted, "open", column_text(proposal.get(), 1));
    const int work = queue_work_locked(db, question, priority, accounts,
        column_text(proposal.get(), 2), column_text(proposal.get(), 3));
    Statement links(db.raw(),
        "INSERT OR IGNORE INTO asset_observations(asset,observation) "
        "SELECT asset,? FROM asset_observations WHERE observation=?");
    sqlite3_bind_int(links.get(), 1, noted);
    sqlite3_bind_int(links.get(), 2, parent_question->parent);
    done(db, links.get());
    Statement update(db.raw(),
        "UPDATE followup_proposals SET state='accepted',review_reference=?,reviewed_observation=?,"
        "priority=?,reviewed_accounts=?,child_work=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?");
    bind_text(update.get(), 1, reference);
    bind_text(update.get(), 2, observation);
    sqlite3_bind_int(update.get(), 3, priority);
    sqlite3_bind_int(update.get(), 4, accounts);
    sqlite3_bind_int(update.get(), 5, work);
    sqlite3_bind_int(update.get(), 6, id);
    done(db, update.get());
    add_event(db, work, "followup_reviewed", "F" + to_string(id) + " from A" + to_string(parent.id));
    add_event(db, parent.work, "followup_accepted", "F" + to_string(id) + " -> W" + to_string(work));
    transaction.commit();
    cout << "W" << work << " queued from F" << id << " after review\n";
}

void reject_followup(Database& db, int id, const string& reason) {
    Transaction transaction(db);
    Statement query(db.raw(), "SELECT state,review_reference FROM followup_proposals WHERE id=?");
    sqlite3_bind_int(query.get(), 1, id);
    if (sqlite3_step(query.get()) != SQLITE_ROW) throw runtime_error("Follow-up was not found");
    if (column_text(query.get(), 0) == "rejected" && column_text(query.get(), 1) == reason) {
        transaction.commit();
        cout << "F" << id << " already rejected\n";
        return;
    }
    if (column_text(query.get(), 0) != "pending") throw runtime_error("Follow-up is no longer pending");
    Statement update(db.raw(),
        "UPDATE followup_proposals SET state='rejected',review_reference=?,"
        "reviewed_at=CURRENT_TIMESTAMP WHERE id=?");
    bind_text(update.get(), 1, reason);
    sqlite3_bind_int(update.get(), 2, id);
    done(db, update.get());
    transaction.commit();
    cout << "F" << id << " rejected\n";
}

void print_worker_reports(Database& db, int assignment_id) {
    require_assignment(db, assignment_id);
    Statement query(db.raw(),
        "SELECT r.id,r.worker,r.policy_version,r.note,r.created,p.observation_id,"
        "COALESCE(m.execution_mode,'legacy') "
        "FROM worker_reports r LEFT JOIN report_promotions p ON p.report_id=r.id "
        "LEFT JOIN worker_report_modes m ON m.report_id=r.id "
        "WHERE r.assignment_id=? ORDER BY r.id");
    sqlite3_bind_int(query.get(), 1, assignment_id);
    cout << '[';
    int step = SQLITE_OK;
    bool first = true;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        if (!first) cout << ',';
        first = false;
        cout << "{\"id\":" << sqlite3_column_int(query.get(), 0)
             << ",\"assignment_id\":" << assignment_id
             << ",\"worker\":" << json_escape(column_text(query.get(), 1))
             << ",\"policy_version\":" << sqlite3_column_int(query.get(), 2)
             << ",\"note\":" << json_escape(column_text(query.get(), 3))
             << ",\"created\":" << json_escape(column_text(query.get(), 4))
             << ",\"promoted_observation_id\":";
        if (sqlite3_column_type(query.get(), 5) == SQLITE_NULL) cout << "null";
        else cout << sqlite3_column_int(query.get(), 5);
        cout << ",\"execution_mode\":" << json_escape(column_text(query.get(), 6)) << '}';
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    cout << "]\n";
}

void print_broker_audit(Database& db, int assignment_id) {
    Statement query(db.raw(),
        "SELECT a.id,a.worker,a.policy_version,a.method,a.target_without_query,"
        "a.allowed,a.reason,a.rule_id,a.created,"
        "COALESCE(o.state,CASE WHEN a.allowed=0 THEN 'not_run' ELSE 'pending' END),"
        "o.http_status,COALESCE(o.error,''),COALESCE(m.execution_mode,'legacy') "
        "FROM broker_audit a LEFT JOIN broker_transport_outcomes o ON o.audit_id=a.id "
        "LEFT JOIN broker_audit_modes m ON m.audit_id=a.id "
        "WHERE a.assignment_id=? ORDER BY a.id");
    sqlite3_bind_int(query.get(), 1, assignment_id);
    cout << '[';
    int step = SQLITE_OK;
    bool first = true;
    while ((step = sqlite3_step(query.get())) == SQLITE_ROW) {
        if (!first) cout << ',';
        first = false;
        cout << "{\"id\":" << sqlite3_column_int(query.get(), 0)
             << ",\"assignment_id\":" << assignment_id
             << ",\"worker\":" << json_escape(column_text(query.get(), 1))
             << ",\"policy_version\":" << sqlite3_column_int(query.get(), 2)
             << ",\"method\":" << json_escape(column_text(query.get(), 3))
             << ",\"target_without_query\":"
             << json_escape(column_text(query.get(), 4))
             << ",\"allowed\":"
             << (sqlite3_column_int(query.get(), 5) ? "true" : "false")
             << ",\"reason\":" << json_escape(column_text(query.get(), 6))
             << ",\"rule_id\":" << sqlite3_column_int(query.get(), 7)
             << ",\"created\":" << json_escape(column_text(query.get(), 8))
             << ",\"transport_status\":" << json_escape(column_text(query.get(), 9))
             << ",\"http_status\":";
        if (sqlite3_column_type(query.get(), 10) == SQLITE_NULL) cout << "null";
        else cout << sqlite3_column_int(query.get(), 10);
        cout << ",\"transport_error\":" << json_escape(column_text(query.get(), 11))
             << ",\"execution_mode\":" << json_escape(column_text(query.get(), 12))
             << '}';
    }
    if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    cout << "]\n";
}

bool owned_private_directory(const fs::path& path) {
    struct stat status{};
    return lstat(path.c_str(), &status) == 0 && S_ISDIR(status.st_mode) &&
           status.st_uid == geteuid() && (status.st_mode & 0777) == 0700;
}

bool private_regular_file(const fs::path& path, uintmax_t max_size) {
    if (!owned_private_directory(path.parent_path()) ||
        !owned_private_directory(path.parent_path().parent_path()))
        return false;
    struct stat status{};
    return lstat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode) &&
           status.st_uid == geteuid() && (status.st_mode & 0777) == 0600 &&
           status.st_size > 0 && static_cast<uintmax_t>(status.st_size) <= max_size;
}

void print_broker_status(Database& db, const string& program, int assignment_id) {
    Transaction transaction(db);
    const Assignment assignment = require_assignment(db, assignment_id);
    const Work work = require_work(db, assignment.work);
    const int current_policy = scope_policy_version(db);
    const bool scope_confirmed = scope_confirmation_current(
        db, current_policy, today_local());
    int budget_policy = 0;
    int max_requests = 0;
    int used_requests = 0;
    int per_minute = 0;
    bool budget_configured = false;
    {
        Statement query(db.raw(),
            "SELECT policy_version,max_requests,used_requests,max_per_minute "
            "FROM broker_limits WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            budget_configured = true;
            budget_policy = sqlite3_column_int(query.get(), 0);
            max_requests = sqlite3_column_int(query.get(), 1);
            used_requests = sqlite3_column_int(query.get(), 2);
            per_minute = sqlite3_column_int(query.get(), 3);
        } else if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    bool capability_configured = false;
    bool capability_revoked = false;
    int capability_policy = 0;
    string capability_token;
    {
        Statement query(db.raw(),
            "SELECT policy_version,revoked,token FROM broker_capabilities "
            "WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            capability_configured = true;
            capability_policy = sqlite3_column_int(query.get(), 0);
            capability_revoked = sqlite3_column_int(query.get(), 1) != 0;
            capability_token = column_text(query.get(), 2);
        } else if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    const time_t now = time(nullptr);
    if (now == static_cast<time_t>(-1))
        throw runtime_error("Could not read current time");
    int recent_requests = 0;
    {
        Statement query(db.raw(),
            "SELECT COUNT(*) FROM broker_request_log WHERE assignment_id=? "
            "AND sent_epoch>?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        sqlite3_bind_int64(query.get(), 2,
                           static_cast<sqlite3_int64>(now) - 60);
        if (sqlite3_step(query.get()) != SQLITE_ROW)
            throw runtime_error(sqlite3_errmsg(db.raw()));
        recent_requests = sqlite3_column_int(query.get(), 0);
    }
    int report_count = 0;
    {
        Statement query(db.raw(),
            "SELECT COUNT(*) FROM worker_reports WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        if (sqlite3_step(query.get()) != SQLITE_ROW)
            throw runtime_error(sqlite3_errmsg(db.raw()));
        report_count = sqlite3_column_int(query.get(), 0);
    }
    const string stem = program + "-A" + to_string(assignment_id);
    const fs::path packet_path = fs::path(".data/packets") / (stem + ".json");
    const fs::path token_path = fs::path(".data/capabilities") / (stem + ".token");
    const bool packet_present = private_regular_file(packet_path, 64 * 1024);
    const bool token_present = private_regular_file(token_path, 65);
    bool token_matches = false;
    if (token_present && capability_configured) {
        ifstream file(token_path, ios::binary);
        string supplied((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        if (file.good() || file.eof()) {
            if (supplied.size() == 65 && supplied.back() == '\n') supplied.pop_back();
            token_matches = same_capability(capability_token, supplied);
        }
    }
    bool rules_current = false;
    try {
        const vector<ScopeRule> rules = load_scope_rules(db);
        rules_current = !rules.empty();
        const string today = today_local();
        for (const ScopeRule& rule : rules) {
            validate_scope_rule(rule);
            if (rule.reviewed_on > today || rule.expires_on < today)
                rules_current = false;
        }
    } catch (const exception&) { rules_current = false; }
    vector<string> blockers;
    if (assignment.state != "active" || work.state != "assigned")
        blockers.push_back("assignment_inactive");
    if (!scope_confirmed) blockers.push_back("scope_review_missing_or_expired");
    if (!rules_current) blockers.push_back("scope_rules_missing_or_expired");
    if (!budget_configured) blockers.push_back("budget_missing");
    else if (budget_policy != current_policy) blockers.push_back("budget_policy_stale");
    else if (used_requests >= max_requests) blockers.push_back("budget_exhausted");
    else if (recent_requests >= per_minute) blockers.push_back("rate_limit_active");
    if (!capability_configured) blockers.push_back("capability_missing");
    else if (capability_policy != current_policy)
        blockers.push_back("capability_policy_stale");
    else if (capability_revoked) blockers.push_back("capability_revoked");
    if (!packet_present) blockers.push_back("packet_missing_or_unsafe");
    if (!token_present || !token_matches)
        blockers.push_back("capability_file_missing_or_invalid");
    bool live_configured = false;
    bool live_revoked = false;
    bool live_policy_current = false;
    bool live_authorization_current = false;
    bool live_token_matches = false;
    string live_reference;
    string live_expiry;
    {
        Statement query(db.raw(),
            "SELECT policy_version,token,source_reference,expires_on,revoked "
            "FROM broker_live_authorizations WHERE assignment_id=?");
        sqlite3_bind_int(query.get(), 1, assignment_id);
        const int step = sqlite3_step(query.get());
        if (step == SQLITE_ROW) {
            live_configured = true;
            live_policy_current = sqlite3_column_int(query.get(), 0) == current_policy;
            const string live_token = column_text(query.get(), 1);
            live_reference = column_text(query.get(), 2);
            live_expiry = column_text(query.get(), 3);
            live_revoked = sqlite3_column_int(query.get(), 4) != 0;
            live_authorization_current = live_policy_current && !live_revoked &&
                valid_scope_date(live_expiry) && live_expiry >= today_local();
            const fs::path live_path = fs::path(".data/live_capabilities") / (stem + ".token");
            if (private_regular_file(live_path, 65)) {
                ifstream file(live_path, ios::binary);
                string supplied((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
                if (file.good() || file.eof()) {
                    if (supplied.size() == 65 && supplied.back() == '\n') supplied.pop_back();
                    live_token_matches = same_capability(live_token, supplied);
                }
            }
        } else if (step != SQLITE_DONE) throw runtime_error(sqlite3_errmsg(db.raw()));
    }
    const bool live_ready = assignment.state == "active" && work.state == "assigned" &&
        scope_confirmed && rules_current && budget_configured &&
        budget_policy == current_policy && used_requests < max_requests &&
        recent_requests < per_minute && live_authorization_current && live_token_matches &&
        private_regular_file(fs::path(".data/live_packets") / (stem + ".json"), 64 * 1024);
    transaction.commit();
    cout << "{\"assignment_id\":" << assignment_id
         << ",\"worker\":" << json_escape(assignment.worker)
         << ",\"assignment_active\":"
         << (assignment.state == "active" && work.state == "assigned"
             ? "true" : "false")
         << ",\"current_policy_version\":" << current_policy
         << ",\"scope_confirmed\":" << (scope_confirmed ? "true" : "false")
         << ",\"worker_report_count\":" << report_count
         << ",\"worker_setup_ready\":" << (blockers.empty() ? "true" : "false")
         << ",\"readiness_blockers\":[";
    for (size_t i = 0; i < blockers.size(); ++i) {
        if (i) cout << ',';
        cout << json_escape(blockers[i]);
    }
    cout << ']'
         << ",\"budget\":{\"configured\":"
         << (budget_configured ? "true" : "false")
         << ",\"policy_version\":" << budget_policy
         << ",\"policy_current\":"
         << (budget_configured && budget_policy == current_policy ? "true" : "false")
         << ",\"max_requests\":" << max_requests
         << ",\"used_requests\":" << used_requests
         << ",\"remaining_requests\":" << max(0, max_requests - used_requests)
         << ",\"per_minute\":" << per_minute
         << ",\"used_last_60_seconds\":" << recent_requests
         << ",\"remaining_last_60_seconds\":" << max(0, per_minute - recent_requests)
         << "},\"capability\":{\"configured\":"
         << (capability_configured ? "true" : "false")
         << ",\"revoked\":" << (capability_revoked ? "true" : "false")
         << ",\"policy_current\":"
         << (capability_configured && capability_policy == current_policy
             ? "true" : "false") << '}'
         << ",\"live_authorization\":{\"configured\":" << (live_configured ? "true" : "false")
         << ",\"policy_current\":" << (live_policy_current ? "true" : "false")
         << ",\"revoked\":" << (live_revoked ? "true" : "false")
         << ",\"current\":" << (live_authorization_current ? "true" : "false")
         << ",\"reference\":" << json_escape(live_reference)
         << ",\"expires_on\":" << json_escape(live_expiry) << '}'
         << ",\"live_worker_setup_ready\":" << (live_ready ? "true" : "false") << "}\n";
}

int import_routes(Database& db, const fs::path& path, const string& host) {
    const auto rows = read_csv(path);
    const string selected_host = lowercase(host);
    if (rows.empty()) throw runtime_error("CSV is empty");
    map<string, size_t> columns;
    for (size_t i = 0; i < rows[0].size(); ++i) columns[rows[0][i]] = i;
    for (const string& field : {"host", "method", "route", "statuses"})
        if (!columns.count(field)) throw runtime_error("Missing CSV column: " + field);
    vector<Item> existing = db.items();
    int count = 0;
    db.execute("BEGIN IMMEDIATE");
    try {
        for (size_t i = 1; i < rows.size(); ++i) {
            const auto& row = rows[i];
            const size_t last = max({columns["host"], columns["method"],
                                     columns["route"], columns["statuses"]});
            if (row.size() <= last || lowercase(row[columns["host"]]) != selected_host)
                continue;
            const string text = row[columns["method"]] + " " + selected_host +
                                row[columns["route"]];
            const string detail = "HAR Route Map; statuses: " + row[columns["statuses"]];
            if (!valid_text(text) || !valid_text(detail)) continue;
            const int asset = save_asset(db, "route", text, "HAR Route Map");
            int observation_id = 0;
            for (const Item& item : existing)
                if (item.kind == "observation" && item.text == text &&
                    item.detail.rfind("HAR Route Map;", 0) == 0)
                    observation_id = item.id;
            if (!observation_id) {
                observation_id = db.add("observation", 0, "noted", text, detail);
                existing.push_back({observation_id, "observation", 0, "noted",
                                    text, detail, ""});
                ++count;
            }
            link_asset_observation(db, asset, observation_id);
        }
        db.execute("COMMIT");
    } catch (...) {
        db.execute("ROLLBACK");
        throw;
    }
    return count;
}

void print_coverage(const vector<Item>& items) {
    map<string, int> counts;
    for (const Item& item : items) ++counts[item.kind];
    cout << "Scope notes: " << counts["scope"]
         << " | observations: " << counts["observation"]
         << " | questions: " << counts["question"]
         << " | tests: " << counts["test"]
         << " | results: " << counts["result"] << '\n';
    map<string, int> states;
    for (const Item& item : items)
        if (item.kind == "question") ++states[question_state(item, items)];
    cout << "Questions: " << states["untested"] << " untested, "
         << states["in progress"] << " in progress, "
         << states["blocked"] << " blocked, "
         << states["investigate"] << " investigate, "
         << states["checked"] << " checked\n";
    for (const Item& item : items) {
        if (item.kind != "question") continue;
        const string state = question_state(item, items);
        if (state != "checked")
            cout << label(item) << " [" << state << "] " << item.text << '\n';
    }
}

void print_candidates(const vector<Item>& items) {
    cout << "{\"verified_findings\":false,\"candidates\":[";
    bool first = true;
    for (const Item& result : items) {
        if (result.kind != "result" || result.status != "unexpected") continue;
        const Item* test = find_item(items, result.parent);
        const Item* question = test ? find_item(items, test->parent) : nullptr;
        const Item* observation = question ? find_item(items, question->parent) : nullptr;
        if (!test || test->kind != "test" || !question ||
            question->kind != "question" || !observation ||
            observation->kind != "observation")
            throw runtime_error("Unexpected result has an incomplete record");
        if (!first) cout << ',';
        first = false;
        cout << "{\"result_id\":" << result.id
             << ",\"note\":" << json_escape(result.text)
             << ",\"evidence\":" << json_escape(result.detail)
             << ",\"test_id\":" << test->id
             << ",\"test\":" << json_escape(test->text)
             << ",\"expected\":" << json_escape(test->detail)
             << ",\"question_id\":" << question->id
             << ",\"question\":" << json_escape(question->text)
             << ",\"observation_id\":" << observation->id
             << ",\"observation\":" << json_escape(observation->text)
             << '}';
    }
    cout << "]}\n";
}

void print_handoff(const vector<Item>& items) {
    cout << "# Research handoff\n\n## Scope notes\n";
    for (const Item& item : items)
        if (item.kind == "scope") cout << "- " << item.text << '\n';
    cout << "\n## Open directions\n";
    int open = 0;
    for (const Item& question : items) {
        if (question.kind != "question") continue;
        const string state = question_state(question, items);
        if (state == "checked") continue;
        ++open;
        cout << "- " << label(question) << " [" << state << "] "
             << question.text << '\n';
        const Item* observation = find_item(items, question.parent);
        if (observation) cout << "  From " << label(*observation)
                              << ": " << observation->text << '\n';
        for (const Item& test : items) {
            if (test.kind != "test" || test.parent != question.id) continue;
            cout << "  " << label(test) << ": " << test.text
                 << " (expected: " << test.detail << ")\n";
            for (const Item& result : items)
                if (result.kind == "result" && result.parent == test.id)
                    cout << "    " << result.status << ": " << result.text
                         << (result.detail.empty() ? "" : " [" + result.detail + "]")
                         << '\n';
        }
    }
    if (open == 0) cout << "- No open questions recorded.\n";
    cout << "\n## Observations without questions\n";
    for (const Item& observation : items) {
        if (observation.kind != "observation") continue;
        const bool linked = any_of(items.begin(), items.end(), [&](const Item& item) {
            return item.kind == "question" && item.parent == observation.id;
        });
        if (!linked) cout << "- " << label(observation) << ": "
                          << observation.text << '\n';
    }
}

void print_json(const vector<Item>& items) {
    cout << "[\n";
    for (size_t i = 0; i < items.size(); ++i) {
        const Item& item = items[i];
        cout << "  {\"id\":" << item.id
             << ",\"kind\":" << json_escape(item.kind)
             << ",\"parent\":" << (item.parent ? to_string(item.parent) : "null")
             << ",\"status\":" << json_escape(item.status)
             << ",\"text\":" << json_escape(item.text)
             << ",\"detail\":" << json_escape(item.detail)
             << ",\"created\":" << json_escape(item.created) << "}"
             << (i + 1 < items.size() ? "," : "") << '\n';
    }
    cout << "]\n";
}

void usage() {
    cout << "Bounty Trail: local research records; explicit live broker available\n"
         << "  bounty-trail init <program>\n"
         << "  bounty-trail scope <program> <rule-or-policy-note>\n"
         << "  bounty-trail observe <program> <note> [source]\n"
         << "  bounty-trail ask <program> <O-id> <question>\n"
         << "  bounty-trail plan <program> <Q-id> <test> <expected-result>\n"
         << "  bounty-trail result <program> <T-id> "
            "<expected|unexpected|blocked|inconclusive> <note> [evidence-path]\n"
         << "  bounty-trail import-routes <program> <routes.csv> <exact-host>\n"
         << "  bounty-trail scope-import <program> <policy.csv>\n"
         << "  bounty-trail scope-confirm <program> <policy-version> <brief-reference> <expires-on>\n"
         << "  bounty-trail scope-status <program>\n"
         << "  bounty-trail scope-rules <program>\n"
         << "  bounty-trail scope-check <program> <METHOD> <http(s)-url>\n"
         << "  bounty-trail scope-batch <program> <requests.csv>\n"
         << "  bounty-trail broker-budget <program> <A-id> <max-requests> <per-minute>\n"
         << "  bounty-trail broker-packet <program> <A-id>\n"
         << "  bounty-trail broker-live-authorize <program> <A-id> <policy-version> <review-reference> <expires-on>\n"
         << "  bounty-trail broker-revoke <program> <A-id> <reason>\n"
         << "  bounty-trail broker-simulate <program> <A-id> <worker> <policy-version> <METHOD> <http(s)-url>\n"
         << "  bounty-trail broker-serve-once <program>\n"
         << "  bounty-trail broker-serve <program> <max-actions-1-100> [idle-seconds-1-300]\n"
         << "  bounty-trail broker-serve-live <program> <max-actions-1-100> [idle-seconds-1-300]\n"
         << "  bounty-trail broker-audit <program> <A-id>\n"
         << "  bounty-trail broker-reports <program> <A-id>\n"
         << "  bounty-trail report-promote <program> <P-id> <reviewed-observation>\n"
         << "  bounty-trail followup-propose <program> <P-id> <question> <task> <why> <accounts-0-2>\n"
         << "  bounty-trail followups <program> [A-id]\n"
         << "  bounty-trail followup-accept <program> <F-id> <review-reference> <reviewed-observation> <priority-1-5> <accounts-0-2>\n"
         << "  bounty-trail followup-reject <program> <F-id> <reason>\n"
         << "  bounty-trail broker-status <program> <A-id>\n"
         << "  bounty-trail asset-add <program> <host|route|repository|other> <locator> <source>\n"
         << "  bounty-trail assets <program>\n"
         << "  bounty-trail asset-link <program> <X-id> <O-id>\n"
         << "  bounty-trail asset-map <program>\n"
         << "  bounty-trail asset-gaps <program>\n"
         << "  bounty-trail queue <program> <Q-id> <priority-1-5> <accounts-needed-0-2> <task> <why>\n"
         << "  bounty-trail backlog <program>\n"
         << "  bounty-trail dispatch <program> <worker> <accounts-available-0-2> [request-key]\n"
         << "  bounty-trail packet <program> <A-id>\n"
         << "  bounty-trail finish <program> <A-id> <done|review|blocked> <summary> [evidence-reference]\n"
         << "  bounty-trail release <program> <A-id> <reason>\n"
         << "  bounty-trail requeue <program> <W-id> <reason>\n"
         << "  bounty-trail history <program> <W-id>\n"
         << "  bounty-trail coverage <program>\n"
         << "  bounty-trail candidates <program>\n"
         << "  bounty-trail handoff <program>\n"
         << "  bounty-trail export-json <program>\n";
}

int main(int argc, char* argv[]) {
    if (argc == 2 && string(argv[1]) == "--help") {
        usage();
        return 0;
    }
    if (argc < 3 || !valid_name(argv[2])) {
        usage();
        return 1;
    }
    const string command = argv[1];
    const string name = argv[2];
    const fs::path path = fs::path(".data") / (name + ".db");
    try {
        if (command == "init" && argc == 3) {
            fs::create_directories(".data");
            if (fs::exists(path)) throw runtime_error("Project already exists");
            Database db(path, true);
            const int migrated = import_legacy(db, fs::path(".data") / (name + ".md"));
            cout << "Started " << path;
            if (migrated) cout << " (imported " << migrated << " legacy notes)";
            cout << '\n';
            return 0;
        }
        if (!fs::exists(path)) throw runtime_error("Project not found; run init first");
        Database db(path, false);
        vector<Item> items = db.items();
        if (command == "scope" && argc == 4 && valid_text(argv[3])) {
            cout << "S" << db.add("scope", 0, "noted", argv[3]) << " added\n";
        } else if (command == "observe" && (argc == 4 || argc == 5) &&
                   valid_text(argv[3]) &&
                   (argc == 4 || valid_text(argv[4], 200))) {
            cout << "O" << db.add("observation", 0, "noted", argv[3],
                                   argc == 5 ? argv[4] : "manual") << " added\n";
        } else if (command == "ask" && argc == 5 && valid_text(argv[4])) {
            const Item& parent = require_item(items, argv[3], "observation");
            cout << "Q" << db.add("question", parent.id, "open", argv[4])
                 << " added\n";
        } else if (command == "plan" && argc == 6 &&
                   valid_text(argv[4]) && valid_text(argv[5])) {
            const Item& parent = require_item(items, argv[3], "question");
            cout << "T" << db.add("test", parent.id, "planned", argv[4], argv[5])
                 << " added\n";
        } else if (command == "result" && (argc == 6 || argc == 7) &&
                   valid_text(argv[5]) &&
                   (argc == 6 || valid_text(argv[6], 500))) {
            const string status = argv[4];
            if (status != "expected" && status != "unexpected" &&
                status != "blocked" && status != "inconclusive")
                throw runtime_error("Invalid result status");
            const Item& parent = require_item(items, argv[3], "test");
            cout << "R" << db.add("result", parent.id, status, argv[5],
                                   argc == 7 ? argv[6] : "") << " added\n";
        } else if (command == "import-routes" && argc == 5 &&
                   valid_host(argv[4])) {
            cout << "Imported " << import_routes(db, argv[3], argv[4])
                 << " routes\n";
        } else if (command == "scope-import" && argc == 4) {
            cout << "Imported " << import_scope_policy(db, argv[3])
                 << " scope rules\n";
        } else if (command == "scope-confirm" && argc == 6 &&
                   valid_text(argv[4], 500)) {
            confirm_scope_policy(db,
                number_arg(argv[3], 1, INT_MAX, "policy version"),
                argv[4], argv[5]);
        } else if (command == "scope-status" && argc == 3) {
            print_scope_status(db);
        } else if (command == "scope-rules" && argc == 3) {
            print_scope_rules(db);
        } else if (command == "scope-check" && argc == 5) {
            return print_scope_check(db, argv[3], argv[4]) ? 0 : 2;
        } else if (command == "scope-batch" && argc == 4) {
            return print_scope_batch(db, argv[3]) ? 0 : 2;
        } else if (command == "broker-budget" && argc == 6) {
            set_broker_budget(db, record_id(argv[3], 'A'),
                number_arg(argv[4], 1, 10000, "request budget"),
                number_arg(argv[5], 1, 120, "requests per minute"));
        } else if (command == "broker-packet" && argc == 4) {
            save_broker_packet(db, name, record_id(argv[3], 'A'));
        } else if (command == "broker-live-authorize" && argc == 7 &&
                   valid_text(argv[5], 500)) {
            save_broker_packet(db, name, record_id(argv[3], 'A'), true,
                number_arg(argv[4], 1, INT_MAX, "policy version"), argv[5], argv[6]);
        } else if (command == "broker-revoke" && argc == 5 &&
                   valid_text(argv[4], 500)) {
            revoke_broker_capability(db, record_id(argv[3], 'A'), argv[4]);
        } else if (command == "broker-simulate" && argc == 8 &&
                   valid_name(argv[4])) {
            return execute_broker_action(db, record_id(argv[3], 'A'), argv[4],
                number_arg(argv[5], 0, INT_MAX, "policy version"),
                argv[6], argv[7], "", false, false, cout) ? 0 : 2;
        } else if (command == "broker-serve-once" && argc == 3) {
            serve_broker(db, 1, 10, false);
        } else if (command == "broker-serve" && (argc == 4 || argc == 5)) {
            serve_broker(db,
                number_arg(argv[3], 1, 100, "maximum broker actions"),
                argc == 5 ? number_arg(argv[4], 1, 300, "broker idle seconds") : 60,
                false);
        } else if (command == "broker-serve-live" && (argc == 4 || argc == 5)) {
            serve_broker(db,
                number_arg(argv[3], 1, 100, "maximum broker actions"),
                argc == 5 ? number_arg(argv[4], 1, 300, "broker idle seconds") : 60,
                true);
        } else if (command == "broker-audit" && argc == 4) {
            print_broker_audit(db, record_id(argv[3], 'A'));
        } else if (command == "broker-reports" && argc == 4) {
            print_worker_reports(db, record_id(argv[3], 'A'));
        } else if (command == "report-promote" && argc == 5 &&
                   valid_text(argv[4])) {
            promote_worker_report(db, record_id(argv[3], 'P'), argv[4]);
        } else if (command == "broker-status" && argc == 4) {
            print_broker_status(db, name, record_id(argv[3], 'A'));
        } else if (command == "asset-add" && argc == 6 &&
                   valid_text(argv[4]) && valid_text(argv[5], 500)) {
            const string kind = argv[3];
            if (kind != "host" && kind != "route" && kind != "repository" &&
                kind != "other") throw runtime_error("Invalid asset kind");
            cout << "X" << save_asset(db, kind, argv[4], argv[5])
                 << " observed\n";
        } else if (command == "assets" && argc == 3) {
            print_assets(db);
        } else if (command == "asset-link" && argc == 5) {
            const int asset = record_id(argv[3], 'X');
            const Item& observation = require_item(items, argv[4], "observation");
            link_asset_observation(db, asset, observation.id);
            cout << "X" << asset << " linked to O" << observation.id << '\n';
        } else if (command == "asset-map" && argc == 3) {
            print_asset_map(db, items);
        } else if (command == "asset-gaps" && argc == 3) {
            print_asset_gaps(db, items);
        } else if (command == "queue" && argc == 8 &&
                   valid_text(argv[6]) && valid_text(argv[7])) {
            const Item& question = require_item(items, argv[3], "question");
            const int priority = number_arg(argv[4], 1, 5, "priority");
            const int accounts = number_arg(argv[5], 0, 2, "accounts needed");
            cout << "W" << queue_work(db, question.id, priority, accounts,
                                      argv[6], argv[7]) << " queued\n";
        } else if (command == "followup-propose" && argc == 8 &&
                   valid_text(argv[4]) && valid_text(argv[5]) && valid_text(argv[6])) {
            propose_followup(db, record_id(argv[3], 'P'), argv[4], argv[5], argv[6],
                             number_arg(argv[7], 0, 2, "accounts needed"));
        } else if (command == "followups" && (argc == 3 || argc == 4)) {
            print_followups(db, argc == 4 ? record_id(argv[3], 'A') : 0);
        } else if (command == "followup-accept" && argc == 8 &&
                   valid_text(argv[4], 500) && valid_text(argv[5])) {
            accept_followup(db, record_id(argv[3], 'F'), argv[4], argv[5],
                            number_arg(argv[6], 1, 5, "priority"),
                            number_arg(argv[7], 0, 2, "accounts needed"));
        } else if (command == "followup-reject" && argc == 5 && valid_text(argv[4], 500)) {
            reject_followup(db, record_id(argv[3], 'F'), argv[4]);
        } else if (command == "backlog" && argc == 3) {
            print_backlog(db, items);
        } else if (command == "dispatch" && (argc == 5 || argc == 6) && valid_name(argv[3]) &&
                   (argc == 5 || valid_name(argv[5]))) {
            dispatch_work(db, argv[3], number_arg(argv[4], 0, 2, "accounts available"),
                          argc == 6 ? argv[5] : "");
        } else if (command == "packet" && argc == 4) {
            print_packet(db, items, record_id(argv[3], 'A'));
        } else if (command == "finish" && (argc == 6 || argc == 7) &&
                   valid_text(argv[5]) &&
                   (argc == 6 || valid_text(argv[6], 500))) {
            const string outcome = argv[4];
            if (outcome != "done" && outcome != "review" && outcome != "blocked")
                throw runtime_error("Invalid work outcome");
            finish_work(db, items, record_id(argv[3], 'A'), outcome, argv[5],
                        argc == 7 ? argv[6] : "");
        } else if (command == "release" && argc == 5 && valid_text(argv[4])) {
            release_work(db, record_id(argv[3], 'A'), argv[4]);
        } else if (command == "requeue" && argc == 5 && valid_text(argv[4])) {
            requeue_work(db, record_id(argv[3], 'W'), argv[4]);
        } else if (command == "history" && argc == 4) {
            print_history(db, record_id(argv[3], 'W'));
        } else if (command == "coverage" && argc == 3) {
            print_coverage(items);
        } else if (command == "candidates" && argc == 3) {
            print_candidates(items);
        } else if (command == "handoff" && argc == 3) {
            print_handoff(items);
        } else if (command == "export-json" && argc == 3) {
            print_json(items);
        } else {
            usage();
            return 1;
        }
    } catch (const exception& error) {
        cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
