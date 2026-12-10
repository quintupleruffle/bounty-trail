#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <climits>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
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
        const int flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0);
        if (sqlite3_open_v2(path.string().c_str(), &db_, flags, nullptr) != SQLITE_OK) {
            const string message = db_ ? sqlite3_errmsg(db_) : "Could not open database";
            if (db_) sqlite3_close(db_);
            throw runtime_error(message);
        }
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
    }
    ~Database() { sqlite3_close(db_); }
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

bool valid_text(const string& value, size_t limit = 1000) {
    if (value.empty() || value.size() > limit) return false;
    return none_of(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 32 || ch == 127;
    });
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
    for (unsigned char ch : input) {
        if (ch == '"' || ch == '\\') {
            output += '\\';
            output += static_cast<char>(ch);
        } else if (ch < 32) {
            output += "\\u00";
            output += hex[ch >> 4];
            output += hex[ch & 15];
        } else {
            output += static_cast<char>(ch);
        }
    }
    return output + '"';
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
        } else if (ch != '\r') {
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
            bool duplicate = false;
            for (const Item& item : existing)
                if (item.kind == "observation" && item.text == text &&
                    item.detail.rfind("HAR Route Map;", 0) == 0)
                    duplicate = true;
            if (duplicate) continue;
            const int id = db.add("observation", 0, "noted", text, detail);
            existing.push_back({id, "observation", 0, "noted", text, detail, ""});
            ++count;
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
    cout << "Bounty Trail: local research records, no live requests\n"
         << "  bounty-trail init <program>\n"
         << "  bounty-trail scope <program> <rule-or-policy-note>\n"
         << "  bounty-trail observe <program> <note> [source]\n"
         << "  bounty-trail ask <program> <O-id> <question>\n"
         << "  bounty-trail plan <program> <Q-id> <test> <expected-result>\n"
         << "  bounty-trail result <program> <T-id> "
            "<expected|unexpected|blocked|inconclusive> <note> [evidence-path]\n"
         << "  bounty-trail import-routes <program> <routes.csv> <exact-host>\n"
         << "  bounty-trail coverage <program>\n"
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
        } else if (command == "coverage" && argc == 3) {
            print_coverage(items);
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
