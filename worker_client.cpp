#include "broker_socket.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

using namespace std;

bool simple_field(const string& value, size_t limit) {
    return !value.empty() && value.size() <= limit &&
        all_of(value.begin(), value.end(), [](unsigned char ch) {
            return ch >= 33 && ch <= 126 && ch != '\t';
        });
}

bool note_field(const string& value) {
    return !value.empty() && value.size() <= 500 &&
        all_of(value.begin(), value.end(), [](unsigned char ch) {
            return ch >= 32 && ch != 127 && ch != '\t';
        });
}

string read_capability(const string& path) {
    ifstream input(path, ios::binary);
    if (!input) throw runtime_error("Worker capability file is missing");
    array<char, 66> buffer{};
    input.read(buffer.data(), buffer.size());
    if (input.gcount() > 65)
        throw runtime_error("Worker capability file is invalid");
    string token(buffer.data(), static_cast<size_t>(input.gcount()));
    if (token.size() == 65 && token.back() == '\n') token.pop_back();
    if (token.size() != 64 ||
        !all_of(token.begin(), token.end(), [](unsigned char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        })) throw runtime_error("Worker capability file is invalid");
    return token;
}

int main(int argc, char* argv[]) {
    if (argc != 6) {
        cerr << "usage: bounty-trail-worker <A-id> <worker> <policy-version> "
                "<GET|HEAD> <http(s)-url>\n"
                "   or: bounty-trail-worker report <A-id> <worker> "
                "<policy-version> <note>\n";
        return 1;
    }
    try {
        const char* socket_path = getenv("BOUNTY_TRAIL_BROKER_SOCKET");
        const char* capability_path = getenv("BOUNTY_TRAIL_CAPABILITY_FILE");
        if (!socket_path || !capability_path || !*socket_path || !*capability_path)
            throw runtime_error("Broker socket and capability file are required");
        const bool report = string(argv[1]) == "report";
        const string assignment = argv[report ? 2 : 1];
        const string worker = argv[report ? 3 : 2];
        const string version = argv[report ? 4 : 3];
        if (!simple_field(assignment, 16) || !simple_field(worker, 64) ||
            !simple_field(version, 10))
            throw runtime_error("Invalid worker action fields");
        const string token = read_capability(capability_path);
        string request;
        if (report) {
            const string note = argv[5];
            if (!note_field(note)) throw runtime_error("Invalid worker report note");
            request = "REPORT\t" + assignment + '\t' + worker + '\t' +
                      version + '\t' + note + '\t' + token;
        } else {
            const string method = argv[4];
            const string url = argv[5];
            if ((method != "GET" && method != "HEAD") ||
                !simple_field(url, 2048))
                throw runtime_error("Invalid worker action fields");
            request = assignment + '\t' + worker + '\t' + version +
                      '\t' + method + '\t' + url + '\t' + token;
        }
        const char* simulated = getenv("BOUNTY_TRAIL_REQUIRE_SIMULATED");
        const char* selected_mode = getenv("BOUNTY_TRAIL_EXECUTION_MODE");
        const string mode = selected_mode ? selected_mode : "";
        const bool require_simulated = simulated && string(simulated) == "1";
        if ((!mode.empty() && mode != "simulated" && mode != "live") ||
            (require_simulated && mode == "live"))
            throw runtime_error("Invalid or conflicting worker execution mode");
        if (mode == "live") request = "LIVE\t" + request;
        else if (require_simulated || mode == "simulated") request = "SIMULATED\t" + request;
        const string response = send_one_broker_action(socket_path, request);
        cout << response;
        const bool accepted = response.rfind(report ? "{\"saved\":true,"
                                                : "{\"allowed\":true,", 0) == 0;
        const bool transport_failed =
            response.find("\"transport_status\":\"failed\"") != string::npos;
        return accepted && !transport_failed ? 0 : 2;
    } catch (const exception& error) {
        cerr << "Worker request failed: " << error.what() << '\n';
        return 1;
    }
}
