#include "broker_socket.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

using namespace std;

namespace {

class Fd {
public:
    explicit Fd(int value) : value_(value) {
        if (value_ < 0) throw runtime_error(strerror(errno));
    }
    ~Fd() { close(value_); }
    int get() const { return value_; }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
private:
    int value_;
};

class BoundSocket {
public:
    explicit BoundSocket(string path) : path_(std::move(path)) {}
    ~BoundSocket() { if (bound_) unlink(path_.c_str()); }
    void bound() { bound_ = true; }
private:
    string path_;
    bool bound_ = false;
};

string read_action(int fd) {
    string line;
    const auto deadline = chrono::steady_clock::now() + chrono::seconds(5);
    while (line.size() < 4096) {
        if (chrono::steady_clock::now() >= deadline)
            throw runtime_error("Broker request timed out");
        char ch = 0;
        const ssize_t count = recv(fd, &ch, 1, 0);
        if (count == 0) throw runtime_error("Worker closed the socket early");
        if (count < 0) {
            if (errno == EINTR) continue;
            throw runtime_error(strerror(errno));
        }
        if (ch == '\n') return line;
        const unsigned char byte = static_cast<unsigned char>(ch);
        if ((byte < 32 && ch != '\t') || byte == 127)
            throw runtime_error("Invalid broker request framing");
        line += ch;
    }
    throw runtime_error("Broker request is too long");
}

void write_all(int fd, const string& response) {
    size_t sent = 0;
    while (sent < response.size()) {
#ifdef MSG_NOSIGNAL
        const int flags = MSG_NOSIGNAL;
#else
        const int flags = 0;
#endif
        const ssize_t count = send(fd, response.data() + sent,
                                   response.size() - sent, flags);
        if (count < 0) {
            if (errno == EINTR) continue;
            throw runtime_error(strerror(errno));
        }
        if (count == 0) throw runtime_error("Worker closed during broker response");
        sent += static_cast<size_t>(count);
    }
}

void set_socket_limits(int fd, int receive_seconds, int send_seconds) {
    const timeval receive_timeout{receive_seconds, 0};
    const timeval send_timeout{send_seconds, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                   &receive_timeout, sizeof(receive_timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                   &send_timeout, sizeof(send_timeout)) != 0)
        throw runtime_error("Could not set broker socket timeouts");
#ifdef SO_NOSIGPIPE
    const int no_sigpipe = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE,
                   &no_sigpipe, sizeof(no_sigpipe)) != 0)
        throw runtime_error("Could not disable broker socket SIGPIPE");
#endif
}

}  // namespace

void serve_broker_actions(const string& socket_path, int max_actions,
                          int idle_seconds,
                          const SocketActionHandler& handle,
                          const SocketErrorHandler& record_error) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socket_path.empty() || socket_path.size() >= sizeof(address.sun_path))
        throw runtime_error("Broker socket path is too long");
    if (max_actions < 1 || max_actions > 100)
        throw runtime_error("Broker action limit must be between 1 and 100");
    if (idle_seconds < 1 || idle_seconds > 300)
        throw runtime_error("Broker idle limit must be between 1 and 300 seconds");
    memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);

    Fd listener(socket(AF_UNIX, SOCK_STREAM, 0));
    BoundSocket cleanup(socket_path);
    const mode_t old_mask = umask(077);
    const int bound = ::bind(listener.get(), reinterpret_cast<sockaddr*>(&address),
                             sizeof(address));
    umask(old_mask);
    if (bound != 0) throw runtime_error(strerror(errno));
    cleanup.bound();
    if (chmod(socket_path.c_str(), 0600) != 0)
        throw runtime_error(strerror(errno));
    if (listen(listener.get(), 1) != 0)
        throw runtime_error(strerror(errno));

    for (int handled = 0; handled < max_actions; ++handled) {
        pollfd ready{listener.get(), POLLIN, 0};
        const int poll_result = poll(&ready, 1, idle_seconds * 1000);
        if (poll_result == 0 && handled > 0) return;
        if (poll_result <= 0 || !(ready.revents & POLLIN))
            throw runtime_error("No broker action arrived");
        Fd client(accept(listener.get(), nullptr, nullptr));
        set_socket_limits(client.get(), 5, 15);
        string response;
        try {
            response = handle(read_action(client.get()));
        } catch (const exception&) {
            try { record_error(); } catch (const exception&) {}
            response = "{\"allowed\":false,\"reason\":\"broker request failed\","
                       "\"fake_transport_called\":false,"
                       "\"network_request_sent\":false}\n";
        }
        if (response.size() > 8192 || response.empty() || response.back() != '\n')
            throw runtime_error("Invalid broker response");
        write_all(client.get(), response);
    }
}

string send_one_broker_action(const string& socket_path,
                              const string& request) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socket_path.empty() || socket_path.size() >= sizeof(address.sun_path) ||
        request.empty() || request.size() > 4095 ||
        request.find_first_of("\r\n\0", 0, 3) != string::npos)
        throw runtime_error("Invalid broker client request");
    memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
    Fd client(socket(AF_UNIX, SOCK_STREAM, 0));
    set_socket_limits(client.get(), 15, 5);
    if (connect(client.get(), reinterpret_cast<sockaddr*>(&address),
                sizeof(address)) != 0)
        throw runtime_error(strerror(errno));
    write_all(client.get(), request + '\n');
    string response;
    const auto deadline = chrono::steady_clock::now() + chrono::seconds(15);
    while (response.size() < 8192) {
        if (chrono::steady_clock::now() >= deadline)
            throw runtime_error("Broker response timed out");
        char ch = 0;
        const ssize_t count = recv(client.get(), &ch, 1, 0);
        if (count == 0) throw runtime_error("Broker closed without a decision");
        if (count < 0) {
            if (errno == EINTR) continue;
            throw runtime_error(strerror(errno));
        }
        response += ch;
        if (ch == '\n') return response;
    }
    throw runtime_error("Broker decision is too long");
}
