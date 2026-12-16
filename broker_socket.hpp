#ifndef BOUNTY_TRAIL_BROKER_SOCKET_HPP
#define BOUNTY_TRAIL_BROKER_SOCKET_HPP

#include <functional>
#include <string>

using SocketActionHandler = std::function<std::string(const std::string&)>;
using SocketErrorHandler = std::function<void()>;

void serve_one_broker_action(const std::string& socket_path,
                             const SocketActionHandler& handle,
                             const SocketErrorHandler& record_error);
std::string send_one_broker_action(const std::string& socket_path,
                                   const std::string& request);

#endif
