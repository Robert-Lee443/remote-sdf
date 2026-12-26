#pragma once
#include <chrono>
#include <cstdint>
#include <stdexcept>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace rsdf {
#ifdef _WIN32
using Handle = SOCKET;
constexpr auto invalid = INVALID_SOCKET;
inline bool pending() {
    const int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEINTR;
}
using AddrLen = int;
#else
using Handle = int;
constexpr int invalid = -1;
inline bool pending() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS || errno == EINTR;
}
using AddrLen = socklen_t;
#endif

inline void require(bool success) {
    if (!success) throw std::runtime_error("socket operation failed or timed out");
}

class Network {
public:
    Network() {
#ifdef _WIN32
        WSADATA info{};
        require(WSAStartup(MAKEWORD(2, 2), &info) == 0);
#endif
    }
    ~Network() {
#ifdef _WIN32
        WSACleanup();
#endif
    }
    Network(const Network&) = delete;
    Network& operator=(const Network&) = delete;
};

struct Socket {
    const Handle fd;
    explicit Socket(Handle socket_fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP))
        : fd(socket_fd) { require(fd != invalid); }
    ~Socket() {
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

inline sockaddr_in loopback(uint16_t port) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return addr;
}

// A single deadline covers partial reads, writes and client connection setup.
class Channel {
    using Clock = std::chrono::steady_clock;
    const Handle fd;
    const Clock::time_point deadline = Clock::now() + std::chrono::seconds(3);

    void wait(bool writing) const {
        for (;;) {
            const auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
            require(left.count() > 0);
#ifdef _WIN32
            WSAPOLLFD p{};
#else
            pollfd p{};
#endif
            p.fd = fd;
            p.events = writing ? POLLOUT : POLLIN;
#ifdef _WIN32
            const int rc = WSAPoll(&p, 1, static_cast<int>(left.count()));
#else
            const int rc = poll(&p, 1, static_cast<int>(left.count()));
#endif
            if (rc < 0 && pending()) continue;
            require(rc > 0 && (p.revents & p.events));
            return;
        }
    }

public:
    explicit Channel(const Socket& socket) : fd(socket.fd) {
#ifdef _WIN32
        u_long enabled = 1;
        require(ioctlsocket(fd, FIONBIO, &enabled) == 0);
#else
        int flags = fcntl(fd, F_GETFL);
        require(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
#endif
    }

    void dial(uint16_t port) const {
        auto addr = loopback(port);
        if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) return;
        require(pending());
        wait(true);
        int error = 0;
        AddrLen len = sizeof(error);
        require(getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error),
                           &len) == 0 && error == 0);
    }

    void read(uint8_t* data, size_t n) const {
        while (n) {
            wait(false);
            auto count = recv(fd, reinterpret_cast<char*>(data), static_cast<int>(n), 0);
            if (count < 0 && pending()) continue;
            require(count > 0);
            data += count;
            n -= count;
        }
    }

    void write(const uint8_t* data, size_t n) const {
#ifdef _WIN32
        constexpr int flags = 0;
#else
        constexpr int flags = MSG_NOSIGNAL;
#endif
        while (n) {
            wait(true);
            auto count = send(fd, reinterpret_cast<const char*>(data), static_cast<int>(n), flags);
            if (count < 0 && pending()) continue;
            require(count > 0);
            data += count;
            n -= count;
        }
    }
};
} // namespace rsdf
