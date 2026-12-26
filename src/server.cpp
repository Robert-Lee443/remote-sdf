#include "net.hpp"
#include "wire.hpp"
#include <charconv>
#include <iostream>
#include <string_view>

namespace rsdf {
Result receive(const Channel& peer) {
    Header h{};
    peer.read(h.data(), h.size());
    if (!valid(h)) return {RSDF_INVALID};
    const size_t n = read32(h.data() + 4);
    if (n > max_body) return {RSDF_TOO_LARGE};
    Bytes body(n);
    peer.read(body.data(), body.size());
    return execute(h[3], body);
}

void serve(uint16_t port) {
    Network network;
    Socket listener;
    auto addr = loopback(port);
    auto* raw = reinterpret_cast<sockaddr*>(&addr);
    AddrLen size = sizeof(addr);
    require(bind(listener.fd, raw, size) == 0);
    require(listen(listener.fd, 16) == 0);
    require(getsockname(listener.fd, raw, &size) == 0);
    std::cout << "READY " << ntohs(addr.sin_port) << std::endl;
    for (;;) {
        const auto fd = accept(listener.fd, nullptr, nullptr);
        if (fd == invalid && pending()) continue;
        Socket connection(fd);
        try {
            Channel peer(connection);
            auto result = receive(peer);
            const auto h = header(result.status, result.data.size());
            peer.write(h.data(), h.size());
            peer.write(result.data.data(), result.data.size());
        } catch (const std::runtime_error&) {
            // Isolate incomplete frames and disconnected clients. Never log body bytes.
            continue;
        }
    }
}
} // namespace rsdf

int main(int argc, char** argv) {
    uint16_t port = 0;
    if (argc == 2) {
        const std::string_view arg(argv[1]);
        const auto end = arg.data() + arg.size();
        const auto parsed = std::from_chars(arg.data(), end, port);
        if (parsed.ec != std::errc{} || parsed.ptr != end) argc = 0;
    }
    if (argc != 2) {
        std::cerr << "Usage: rsdf-server PORT (0 selects an available port)\n";
        return 2;
    }
    try {
        rsdf::serve(port);
    } catch (const std::exception& e) {
        std::cerr << "rsdf-server: " << e.what() << '\n';
        return 1;
    }
}
