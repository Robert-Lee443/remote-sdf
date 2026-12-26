#include "net.hpp"
#include "wire.hpp"
#include <algorithm>

namespace {
using namespace rsdf;

// Stage output until the complete reply and its operation-specific size agree.
int call(uint16_t port, uint8_t op, const uint8_t* data, size_t n,
         uint8_t* out, size_t expected, const uint8_t* key = nullptr,
         const uint8_t* signature = nullptr) noexcept {
    if (!port || (!data && n) || (!out && expected)) return RSDF_INVALID;
    const size_t prefix = key ? 96 : 0;
    if (n > max_body - prefix) return RSDF_TOO_LARGE;
    try {
        Network network;
        Socket socket;
        Channel peer(socket);
        peer.dial(port);
        const auto request = header(op, n + prefix);
        peer.write(request.data(), request.size());
        if (key) {
            peer.write(key, 32);
            peer.write(signature, 64);
        }
        peer.write(data, n);
        Header response{};
        peer.read(response.data(), response.size());
        const auto status = response[3];
        const size_t size = read32(response.data() + 4);
        if (!valid(response) || status > RSDF_CRYPTO_ERROR ||
            size != (status == RSDF_OK ? expected : 0)) return RSDF_IO_ERROR;
        if (size) {
            Bytes buffer(size);
            peer.read(buffer.data(), size);
            std::copy(buffer.begin(), buffer.end(), out);
        }
        return status;
    } catch (...) {
        // No C++ exception may cross the C ABI.
        return RSDF_IO_ERROR;
    }
}
} // namespace

int rsdf_digest(uint16_t port, uint8_t algorithm, const uint8_t* data,
                size_t len, uint8_t out[32]) {
    if (algorithm != RSDF_SHA256 && algorithm != RSDF_SM3) return RSDF_UNSUPPORTED;
    return call(port, algorithm, data, len, out, 32);
}

int rsdf_random(uint16_t port, uint8_t* out, size_t len) {
    if (!len || len > rsdf::max_random) return RSDF_INVALID;
    uint8_t count[4];
    rsdf::write32(count, len);
    return call(port, rsdf::random_op, count, sizeof(count), out, len);
}

int rsdf_verify(uint16_t port, const uint8_t key[32], const uint8_t signature[64],
                const uint8_t* data, size_t len) {
    if (!key || !signature) return RSDF_INVALID;
    return call(port, rsdf::verify_op, data, len, nullptr, 0, key, signature);
}
