#pragma once
#include "rsdf.h"
#include <array>
#include <cstdint>
#include <vector>

namespace rsdf {
using Bytes = std::vector<uint8_t>;
using Header = std::array<uint8_t, 8>;
constexpr size_t max_body = 1u << 20;
constexpr size_t max_random = 4096;
constexpr uint8_t random_op = 3, verify_op = 4;

inline uint32_t read32(const uint8_t* p) {
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) |
           (uint32_t{p[2]} << 8) | p[3];
}

inline void write32(uint8_t* p, size_t n) {
    for (int i = 3; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(n);
        n >>= 8;
    }
}

inline Header header(uint8_t code, size_t size) {
    Header h{'R', 'S', 1, code};
    write32(h.data() + 4, size);
    return h;
}

inline bool valid(const Header& h) {
    return h[0] == 'R' && h[1] == 'S' && h[2] == 1;
}

struct Result {
    uint8_t status;
    Bytes data{};
};

Result execute(uint8_t op, const Bytes& input);
} // namespace rsdf
