#include "wire.hpp"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <memory>
#include <utility>

namespace rsdf {
namespace {
Result verify(const Bytes& input) {
    if (input.size() < 96) return {RSDF_INVALID};
    const auto* p = input.data();
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, p, 32),
            EVP_PKEY_free);
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !ctx ||
        EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1)
        return {RSDF_CRYPTO_ERROR};

    // Pure Ed25519 takes the complete original message in one pass.
    const int rc = EVP_DigestVerify(ctx.get(), p + 32, 64, p + 96, input.size() - 96);
    if (rc == 1) return {RSDF_OK};
    if (rc == 0) return {RSDF_BAD_SIGNATURE};
    return {RSDF_CRYPTO_ERROR};
}
} // namespace

Result execute(uint8_t op, const Bytes& input) {
    ERR_clear_error();
    switch (op) {
    case RSDF_SHA256:
    case RSDF_SM3: {
        Bytes digest(32);
        size_t n = 0;
        const char* name = op == RSDF_SHA256 ? "SHA256" : "SM3";
        if (EVP_Q_digest(nullptr, name, nullptr, input.data(), input.size(),
                         digest.data(), &n) != 1 || n != digest.size())
            return {RSDF_CRYPTO_ERROR};
        return {RSDF_OK, std::move(digest)};
    }
    case random_op: {
        if (input.size() != 4) return {RSDF_INVALID};
        const auto n = read32(input.data());
        if (!n || n > max_random) return {RSDF_INVALID};
        Bytes out(n);
        if (RAND_bytes_ex(nullptr, out.data(), n, 0) != 1) return {RSDF_CRYPTO_ERROR};
        return {RSDF_OK, std::move(out)};
    }
    case verify_op:
        return verify(input);
    default:
        return {RSDF_UNSUPPORTED};
    }
}
} // namespace rsdf
