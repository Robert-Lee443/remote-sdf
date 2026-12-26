#ifndef RSDF_H
#define RSDF_H
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
# ifdef rsdf_EXPORTS
#  define RSDF_API __declspec(dllexport)
# else
#  define RSDF_API __declspec(dllimport)
# endif
#else
# define RSDF_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum rsdf_status {
    RSDF_OK = 0,
    RSDF_INVALID = 1,
    RSDF_UNSUPPORTED = 2,
    RSDF_TOO_LARGE = 3,
    RSDF_BAD_SIGNATURE = 4,
    RSDF_CRYPTO_ERROR = 5,
    RSDF_IO_ERROR = 6
};

enum rsdf_algorithm { RSDF_SHA256 = 1, RSDF_SM3 = 2 };

/* Loopback demo only. The peer is unauthenticated. Buffers belong to the
 * caller. data may be NULL only for zero length. Output changes on success
 * only. All lengths count bytes. No function retains any caller pointers. */
RSDF_API int rsdf_digest(uint16_t port, uint8_t algorithm, const uint8_t *data,
                         size_t len, uint8_t out[32]); /* len <= 1 MiB */
RSDF_API int rsdf_random(uint16_t port, uint8_t *out, size_t len); /* 1..4096 */
RSDF_API int rsdf_verify(uint16_t port, const uint8_t public_key[32],
                         const uint8_t signature[64], const uint8_t *data,
                         size_t len); /* Pure Ed25519, len <= 1 MiB - 96 */

#ifdef __cplusplus
}
#endif
#endif
