# remote-sdf

A C application asks for an SM3 digest. A separate C++17 process computes it with OpenSSL 3. The caller links a small shared library and never needs an OpenSSL header.

This project explores the boundary between a **device-style C API** and a **software crypto provider**. It is an SDF-inspired teaching example with its own framing and ABI. It has no vendor SDK, hardware device, or claim of SDF compliance.

```text
 C99 example ──┐
               ├── rsdf.h / shared library ── TCP 127.0.0.1 ── rsdf-server ── libcrypto
 Python ctypes ┘          C ABI                   RS v1          C++17        OpenSSL 3
```

**Trust boundary** · Run on a trusted development machine with disposable public inputs. The connection is plaintext and neither endpoint authenticates the other. A local process could impersonate the service. Never use these replies for access decisions, key generation, or production verification.

## Try it on Linux

Install a C99 compiler, a C++17 compiler, CMake 3.18+, OpenSSL 3 development headers with SM3 and Ed25519 enabled, and Python 3.9+. On Ubuntu 24.04 the packages are `build-essential cmake libssl-dev python3`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build -V
./build/rsdf-server 9031
```

When the server prints `READY 9031`, open another terminal in the project directory.

```console
$ ./build/rsdf-digest 9031 sm3 abc
66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
$ ./build/rsdf-digest 9031 sha256 abc
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Use Ctrl+C to stop the server. Port `0` asks the OS for a free port. Tests use this mode and manage their own server. The CLI hashes argument bytes without a trailing newline. The library accepts binary input, including embedded zeros.

## C interface

| Call | Inputs | Result on success |
| --- | --- | --- |
| `rsdf_digest` | Port, SHA-256 or SM3, message up to 1 MiB | 32 bytes |
| `rsdf_random` | Port, output buffer, requested size from 1 to 4096 | Requested number of bytes |
| `rsdf_verify` | Port, raw Ed25519 public key, signature, original message | `RSDF_OK` |

```c
#include "rsdf.h"

int digest_example(uint16_t port, uint8_t result[32]) {
    const uint8_t message[] = {0x61, 0x62, 0x63};
    return rsdf_digest(port, RSDF_SM3, message, sizeof message, result);
}
```

See the [public header](include/rsdf.h) for buffer contracts and [C CLI](examples/digest.c) for a full example. Only zero indicates success. The client stages a complete reply before changing the output buffer.

## How to review the implementation

1. [Client](src/client.cpp) checks lengths before arithmetic and translates transport exceptions into C status codes.
2. [Transport](src/net.hpp) handles short reads and writes under one monotonic I/O deadline. [Server](src/server.cpp) bounds the frame before allocating a body.
3. [Provider](src/crypto.cpp) uses the OpenSSL EVP and RAND interfaces. Ed25519 verification receives the original message. No private key enters the protocol.
4. [Integration tests](tests/integration.py) drive both the shared library and raw loopback sockets. Cases include RFC 8032 test 2, a modified message, SM3, fragmented frames, a stalled sender, an oversized length and a truncated reply.

Read the [wire format and design notes](docs/protocol.md) for limits, error handling and the trade-offs of the serial request model.
