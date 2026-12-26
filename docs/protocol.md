# RS version 1

A client opens an IPv4 loopback connection, sends exactly one request and reads one response. The server then closes the connection. Every integer is unsigned and big-endian. Integers are encoded explicitly to avoid struct padding and host byte order.

| Offset | Size | Request | Response |
| --- | --- | --- | --- |
| 0 | 2 | ASCII `RS` | ASCII `RS` |
| 2 | 1 | Version 1 | Version 1 |
| 3 | 1 | Operation | Status |
| 4 | 4 | Body length | Body length |
| 8 | variable | Input | Output |

## Operations

| Code | Body | Successful reply body |
| --- | --- | --- |
| 01 | Raw message | SHA-256, 32 bytes |
| 02 | Raw message | SM3, 32 bytes |
| 03 | Four-byte requested count, 1 through 4096 | Random bytes |
| 04 | 32-byte public key, 64-byte signature, message | Empty |

The request body limit is 1,048,576 bytes including fixed fields. Ed25519 accepts at most 1,048,480 message bytes. Empty messages are valid for both digests and verification.

For example, the SM3 request for the three bytes `abc` is `52 53 01 02 00 00 00 03 61 62 63`. The response starts with `52 53 01 00 00 00 00 20`, followed by the 32 raw digest bytes.

## Failure semantics

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Bad magic, version or operation parameters |
| 2 | Unknown operation |
| 3 | Body exceeds the limit |
| 4 | Signature did not verify |
| 5 | OpenSSL operation failed |
| 6 | Local C client error, including timeout, incomplete I/O or invalid response |

Errors carry no body. Code 6 is local only. For invalid headers the server can reject a request before consuming its body. If the sender keeps writing, the OS may reset the connection before the error reaches the peer. A stalled or incomplete frame can close without a response. Never infer success from a disconnect.

## Decisions and limits

- A single three-second I/O budget starts when the server accepts a socket or the client starts connecting. Short reads do not restart it. A queued client may time out before the server accepts it.
- Serial handling keeps lifetime and error isolation simple. One slow peer can occupy the server until timeout. There is no fairness guarantee or request multiplexing.
- One-shot inputs bound memory and match PureEdDSA verification. The backend receives complete validated frames. A real hardware adapter would also need device and session lifecycle management, a vendor-specific error map and independent conformance tests.
- The host and other local processes are trusted. Loopback limits reachability but supplies neither authentication nor integrity. The interface excludes signing, private-key import and key storage. Do not expose it through forwarding or a public listener.

## References

- [OpenSSL EVP digest functions](https://docs.openssl.org/3.0/man3/EVP_DigestInit/)
- [OpenSSL signature verification](https://docs.openssl.org/3.0/man3/EVP_DigestVerifyInit/)
- [OpenSSL random bytes](https://docs.openssl.org/3.0/man3/RAND_bytes/)
- [RFC 8032 §7.1, public test vectors](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
