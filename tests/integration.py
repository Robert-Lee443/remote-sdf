"""Exercise the wire protocol and the exported C API against a real local server."""

import ctypes as ct
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import socket
import struct
import subprocess
import sys
import unittest


HEADER = struct.Struct("!2sBBI")
COUNT = struct.Struct("!I")
MAX_BODY = 1 << 20
SHA256, SM3, RANDOM, VERIFY = 1, 2, 3, 4
OK, INVALID, UNSUPPORTED, TOO_LARGE, BAD_SIGNATURE = range(5)
IO_ERROR = 6
SM3_ABC = bytes.fromhex(
    "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
)

# RFC 8032, section 7.1, TEST 2. The client only needs the public inputs.
PUBLIC_KEY = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)
SIGNATURE = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)
MESSAGE = b"\x72"


def load_client(path):
    lib = ct.CDLL(str(Path(path).resolve()))
    port, size = ct.c_uint16, ct.c_size_t
    # Input bytes are passed by pointer with explicit or fixed lengths.
    data, output = ct.c_char_p, ct.POINTER(ct.c_uint8)
    lib.rsdf_digest.argtypes = [port, ct.c_uint8, data, size, output]
    lib.rsdf_random.argtypes = [port, output, size]
    lib.rsdf_verify.argtypes = [port, data, data, data, size]
    for fn in (lib.rsdf_digest, lib.rsdf_random, lib.rsdf_verify):
        fn.restype = ct.c_int
    return lib


def read_exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise EOFError(f"received only {len(result)} of {count} bytes")
        result.extend(chunk)
    return bytes(result)


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = load_client(client_path)
        cls.server = subprocess.Popen(
            [str(Path(server_path).resolve()), "0"], stdout=subprocess.PIPE, text=True
        )
        cls.addClassCleanup(cls.stop_server)
        ready = cls.server.stdout.readline().split()
        if len(ready) != 2 or ready[0] != "READY":
            raise RuntimeError(f"unexpected server startup line: {ready!r}")
        cls.port = int(ready[1])

    @classmethod
    def stop_server(cls):
        cls.server.terminate()
        try:
            cls.server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.server.kill()
            cls.server.wait()
        cls.server.stdout.close()

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=5)

    def exchange(self, *chunks):
        with self.connect() as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for chunk in chunks:
                sock.sendall(chunk)
            magic, version, status, length = HEADER.unpack(read_exact(sock, HEADER.size))
            self.assertEqual((magic, version), (b"RS", 1))
            self.assertLessEqual(length, 4096)
            return status, read_exact(sock, length)

    def request(self, op, data):
        return self.exchange(HEADER.pack(b"RS", 1, op, len(data)) + data)

    def test_digests(self):
        self.assertEqual(self.request(SM3, b"abc"), (OK, SM3_ABC))
        for data in (b"", b"abc", bytes(range(256)) * (MAX_BODY // 256)):
            with self.subTest(length=len(data)):
                self.assertEqual(self.request(SHA256, data), (OK, hashlib.sha256(data).digest()))

    def test_fragmented_frame(self):
        body = b"ab\x00cd\xff"
        header = HEADER.pack(b"RS", 1, SHA256, len(body))
        reply = self.exchange(header[:1], header[1:5], header[5:], body[:2], body[2:])
        self.assertEqual(reply, (OK, hashlib.sha256(body).digest()))

    def test_random_bounds(self):
        for n in (1, 4096):
            status, result = self.request(RANDOM, COUNT.pack(n))
            self.assertEqual((status, len(result)), (OK, n))
        for data in (b"", b"\x01", COUNT.pack(0), COUNT.pack(4097), COUNT.pack(0xFFFFFFFF)):
            with self.subTest(payload=data):
                self.assertEqual(self.request(RANDOM, data)[0], INVALID)

    def test_ed25519(self):
        prefix = PUBLIC_KEY + SIGNATURE
        self.assertEqual(self.request(VERIFY, prefix + MESSAGE), (OK, b""))
        self.assertEqual(self.request(VERIFY, prefix + b"\x73")[0], BAD_SIGNATURE)
        self.assertEqual(self.request(VERIFY, prefix[:-1])[0], INVALID)

    def test_invalid_headers(self):
        for header, expected in (
            ((b"XX", 1, SHA256, 0), INVALID),
            ((b"RS", 2, SHA256, 0), INVALID),
            ((b"RS", 1, 255, 0), UNSUPPORTED),
            ((b"RS", 1, SHA256, MAX_BODY + 1), TOO_LARGE),
            ((b"RS", 1, SHA256, 0xFFFFFFFF), TOO_LARGE),
        ):
            with self.subTest(header=header):
                # An oversized request must be rejected before reading its body.
                self.assertEqual(self.exchange(HEADER.pack(*header))[0], expected)
        self.assertEqual(self.request(SM3, b"abc"), (OK, SM3_ABC))

    def test_disconnect_mid_frame(self):
        header = HEADER.pack(b"RS", 1, SHA256, 10)
        for partial in (header[:3], header + b"x"):
            with self.connect() as sock:
                sock.sendall(partial)
            self.assertEqual(self.request(SM3, b"abc"), (OK, SM3_ABC))

    def test_stalled_peer_releases_server(self):
        with self.connect() as stalled:
            stalled.sendall(HEADER.pack(b"RS", 1, SHA256, 1))
            # The server must close an incomplete frame at the deadline.
            self.assertEqual(stalled.recv(1), b"")
        self.assertEqual(self.request(SM3, b"abc"), (OK, SM3_ABC))

    def test_c_incomplete_reply(self):
        # Serve an incomplete digest. A transport error must leave out intact.
        out = (ct.c_uint8 * 32)(*range(32))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]
            with ThreadPoolExecutor(max_workers=1) as pool:
                call = pool.submit(self.lib.rsdf_digest, port, SHA256, b"abc", 3, out)
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(5)
                    expected = HEADER.pack(b"RS", 1, SHA256, 3) + b"abc"
                    self.assertEqual(read_exact(conn, len(expected)), expected)
                    conn.sendall(HEADER.pack(b"RS", 1, OK, 32) + b"incomplete")
                self.assertEqual(call.result(timeout=5), IO_ERROR)
        self.assertEqual(bytes(out), bytes(range(32)))

    def test_c_digest(self):
        digest = self.lib.rsdf_digest
        out = (ct.c_uint8 * 32)()
        data = b"\x00binary\xff"
        self.assertEqual(digest(self.port, SHA256, None, 0, out), OK)
        self.assertEqual(bytes(out), hashlib.sha256(b"").digest())
        self.assertEqual(digest(self.port, SHA256, data, len(data), out), OK)
        self.assertEqual(bytes(out), hashlib.sha256(data).digest())
        self.assertEqual(digest(self.port, SM3, b"abc", 3, out), OK)
        self.assertEqual(bytes(out), SM3_ABC)
        self.assertEqual(digest(self.port, SHA256, None, 1, out), INVALID)
        self.assertEqual(bytes(out), SM3_ABC, "a failed call changed the output")
        self.assertEqual(digest(self.port, SHA256, data, len(data), None), INVALID)

    def test_c_random(self):
        out = (ct.c_uint8 * 32)()
        self.assertEqual(self.lib.rsdf_random(self.port, out, len(out)), OK)
        self.assertEqual(self.lib.rsdf_random(self.port, None, 32), INVALID)
        original = bytes(out)
        self.assertEqual(self.lib.rsdf_random(self.port, out, 0), INVALID)
        self.assertEqual(bytes(out), original)

    def test_c_verify(self):
        verify = self.lib.rsdf_verify
        self.assertEqual(verify(self.port, PUBLIC_KEY, SIGNATURE, MESSAGE, 1), OK)
        self.assertEqual(verify(self.port, PUBLIC_KEY, SIGNATURE, b"x", 1), BAD_SIGNATURE)
        self.assertEqual(verify(self.port, None, SIGNATURE, MESSAGE, 1), INVALID)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: integration.py SERVER CLIENT_LIBRARY [unittest options]")
    server_path, client_path = sys.argv[1:3]
    unittest.main(argv=[sys.argv[0], *sys.argv[3:]])
