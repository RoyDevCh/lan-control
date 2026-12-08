import os
import socket
import struct
import threading
import unittest

from lanctl.crypto import (
    AuthenticationError,
    HandshakeError,
    ProtocolError,
    SecureChannel,
    client_handshake,
    generate_key_hex,
    hmac_sha256,
    normalize_key,
    server_handshake,
)
from lanctl import protocol


SCREEN_A = (0, 0, 2560, 1440)
SCREEN_B = (-1920, 0, 1920, 1080)


def make_pair(psk: bytes = b"k" * 32):
    a, b = socket.socketpair()
    a.settimeout(5)
    b.settimeout(5)
    results = {}

    def run_server():
        try:
            results["server"] = server_handshake(b, psk, SCREEN_B, "host-pc")
        except Exception as exc:  # pragma: no cover - surfaced by the test
            results["server_error"] = exc

    def run_client():
        try:
            results["client"] = client_handshake(a, psk, SCREEN_A, "client-pc")
        except Exception as exc:  # pragma: no cover - surfaced by the test
            results["client_error"] = exc

    t1 = threading.Thread(target=run_server)
    t2 = threading.Thread(target=run_client)
    t1.start()
    t2.start()
    t1.join(5)
    t2.join(5)
    return a, b, results


class HandshakeTests(unittest.TestCase):
    def test_handshake_and_roundtrip(self):
        a, b, results = make_pair()
        self.assertNotIn("server_error", results, results.get("server_error"))
        self.assertNotIn("client_error", results, results.get("client_error"))
        server_channel, server_peer = results["server"]
        client_channel, client_peer = results["client"]
        self.assertEqual(server_peer.name, "client-pc")
        self.assertEqual(server_peer.screen, SCREEN_A)
        self.assertEqual(client_peer.name, "host-pc")
        self.assertEqual(client_peer.screen, SCREEN_B)

        client_channel.send_frame(protocol.pack_abs(123, 456))
        self.assertEqual(protocol.decode(server_channel.recv_frame()), (protocol.MSG_ABS, (123, 456)))
        server_channel.send_frame(protocol.pack_ping(7))
        self.assertEqual(protocol.decode(client_channel.recv_frame()), (protocol.MSG_PING, (7,)))
        # Many small frames exercise the sequence counters.
        for i in range(50):
            client_channel.send_frame(protocol.pack_move(i, -i))
        for i in range(50):
            self.assertEqual(protocol.decode(server_channel.recv_frame()), (protocol.MSG_MOVE, (i, -i)))
        a.close()
        b.close()

    def test_wrong_key_rejected(self):
        a, b = socket.socketpair()
        a.settimeout(3)
        b.settimeout(3)
        result = {}

        def server():
            try:
                server_handshake(b, b"a" * 32, SCREEN_B, "host")
            except Exception as exc:
                result["server"] = exc

        def client():
            try:
                client_handshake(a, b"b" * 32, SCREEN_A, "client")
            except Exception as exc:
                result["client"] = exc

        t1 = threading.Thread(target=server)
        t2 = threading.Thread(target=client)
        t1.start()
        t2.start()
        t1.join(5)
        t2.join(5)
        a.close()
        b.close()
        self.assertIsInstance(result.get("server"), AuthenticationError)
        self.assertIsInstance(result.get("client"), (AuthenticationError, HandshakeError, ConnectionError, OSError))

    def test_tampered_frame_rejected(self):
        a, b, results = make_pair()
        server_channel, _ = results["server"]
        # Send a syntactically valid but unauthenticated frame from the client side.
        a.sendall(struct.pack(">I", 5) + b"\x00" * 16 + b"hello")
        with self.assertRaises(ProtocolError):
            server_channel.recv_frame()
        a.close()
        b.close()

    def test_truncated_frame(self):
        a, b, results = make_pair()
        server_channel, _ = results["server"]
        a.sendall(struct.pack(">I", 5) + b"\x00" * 4)
        a.close()
        with self.assertRaises((ConnectionError, ProtocolError, OSError)):
            server_channel.recv_frame()
        b.close()

    def test_replay_is_rejected(self):
        a, b, results = make_pair()
        server_channel, _ = results["server"]
        client_channel, _ = results["client"]

        class RecordingSocket:
            """Minimal socket wrapper that records everything written."""

            def __init__(self, sock):
                self.sock = sock
                self.captured = bytearray()

            def sendall(self, data):
                self.captured += data
                self.sock.sendall(data)

            def recv(self, count):
                return self.sock.recv(count)

        proxy = RecordingSocket(a)
        client_channel.sock = proxy  # type: ignore[assignment]
        client_channel.send_frame(protocol.pack_ping(1))
        client_channel.sock = a  # type: ignore[assignment]
        captured = bytes(proxy.captured)
        self.assertEqual(protocol.decode(server_channel.recv_frame()), (protocol.MSG_PING, (1,)))
        # A second identical packet reuses the old sequence number and must fail authentication.
        a.sendall(captured)
        with self.assertRaises(ProtocolError):
            server_channel.recv_frame()
        a.close()
        b.close()

    def test_version_mismatch(self):
        from lanctl.crypto import _parse_hello, _build_hello

        hello = bytearray(_build_hello(os.urandom(32), SCREEN_A, "x"))
        hello[4] = 99
        with self.assertRaises(HandshakeError):
            _parse_hello(bytes(hello))


class KeyTests(unittest.TestCase):
    def test_normalize_hex(self):
        text = generate_key_hex()
        self.assertEqual(normalize_key(text), bytes.fromhex(text))

    def test_normalize_passphrase(self):
        self.assertEqual(normalize_key("hello"), normalize_key(" hello "))
        self.assertNotEqual(normalize_key("hello"), normalize_key("hello2"))

    def test_empty_key(self):
        with self.assertRaises(ValueError):
            normalize_key("   ")

    def test_long_passphrase_is_hashed_consistently(self):
        value = "x" * 100
        self.assertEqual(normalize_key(value), normalize_key(value))
        self.assertEqual(len(normalize_key(value)), 32)


class ChannelTests(unittest.TestCase):
    def test_frame_limits(self):
        a, b, results = make_pair()
        client_channel, _ = results["client"]
        with self.assertRaises(ValueError):
            client_channel.send_frame(b"")
        with self.assertRaises(ValueError):
            client_channel.send_frame(b"x" * 70000)
        a.close()
        b.close()

    def test_known_keys_are_independent(self):
        from lanctl.crypto import _derive

        psk = b"z" * 32
        ch = b"C" * 55
        sh = b"S" * 55
        keys, cp, sp = _derive(psk, ch, sh)
        self.assertEqual(len(cp), 32)
        self.assertEqual(len(sp), 32)
        self.assertNotEqual(keys.c2s_enc, keys.s2c_enc)
        self.assertNotEqual(keys.c2s_mac, keys.c2s_enc)
        self.assertNotEqual(cp, sp)


class ProtocolTests(unittest.TestCase):
    def test_roundtrips(self):
        cases = [
            (protocol.pack_move(-5, 7), (protocol.MSG_MOVE, (-5, 7))),
            (protocol.pack_button(protocol.BTN_LEFT, True), (protocol.MSG_BUTTON, (protocol.BTN_LEFT, True))),
            (protocol.pack_wheel(120, -240), (protocol.MSG_WHEEL, (120, -240))),
            (protocol.pack_key(0x1E, 0x41, False, True), (protocol.MSG_KEY, (0x1E, 0x41, False, True))),
            (protocol.pack_abs(2559, 1439), (protocol.MSG_ABS, (2559, 1439))),
            (protocol.pack_release_all(), (protocol.MSG_RELEASE_ALL, ())),
            (protocol.pack_ping(42), (protocol.MSG_PING, (42,))),
            (protocol.pack_pong(0xFFFFFFFF), (protocol.MSG_PONG, (0xFFFFFFFF,))),
            (protocol.pack_client_status(protocol.STATUS_INJECT_FAILED), (protocol.MSG_CLIENT_STATUS, (1,))),
        ]
        for payload, expected in cases:
            self.assertEqual(protocol.decode(payload), expected)

    def test_file_roundtrips(self):
        begin = protocol.pack_file_begin(7, 123456789, "Folder/sub/file.txt")
        self.assertEqual(
            protocol.decode(begin),
            (protocol.MSG_FILE_BEGIN, (7, 123456789, "Folder/sub/file.txt")),
        )
        chunk = protocol.pack_file_chunk(7, b"hello\x00world")
        self.assertEqual(
            protocol.decode(chunk), (protocol.MSG_FILE_CHUNK, (7, b"hello\x00world"))
        )
        self.assertEqual(
            protocol.decode(protocol.pack_file_end(7)), (protocol.MSG_FILE_END, (7,))
        )
        self.assertEqual(
            protocol.decode(protocol.pack_file_result(7, True, "C:/x")),
            (protocol.MSG_FILE_RESULT, (7, True, "C:/x")),
        )
        self.assertEqual(
            protocol.decode(protocol.pack_file_abort(7, "bad")),
            (protocol.MSG_FILE_ABORT, (7, "bad")),
        )

    def test_file_bad_payloads(self):
        with self.assertRaises(protocol.MessageError):
            protocol.pack_file_begin(1, 1, "")
        with self.assertRaises(protocol.MessageError):
            protocol.pack_file_begin(1, -1, "x")
        with self.assertRaises(protocol.MessageError):
            protocol.pack_file_chunk(1, b"")
        with self.assertRaises(protocol.MessageError):
            protocol.decode(bytes((protocol.MSG_FILE_BEGIN,)) + b"short")
        with self.assertRaises(protocol.MessageError):
            protocol.decode(protocol.pack_file_begin(1, 1, "x")[:-1])
        with self.assertRaises(protocol.MessageError):
            protocol.decode(protocol.pack_file_chunk(1, b"x")[:-1])

    def test_bad_payloads(self):
        with self.assertRaises(protocol.MessageError):
            protocol.decode(b"")
        with self.assertRaises(protocol.MessageError):
            protocol.decode(bytes((protocol.MSG_ABS, 1)))
        with self.assertRaises(protocol.MessageError):
            protocol.decode(bytes((250,)))
        with self.assertRaises(protocol.MessageError):
            protocol.decode(protocol.pack_button(9, True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
