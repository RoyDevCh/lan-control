import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from lanctl import crypto, protocol
from lanctl.client import ClientConfig, InputClient
from lanctl.util import get_virtual_screen_bounds

ROOT = Path(__file__).resolve().parent.parent
KEY_FILE = ROOT / "tests" / "fixtures" / "test.key"
KEY = crypto.read_key_file(KEY_FILE)


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_until(predicate, timeout: float = 6.0, interval: float = 0.03):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


class ClipboardProtocolTests(unittest.TestCase):
    def test_roundtrip(self):
        for text in ("hello", "中文剪贴板", "line1\nline2", "  spaces  "):
            payload = protocol.pack_clipboard_text(text)
            self.assertEqual(
                protocol.decode(payload), (protocol.MSG_CLIPBOARD_TEXT, (text,))
            )

    def test_limits(self):
        with self.assertRaises(protocol.MessageError):
            protocol.pack_clipboard_text("")
        with self.assertRaises(protocol.MessageError):
            protocol.pack_clipboard_text("x" * (protocol.MAX_CLIPBOARD_TEXT + 1))
        with self.assertRaises(protocol.MessageError):
            protocol.decode(bytes((protocol.MSG_CLIPBOARD_TEXT,)))
        with self.assertRaises(protocol.MessageError):
            protocol.decode(
                bytes((protocol.MSG_CLIPBOARD_TEXT,))
                + b"x" * (protocol.MAX_CLIPBOARD_TEXT + 1)
            )


class ClientClipboardTests(unittest.TestCase):
    def test_client_receives_and_sends_clipboard(self):
        port = free_port()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(8)
        client = InputClient(
            ClientConfig(
                host="127.0.0.1",
                port=port,
                key=KEY,
                reconnect=False,
                inject=False,
            )
        )
        thread = threading.Thread(target=client.run, daemon=True)
        thread.start()
        sock = None
        try:
            sock, _ = listener.accept()
            sock.settimeout(6)
            channel, _peer = crypto.server_handshake(
                sock, KEY, get_virtual_screen_bounds(), "fake-host"
            )
            channel.send_frame(protocol.pack_clipboard_text("来自主机的文本"))
            received = wait_until(lambda: client.take_clipboard_text(), 5)
            self.assertEqual(received, "来自主机的文本")

            self.assertTrue(client.send_clipboard_text("来自副机的文本"))
            msg_type, args = protocol.decode(channel.recv_frame())
            self.assertEqual(msg_type, protocol.MSG_CLIPBOARD_TEXT)
            self.assertEqual(args[0], "来自副机的文本")
        finally:
            try:
                listener.close()
            except OSError:
                pass
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            client.stop()
            thread.join(4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
