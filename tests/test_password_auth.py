import socket
import threading
import time
import unittest
from pathlib import Path

from lanctl import crypto, secret
from lanctl.client import ClientConfig, InputClient
from lanctl.host import HostApp, HostConfig
from lanctl.hotkey import parse_hotkey
from lanctl.util import get_virtual_screen_bounds

ROOT = Path(__file__).resolve().parent.parent
KEY = crypto.read_key_file(ROOT / "tests" / "fixtures" / "test.key")


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_until(predicate, timeout: float = 8.0, interval: float = 0.03):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


class CredentialTests(unittest.TestCase):
    def test_derive_is_stable_and_account_is_trimmed(self):
        a = crypto.derive_credential_key("admin", "correct horse", iterations=1000)
        b = crypto.derive_credential_key(" admin ", "correct horse", iterations=1000)
        c = crypto.derive_credential_key("Admin", "correct horse", iterations=1000)
        d = crypto.derive_credential_key("admin", "correct horsE", iterations=1000)
        self.assertEqual(len(a), 32)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)

    def test_derives_unicode_and_rejects_empty(self):
        a = crypto.derive_credential_key("管理员", "密码测试123", iterations=1000)
        b = crypto.derive_credential_key("管理员", "密码测试123", iterations=1000)
        self.assertEqual(a, b)
        with self.assertRaises(ValueError):
            crypto.derive_credential_key("", "x", iterations=1000)
        with self.assertRaises(ValueError):
            crypto.derive_credential_key("admin", "", iterations=1000)

    def test_dpapi_roundtrip(self):
        plaintext = "host-password-测试".encode("utf-8")
        blob = secret.protect(plaintext)
        self.assertNotEqual(blob, plaintext)
        self.assertEqual(secret.unprotect(blob), plaintext)


class PasswordHandshakeTests(unittest.TestCase):
    def test_correct_password_connects_and_wrong_password_fails(self):
        account = "admin"
        password = "correct-password"
        good_key = crypto.derive_credential_key(account, password)
        bad_key = crypto.derive_credential_key(account, "wrong-password")
        port = free_port()
        app = HostApp(
            HostConfig(
                key=good_key,
                hotkey=parse_hotkey("ctrl+alt+f12"),
                port=port,
                edge=None,
                beep=False,
            )
        )
        host_thread = threading.Thread(target=app.run, daemon=True)
        host_thread.start()
        good_client = None
        bad_client = None
        good_thread = None
        bad_thread = None
        try:
            self.assertTrue(
                wait_until(lambda: app.status_snapshot()["listening"], 8),
                "host did not listen",
            )
            good_client = InputClient(
                ClientConfig(
                    host="127.0.0.1",
                    port=port,
                    key=good_key,
                    reconnect=False,
                    inject=False,
                )
            )
            good_thread = threading.Thread(target=good_client.run, daemon=True)
            good_thread.start()
            self.assertTrue(
                wait_until(
                    lambda: good_client.status_snapshot()["state"] == "connected",
                    8,
                ),
                "correct password did not connect",
            )
            good_client.stop()
            good_thread.join(4)

            bad_client = InputClient(
                ClientConfig(
                    host="127.0.0.1",
                    port=port,
                    key=bad_key,
                    reconnect=False,
                    inject=False,
                )
            )
            bad_thread = threading.Thread(target=bad_client.run, daemon=True)
            bad_thread.start()
            self.assertTrue(
                wait_until(
                    lambda: bad_client.status_snapshot()["state"] == "auth_failed",
                    8,
                ),
                "wrong password did not fail authentication",
            )
        finally:
            if good_client is not None:
                good_client.stop()
            if bad_client is not None:
                bad_client.stop()
            if good_thread is not None:
                good_thread.join(4)
            if bad_thread is not None:
                bad_thread.join(4)
            app.request_stop()
            host_thread.join(5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
