import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from lanctl import crypto, files as fileutil, protocol
from lanctl.host import HostApp, HostConfig
from lanctl.hotkey import parse_hotkey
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


def wait_until(predicate, timeout: float = 8.0, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


class ClientReceiveTests(unittest.TestCase):
    def test_receive_file_and_reject_traversal(self):
        receive_dir = Path(tempfile.mkdtemp(prefix="lanctl-recv-"))
        port = free_port()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(8)
        env = dict(
            os.environ,
            LANCONTROL_RECEIVE_DIR=str(receive_dir),
            PYTHONIOENCODING="utf-8",
            PYTHONUTF8="1",
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-u",
                "lancontrol.py",
                "client",
                "127.0.0.1",
                "--port",
                str(port),
                "--key-file",
                str(KEY_FILE),
                "--no-inject",
                "--no-reconnect",
            ],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        sock = None
        try:
            sock, _ = listener.accept()
            sock.settimeout(6)
            channel, _peer = crypto.server_handshake(
                sock, KEY, get_virtual_screen_bounds(), "test-host"
            )
            data = ("hello file transfer\n" * 2000).encode()
            channel.send_frame(protocol.pack_file_begin(11, len(data), "Docs/sub/hello.txt"))
            for offset in range(0, len(data), fileutil.CHUNK_SIZE):
                channel.send_frame(
                    protocol.pack_file_chunk(11, data[offset : offset + fileutil.CHUNK_SIZE])
                )
            channel.send_frame(protocol.pack_file_end(11))
            msg_type, args = protocol.decode(channel.recv_frame())
            self.assertEqual(msg_type, protocol.MSG_FILE_RESULT)
            self.assertTrue(args[1], args)
            found = wait_until(lambda: next(receive_dir.rglob("hello.txt"), None))
            self.assertIsNotNone(found, f"not found under {receive_dir}")
            self.assertEqual(found.read_bytes(), data)

            # A traversal name must be rejected and must not create anything outside.
            channel.send_frame(protocol.pack_file_begin(12, 4, "../escape.txt"))
            channel.send_frame(protocol.pack_file_chunk(12, b"evil"))
            channel.send_frame(protocol.pack_file_end(12))
            msg_type, args = protocol.decode(channel.recv_frame())
            self.assertEqual(msg_type, protocol.MSG_FILE_RESULT)
            self.assertFalse(args[1])
            self.assertFalse((receive_dir.parent / "escape.txt").exists())
            self.assertFalse(any(receive_dir.rglob("escape.txt")))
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
            try:
                out, _ = proc.communicate(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate(timeout=2)
            import shutil

            shutil.rmtree(receive_dir, ignore_errors=True)


class ClientSendTests(unittest.TestCase):
    def test_client_to_host_folder(self):
        send_root = Path(tempfile.mkdtemp(prefix="lanctl-c2h-send-"))
        host_recv = Path(tempfile.mkdtemp(prefix="lanctl-c2h-recv-"))
        old_env = os.environ.get("LANCONTROL_RECEIVE_DIR")
        os.environ["LANCONTROL_RECEIVE_DIR"] = str(host_recv)
        port = free_port()
        app = None
        host_thread = None
        client = None
        client_thread = None
        try:
            payload = send_root / "client_payload"
            (payload / "sub").mkdir(parents=True)
            (payload / "c.txt").write_text("from client\n", encoding="utf-8")
            (payload / "sub" / "d.bin").write_bytes(b"D" * 50000)

            app = HostApp(
                HostConfig(
                    key=KEY,
                    hotkey=parse_hotkey("ctrl+alt+f12"),
                    port=port,
                    edge=None,
                    beep=False,
                )
            )
            host_thread = threading.Thread(target=app.run, daemon=True)
            host_thread.start()
            self.assertTrue(
                wait_until(lambda: app.status_snapshot()["listening"], 8),
                "host did not listen",
            )
            from lanctl.client import ClientConfig, InputClient

            client = InputClient(
                ClientConfig(
                    host="127.0.0.1",
                    port=port,
                    key=KEY,
                    reconnect=False,
                    inject=False,
                )
            )
            client_thread = threading.Thread(target=client.run, daemon=True)
            client_thread.start()
            self.assertTrue(
                wait_until(
                    lambda: client.status_snapshot()["state"] == "connected", 10
                ),
                "client did not connect",
            )
            ok, message = client.start_file_transfer([payload])
            self.assertTrue(ok, message)
            snapshot = wait_until(
                lambda: (
                    client.file_snapshot()
                    if client.file_snapshot().get("phase") in ("done", "error")
                    and not client.file_snapshot().get("active")
                    else None
                ),
                20,
            )
            self.assertIsNotNone(snapshot, "client file transfer did not finish")
            self.assertEqual(snapshot["phase"], "done", snapshot)
            c = wait_until(lambda: next(host_recv.rglob("c.txt"), None), 8)
            d = wait_until(lambda: next(host_recv.rglob("d.bin"), None), 8)
            self.assertIsNotNone(c, "c.txt not received by host")
            self.assertIsNotNone(d, "d.bin not received by host")
            self.assertEqual(c.read_text(encoding="utf-8"), "from client\n")
            self.assertEqual(d.read_bytes(), b"D" * 50000)
            self.assertGreaterEqual(app.receive_snapshot()["receive_count"], 2)
        finally:
            if client is not None:
                client.stop()
            if client_thread is not None:
                client_thread.join(4)
            if app is not None:
                app.request_stop()
            if host_thread is not None:
                host_thread.join(5)
            if old_env is None:
                os.environ.pop("LANCONTROL_RECEIVE_DIR", None)
            else:
                os.environ["LANCONTROL_RECEIVE_DIR"] = old_env
            import shutil

            shutil.rmtree(send_root, ignore_errors=True)
            shutil.rmtree(host_recv, ignore_errors=True)


class HostSendTests(unittest.TestCase):
    def test_host_to_client_folder(self):
        send_root = Path(tempfile.mkdtemp(prefix="lanctl-send-"))
        recv_root = Path(tempfile.mkdtemp(prefix="lanctl-recv2-"))
        port = free_port()
        host_thread = None
        app = None
        proc = None
        try:
            payload = send_root / "payload"
            (payload / "sub").mkdir(parents=True)
            (payload / "a.txt").write_text("alpha\n", encoding="utf-8")
            (payload / "中文名字.txt").write_text("utf8\n", encoding="utf-8")
            big = bytes(range(256)) * 400
            (payload / "sub" / "b.bin").write_bytes(big)

            config = HostConfig(
                key=KEY,
                hotkey=parse_hotkey("ctrl+alt+f12"),
                port=port,
                edge=None,
                beep=False,
            )
            app = HostApp(config)
            host_thread = threading.Thread(target=app.run, name="test-host", daemon=True)
            host_thread.start()
            self.assertTrue(
                wait_until(lambda: app.status_snapshot()["listening"], 8),
                "host did not listen",
            )
            env = dict(
                os.environ,
                LANCONTROL_RECEIVE_DIR=str(recv_root),
                PYTHONIOENCODING="utf-8",
                PYTHONUTF8="1",
            )
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "lancontrol.py",
                    "client",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--key-file",
                    str(KEY_FILE),
                    "--no-inject",
                    "--no-reconnect",
                ],
                cwd=str(ROOT),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.STDOUT,
                env=env,
            )
            self.assertTrue(
                wait_until(lambda: app.status_snapshot()["connected"], 10),
                "client did not connect",
            )
            ok, message = app.send_files([payload])
            self.assertTrue(ok, message)
            snapshot = wait_until(
                lambda: (
                    app.file_snapshot()
                    if app.file_snapshot().get("phase") in ("done", "error")
                    and not app.file_snapshot().get("active")
                    else None
                ),
                20,
            )
            self.assertIsNotNone(snapshot, "file transfer did not finish")
            self.assertEqual(snapshot["phase"], "done", snapshot)
            self.assertEqual(snapshot["count"], 3, snapshot)

            a = wait_until(lambda: next(recv_root.rglob("a.txt"), None), 8)
            b = wait_until(lambda: next(recv_root.rglob("b.bin"), None), 8)
            c = wait_until(lambda: next(recv_root.rglob("中文名字.txt"), None), 8)
            self.assertIsNotNone(a, "a.txt not received")
            self.assertIsNotNone(b, "b.bin not received")
            self.assertIsNotNone(c, "Chinese filename not received")
            self.assertEqual(a.read_text(encoding="utf-8"), "alpha\n")
            self.assertEqual(b.read_bytes(), big)
            self.assertEqual(c.read_text(encoding="utf-8"), "utf8\n")
        finally:
            if app is not None:
                app.request_stop()
            if host_thread is not None:
                host_thread.join(5)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(2)
                except subprocess.TimeoutExpired:
                    proc.kill()
            import shutil

            shutil.rmtree(send_root, ignore_errors=True)
            shutil.rmtree(recv_root, ignore_errors=True)
