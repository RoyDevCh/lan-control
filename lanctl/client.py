"""Client side: connect to a host and inject the received input."""

from __future__ import annotations

import signal
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import crypto, files as fileutil, protocol
from .util import (
    DEFAULT_PORT,
    format_screen,
    get_virtual_screen_bounds,
    machine_name,
    set_dpi_awareness,
)
from .wininput import InputInjector


def log(message: str) -> None:
    print(f"[副机] {message}", flush=True)


@dataclass
class ClientConfig:
    host: str
    port: int = DEFAULT_PORT
    key: bytes = b""
    reconnect: bool = True
    inject: bool = True

    def __post_init__(self) -> None:
        if not (1 <= int(self.port) <= 65535):
            raise ValueError("port must be between 1 and 65535")
        if not self.host:
            raise ValueError("host is required")


class InputClient:
    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._sock_lock = threading.Lock()
        self._ever_connected = False
        self._attempts = 0
        self._last_note = 0.0
        self._signal_seen = False
        # Read by the GUI for its status card.
        self.state = "stopped"
        self.peer_name = ""
        self.peer_ip = ""
        self.peer_screen: tuple[int, int, int, int] | None = None
        self.last_error = ""
        self.receive_root = fileutil.get_receive_root()
        self.receive_batch: Path | None = None
        self.receive_count = 0
        self.last_received = ""
        self._incoming: dict | None = None
        self._clip_lock = threading.Lock()
        self._clip_pending: str | None = None
        self._channel: crypto.SecureChannel | None = None
        self._file_lock = threading.Lock()
        self._file_thread: threading.Thread | None = None
        self._file_seq = 0
        self._file_state: dict = {
            "active": False,
            "phase": "idle",
            "count": 0,
            "index": 0,
            "current": "",
            "sent": 0,
            "total": 0,
            "errors": [],
            "message": "",
            "results": [],
        }

    # -- lifecycle ------------------------------------------------------
    def run(self) -> int:
        set_dpi_awareness()
        self._install_signals()
        self.state = "starting"
        self.hostname = machine_name()
        self.screen = get_virtual_screen_bounds()
        log(f"本机: {self.hostname}，屏幕 {format_screen(self.screen)}")
        log(f"目标主机: {self.config.host}:{self.config.port}")
        if not self.config.inject:
            log("注意: 已启用 --no-inject（只测试连接，不注入输入）。")

        fatal_auth = False
        while not self._stop.is_set():
            self._attempts += 1
            outcome = self._connect_once()
            if outcome == "fatal":
                fatal_auth = True
                break
            if self._stop.is_set():
                break
            if not self.config.reconnect:
                break
            self._stop.wait(1.0)

        if self._stop.is_set():
            self.state = "stopped"
            log("已停止。")
            return 0
        if fatal_auth:
            return 2
        if not self._ever_connected and not self.config.reconnect:
            return 1
        return 0

    def status_snapshot(self) -> dict:
        return {
            "state": self.state,
            "target": f"{self.config.host}:{self.config.port}",
            "peer_name": self.peer_name,
            "peer_ip": self.peer_ip,
            "peer_screen": self.peer_screen,
            "last_error": self.last_error,
            "reconnect": self.config.reconnect,
            "receive_root": str(self.receive_root),
            "receive_batch": str(self.receive_batch) if self.receive_batch else "",
            "receive_count": self.receive_count,
            "last_received": self.last_received,
        }

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        self.state = "stopping"
        if not self._signal_seen:
            self._signal_seen = True
            log("收到退出信号，正在释放按键并退出...")
        with self._sock_lock:
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _install_signals(self) -> None:
        def handler(signum, frame):
            self.stop()

        for name in ("SIGINT", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None:
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

    # -- connection -----------------------------------------------------
    def _connect_once(self) -> str:
        cfg = self.config
        if self._should_note():
            log(f"正在连接 {cfg.host}:{cfg.port} ...")
        if not self._stop.is_set():
            self.state = "connecting"
        sock = None
        try:
            sock = socket.create_connection((cfg.host, cfg.port), timeout=5.0)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(5.0)
            with self._sock_lock:
                self._sock = sock
            channel, peer = crypto.client_handshake(
                sock, cfg.key, self.screen, self.hostname
            )
            sock.settimeout(3.0)
            self._ever_connected = True
            self._attempts = 0
            self.peer_name = peer.name
            self.peer_screen = peer.screen
            self.peer_ip = self._peer_ip(sock)
            self.state = "connected"
            self.last_error = ""
            log(
                f"已连接主机: {peer.name} ({self.peer_ip})，"
                f"主机屏幕 {format_screen(peer.screen)}"
            )
            log("连接保持中。主机切换过来后即可控制本机。")
            self._session(channel)
            self.state = "retrying" if self.config.reconnect else "disconnected"
            return "disconnected"
        except crypto.AuthenticationError:
            self.state = "auth_failed"
            self.last_error = "认证失败：账号或密码错误。"
            log("认证失败：账号或密码错误。")
            log("请确认副机输入的账号和密码与主机「主机」页设置的一致。")
            return "fatal"
        except crypto.VersionMismatchError as exc:
            self.state = "error"
            self.last_error = f"版本不匹配: {exc}"
            log(f"版本不匹配: {exc}")
            log("请在两台电脑上使用同一版本的 LANControl.exe。")
            return "fatal"
        except crypto.HandshakeError as exc:
            self.state = "retrying" if self.config.reconnect else "error"
            self.last_error = f"握手失败: {exc}"
            self._note_error(f"握手失败: {exc}")
            return "retry"
        except (ConnectionRefusedError, socket.timeout, TimeoutError) as exc:
            self.state = "retrying" if self.config.reconnect else "error"
            self.last_error = str(exc)
            self._note_error(f"连接失败: {exc}")
            return "retry"
        except OSError as exc:
            self.state = "retrying" if self.config.reconnect else "error"
            self.last_error = str(exc)
            if not self._stop.is_set():
                self._note_error(f"连接失败: {exc}")
            return "retry"
        except Exception as exc:
            self.state = "retrying" if self.config.reconnect else "error"
            self.last_error = str(exc)
            if not self._stop.is_set():
                log(f"连接异常: {exc}")
            return "retry"
        finally:
            if self._stop.is_set():
                self.state = "stopped"
            with self._sock_lock:
                if self._sock is sock:
                    self._sock = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _session(self, channel: crypto.SecureChannel) -> None:
        injector = InputInjector() if self.config.inject else None
        failures = 0
        status_reported_at = 0.0
        warned = False
        self.screen = get_virtual_screen_bounds()
        self.receive_batch = None
        self._abort_incoming(delete=True)
        self._channel = channel
        with self._clip_lock:
            self._clip_pending = None
        try:
            while not self._stop.is_set():
                try:
                    payload = channel.recv_frame()
                except socket.timeout:
                    if not self._stop.is_set():
                        log("主机心跳超时，连接中断。")
                    break
                except OSError as exc:
                    if not self._stop.is_set():
                        log(f"连接中断: {exc}")
                    break

                try:
                    msg_type, args = protocol.decode(payload)
                except protocol.MessageError as exc:
                    log(f"收到无效数据: {exc}")
                    break

                if msg_type == protocol.MSG_PING:
                    try:
                        channel.send_frame(protocol.pack_pong(args[0]))
                    except Exception as exc:
                        if not self._stop.is_set():
                            log(f"发送心跳回复失败: {exc}")
                        break
                    continue
                if msg_type == protocol.MSG_CLIENT_STATUS:
                    continue
                if msg_type == protocol.MSG_FILE_BEGIN:
                    self._file_begin(channel, *args)
                    continue
                if msg_type == protocol.MSG_FILE_CHUNK:
                    self._file_chunk(channel, *args)
                    continue
                if msg_type == protocol.MSG_FILE_END:
                    self._file_end(channel, *args)
                    continue
                if msg_type == protocol.MSG_FILE_ABORT:
                    self._file_abort(*args)
                    continue
                if msg_type == protocol.MSG_FILE_RESULT:
                    transfer_id, ok, message = args
                    with self._file_lock:
                        self._file_state["results"].append(
                            {"id": transfer_id, "ok": bool(ok), "message": message}
                        )
                    log(
                        f"主机文件结果: {'成功' if ok else '失败'}"
                        + (f" — {message}" if message else "")
                    )
                    continue
                if msg_type == protocol.MSG_CLIPBOARD_TEXT:
                    with self._clip_lock:
                        self._clip_pending = args[0]
                    continue

                ok = True
                if injector is not None:
                    try:
                        ok = self._inject(injector, msg_type, args)
                    except Exception as exc:
                        log(f"注入输入失败: {exc}")
                        ok = False
                if ok:
                    if failures:
                        failures = 0
                        if self.config.inject:
                            warned = False
                else:
                    failures += 1
                    if not warned:
                        warned = True
                        log(
                            "警告: 无法向本机注入输入。可能目标处于锁屏/安全桌面，"
                            "或本机程序权限低于目标窗口。"
                        )
                    now = time.monotonic()
                    if failures >= 3 and now - status_reported_at >= 5.0:
                        status_reported_at = now
                        try:
                            channel.send_frame(
                                protocol.pack_client_status(protocol.STATUS_INJECT_FAILED)
                            )
                        except Exception:
                            break
        finally:
            self._abort_incoming(delete=True)
            self._channel = None
            with self._file_lock:
                if self._file_state.get("active"):
                    self._file_state.update(
                        active=False,
                        phase="error",
                        current="",
                        message="连接已断开",
                    )
            if injector is not None:
                injector.release_all()

    # -- outgoing files (client -> host) ---------------------------------
    def file_snapshot(self) -> dict:
        with self._file_lock:
            return {
                **self._file_state,
                "errors": list(self._file_state["errors"]),
                "results": list(self._file_state["results"]),
                "connected": self._channel is not None,
            }

    def _set_file_state(self, **values) -> None:
        with self._file_lock:
            self._file_state.update(values)

    def start_file_transfer(self, paths: list[Path]) -> tuple[bool, str]:
        if self._channel is None:
            return False, "主机未连接"
        with self._file_lock:
            if self._file_thread is not None and self._file_thread.is_alive():
                return False, "已有文件正在发送，请等待完成"
            self._file_state = {
                "active": True,
                "phase": "preparing",
                "count": 0,
                "index": 0,
                "current": "",
                "sent": 0,
                "total": 0,
                "errors": [],
                "message": "正在扫描文件...",
                "results": [],
            }
            self._file_thread = threading.Thread(
                target=self._file_worker,
                args=(list(paths),),
                name="lancontrol-client-files",
                daemon=True,
            )
            thread = self._file_thread
        thread.start()
        log(f"准备发送 {len(paths)} 个项目到主机...")
        return True, ""

    def _file_worker(self, paths: list[Path]) -> None:
        channel = self._channel
        current_id: int | None = None
        sent = 0
        total = 0
        count = 0
        errors: list[str] = []
        try:
            if channel is None:
                raise ConnectionError("主机未连接")
            scan = fileutil.scan_sources(paths)
            errors = list(scan.errors)
            for error in errors:
                log(f"文件跳过: {error}")
            if not scan.files:
                self._set_file_state(
                    active=False,
                    phase="error",
                    errors=errors,
                    message="没有可发送的文件",
                )
                log("文件发送失败: 没有可发送的文件")
                return
            count = len(scan.files)
            total = scan.total_bytes
            self._set_file_state(count=count, total=total, errors=errors)
            for index, job in enumerate(scan.files, start=1):
                if self._stop.is_set() or self._channel is not channel:
                    raise ConnectionError("连接已断开")
                with self._file_lock:
                    self._file_seq = (self._file_seq + 1) & 0xFFFFFFFF
                    current_id = self._file_seq
                    self._file_state.update(
                        phase="sending",
                        index=index,
                        current=job.relative,
                        sent=sent,
                    )
                channel.send_frame(
                    protocol.pack_file_begin(current_id, job.size, job.relative)
                )
                with job.source.open("rb") as handle:
                    while True:
                        if self._stop.is_set() or self._channel is not channel:
                            raise ConnectionError("连接已断开")
                        chunk = handle.read(fileutil.CHUNK_SIZE)
                        if not chunk:
                            break
                        channel.send_frame(
                            protocol.pack_file_chunk(current_id, chunk)
                        )
                        sent += len(chunk)
                        self._set_file_state(sent=sent)
                channel.send_frame(protocol.pack_file_end(current_id))
                current_id = None
            self._set_file_state(
                active=False,
                phase="done",
                index=count,
                sent=sent,
                total=total,
                current="",
                message=f"已发送 {count} 个文件（{fileutil.human_size(sent)}）",
            )
            log(f"文件发送完成: {count} 个文件, {fileutil.human_size(sent)}")
        except Exception as exc:
            if current_id is not None:
                try:
                    if channel is not None:
                        channel.send_frame(
                            protocol.pack_file_abort(current_id, str(exc)[:300])
                        )
                except Exception:
                    pass
            self._set_file_state(
                active=False,
                phase="error",
                current="",
                message=f"发送失败: {exc}",
                errors=errors,
            )
            log(f"文件发送失败: {exc}")

    # -- clipboard ------------------------------------------------------
    def send_clipboard_text(self, text: str) -> bool:
        channel = self._channel
        if channel is None:
            return False
        try:
            channel.send_frame(protocol.pack_clipboard_text(text))
            return True
        except Exception as exc:
            log(f"剪贴板发送失败: {exc}")
            return False

    def take_clipboard_text(self) -> str | None:
        with self._clip_lock:
            text = self._clip_pending
            self._clip_pending = None
            return text

    # -- incoming files -------------------------------------------------
    def _ensure_batch(self) -> Path:
        if self.receive_batch is not None:
            return self.receive_batch
        root = self.receive_root
        root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        batch = fileutil.unique_path(root / stamp)
        batch.mkdir(parents=True, exist_ok=True)
        self.receive_batch = batch
        log(f"接收文件夹: {batch}")
        return batch

    def _file_begin(self, channel, transfer_id: int, size: int, name: str) -> None:
        if self._incoming is not None:
            self._abort_incoming(delete=True)
        relative = fileutil.sanitize_relative_path(name)
        if relative is None:
            log(f"拒绝不安全的文件名: {name!r}")
            self._send_file_result(channel, transfer_id, False, "不安全的文件名")
            return
        try:
            batch = self._ensure_batch()
            dest = fileutil.safe_receive_path(batch, relative)
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.with_name(dest.name + ".part")
            handle = part.open("wb")
        except Exception as exc:
            log(f"创建接收文件失败: {exc}")
            self._send_file_result(channel, transfer_id, False, str(exc))
            return
        self._incoming = {
            "id": transfer_id,
            "file": handle,
            "dest": dest,
            "part": part,
            "size": size,
            "received": 0,
            "name": name,
        }
        log(f"开始接收: {relative} ({fileutil.human_size(size)})")

    def _file_chunk(self, channel, transfer_id: int, data: bytes) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        if incoming["received"] + len(data) > incoming["size"]:
            self._fail_incoming(channel, "文件大小超出声明")
            return
        try:
            incoming["file"].write(data)
            incoming["received"] += len(data)
        except OSError as exc:
            self._fail_incoming(channel, f"写入失败: {exc}")

    def _file_end(self, channel, transfer_id: int) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        try:
            incoming["file"].close()
            if incoming["received"] != incoming["size"]:
                incoming["part"].unlink(missing_ok=True)
                log(f"文件不完整: {incoming['name']}")
                self._send_file_result(channel, transfer_id, False, "文件大小不一致")
                self._incoming = None
                return
            incoming["part"].replace(incoming["dest"])
            path = incoming["dest"]
            self.receive_count += 1
            self.last_received = str(path)
            log(f"已接收: {path} ({fileutil.human_size(incoming['size'])})")
            self._send_file_result(channel, transfer_id, True, str(path))
        except OSError as exc:
            self._fail_incoming(channel, f"完成写入失败: {exc}")
            return
        self._incoming = None

    def _file_abort(self, transfer_id: int, message: str) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        self._abort_incoming(delete=True)
        log(f"发送方取消文件: {message}")

    def _fail_incoming(self, channel, message: str) -> None:
        incoming = self._incoming
        if incoming is None:
            return
        transfer_id = incoming["id"]
        name = incoming["name"]
        self._abort_incoming(delete=True)
        log(f"接收文件失败 ({name}): {message}")
        self._send_file_result(channel, transfer_id, False, message)

    def _abort_incoming(self, delete: bool) -> None:
        incoming = self._incoming
        if incoming is None:
            return
        try:
            incoming["file"].close()
        except Exception:
            pass
        if delete:
            try:
                incoming["part"].unlink(missing_ok=True)
            except OSError:
                pass
        self._incoming = None

    @staticmethod
    def _send_file_result(channel, transfer_id: int, ok: bool, message: str) -> None:
        try:
            channel.send_frame(protocol.pack_file_result(transfer_id, ok, message))
        except Exception as exc:
            log(f"发送文件结果失败: {exc}")

    def _inject(self, injector: InputInjector, msg_type: int, args: tuple) -> bool:
        if msg_type == protocol.MSG_ABS:
            return injector.move_absolute(args[0], args[1], self.screen)
        if msg_type == protocol.MSG_MOVE:
            return injector.move_relative(args[0], args[1])
        if msg_type == protocol.MSG_BUTTON:
            return injector.button(args[0], args[1])
        if msg_type == protocol.MSG_WHEEL:
            return injector.wheel(args[0], args[1])
        if msg_type == protocol.MSG_KEY:
            return injector.key(args[0], args[1], args[2], args[3])
        if msg_type == protocol.MSG_RELEASE_ALL:
            injector.release_all()
            return True
        return True

    # -- helpers --------------------------------------------------------
    def _should_note(self) -> bool:
        now = time.monotonic()
        if self._attempts <= 1 or now - self._last_note >= 10.0:
            self._last_note = now
            return True
        return False

    def _note_error(self, message: str) -> None:
        if self._should_note():
            log(message + " 将自动重试..." if self.config.reconnect else message)

    @staticmethod
    def _peer_ip(sock: socket.socket) -> str:
        try:
            return sock.getpeername()[0]
        except OSError:
            return "?"
