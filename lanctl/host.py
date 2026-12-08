"""Host side: listen for one client, capture input, decide local vs remote."""

from __future__ import annotations

import os
import queue
import signal
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import crypto, files as fileutil, protocol
from .hotkey import Hotkey
from .util import (
    DEFAULT_PORT,
    MAGIC_EXTRA_INFO,
    beep as play_beep,
    format_screen,
    get_lan_ips,
    get_virtual_screen_bounds,
    machine_name,
    set_dpi_awareness,
)
from .wininput import (
    InputError,
    InputInjector,
    RawInputCapture,
    get_cursor_pos,
    set_cursor_pos,
)

EDGE_INSET = 4
EDGE_REARM_DISTANCE = 24
EDGE_COOLDOWN = 0.3


def log(message: str) -> None:
    print(f"[主机] {message}", flush=True)


def _clamp(value: float, low: float, high: float) -> float:
    if value < low:
        return low
    if value > high:
        return high
    return value


def fingerprint(key: bytes) -> str:
    import hashlib

    return hashlib.sha256(key).hexdigest()[:8]


@dataclass
class HostConfig:
    key: bytes
    hotkey: Hotkey
    bind: str = "0.0.0.0"
    port: int = DEFAULT_PORT
    edge: str | None = None
    sensitivity: float = 1.0
    beep: bool = False

    def __post_init__(self) -> None:
        if self.edge not in (None, "left", "right", "top", "bottom"):
            raise ValueError("edge must be left, right, top, bottom or None")
        if not (0.1 <= float(self.sensitivity) <= 5.0):
            raise ValueError("sensitivity must be between 0.1 and 5.0")
        if not (1 <= int(self.port) <= 65535):
            raise ValueError("port must be between 1 and 65535")


# ---------------------------------------------------------------------------
# Network connection
# ---------------------------------------------------------------------------


class HostConnection:
    """One authenticated client session, with a small outbound event queue."""

    PING_INTERVAL = 0.8
    READ_TIMEOUT = 3.0

    def __init__(
        self,
        sock: socket.socket,
        channel: crypto.SecureChannel,
        peer: crypto.PeerInfo,
        address: tuple[str, int],
        on_disconnect=None,
        on_input_failure=None,
        verbose: bool = False,
    ) -> None:
        self.sock = sock
        self.channel = channel
        self.peer = peer
        self.address = address
        self.on_disconnect = on_disconnect
        self.on_input_failure = on_input_failure
        self.verbose = verbose
        self.alive = True
        self.events_sent = 0
        self.dropped_events = 0
        self._queue: queue.Queue[bytes] = queue.Queue(maxsize=16384)
        self._done = threading.Event()
        self._closed = False
        self._close_lock = threading.Lock()
        self._sender_thread: threading.Thread | None = None
        self._receiver_thread: threading.Thread | None = None
        self._last_ping = 0.0
        self._ping_seq = 0
        self._pending_pings: dict[int, float] = {}
        self._rtt_ms: float | None = None
        self._rtt_lock = threading.Lock()
        self._deferred: bytes | None = None
        self._started_at = time.monotonic()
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
        self._clip_lock = threading.Lock()
        self._clip_pending: str | None = None
        self.receive_root = fileutil.get_receive_root()
        self.receive_batch: Path | None = None
        self.receive_count = 0
        self.last_received = ""
        self._incoming: dict | None = None

    # -- public ---------------------------------------------------------
    @property
    def rtt_ms(self) -> float | None:
        with self._rtt_lock:
            return self._rtt_ms

    @property
    def uptime(self) -> float:
        return time.monotonic() - self._started_at

    # -- clipboard ------------------------------------------------------
    def send_clipboard_text(self, text: str) -> bool:
        if not self.alive:
            return False
        try:
            self.channel.send_frame(protocol.pack_clipboard_text(text))
            return True
        except Exception as exc:
            log(f"剪贴板发送失败: {exc}")
            self.close(f"剪贴板发送失败: {exc}")
            return False

    def take_clipboard_text(self) -> str | None:
        with self._clip_lock:
            text = self._clip_pending
            self._clip_pending = None
            return text

    # -- incoming files (client -> host) ---------------------------------
    def receive_snapshot(self) -> dict:
        return {
            "receive_root": str(self.receive_root),
            "receive_batch": str(self.receive_batch) if self.receive_batch else "",
            "receive_count": self.receive_count,
            "last_received": self.last_received,
        }

    def _ensure_receive_batch(self) -> Path:
        if self.receive_batch is not None:
            return self.receive_batch
        root = self.receive_root
        root.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        batch = fileutil.unique_path(root / stamp)
        batch.mkdir(parents=True, exist_ok=True)
        self.receive_batch = batch
        log(f"接收文件夹: {batch}")
        return batch

    def _send_receive_result(self, transfer_id: int, ok: bool, message: str) -> None:
        try:
            self.channel.send_frame(
                protocol.pack_file_result(transfer_id, ok, message)
            )
        except Exception as exc:
            log(f"发送文件结果失败: {exc}")
            self.close(f"发送失败: {exc}")

    def _receive_begin(self, transfer_id: int, size: int, name: str) -> None:
        if self._incoming is not None:
            self._abort_receive(delete=True)
        relative = fileutil.sanitize_relative_path(name)
        if relative is None:
            log(f"拒绝不安全的文件名: {name!r}")
            self._send_receive_result(transfer_id, False, "不安全的文件名")
            return
        try:
            batch = self._ensure_receive_batch()
            dest = fileutil.safe_receive_path(batch, relative)
            dest.parent.mkdir(parents=True, exist_ok=True)
            part = dest.with_name(dest.name + ".part")
            handle = part.open("wb")
        except Exception as exc:
            log(f"创建接收文件失败: {exc}")
            self._send_receive_result(transfer_id, False, str(exc))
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

    def _receive_chunk(self, transfer_id: int, data: bytes) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        if incoming["received"] + len(data) > incoming["size"]:
            self._receive_fail("文件大小超出声明")
            return
        try:
            incoming["file"].write(data)
            incoming["received"] += len(data)
        except OSError as exc:
            self._receive_fail(f"写入失败: {exc}")

    def _receive_end(self, transfer_id: int) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        try:
            incoming["file"].close()
            if incoming["received"] != incoming["size"]:
                incoming["part"].unlink(missing_ok=True)
                log(f"文件不完整: {incoming['name']}")
                self._send_receive_result(transfer_id, False, "文件大小不一致")
                self._incoming = None
                return
            incoming["part"].replace(incoming["dest"])
            path = incoming["dest"]
            self.receive_count += 1
            self.last_received = str(path)
            log(f"已接收: {path} ({fileutil.human_size(incoming['size'])})")
            self._send_receive_result(transfer_id, True, str(path))
        except OSError as exc:
            self._receive_fail(f"完成写入失败: {exc}")
            return
        self._incoming = None

    def _receive_abort(self, transfer_id: int, message: str) -> None:
        incoming = self._incoming
        if incoming is None or incoming["id"] != transfer_id:
            return
        self._abort_receive(delete=True)
        log(f"发送方取消文件: {message}")

    def _receive_fail(self, message: str) -> None:
        incoming = self._incoming
        if incoming is None:
            return
        transfer_id = incoming["id"]
        name = incoming["name"]
        self._abort_receive(delete=True)
        log(f"接收文件失败 ({name}): {message}")
        self._send_receive_result(transfer_id, False, message)

    def _abort_receive(self, delete: bool) -> None:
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

    # -- outgoing files (host -> client) ---------------------------------
    def file_snapshot(self) -> dict:
        with self._file_lock:
            state = {
                **self._file_state,
                "errors": list(self._file_state["errors"]),
                "results": list(self._file_state["results"]),
                "connected": self.alive,
            }
        return state

    def _set_file_state(self, **values) -> None:
        with self._file_lock:
            self._file_state.update(values)

    def start_file_transfer(self, paths: list[Path]) -> tuple[bool, str]:
        if not self.alive:
            return False, "副机未连接"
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
                name="lancontrol-files",
                daemon=True,
            )
            thread = self._file_thread
        thread.start()
        log(f"准备发送 {len(paths)} 个项目...")
        return True, ""

    def _file_worker(self, paths: list[Path]) -> None:
        current_id: int | None = None
        sent = 0
        total = 0
        count = 0
        errors: list[str] = []
        try:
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
                if not self.alive:
                    raise ConnectionError("副机连接已断开")
                with self._file_lock:
                    self._file_seq = (self._file_seq + 1) & 0xFFFFFFFF
                    current_id = self._file_seq
                    self._file_state.update(
                        phase="sending",
                        index=index,
                        current=job.relative,
                        sent=sent,
                    )
                self.channel.send_frame(
                    protocol.pack_file_begin(current_id, job.size, job.relative)
                )
                with job.source.open("rb") as handle:
                    while True:
                        if not self.alive:
                            raise ConnectionError("副机连接已断开")
                        chunk = handle.read(fileutil.CHUNK_SIZE)
                        if not chunk:
                            break
                        self.channel.send_frame(
                            protocol.pack_file_chunk(current_id, chunk)
                        )
                        sent += len(chunk)
                        self._set_file_state(sent=sent)
                self.channel.send_frame(protocol.pack_file_end(current_id))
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
                    self.channel.send_frame(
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

    def start(self) -> None:
        self.sock.settimeout(self.READ_TIMEOUT)
        self._sender_thread = threading.Thread(
            target=self._send_loop, name="lancontrol-send", daemon=True
        )
        self._receiver_thread = threading.Thread(
            target=self._receive_loop, name="lancontrol-recv", daemon=True
        )
        self._sender_thread.start()
        self._receiver_thread.start()

    def send(self, payload: bytes) -> bool:
        if not self.alive:
            return False
        try:
            self._queue.put_nowait(payload)
            return True
        except queue.Full:
            self.dropped_events += 1
            if self.dropped_events == 1 or self.dropped_events % 2000 == 0:
                log(f"发送队列已满，已丢弃 {self.dropped_events} 个事件")
            return False

    def send_now(self, payload: bytes) -> bool:
        if not self.alive:
            return False
        try:
            self.channel.send_frame(payload)
            return True
        except Exception as exc:
            self.close(f"发送失败: {exc}")
            return False

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    def close(self, reason: str = "") -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self.alive = False
            sock = self.sock
        with self._file_lock:
            if self._file_state.get("active"):
                self._file_state.update(
                    active=False,
                    phase="error",
                    current="",
                    message=reason or "连接已断开",
                )
        self._abort_receive(delete=True)
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
        self._done.set()
        if self.on_disconnect is not None:
            try:
                self.on_disconnect(reason)
            except Exception:
                pass

    def join_threads(self, timeout: float = 2.0) -> None:
        current = threading.current_thread()
        for thread in (self._sender_thread, self._receiver_thread):
            if thread is not None and thread is not current:
                thread.join(timeout)

    # -- sender ---------------------------------------------------------
    def _send_loop(self) -> None:
        try:
            while self.alive:
                now = time.monotonic()
                if now - self._last_ping >= self.PING_INTERVAL:
                    self._send_ping()
                if self._deferred is not None:
                    payload = self._deferred
                    self._deferred = None
                else:
                    try:
                        payload = self._queue.get(timeout=0.2)
                    except queue.Empty:
                        continue
                if payload[0] == protocol.MSG_ABS:
                    payload = self._coalesce_abs(payload)
                self.channel.send_frame(payload)
                self.events_sent += 1
        except Exception as exc:
            self.close(f"连接中断: {exc}")

    def _coalesce_abs(self, payload: bytes) -> bytes:
        """If the network is behind, only the newest absolute position matters."""
        latest = payload
        for _ in range(256):
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item[0] == protocol.MSG_ABS:
                latest = item
            else:
                self._deferred = item
                break
        return latest

    def _send_ping(self) -> None:
        self._ping_seq = (self._ping_seq + 1) & 0xFFFFFFFF
        seq = self._ping_seq
        sent_at = time.perf_counter()
        with self._rtt_lock:
            self._pending_pings[seq] = sent_at
            cutoff = sent_at - 10.0
            self._pending_pings = {
                k: v for k, v in self._pending_pings.items() if v >= cutoff
            }
        self.channel.send_frame(protocol.pack_ping(seq))
        self._last_ping = time.monotonic()

    # -- receiver -------------------------------------------------------
    def _receive_loop(self) -> None:
        try:
            while self.alive:
                payload = self.channel.recv_frame()
                msg_type, args = protocol.decode(payload)
                if msg_type == protocol.MSG_PONG:
                    with self._rtt_lock:
                        sent_at = self._pending_pings.pop(args[0], None)
                        if sent_at is not None:
                            self._rtt_ms = (time.perf_counter() - sent_at) * 1000.0
                elif msg_type == protocol.MSG_CLIENT_STATUS:
                    if (
                        args[0] == protocol.STATUS_INJECT_FAILED
                        and self.on_input_failure is not None
                    ):
                        self.on_input_failure()
                elif msg_type == protocol.MSG_FILE_RESULT:
                    transfer_id, ok, message = args
                    with self._file_lock:
                        self._file_state["results"].append(
                            {"id": transfer_id, "ok": bool(ok), "message": message}
                        )
                        if len(self._file_state["results"]) > 100:
                            del self._file_state["results"][:-100]
                    log(
                        f"副机文件结果: {'成功' if ok else '失败'}"
                        + (f" — {message}" if message else "")
                    )
                elif msg_type == protocol.MSG_CLIPBOARD_TEXT:
                    with self._clip_lock:
                        self._clip_pending = args[0]
                elif msg_type == protocol.MSG_FILE_BEGIN:
                    self._receive_begin(*args)
                elif msg_type == protocol.MSG_FILE_CHUNK:
                    self._receive_chunk(*args)
                elif msg_type == protocol.MSG_FILE_END:
                    self._receive_end(*args)
                elif msg_type == protocol.MSG_FILE_ABORT:
                    self._receive_abort(*args)
                # Hosts ignore anything else a client may send.
        except socket.timeout:
            self.close("心跳超时")
        except Exception as exc:
            self.close(f"连接断开: {exc}")


# ---------------------------------------------------------------------------
# Input policy
# ---------------------------------------------------------------------------


class HostController:
    """Raw input handler implementing local/remote mode and edge switching."""

    def __init__(self, config: HostConfig) -> None:
        self.config = config
        self.hotkey = config.hotkey
        self.remote = False
        self.conn: HostConnection | None = None
        self.forwarded = 0
        self._lock = threading.RLock()
        self._capture = RawInputCapture(self)
        self._injector = InputInjector()
        self._pressed_vks: set[int] = set()
        self._local_release: set[int] = set()
        self._buttons_down: set[int] = set()
        self._drop_button_ups: set[int] = set()
        self._hotkey_down = False
        self._remote_x = 0.0
        self._remote_y = 0.0
        self._frac_x = 0.0
        self._frac_y = 0.0
        self._remote_initialized = False
        self._last_sent: tuple[int, int] | None = None
        self._edge_armed = True
        self._edge_cooldown_until = 0.0
        self._last_no_connection_note = 0.0
        self._stopping = False

    # -- lifecycle ------------------------------------------------------
    def start(self) -> None:
        self._capture.start()

    def stop(self) -> None:
        self._stopping = True
        self._capture.stop()

    def attach(self, conn: HostConnection) -> None:
        with self._lock:
            if self.remote:
                self.remote = False
            self.conn = conn
            self._remote_initialized = False
            self._last_sent = None
            self._frac_x = self._frac_y = 0.0
            self._local_release.clear()
            self._drop_button_ups.clear()
            self._buttons_down.clear()
            self._edge_armed = True

    def detach(self, conn: HostConnection) -> None:
        with self._lock:
            if self.conn is conn:
                self.conn = None
            was_remote = self.remote
            self.remote = False
            self._local_release.clear()
            self._drop_button_ups.clear()
            self._buttons_down.clear()
        # The application logs the reason; force_local() (called from the
        # connection callback) has already restored local input.

    # -- helpers --------------------------------------------------------
    def _beep(self, frequency: int, duration: int = 40) -> None:
        if self.config.beep:
            play_beep(frequency, duration)

    def _note_no_connection(self) -> None:
        now = time.monotonic()
        if now - self._last_no_connection_note < 2.0:
            return
        self._last_no_connection_note = now
        log("副机尚未连接。请先在另一台电脑上打开 LAN Control，选择「副机」并连接。")
        self._beep(300, 120)

    def _send(self, payload: bytes) -> bool:
        conn = self.conn
        if conn is None or not conn.alive:
            return False
        if conn.send(payload):
            self.forwarded += 1
            return True
        return False

    # -- keyboard -------------------------------------------------------
    def on_key(
        self,
        scan: int,
        vk: int,
        extended: bool,
        down: bool,
        extra: int,
        flags: int,
    ) -> bool:
        if extra == MAGIC_EXTRA_INFO:
            # Injected by our own tooling; never feed it back into the relay.
            return False

        if down:
            self._pressed_vks.add(vk)
        else:
            self._pressed_vks.discard(vk)

        matched = vk == self.hotkey.vk and self.hotkey.matches(self._pressed_vks)
        if matched and down:
            if not self._hotkey_down:
                self._hotkey_down = True
                if self.remote:
                    self._exit_remote("hotkey")
                else:
                    if self._try_enter_remote(None):
                        log(f"已接管副机（按 {self.hotkey.display} 返回本机）")
            return True
        if vk == self.hotkey.vk and not down and self._hotkey_down:
            self._hotkey_down = False
            return True

        if not self.remote:
            return False

        # Keys that were already held when we left the local desktop must be
        # released locally, not forwarded (the remote never saw their down).
        if vk in self._local_release:
            if down:
                return True
            self._local_release.discard(vk)
            return False

        self._send(protocol.pack_key(scan, vk, extended, down))
        return True

    # -- mouse ----------------------------------------------------------
    def on_mouse_hook(self, message: int, extra: int) -> bool:
        if extra == MAGIC_EXTRA_INFO:
            return False
        return self.remote

    def on_mouse_move(self, dx: int, dy: int, extra: int) -> None:
        if extra == MAGIC_EXTRA_INFO:
            return
        if self.remote:
            self._forward_move(dx, dy)
        else:
            self._maybe_edge_entry(dx, dy)

    def on_mouse_button(self, button: int, down: bool, extra: int) -> None:
        if extra == MAGIC_EXTRA_INFO:
            return
        if not self.remote:
            if down:
                self._buttons_down.add(button)
            else:
                self._buttons_down.discard(button)
            return

        if not down and button in self._drop_button_ups:
            # One of the buttons we force-released locally when we entered.
            self._drop_button_ups.discard(button)
            return
        self._send(protocol.pack_button(button, down))

    def on_mouse_wheel(self, vertical: int, horizontal: int, extra: int) -> None:
        if extra == MAGIC_EXTRA_INFO:
            return
        if self.remote:
            self._send(protocol.pack_wheel(vertical, horizontal))

    # -- mode transitions ----------------------------------------------
    def _release_local_buttons_locked(self) -> None:
        if not self._buttons_down:
            return
        for button in list(self._buttons_down):
            # Add before injecting: the Raw Input echo of this synthetic up
            # arrives asynchronously and must not be forwarded to the client.
            self._drop_button_ups.add(button)
            try:
                self._injector.button(button, False)
            except Exception:
                pass
        self._buttons_down.clear()

    def _init_remote_position_locked(self, entry_pos: tuple[int, int] | None) -> None:
        conn = self.conn
        if conn is None:
            raise RuntimeError("no connection")
        cl, ct, cw, ch = conn.peer.screen
        if entry_pos is not None:
            x, y = entry_pos
        elif self._remote_initialized:
            x, y = self._remote_x, self._remote_y
        else:
            x = cl + cw // 2
            y = ct + ch // 2
        self._remote_x = _clamp(float(x), cl, cl + cw - 1)
        self._remote_y = _clamp(float(y), ct, ct + ch - 1)
        self._frac_x = self._frac_y = 0.0
        self._last_sent = None
        self._remote_initialized = True

    def _send_abs_locked(self) -> None:
        conn = self.conn
        if conn is None or not conn.alive:
            return
        px = int(round(self._remote_x))
        py = int(round(self._remote_y))
        if self._send(protocol.pack_abs(px, py)):
            self._last_sent = (px, py)

    def _try_enter_remote(self, entry_pos: tuple[int, int] | None) -> bool:
        with self._lock:
            conn = self.conn
            if conn is None or not conn.alive:
                entered = False
            elif self.remote:
                return True
            else:
                self.remote = True
                self._local_release = set(self._pressed_vks) - {self.hotkey.vk}
                self._release_local_buttons_locked()
                self._init_remote_position_locked(entry_pos)
                self._send_abs_locked()
                entered = True
        if not entered:
            self._note_no_connection()
            return False
        self._beep(1200, 40)
        return True

    def _exit_remote(self, reason: str, edge_frac: float | None = None) -> None:
        with self._lock:
            if not self.remote:
                return
            self.remote = False
            conn = self.conn
            if conn is not None and conn.alive:
                conn.send(protocol.pack_release_all())
            self._local_release.clear()
            self._drop_button_ups.clear()
            self._buttons_down.clear()

        if edge_frac is not None:
            self._place_cursor_after_edge_exit(edge_frac)
            self._edge_armed = False
            self._edge_cooldown_until = time.monotonic() + EDGE_COOLDOWN
            self._beep(760, 45)
            log("已从副机边缘返回本机")
        else:
            # If the frozen local cursor is near the configured edge, make one
            # tiny inward adjustment and require an intentional move away
            # before edge switching can trigger again.
            self._disarm_edge_if_needed()
            self._beep(820, 40)
            if reason == "hotkey":
                log("已返回本机控制")
            else:
                log(f"已切回本机控制（{reason}）")

    def force_local(self, reason: str) -> None:
        with self._lock:
            was_remote = self.remote
            if not was_remote:
                return
            self.remote = False
            conn = self.conn
            if conn is not None and conn.alive:
                conn.send(protocol.pack_release_all())
            self._local_release.clear()
            self._drop_button_ups.clear()
            self._buttons_down.clear()
        self._beep(300, 140)
        log(f"已强制切回本机: {reason}")

    def _place_cursor_after_edge_exit(self, frac: float) -> None:
        edge = self.config.edge
        hl, ht, hw, hh = get_virtual_screen_bounds()
        frac = _clamp(frac, 0.0, 1.0)
        if edge == "right":
            x = hl + hw - 1 - EDGE_INSET
            y = ht + int(round(frac * max(0, hh - 1)))
        elif edge == "left":
            x = hl + EDGE_INSET
            y = ht + int(round(frac * max(0, hh - 1)))
        elif edge == "top":
            x = hl + int(round(frac * max(0, hw - 1)))
            y = ht + EDGE_INSET
        elif edge == "bottom":
            x = hl + int(round(frac * max(0, hw - 1)))
            y = ht + hh - 1 - EDGE_INSET
        else:
            return
        try:
            set_cursor_pos(
                int(_clamp(x, hl, hl + hw - 1)), int(_clamp(y, ht, ht + hh - 1))
            )
        except OSError:
            pass

    def _distance_from_edge(self) -> float:
        edge = self.config.edge
        if edge is None:
            return 1e9
        try:
            cx, cy = get_cursor_pos()
        except OSError:
            return 1e9
        hl, ht, hw, hh = get_virtual_screen_bounds()
        if edge == "right":
            return (hl + hw - 1) - cx
        if edge == "left":
            return cx - hl
        if edge == "top":
            return cy - ht
        if edge == "bottom":
            return (ht + hh - 1) - cy
        return 1e9

    def _disarm_edge_if_needed(self) -> None:
        if self.config.edge and self._distance_from_edge() < EDGE_REARM_DISTANCE:
            self._edge_armed = False
        else:
            self._edge_armed = True

    # -- pointer forwarding --------------------------------------------
    def _forward_move(self, dx: int, dy: int) -> None:
        if not self.remote:
            return
        conn = self.conn
        if conn is None or not conn.alive:
            return

        self._frac_x += dx * self.config.sensitivity
        self._frac_y += dy * self.config.sensitivity
        ix = int(self._frac_x)
        iy = int(self._frac_y)
        if ix == 0 and iy == 0:
            return
        self._frac_x -= ix
        self._frac_y -= iy

        cl, ct, cw, ch = conn.peer.screen
        new_x = self._remote_x + ix
        new_y = self._remote_y + iy
        edge = self.config.edge

        if edge == "right" and ix < 0 and new_x < cl:
            self._exit_remote("edge", (new_y - ct) / max(1, ch - 1))
            return
        if edge == "left" and ix > 0 and new_x > cl + cw - 1:
            self._exit_remote("edge", (new_y - ct) / max(1, ch - 1))
            return
        if edge == "top" and iy > 0 and new_y > ct + ch - 1:
            self._exit_remote("edge", (new_x - cl) / max(1, cw - 1))
            return
        if edge == "bottom" and iy < 0 and new_y < ct:
            self._exit_remote("edge", (new_x - cl) / max(1, cw - 1))
            return

        self._remote_x = _clamp(new_x, cl, cl + cw - 1)
        self._remote_y = _clamp(new_y, ct, ct + ch - 1)
        px = int(round(self._remote_x))
        py = int(round(self._remote_y))
        if self._last_sent != (px, py):
            if self._send(protocol.pack_abs(px, py)):
                self._last_sent = (px, py)

    # -- edge entry -----------------------------------------------------
    def _maybe_edge_entry(self, dx: int, dy: int) -> None:
        edge = self.config.edge
        if edge is None or self.remote:
            return

        if not self._edge_armed:
            if self._distance_from_edge() >= EDGE_REARM_DISTANCE:
                self._edge_armed = True
            else:
                return
        if time.monotonic() < self._edge_cooldown_until:
            return

        try:
            cx, cy = get_cursor_pos()
        except OSError:
            return
        hl, ht, hw, hh = get_virtual_screen_bounds()
        cl = ct = cw = ch = 0
        conn = self.conn
        if conn is not None and conn.alive:
            cl, ct, cw, ch = conn.peer.screen

        triggered = False
        target: tuple[int, int] | None = None
        description = ""
        if edge == "right" and cx >= hl + hw - 1 and dx > 0:
            if conn is None or not conn.alive:
                self._note_no_connection()
                return
            frac = _clamp((cy - ht) / max(1, hh - 1), 0.0, 1.0)
            target = (cl, ct + int(round(frac * max(0, ch - 1))))
            description = "右"
            triggered = True
        elif edge == "left" and cx <= hl and dx < 0:
            if conn is None or not conn.alive:
                self._note_no_connection()
                return
            frac = _clamp((cy - ht) / max(1, hh - 1), 0.0, 1.0)
            target = (cl + cw - 1, ct + int(round(frac * max(0, ch - 1))))
            description = "左"
            triggered = True
        elif edge == "top" and cy <= ht and dy < 0:
            if conn is None or not conn.alive:
                self._note_no_connection()
                return
            frac = _clamp((cx - hl) / max(1, hw - 1), 0.0, 1.0)
            target = (cl + int(round(frac * max(0, cw - 1))), ct + ch - 1)
            description = "上"
            triggered = True
        elif edge == "bottom" and cy >= ht + hh - 1 and dy > 0:
            if conn is None or not conn.alive:
                self._note_no_connection()
                return
            frac = _clamp((cx - hl) / max(1, hw - 1), 0.0, 1.0)
            target = (cl + int(round(frac * max(0, cw - 1))), ct)
            description = "下"
            triggered = True

        if triggered and target is not None:
            if self._try_enter_remote(target):
                log(f"鼠标从{description}边缘进入副机（按 {self.hotkey.display} 返回）")

    # -- status ---------------------------------------------------------
    def status_summary(self) -> str:
        conn = self.conn
        rtt = conn.rtt_ms if conn is not None else None
        rtt_text = f"{rtt:.1f} ms" if rtt is not None else "--"
        mode = "远程" if self.remote else "本机"
        sent = conn.events_sent if conn is not None else 0
        return f"{mode} | RTT {rtt_text} | 已发送 {sent} 帧 | 转发 {self.forwarded} 个事件"

    @property
    def connected(self) -> bool:
        conn = self.conn
        return conn is not None and conn.alive


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


class HostApp:
    def __init__(self, config: HostConfig) -> None:
        set_dpi_awareness()
        self.config = config
        self.controller = HostController(config)
        self.hostname = machine_name()
        self.screen = get_virtual_screen_bounds()
        self._stop = threading.Event()
        self._signal_seen = False
        self._listener: socket.socket | None = None
        self._active_conn: HostConnection | None = None

    def run(self) -> int:
        self._install_signals()
        cfg = self.config
        log(f"LAN Control 正在启动，主机名: {self.hostname}，屏幕: {format_screen(self.screen)}")
        log("认证方式: 账号密码（密码不显示、不在网络上传输）")
        log(f"切换快捷键: {cfg.hotkey.display}")
        log(f"边缘切换: {cfg.edge or '关闭'}")

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        try:
            if exclusive is not None:
                listener.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except OSError:
            pass
        try:
            listener.bind((cfg.bind, cfg.port))
            listener.listen(4)
            listener.settimeout(0.5)
        except OSError as exc:
            listener.close()
            log(f"监听失败: {exc}")
            log("端口可能被占用，或绑定地址无效。可用 --port 换一个端口。")
            return 1
        self._listener = listener

        ips = get_lan_ips()
        if cfg.bind not in ("0.0.0.0", ""):
            log(f"仅监听 {cfg.bind}:{cfg.port}（其他电脑可能无法连接）")
        else:
            if ips:
                log(f"监听 0.0.0.0:{cfg.port}，局域网地址: {', '.join(ips)}")
            else:
                log(f"监听 0.0.0.0:{cfg.port}（未检测到局域网地址）")
        log("等待副机连接... (Ctrl+C 退出)")

        try:
            self.controller.start()
        except (InputError, OSError) as exc:
            log(f"输入捕获初始化失败: {exc}")
            listener.close()
            return 1
        log("输入捕获已就绪。")

        try:
            while not self._stop.is_set():
                try:
                    client, address = listener.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if self._stop.is_set():
                        break
                    log(f"接受连接失败: {exc}")
                    continue
                self._serve_client(client, address)
        except KeyboardInterrupt:
            self._stop.set()
        finally:
            self._shutdown()
        return 0

    # -- one client session --------------------------------------------
    def _serve_client(self, client: socket.socket, address: tuple[str, int]) -> None:
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.settimeout(5.0)
        except OSError:
            pass
        log(f"新的连接: {address[0]}:{address[1]}，正在认证...")
        try:
            channel, peer = crypto.server_handshake(
                client, self.config.key, self.screen, self.hostname
            )
        except crypto.AuthenticationError:
            log("认证失败：账号或密码错误，请确认副机输入与主机设置一致。")
            try:
                client.close()
            except OSError:
                pass
            time.sleep(0.6)
            return
        except Exception as exc:
            log(f"握手失败: {exc}")
            try:
                client.close()
            except OSError:
                pass
            return

        client.settimeout(HostConnection.READ_TIMEOUT)
        conn = HostConnection(
            client,
            channel,
            peer,
            address,
            on_disconnect=self._on_connection_closed,
            on_input_failure=self._on_input_failure,
        )
        self._active_conn = conn
        self.controller.attach(conn)
        conn.start()
        log(
            f"已连接: {peer.name} ({address[0]})，副机屏幕 {format_screen(peer.screen)}"
        )
        log(f"按 {self.config.hotkey.display} 接管副机；再按一次返回本机。")

        last_status = time.monotonic()
        try:
            while conn.alive and not self._stop.is_set():
                now = time.monotonic()
                if now - last_status >= 5.0:
                    log(f"状态: {self.controller.status_summary()}")
                    last_status = now
                self._stop.wait(0.2)
        finally:
            if self._stop.is_set():
                try:
                    conn.send_now(protocol.pack_release_all())
                except Exception:
                    pass
            self.controller.detach(conn)
            conn.close("会话结束")
            conn.join_threads(2.0)
            self._active_conn = None
            if not self._stop.is_set():
                log("连接已结束，等待副机重新连接...")

    def _on_connection_closed(self, reason: str) -> None:
        if self._stop.is_set():
            return
        if reason:
            log(f"连接关闭: {reason}")
        self.controller.force_local("连接已关闭")

    def _on_input_failure(self) -> None:
        if not self.controller.remote:
            return
        log("副机报告无法注入输入（可能锁屏、处于安全桌面或权限不足）。")
        self.controller.force_local("副机无法注入输入")

    # -- shutdown -------------------------------------------------------
    def status_snapshot(self) -> dict:
        """Small, thread-safe-ish snapshot for the GUI (read-only values)."""
        conn = self._active_conn
        peer = conn.peer if conn is not None else None
        return {
            "listening": self._listener is not None,
            "connected": bool(conn is not None and conn.alive),
            "remote": bool(self.controller.remote),
            "peer_name": peer.name if peer is not None else "",
            "peer_ip": conn.address[0] if conn is not None else "",
            "peer_screen": peer.screen if peer is not None else None,
            "rtt_ms": conn.rtt_ms if conn is not None else None,
            "events_sent": conn.events_sent if conn is not None else 0,
            "forwarded": self.controller.forwarded,
            "port": self.config.port,
            "hotkey": self.config.hotkey.display,
            "edge": self.config.edge,
        }

    def send_clipboard_text(self, text: str) -> bool:
        conn = self._active_conn
        if conn is None or not conn.alive:
            return False
        return conn.send_clipboard_text(text)

    def take_clipboard_text(self) -> str | None:
        conn = self._active_conn
        if conn is None:
            return None
        return conn.take_clipboard_text()

    def send_files(self, paths: list[Path]) -> tuple[bool, str]:
        conn = self._active_conn
        if conn is None or not conn.alive:
            return False, "副机未连接"
        return conn.start_file_transfer(paths)

    def file_snapshot(self) -> dict:
        conn = self._active_conn
        if conn is None:
            return {
                "active": False,
                "phase": "idle",
                "count": 0,
                "index": 0,
                "current": "",
                "sent": 0,
                "total": 0,
                "errors": [],
                "message": "副机未连接",
                "results": [],
                "connected": False,
            }
        return conn.file_snapshot()

    def receive_snapshot(self) -> dict:
        conn = self._active_conn
        if conn is None:
            return {
                "receive_root": str(fileutil.get_receive_root()),
                "receive_batch": "",
                "receive_count": 0,
                "last_received": "",
            }
        return conn.receive_snapshot()

    def request_stop(self) -> None:
        """Ask the background host loop to stop promptly (used by the GUI)."""
        self._stop.set()
        listener = self._listener
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        conn = self._active_conn
        if conn is not None:
            try:
                conn.close("主机停止")
            except Exception:
                pass

    def _install_signals(self) -> None:
        def handler(signum, frame):
            if self._signal_seen:
                os._exit(130)
            self._signal_seen = True
            log("收到退出信号，正在恢复本机输入...")
            self._stop.set()

        for name in ("SIGINT", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is not None:
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

    def _shutdown(self) -> None:
        self._stop.set()
        listener = self._listener
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
            self._listener = None
        conn = self._active_conn
        if conn is not None:
            try:
                conn.send_now(protocol.pack_release_all())
            except Exception:
                pass
            self.controller.detach(conn)
            conn.close("主机退出")
            conn.join_threads(1.5)
            self._active_conn = None
        try:
            self.controller.stop()
        except Exception:
            pass
        log("已停止。")
