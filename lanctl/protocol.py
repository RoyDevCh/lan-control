"""Framing and message definitions for LAN Control.

Every message after the handshake is a small binary payload:

    [type:u8][args...]

Only the transport layer cares about encryption; this module only names and
packs/unpacks the logical messages.
"""

from __future__ import annotations

import struct

# Message types
MSG_MOVE = 1          # int32 dx, int32 dy (legacy/relative mode)
MSG_BUTTON = 2        # u8 button id, u8 down
MSG_WHEEL = 3         # int32 vertical, int32 horizontal (120 units per notch)
MSG_KEY = 4           # u8 scan, u8 vk, u8 flags, u8 down
MSG_ABS = 5           # int32 x, int32 y (virtual-desktop pixels on the client)
MSG_RELEASE_ALL = 6   # no args
MSG_PING = 7          # u32 sequence
MSG_PONG = 8          # u32 sequence
MSG_CLIENT_STATUS = 9 # u8 status

# File transfer (host -> client).  File names are relative paths using "/".
MSG_FILE_BEGIN = 10   # u32 id, u64 size, u16 name_len, UTF-8 relative name
MSG_FILE_CHUNK = 11   # u32 id, raw bytes
MSG_FILE_END = 12     # u32 id
MSG_FILE_RESULT = 13  # u32 id, u8 ok, u16 msg_len, UTF-8 message
MSG_FILE_ABORT = 14   # u32 id, u16 msg_len, UTF-8 message
MSG_CLIPBOARD_TEXT = 20  # UTF-8 text (one frame)
MAX_CLIPBOARD_TEXT = 60000

# Client -> host status codes
STATUS_INJECT_FAILED = 1

# Mouse buttons, matching our own numbering (not the Windows XBUTTON constants).
BTN_LEFT = 1
BTN_RIGHT = 2
BTN_MIDDLE = 3
BTN_X1 = 4
BTN_X2 = 5

BUTTON_NAMES = {
    BTN_LEFT: "left",
    BTN_RIGHT: "right",
    BTN_MIDDLE: "middle",
    BTN_X1: "x1",
    BTN_X2: "x2",
}


class MessageError(ValueError):
    pass


def _check(data: bytes, size: int) -> None:
    if len(data) != size:
        raise MessageError(f"bad payload length {len(data)} (expected {size})")


def pack_move(dx: int, dy: int) -> bytes:
    return bytes((MSG_MOVE,)) + struct.pack(">ii", int(dx), int(dy))


def pack_button(button: int, down: bool) -> bytes:
    return bytes((MSG_BUTTON, int(button) & 0xFF, 1 if down else 0))


def pack_wheel(vertical: int, horizontal: int) -> bytes:
    return bytes((MSG_WHEEL,)) + struct.pack(">ii", int(vertical), int(horizontal))


def pack_key(scan: int, vk: int, extended: bool, down: bool) -> bytes:
    flags = 1 if extended else 0
    return bytes((MSG_KEY, scan & 0xFF, vk & 0xFF, flags, 1 if down else 0))


def pack_abs(x: int, y: int) -> bytes:
    return bytes((MSG_ABS,)) + struct.pack(">ii", int(x), int(y))


def pack_release_all() -> bytes:
    return bytes((MSG_RELEASE_ALL,))


def pack_ping(seq: int) -> bytes:
    return bytes((MSG_PING,)) + struct.pack(">I", int(seq) & 0xFFFFFFFF)


def pack_pong(seq: int) -> bytes:
    return bytes((MSG_PONG,)) + struct.pack(">I", int(seq) & 0xFFFFFFFF)


def pack_client_status(status: int) -> bytes:
    return bytes((MSG_CLIENT_STATUS, status & 0xFF))


def pack_file_begin(transfer_id: int, size: int, name: str) -> bytes:
    name_bytes = name.encode("utf-8")
    if not name_bytes or len(name_bytes) > 1024:
        raise MessageError("file name length out of range")
    if size < 0 or size > (1 << 40):
        raise MessageError("file size out of range")
    return (
        bytes((MSG_FILE_BEGIN,))
        + struct.pack(">IQH", int(transfer_id) & 0xFFFFFFFF, int(size), len(name_bytes))
        + name_bytes
    )


def pack_file_chunk(transfer_id: int, data: bytes) -> bytes:
    if not data:
        raise MessageError("empty file chunk")
    return bytes((MSG_FILE_CHUNK,)) + struct.pack(">I", int(transfer_id) & 0xFFFFFFFF) + data


def pack_file_end(transfer_id: int) -> bytes:
    return bytes((MSG_FILE_END,)) + struct.pack(">I", int(transfer_id) & 0xFFFFFFFF)


def pack_file_result(transfer_id: int, ok: bool, message: str = "") -> bytes:
    msg = message.encode("utf-8", "replace")[:1024]
    return (
        bytes((MSG_FILE_RESULT,))
        + struct.pack(">IBH", int(transfer_id) & 0xFFFFFFFF, 1 if ok else 0, len(msg))
        + msg
    )


def pack_file_abort(transfer_id: int, message: str = "") -> bytes:
    msg = message.encode("utf-8", "replace")[:1024]
    return (
        bytes((MSG_FILE_ABORT,))
        + struct.pack(">IH", int(transfer_id) & 0xFFFFFFFF, len(msg))
        + msg
    )


def pack_clipboard_text(text: str) -> bytes:
    data = text.encode("utf-8")
    if not data or len(data) > MAX_CLIPBOARD_TEXT:
        raise MessageError("clipboard text length out of range")
    return bytes((MSG_CLIPBOARD_TEXT,)) + data


def decode(payload: bytes) -> tuple[int, tuple]:
    if not payload:
        raise MessageError("empty payload")
    msg_type = payload[0]
    body = payload[1:]
    if msg_type == MSG_MOVE:
        _check(body, 8)
        return msg_type, struct.unpack(">ii", body)
    if msg_type == MSG_BUTTON:
        _check(body, 2)
        button, down = body
        if button not in BUTTON_NAMES or down not in (0, 1):
            raise MessageError("bad button payload")
        return msg_type, (button, bool(down))
    if msg_type == MSG_WHEEL:
        _check(body, 8)
        return msg_type, struct.unpack(">ii", body)
    if msg_type == MSG_KEY:
        _check(body, 4)
        scan, vk, flags, down = body
        if down not in (0, 1):
            raise MessageError("bad key payload")
        return msg_type, (scan, vk, bool(flags & 1), bool(down))
    if msg_type == MSG_ABS:
        _check(body, 8)
        return msg_type, struct.unpack(">ii", body)
    if msg_type == MSG_RELEASE_ALL:
        _check(body, 0)
        return msg_type, ()
    if msg_type == MSG_PING or msg_type == MSG_PONG:
        _check(body, 4)
        return msg_type, struct.unpack(">I", body)
    if msg_type == MSG_CLIENT_STATUS:
        _check(body, 1)
        return msg_type, (body[0],)
    if msg_type == MSG_FILE_BEGIN:
        if len(body) < 14:
            raise MessageError("short file begin")
        transfer_id, size, name_len = struct.unpack(">IQH", body[:14])
        if name_len == 0 or name_len > 1024 or len(body) != 14 + name_len:
            raise MessageError("bad file name length")
        if size > (1 << 40):
            raise MessageError("file size out of range")
        try:
            name = body[14:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MessageError("file name is not UTF-8") from exc
        return msg_type, (transfer_id, size, name)
    if msg_type == MSG_FILE_CHUNK:
        if len(body) < 5:
            raise MessageError("short file chunk")
        return msg_type, (struct.unpack(">I", body[:4])[0], body[4:])
    if msg_type == MSG_FILE_END:
        _check(body, 4)
        return msg_type, (struct.unpack(">I", body)[0],)
    if msg_type == MSG_FILE_RESULT:
        if len(body) < 7:
            raise MessageError("short file result")
        transfer_id, ok, msg_len = struct.unpack(">IBH", body[:7])
        if ok not in (0, 1) or msg_len > 1024 or len(body) != 7 + msg_len:
            raise MessageError("bad file result")
        message = body[7:].decode("utf-8", "replace")
        return msg_type, (transfer_id, bool(ok), message)
    if msg_type == MSG_FILE_ABORT:
        if len(body) < 6:
            raise MessageError("short file abort")
        transfer_id, msg_len = struct.unpack(">IH", body[:6])
        if msg_len > 1024 or len(body) != 6 + msg_len:
            raise MessageError("bad file abort")
        return msg_type, (transfer_id, body[6:].decode("utf-8", "replace"))
    if msg_type == MSG_CLIPBOARD_TEXT:
        if not body or len(body) > MAX_CLIPBOARD_TEXT:
            raise MessageError("bad clipboard text length")
        try:
            return msg_type, (body.decode("utf-8"),)
        except UnicodeDecodeError as exc:
            raise MessageError("clipboard text is not UTF-8") from exc
    raise MessageError(f"unknown message type {msg_type}")
