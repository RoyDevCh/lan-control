"""Authentication, encryption and framing for LAN Control.

Design
------
A 32-byte credential key is derived from the user's account and password (or
supplied directly as a key for CLI/tests), then used with a nonce-based HMAC
handshake:

    client -> server : hello(version, client_nonce, client_screen, name)
    server -> client : hello(version, server_nonce, server_screen, name)
    client -> server : client_proof
    server -> client : server_proof

Both proofs are HMAC-SHA256 values derived from the PSK and the complete
transcript.  Session keys are derived independently per direction.  Data frames
are encrypted with HMAC-SHA256 as a PRF in counter mode and authenticated with
HMAC-SHA256 (encrypt-then-MAC).  This is not TLS, but it is a well-understood
construction with no third-party dependencies and is comfortably fast enough
for input event rates on a LAN.

Only the standard library is used.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import threading
from dataclasses import dataclass
from pathlib import Path

PROTO_VERSION = 5
MAGIC = b"LNC1"
MAX_FRAME = 65535
TAG_LEN = 16
NONCE_LEN = 32
PROOF_LEN = 32
HELLO_FIXED_LEN = 4 + 1 + NONCE_LEN + 16 + 2  # 55
MAX_NAME_BYTES = 64

_LABEL_HANDSHAKE = b"LAN Control v1 handshake\x00"
_LABEL_STREAM = b"LAN Control v1 stream\x00"
_LABEL_FRAME = b"LAN Control v1 frame\x00"
_LABEL_CLIENT_PROOF = b"LAN Control v1 client proof\x00"
_LABEL_SERVER_PROOF = b"LAN Control v1 server proof\x00"

AUTH_SALT = b"LAN Control credential auth v1"
AUTH_ITERATIONS = 200_000


class HandshakeError(Exception):
    """The peer could not be authenticated or the handshake was malformed."""


class AuthenticationError(HandshakeError):
    """The account/password (or supplied key) does not match."""


class VersionMismatchError(HandshakeError):
    """The two programs speak different protocol versions."""


class ProtocolError(Exception):
    """A frame was malformed or failed authentication."""


@dataclass(frozen=True)
class PeerInfo:
    name: str
    screen: tuple[int, int, int, int]  # left, top, width, height


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def normalize_key(value: str) -> bytes:
    """Turn user input into a 32-byte key.

    A 64-character hexadecimal string is used verbatim; anything else is hashed
    (so a passphrase works too).
    """
    value = value.strip()
    if not value:
        raise ValueError("empty key")
    if len(value) == 64:
        try:
            return bytes.fromhex(value)
        except ValueError:
            pass
    return hashlib.sha256(b"LAN Control PSK\x00" + value.encode("utf-8")).digest()


def derive_credential_key(
    account: str, password: str, iterations: int = AUTH_ITERATIONS
) -> bytes:
    """Derive the 32-byte handshake key from a user account and password.

    The password is never sent on the wire.  Both ends must enter exactly the
    same account (outer whitespace ignored) and password.  PBKDF2-HMAC-SHA256
    slows down offline guessing.
    """
    account = account.strip()
    if not account:
        raise ValueError("账号不能为空")
    if not password:
        raise ValueError("密码不能为空")
    account_bytes = account.encode("utf-8")
    password_bytes = password.encode("utf-8")
    if len(account_bytes) > 256:
        raise ValueError("账号过长")
    if len(password_bytes) > 1024:
        raise ValueError("密码过长")
    material = (
        b"LAN Control credential\x00"
        + struct.pack(">I", len(account_bytes))
        + account_bytes
        + password_bytes
    )
    return hashlib.pbkdf2_hmac(
        "sha256", material, AUTH_SALT, iterations, dklen=32
    )


def generate_key_hex() -> str:
    return os.urandom(32).hex()


def read_key_file(path: str | Path) -> bytes:
    text = Path(path).read_text(encoding="utf-8")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        return normalize_key(line)
    raise ValueError(f"no key found in {path}")


def write_key_file(path: str | Path, key_hex: str | None = None) -> str:
    key_hex = key_hex or generate_key_hex()
    if len(key_hex) != 64:
        raise ValueError("key file must contain a 64-character hex key")
    path = Path(path)
    path.write_text(
        "# LAN Control pre-shared key.  Keep this file private.\n"
        "# Copy it to the other computer along with the program.\n" + key_hex + "\n",
        encoding="utf-8",
    )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key_hex


def read_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _sanitize_name(name: str) -> bytes:
    raw = (name or "computer").strip().encode("utf-8", "replace")
    if len(raw) > MAX_NAME_BYTES:
        raw = raw[:MAX_NAME_BYTES]
        # Do not leave a fragmented multi-byte character.
        while raw:
            try:
                raw.decode("utf-8")
                break
            except UnicodeDecodeError:
                raw = raw[:-1]
    return raw


def _screen_tuple(screen: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    left, top, width, height = (int(v) for v in screen)
    if width <= 0 or height <= 0 or width > 65535 or height > 65535:
        raise ValueError(f"invalid screen size {width}x{height}")
    if abs(left) > 100000 or abs(top) > 100000:
        raise ValueError("invalid screen origin")
    return left, top, width, height


def _build_hello(nonce: bytes, screen: tuple[int, int, int, int], name: str) -> bytes:
    left, top, width, height = _screen_tuple(screen)
    name_bytes = _sanitize_name(name)
    return (
        MAGIC
        + bytes((PROTO_VERSION,))
        + nonce
        + struct.pack(">iiii", left, top, width, height)
        + struct.pack(">H", len(name_bytes))
        + name_bytes
    )


def _parse_hello(raw: bytes) -> tuple[bytes, tuple[int, int, int, int], str]:
    if len(raw) < HELLO_FIXED_LEN or raw[:4] != MAGIC:
        raise HandshakeError("not a LAN Control peer")
    version = raw[4]
    if version != PROTO_VERSION:
        raise VersionMismatchError(
            f"protocol version mismatch ({version} != {PROTO_VERSION})"
        )
    nonce = raw[5 : 5 + NONCE_LEN]
    left, top, width, height = struct.unpack(">iiii", raw[37:53])
    name_len = struct.unpack(">H", raw[53:55])[0]
    if len(raw) != HELLO_FIXED_LEN + name_len:
        raise HandshakeError("malformed hello")
    if name_len > MAX_NAME_BYTES:
        raise HandshakeError("peer name too long")
    if width <= 0 or height <= 0 or width > 65535 or height > 65535:
        raise HandshakeError("peer reported an invalid screen size")
    if abs(left) > 100000 or abs(top) > 100000:
        raise HandshakeError("peer reported an invalid screen origin")
    name = raw[55:].decode("utf-8", "replace")
    return nonce, (left, top, width, height), name


def _read_hello(sock: socket.socket) -> bytes:
    head = read_exact(sock, HELLO_FIXED_LEN)
    if head[:4] != MAGIC:
        raise HandshakeError("not a LAN Control peer")
    name_len = struct.unpack(">H", head[53:55])[0]
    if name_len > MAX_NAME_BYTES:
        raise HandshakeError("peer name too long")
    if name_len:
        head += read_exact(sock, name_len)
    return head


@dataclass(frozen=True)
class _SessionKeys:
    c2s_enc: bytes
    c2s_mac: bytes
    s2c_enc: bytes
    s2c_mac: bytes


def _derive(psk: bytes, client_hello: bytes, server_hello: bytes) -> tuple[_SessionKeys, bytes, bytes]:
    transcript = client_hello + server_hello
    prk = hmac_sha256(psk, _LABEL_HANDSHAKE + transcript)
    client_proof = hmac_sha256(prk, _LABEL_CLIENT_PROOF + transcript)
    server_proof = hmac_sha256(prk, _LABEL_SERVER_PROOF + transcript)
    keys = _SessionKeys(
        c2s_enc=hmac_sha256(prk, b"c2s encryption"),
        c2s_mac=hmac_sha256(prk, b"c2s authentication"),
        s2c_enc=hmac_sha256(prk, b"s2c encryption"),
        s2c_mac=hmac_sha256(prk, b"s2c authentication"),
    )
    return keys, client_proof, server_proof


class SecureChannel:
    """Length-prefixed, encrypted, authenticated message transport over TCP.

    Each direction has its own encryption and authentication keys.
    """

    def __init__(
        self,
        sock: socket.socket,
        tx_enc_key: bytes,
        tx_mac_key: bytes,
        rx_enc_key: bytes,
        rx_mac_key: bytes,
    ):
        self.sock = sock
        self._tx_enc_key = tx_enc_key
        self._tx_mac_key = tx_mac_key
        self._rx_enc_key = rx_enc_key
        self._rx_mac_key = rx_mac_key
        self.tx_seq = 0
        self.rx_seq = 0
        self.tx_bytes = 0
        self.rx_bytes = 0
        self._send_lock = threading.Lock()

    # -- encryption -----------------------------------------------------
    @staticmethod
    def _xor_stream(key: bytes, seq: int, data: bytes) -> bytes:
        if not data:
            return b""
        out = bytearray(len(data))
        seq_bytes = struct.pack(">Q", seq)
        for offset in range(0, len(data), 32):
            block = hmac_sha256(key, _LABEL_STREAM + seq_bytes + struct.pack(">I", offset // 32))
            chunk = data[offset : offset + 32]
            for i, byte in enumerate(chunk):
                out[offset + i] = byte ^ block[i]
        return bytes(out)

    @classmethod
    def _tag(cls, key: bytes, seq: int, length: int, ciphertext: bytes) -> bytes:
        return hmac_sha256(
            key,
            _LABEL_FRAME
            + struct.pack(">Q", seq)
            + struct.pack(">I", length)
            + ciphertext,
        )[:TAG_LEN]

    # -- framing --------------------------------------------------------
    def send_frame(self, payload: bytes) -> None:
        if not payload:
            raise ValueError("empty frame")
        if len(payload) > MAX_FRAME:
            raise ValueError("frame too large")
        with self._send_lock:
            seq = self.tx_seq
            ciphertext = self._xor_stream(self._tx_enc_key, seq, payload)
            tag = self._tag(self._tx_mac_key, seq, len(ciphertext), ciphertext)
            packet = struct.pack(">I", len(ciphertext)) + tag + ciphertext
            self.sock.sendall(packet)
            self.tx_seq += 1
            self.tx_bytes += len(packet)

    def recv_frame(self) -> bytes:
        header = read_exact(self.sock, 4)
        length = struct.unpack(">I", header)[0]
        if length == 0 or length > MAX_FRAME:
            raise ProtocolError(f"invalid frame length {length}")
        body = read_exact(self.sock, TAG_LEN + length)
        tag, ciphertext = body[:TAG_LEN], body[TAG_LEN:]
        seq = self.rx_seq
        expected = self._tag(self._rx_mac_key, seq, length, ciphertext)
        if not hmac.compare_digest(tag, expected):
            raise ProtocolError("frame authentication failed")
        payload = self._xor_stream(self._rx_enc_key, seq, ciphertext)
        self.rx_seq += 1
        self.rx_bytes += TAG_LEN + 4 + length
        return payload

    @property
    def peer_socket(self) -> socket.socket:
        return self.sock


def client_handshake(
    sock: socket.socket,
    psk: bytes,
    screen: tuple[int, int, int, int],
    name: str,
) -> tuple[SecureChannel, PeerInfo]:
    client_nonce = os.urandom(NONCE_LEN)
    client_hello = _build_hello(client_nonce, screen, name)
    sock.sendall(client_hello)
    try:
        server_hello = _read_hello(sock)
    except ConnectionError as exc:
        raise HandshakeError("connection closed during handshake") from exc
    server_nonce, server_screen, server_name = _parse_hello(server_hello)
    keys, client_proof, expected_server_proof = _derive(psk, client_hello, server_hello)
    sock.sendall(client_proof)
    try:
        server_proof = read_exact(sock, PROOF_LEN)
    except ConnectionError as exc:
        raise AuthenticationError("authentication failed (wrong key?)") from exc
    if not hmac.compare_digest(server_proof, expected_server_proof):
        raise AuthenticationError("authentication failed (wrong key?)")
    channel = SecureChannel(sock, keys.c2s_enc, keys.c2s_mac, keys.s2c_enc, keys.s2c_mac)
    return channel, PeerInfo(server_name, server_screen)


def server_handshake(
    sock: socket.socket,
    psk: bytes,
    screen: tuple[int, int, int, int],
    name: str,
) -> tuple[SecureChannel, PeerInfo]:
    try:
        client_hello = _read_hello(sock)
    except ConnectionError as exc:
        raise HandshakeError("connection closed during handshake") from exc
    client_nonce, client_screen, client_name = _parse_hello(client_hello)
    server_nonce = os.urandom(NONCE_LEN)
    server_hello = _build_hello(server_nonce, screen, name)
    sock.sendall(server_hello)
    try:
        client_proof = read_exact(sock, PROOF_LEN)
    except ConnectionError as exc:
        raise HandshakeError("connection closed during handshake") from exc
    keys, expected_client_proof, server_proof = _derive(psk, client_hello, server_hello)
    if not hmac.compare_digest(client_proof, expected_client_proof):
        raise AuthenticationError("authentication failed (wrong key?)")
    sock.sendall(server_proof)
    channel = SecureChannel(sock, keys.s2c_enc, keys.s2c_mac, keys.c2s_enc, keys.c2s_mac)
    return channel, PeerInfo(client_name, client_screen)
