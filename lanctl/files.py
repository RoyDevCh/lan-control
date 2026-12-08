"""File-transfer helpers shared by the host and client.

Files are streamed over the existing encrypted TCP channel.  The sender keeps
the relative paths of dropped folders, so the client can recreate the tree in a
fresh batch folder under Downloads\\LAN Control.  Nothing is zipped or loaded
into memory.
"""

from __future__ import annotations

import ctypes
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

CHUNK_SIZE = 32 * 1024
MAX_REL_NAME = 1024
INVALID_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')
RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

_FOLDERID_DOWNLOADS = uuid.UUID("374DE290-123F-4565-9164-39C4925E467B")


class _GUID(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 16)]


def _known_downloads_dir() -> Path | None:
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        ole32 = ctypes.WinDLL("ole32", use_last_error=True)
        guid = _GUID()
        ctypes.memmove(guid.data, _FOLDERID_DOWNLOADS.bytes_le, 16)
        out = ctypes.c_wchar_p()
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_wchar_p),
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out))
        if hr == 0 and out.value:
            path = Path(out.value)
            ole32.CoTaskMemFree(ctypes.cast(out, ctypes.c_void_p))
            return path
    except Exception:
        pass
    return None


def get_downloads_dir() -> Path:
    return _known_downloads_dir() or (Path.home() / "Downloads")


def get_receive_root() -> Path:
    override = os.environ.get("LANCONTROL_RECEIVE_DIR")
    if override:
        return Path(override)
    return get_downloads_dir() / "LAN Control"


def human_size(num: int) -> str:
    value = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TB"


def sanitize_relative_path(name: str) -> Path | None:
    """Validate a peer-supplied relative path and make it safe for Windows.

    Returns None if the path is empty, absolute, contains parent components, or
    would escape the receive batch folder.
    """
    if not name or "\x00" in name:
        return None
    text = name.replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:/", text):
        return None
    text = text.strip("/")
    if not text:
        return None
    parts: list[str] = []
    for raw in text.split("/"):
        if raw in ("", "."):
            continue
        if raw == "..":
            return None
        part = INVALID_CHARS.sub("_", raw).strip().rstrip(" .")
        if not part:
            return None
        if part.split(".")[0].upper() in RESERVED_NAMES:
            part = "_" + part
        if len(part) > 200:
            part = part[:200]
        parts.append(part)
    if not parts or len(parts) > 64:
        return None
    relative = Path(*parts)
    if len(str(relative)) > 240:
        return None
    return relative


def unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    for index in range(2, 1000):
        candidate = path.with_name(f"{stem} ({index}){suffix}")
        if not candidate.exists():
            return candidate
    return path.with_name(f"{stem} ({uuid.uuid4().hex[:6]}){suffix}")


def safe_receive_path(batch: Path, relative: Path) -> Path:
    target = (batch / relative).resolve()
    batch_resolved = batch.resolve()
    if batch_resolved != target and batch_resolved not in target.parents:
        raise ValueError("接收路径越界")
    return unique_path(target)


@dataclass(frozen=True)
class SourceFile:
    source: Path
    relative: str
    size: int


@dataclass
class ScanResult:
    files: list[SourceFile]
    total_bytes: int
    errors: list[str]


def scan_sources(paths: list[Path]) -> ScanResult:
    """Expand selected files/folders into a flat list of files + sizes."""
    files: list[SourceFile] = []
    errors: list[str] = []
    total = 0

    def add_file(src: Path, rel: str) -> None:
        nonlocal total
        try:
            stat = src.stat()
        except OSError as exc:
            errors.append(f"{src}: {exc}")
            return
        if not src.is_file():
            return
        files.append(SourceFile(src, rel, int(stat.st_size)))
        total += int(stat.st_size)

    for selected in paths:
        try:
            path = Path(selected)
            if not path.exists():
                errors.append(f"找不到: {path}")
                continue
            if path.is_file():
                add_file(path, path.name)
                continue
            if path.is_dir():
                base = path.name or "Folder"
                # Follow no links and prune symlinked directories to avoid loops.
                def onerror(exc):
                    errors.append(str(exc))

                for dirpath, dirnames, filenames in os.walk(
                    path, topdown=True, onerror=onerror, followlinks=False
                ):
                    dirnames[:] = [
                        d
                        for d in dirnames
                        if not (Path(dirpath) / d).is_symlink()
                    ]
                    rel_dir = Path(dirpath).relative_to(path)
                    for filename in filenames:
                        src = Path(dirpath) / filename
                        rel = (Path(base) / rel_dir / filename).as_posix()
                        if len(rel.encode("utf-8")) > 900:
                            errors.append(f"路径过长，已跳过: {src}")
                            continue
                        add_file(src, rel)
                continue
            errors.append(f"不支持的项目: {path}")
        except OSError as exc:
            errors.append(str(exc))

    files.sort(key=lambda item: item.relative.casefold())
    return ScanResult(files=files, total_bytes=total, errors=errors)
