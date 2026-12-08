"""Small cross-cutting helpers (paths, console, screen geometry, beeps, network discovery)."""

from __future__ import annotations

import ctypes
import getpass
import os
import socket
import sys
import threading
from pathlib import Path

APP_NAME = "LAN Control"
VERSION = "1.5.0"
DEFAULT_PORT = 47821

# Every synthetic event we inject carries this marker in dwExtraInfo.  It lets a host
# ignore events that were injected by one of our own clients (relevant when testing
# both ends on one desktop, and a generally useful safety belt).
MAGIC_EXTRA_INFO = 0x4C414E43  # "LANC"


def app_dir() -> Path:
    """Directory that holds the executable / entry script (not the PyInstaller temp dir)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def default_key_path() -> Path:
    return app_dir() / "lancontrol.key"


def setup_console() -> None:
    """Force a UTF-8 console so Chinese messages render everywhere."""
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)
        kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def set_console_title(title: str) -> None:
    try:
        ctypes.windll.kernel32.SetConsoleTitleW(title)
    except Exception:
        pass


def set_dpi_awareness() -> None:
    """Make GetSystemMetrics / hooks / SendInput all use physical pixels."""
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def get_virtual_screen_bounds() -> tuple[int, int, int, int]:
    """Return (left, top, width, height) of the whole virtual desktop, in physical pixels."""
    user32 = ctypes.windll.user32
    return (
        int(user32.GetSystemMetrics(76)),  # SM_XVIRTUALSCREEN
        int(user32.GetSystemMetrics(77)),  # SM_YVIRTUALSCREEN
        int(user32.GetSystemMetrics(78)),  # SM_CXVIRTUALSCREEN
        int(user32.GetSystemMetrics(79)),  # SM_CYVIRTUALSCREEN
    )


def clamp(value: float, low: float, high: float) -> float:
    return low if value < low else high if value > high else value


def _usable_lan_ip(ip: str) -> bool:
    # Loopback and APIPA/link-local addresses are almost never what the user
    # wants to type on the other computer.
    return bool(ip) and not ip.startswith(("127.", "169.254.", "0."))


def get_lan_ips() -> list[str]:
    """Best-effort list of non-loopback IPv4 addresses, primary route first."""
    ips: list[str] = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            ip = probe.getsockname()[0]
            if _usable_lan_ip(ip):
                ips.append(ip)
        finally:
            probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if _usable_lan_ip(ip) and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def get_lan_ip() -> str:
    ips = get_lan_ips()
    return ips[0] if ips else "127.0.0.1"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def machine_name() -> str:
    try:
        return socket.gethostname() or getpass.getuser()
    except Exception:
        return "computer"


def _beep_worker(freq: int, ms: int) -> None:
    try:
        import winsound

        winsound.Beep(freq, ms)
    except Exception:
        pass


def beep(freq: int, ms: int = 45) -> None:
    """Non-blocking beep (silently ignored on machines without a sound device)."""
    thread = threading.Thread(target=_beep_worker, args=(freq, ms), daemon=True)
    thread.start()


def format_screen(bounds: tuple[int, int, int, int]) -> str:
    left, top, width, height = bounds
    if left == 0 and top == 0:
        return f"{width}x{height}"
    return f"{width}x{height} @ {left},{top}"


def describe_platform() -> str:
    info = sys.getwindowsversion()
    name = "Windows 11" if info.build >= 22000 else "Windows 10"
    return f"{name} {info.major}.{info.minor} (build {info.build})"
