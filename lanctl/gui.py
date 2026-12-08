"""Tkinter graphical front-end for LAN Control.

The GUI wraps the same HostApp / InputClient services used by the CLI.  Worker
threads do the input/network work; Tk receives status through a poll and log
through a thread-safe queue.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import faulthandler
import hashlib
import json
import os
import queue
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, font as tkfont

from . import __version__, clipboard as clipwin, files as fileutil, protocol
from . import secret as secretstore
from .client import ClientConfig, InputClient
from .crypto import derive_credential_key
from .host import HostApp, HostConfig
from .hotkey import HotkeyError, parse_hotkey
from .util import (
    DEFAULT_PORT,
    app_dir,
    describe_platform,
    format_screen,
    get_lan_ips,
    get_virtual_screen_bounds,
    is_admin,
    set_dpi_awareness,
)

# ---- palette ---------------------------------------------------------------
BG = "#F1F5F9"
CARD = "#FFFFFF"
NAVY = "#0F172A"
TEXT = "#0F172A"
MUTED = "#64748B"
BORDER = "#E2E8F0"
ACCENT = "#2563EB"
ACCENT_DARK = "#1D4ED8"
GREEN = "#10B981"
AMBER = "#F59E0B"
RED = "#EF4444"
GRAY = "#94A3B8"
LOG_BG = "#0B1220"
LOG_FG = "#CBD5E1"
FONT = "Microsoft YaHei UI"
MONO = "Consolas"

EDGE_OPTIONS = [
    ("关闭（只用快捷键）", None),
    ("右侧", "right"),
    ("左侧", "left"),
    ("上方", "top"),
    ("下方", "bottom"),
]
EDGE_MAP = dict(EDGE_OPTIONS)
EDGE_LABELS = [label for label, _ in EDGE_OPTIONS]

SETTINGS_FILE = app_dir() / "lancontrol_gui.json"
WM_DROPFILES = 0x0233
GWLP_WNDPROC = -4
GA_ROOT = 2
WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM
)
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

_CRASH_LOG = None


def _crash_log_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "LAN Control"
    base.mkdir(parents=True, exist_ok=True)
    return base / "crash.log"


def _write_crash(message: str, exc_type=None, exc=None, tb=None) -> None:
    global _CRASH_LOG
    try:
        if _CRASH_LOG is None:
            _CRASH_LOG = _crash_log_path().open("a", encoding="utf-8")
        _CRASH_LOG.write(f"\n=== {datetime.now().isoformat()} {message} ===\n")
        if exc is not None:
            traceback.print_exception(exc_type, exc, tb, file=_CRASH_LOG)
        _CRASH_LOG.flush()
    except Exception:
        pass


def _prepare_crash_log() -> None:
    global _CRASH_LOG
    try:
        path = _crash_log_path()
        _CRASH_LOG = path.open("a", encoding="utf-8")
        _CRASH_LOG.write(
            f"\n=== {datetime.now().isoformat()} LAN Control {__version__} start ===\n"
        )
        _CRASH_LOG.flush()
        faulthandler.enable(file=_CRASH_LOG, all_threads=True)
    except Exception:
        _CRASH_LOG = None

    def excepthook(exc_type, exc_value, exc_tb):
        _write_crash("Unhandled exception", exc_type, exc_value, exc_tb)
        try:
            traceback.print_exception(exc_type, exc_value, exc_tb)
        except Exception:
            pass

    def thread_hook(args):
        _write_crash(
            f"Unhandled thread exception ({args.thread.name if args.thread else '?'})",
            args.exc_type,
            args.exc_value,
            args.exc_traceback,
        )

    sys.excepthook = excepthook
    threading.excepthook = thread_hook


def _resource(name: str) -> Path:
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return Path(base) / "assets" / name
    return Path(__file__).resolve().parent.parent / "assets" / name


class QueueWriter:
    """File-like object that forwards prints from worker threads to the GUI."""

    def __init__(self, output: queue.Queue[str]):
        self._queue = output

    def write(self, text: str) -> int:
        if text:
            self._queue.put(text)
        return len(text)

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False


def ensure_admin() -> str:
    """Return 'ok', 'relaunched', or 'cancelled'.

    The packaged EXE also carries a requireAdministrator manifest; this helper
    covers running from source and gives a clear message if elevation is
    declined.
    """
    if is_admin():
        return "ok"
    if os.environ.get("LANCONTROL_ALLOW_NONADMIN") == "1":
        return "ok"

    MB_YESNO = 0x00000004
    MB_ICONINFORMATION = 0x00000040
    MB_SETFOREGROUND = 0x00010000
    text = (
        "LAN Control 需要管理员权限才能完整控制本机和管理员程序。\n\n"
        "是否以管理员身份重新启动？"
    )
    result = ctypes.windll.user32.MessageBoxW(
        None, text, "LAN Control", MB_YESNO | MB_ICONINFORMATION | MB_SETFOREGROUND
    )
    if result != 6:  # IDYES
        return "cancelled"

    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = None
    else:
        exe = sys.executable
        script = Path(__file__).resolve().parent.parent / "lancontrol_gui.py"
        params = f'"{script}"'
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", exe, params, str(app_dir()), 1
    )
    if rc > 32:
        return "relaunched"
    ctypes.windll.user32.MessageBoxW(
        None,
        "无法以管理员身份启动。请右键程序，选择“以管理员身份运行”。",
        "LAN Control",
        0x00000010 | MB_SETFOREGROUND,
    )
    return "cancelled"


class LanControlApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.admin = is_admin()
        self._output: queue.Queue[str] = queue.Queue()
        self._orig_stdout = sys.stdout
        self._orig_stderr = sys.stderr
        sys.stdout = QueueWriter(self._output)
        sys.stderr = QueueWriter(self._output)

        self._log_partial = ""
        self._closing = False
        self._service: str | None = None
        self._stopping = False
        self._host_app: HostApp | None = None
        self._host_thread: threading.Thread | None = None
        self._host_exit = None
        self._client: InputClient | None = None
        self._client_thread: threading.Thread | None = None
        self._client_exit = None
        self._settings = self._load_settings()
        self._lan_ips = get_lan_ips()

        self._pending_paths: list[Path] = []
        self._file_role: str | None = None
        self._file_last_phase: str | None = None
        self._drop_hwnd: int | None = None
        self._old_wndproc = None
        self._drop_proc_ref = None

        self._clip_last_seq = clipwin.sequence_number()
        self._clip_last_sent: bytes | None = None
        self._clip_last_applied: bytes | None = None
        self._clip_connected = False
        self._clip_last_error = 0.0

        self._setup_window()
        self._setup_fonts()
        self._setup_style()
        self._make_vars()
        self._build_ui()
        self._refresh_device_combo()
        self._apply_running_ui()
        self._update_host_idle()
        self._update_client_idle()
        self._update_file_ui()
        self.root.update_idletasks()
        self._install_drop_target()
        self._ui_log(
            f"[界面] LAN Control {__version__} 已启动"
            + ("（管理员模式）" if self.admin else "（非管理员模式）")
        )
        self._ui_log("[界面] 切换提示音已关闭。主机 = 接键盘鼠标；副机 = 被控制。")
        if self._lan_ips:
            self._ui_log(f"[界面] 本机局域网 IP: {', '.join(self._lan_ips)}")

        self.root.report_callback_exception = self._tk_exception
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(120, self._poll_logs)
        self.root.after(220, self._poll_service)
        self.root.after(240, self._poll_clipboard)
        self.root.after(500, self._initial_hint)

    # ------------------------------------------------------------------
    # window / style
    # ------------------------------------------------------------------
    def _setup_window(self) -> None:
        self.root.title(f"LAN Control {__version__}")
        self.root.geometry("940x900")
        self.root.minsize(860, 780)
        self.root.configure(bg=BG)
        icon = _resource("lancontrol.ico")
        if icon.exists():
            try:
                self.root.iconbitmap(default=str(icon))
            except tk.TclError:
                pass

    def _setup_fonts(self) -> None:
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                tkfont.nametofont(name).configure(family=FONT, size=10)
            except tk.TclError:
                pass
        try:
            tkfont.nametofont("TkFixedFont").configure(family=MONO, size=9)
        except tk.TclError:
            pass

    def _setup_style(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=BG, foreground=TEXT, font=(FONT, 10))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            padding=(22, 8),
            font=(FONT, 10, "bold"),
            background="#E2E8F0",
            foreground=MUTED,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", CARD), ("active", "#F8FAFC")],
            foreground=[("selected", ACCENT), ("active", TEXT)],
        )
        style.configure("TEntry", padding=5, fieldbackground="white")
        style.configure("TCombobox", padding=4)
        style.configure("TScrollbar", background=BG)
        style.configure(
            "Card.TCheckbutton",
            background=CARD,
            foreground=TEXT,
            font=(FONT, 9),
        )
        style.map("Card.TCheckbutton", background=[("active", CARD)])
        style.configure(
            "Footer.TCheckbutton",
            background=BG,
            foreground=TEXT,
            font=(FONT, 8),
        )
        style.map("Footer.TCheckbutton", background=[("active", BG)])

    @staticmethod
    def _decode_saved_password(encoded: str) -> str:
        if not encoded:
            return ""
        try:
            return secretstore.unprotect(
                base64.b64decode(encoded.encode("ascii"))
            ).decode("utf-8")
        except Exception:
            return ""

    @staticmethod
    def _encode_saved_password(password: str) -> str:
        if not password:
            return ""
        return base64.b64encode(
            secretstore.protect(password.encode("utf-8"))
        ).decode("ascii")

    @staticmethod
    def _device_key(device: dict) -> str:
        return f"{device.get('account', '')}|{device.get('host', '')}|{int(device.get('port', 0))}"

    @staticmethod
    def _device_display(device: dict) -> str:
        return (
            f"{device.get('account', '')} @ "
            f"{device.get('host', '')}:{int(device.get('port', 0))}"
        )

    def _clean_saved_devices(self, values) -> list[dict]:
        cleaned: list[dict] = []
        seen: set[str] = set()
        if not isinstance(values, list):
            return cleaned
        for item in values:
            if not isinstance(item, dict):
                continue
            host = str(item.get("host", "")).strip()
            account = str(item.get("account", "")).strip()
            try:
                port = int(item.get("port", 0))
            except (TypeError, ValueError):
                continue
            password_enc = str(item.get("password_enc", ""))
            if not host or not account or not (1 <= port <= 65535):
                continue
            device = {
                "host": host,
                "port": port,
                "account": account,
                "password_enc": password_enc,
            }
            key = self._device_key(device)
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(device)
        return cleaned[:20]

    def _make_vars(self) -> None:
        s = self._settings
        self._saved_devices = self._clean_saved_devices(s.get("saved_devices", []))
        self._last_device_key = str(s.get("last_device", ""))
        initial_device = None
        for device in self._saved_devices:
            if self._device_key(device) == self._last_device_key:
                initial_device = device
                break
        if initial_device is None and self._saved_devices:
            initial_device = self._saved_devices[0]
        if initial_device is not None:
            self._last_device_key = self._device_key(initial_device)
            initial_host = initial_device["host"]
            initial_port = str(initial_device["port"])
            initial_account = initial_device["account"]
            initial_password = self._decode_saved_password(
                initial_device.get("password_enc", "")
            )
            initial_device_display = self._device_display(initial_device)
        else:
            initial_host = str(s.get("client_host", ""))
            initial_port = str(s.get("client_port", DEFAULT_PORT))
            initial_account = str(s.get("client_account", "admin"))
            initial_password = ""
            initial_device_display = ""

        self.host_account_var = tk.StringVar(
            value=str(s.get("host_account", "admin"))
        )
        self.host_password_var = tk.StringVar(
            value=self._decode_saved_password(str(s.get("host_password_enc", "")))
        )
        self.host_port_var = tk.StringVar(value=s.get("host_port", str(DEFAULT_PORT)))
        self.host_edge_var = tk.StringVar(value=s.get("host_edge", EDGE_LABELS[0]))
        self.host_sens_var = tk.StringVar(value=s.get("host_sensitivity", "1.0"))
        self.host_toggle_var = tk.StringVar(value=s.get("host_toggle", "ctrl+alt+f12"))
        self.client_device_var = tk.StringVar(value=initial_device_display)
        self.client_host_var = tk.StringVar(value=initial_host)
        self.client_port_var = tk.StringVar(value=initial_port)
        self.client_account_var = tk.StringVar(value=initial_account or "admin")
        self.client_password_var = tk.StringVar(value=initial_password)
        self.clipboard_var = tk.BooleanVar(value=bool(s.get("clipboard_sync", True)))
        self._client_saved_this_session = False

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        self._build_header()
        # Pack the footer before the expanding body so it always reserves its
        # space at the bottom of the window.
        self._build_footer()
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=22, pady=(16, 10))
        self._build_notebook(body)
        self._build_log(body)

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=NAVY, height=98)
        header.pack(fill="x")
        header.pack_propagate(False)
        inner = tk.Frame(header, bg=NAVY)
        inner.pack(fill="both", expand=True, padx=24, pady=16)

        logo = tk.Label(
            inner,
            text="LC",
            bg=ACCENT,
            fg="white",
            font=(FONT, 15, "bold"),
            padx=11,
            pady=7,
        )
        logo.pack(side="left", padx=(0, 14))

        titles = tk.Frame(inner, bg=NAVY)
        titles.pack(side="left", fill="y")
        tk.Label(
            titles,
            text="LAN Control",
            bg=NAVY,
            fg="white",
            font=(FONT, 20, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            titles,
            text="一套键盘鼠标 · 两台 Windows 电脑 · 局域网近乎零延迟",
            bg=NAVY,
            fg="#94A3B8",
            font=(FONT, 9),
            anchor="w",
        ).pack(anchor="w", pady=(3, 0))

        right = tk.Frame(inner, bg=NAVY)
        right.pack(side="right", fill="y")
        admin_text = "● 管理员模式" if self.admin else "● 非管理员（功能受限）"
        admin_color = "#86EFAC" if self.admin else "#FCD34D"
        tk.Label(
            right,
            text=admin_text,
            bg=NAVY,
            fg=admin_color,
            font=(FONT, 9, "bold"),
            anchor="e",
        ).pack(anchor="e")
        tk.Label(
            right,
            text=f"v{__version__} · 本地局域网 · 加密传输",
            bg=NAVY,
            fg="#64748B",
            font=(FONT, 9),
            anchor="e",
        ).pack(anchor="e", pady=(4, 0))

    def _card_frame(self, parent, **kwargs) -> tk.Frame:
        return tk.Frame(
            parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1, **kwargs
        )

    def _build_notebook(self, parent) -> None:
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill="x", pady=(0, 12))
        self.host_tab = tk.Frame(self.notebook, bg=CARD)
        self.client_tab = tk.Frame(self.notebook, bg=CARD)
        self.file_tab = tk.Frame(self.notebook, bg=CARD)
        self.notebook.add(self.host_tab, text="  主机  ")
        self.notebook.add(self.client_tab, text="  副机  ")
        self.notebook.add(self.file_tab, text="  文件  ")
        self._build_host_tab(self.host_tab)
        self._build_client_tab(self.client_tab)
        self._build_file_tab(self.file_tab)

    def _setting_row(self, parent, row: int, label: str, widget, hint: str = "") -> None:
        tk.Label(
            parent,
            text=label,
            bg=CARD,
            fg=MUTED,
            font=(FONT, 9),
            anchor="w",
        ).grid(row=row, column=0, sticky="w", pady=(0, 8))
        widget.grid(row=row, column=1, sticky="w", pady=(0, 8))
        if hint:
            tk.Label(
                parent,
                text=hint,
                bg=CARD,
                fg=MUTED,
                font=(FONT, 8),
                anchor="w",
            ).grid(row=row, column=2, sticky="w", padx=(10, 0), pady=(0, 8))

    def _build_host_tab(self, parent) -> None:
        outer = tk.Frame(parent, bg=CARD)
        outer.pack(fill="both", expand=True, padx=22, pady=16)
        tk.Label(
            outer,
            text=(
                "这台电脑接键盘和鼠标。设置连接账号密码后点击启动；"
                "副机输入同一组账号密码即可连接。"
            ),
            bg=CARD,
            fg=MUTED,
            font=(FONT, 9),
            justify="left",
            wraplength=820,
            anchor="w",
        ).pack(anchor="w")

        columns = tk.Frame(outer, bg=CARD)
        columns.pack(fill="x", pady=(14, 4))
        left = tk.Frame(columns, bg=CARD)
        left.pack(side="left", fill="x", expand=True)
        right = tk.Frame(columns, bg=CARD)
        right.pack(side="left", fill="x", expand=True, padx=(28, 0))

        ip_row = tk.Frame(left, bg=CARD)
        ip_row.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))
        tk.Label(ip_row, text="本机局域网 IP", bg=CARD, fg=MUTED, font=(FONT, 9)).pack(side="left")
        self.host_ip_label = tk.Label(
            ip_row,
            text=", ".join(self._lan_ips) if self._lan_ips else "未检测到",
            bg=CARD,
            fg=TEXT,
            font=(FONT, 10, "bold"),
        )
        self.host_ip_label.pack(side="left", padx=(12, 8))
        self._link_button(ip_row, "复制", self._copy_ip).pack(side="left")

        self.host_port_entry = ttk.Entry(left, textvariable=self.host_port_var, width=10)
        self._setting_row(left, 1, "监听端口", self.host_port_entry, "")
        self.host_edge_combo = ttk.Combobox(
            left,
            textvariable=self.host_edge_var,
            values=EDGE_LABELS,
            state="readonly",
            width=22,
        )
        self._setting_row(left, 2, "边缘切换", self.host_edge_combo, "也可只用快捷键")
        self.host_account_entry = ttk.Entry(
            left, textvariable=self.host_account_var, width=22
        )
        self._setting_row(
            left, 3, "连接账号", self.host_account_entry, "副机输入同一账号"
        )
        self.host_password_entry = ttk.Entry(
            left, textvariable=self.host_password_var, width=22, show="*"
        )
        self._setting_row(
            left,
            4,
            "连接密码",
            self.host_password_entry,
            "至少 6 位；加密保存在本机",
        )

        self.host_sens_entry = ttk.Entry(right, textvariable=self.host_sens_var, width=10)
        self._setting_row(right, 0, "鼠标灵敏度", self.host_sens_entry, "1.0 = 1:1")
        self.host_toggle_entry = ttk.Entry(right, textvariable=self.host_toggle_var, width=22)
        self._setting_row(right, 1, "切换快捷键", self.host_toggle_entry, "")
        tk.Label(
            right,
            text="提示音：已关闭",
            bg=CARD,
            fg=GREEN,
            font=(FONT, 9),
            anchor="w",
        ).grid(row=2, column=0, columnspan=3, sticky="w")

        actions = tk.Frame(outer, bg=CARD)
        actions.pack(fill="x", pady=(10, 0))
        self.host_start_btn = self._primary_button(actions, "启动主机", self._start_host)
        self.host_start_btn.pack(side="left")
        self.host_stop_btn = self._secondary_button(actions, "停止", self._stop_host)
        self.host_stop_btn.pack(side="left", padx=(10, 0))
        tk.Label(
            actions,
            text="切换自动释放按键 · 断线自动恢复本机输入",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
        ).pack(side="left", padx=(16, 0))

        self.host_status = self._status_card(outer)

    def _build_client_tab(self, parent) -> None:
        outer = tk.Frame(parent, bg=CARD)
        outer.pack(fill="both", expand=True, padx=22, pady=16)
        tk.Label(
            outer,
            text=(
                "这台电脑被主机控制。输入主机 IP、端口和主机设置的账号密码；"
                "连接成功后会保存设备，下次直接点连接即可。"
            ),
            bg=CARD,
            fg=MUTED,
            font=(FONT, 9),
            justify="left",
            wraplength=820,
            anchor="w",
        ).pack(anchor="w")

        settings = tk.Frame(outer, bg=CARD)
        settings.pack(fill="x", pady=(14, 4))
        tk.Label(
            settings, text="已保存设备", bg=CARD, fg=MUTED, font=(FONT, 9)
        ).grid(row=0, column=0, sticky="w")
        self.client_device_combo = ttk.Combobox(
            settings,
            textvariable=self.client_device_var,
            values=[self._device_display(d) for d in self._saved_devices],
            state="readonly",
            width=32,
        )
        self.client_device_combo.grid(
            row=0, column=1, columnspan=2, sticky="w", padx=(12, 0)
        )
        self.client_device_combo.bind(
            "<<ComboboxSelected>>", self._on_device_selected
        )
        self.client_device_delete_btn = self._secondary_button(
            settings, "删除", self._delete_selected_device, small=True
        )
        self.client_device_delete_btn.grid(row=0, column=3, sticky="w", padx=(10, 0))

        tk.Label(
            settings, text="主机 IP 地址", bg=CARD, fg=MUTED, font=(FONT, 9)
        ).grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.client_host_entry = ttk.Entry(
            settings, textvariable=self.client_host_var, width=26
        )
        self.client_host_entry.grid(
            row=1, column=1, sticky="w", padx=(12, 20), pady=(10, 0)
        )
        tk.Label(settings, text="端口", bg=CARD, fg=MUTED, font=(FONT, 9)).grid(
            row=1, column=2, sticky="w", pady=(10, 0)
        )
        self.client_port_entry = ttk.Entry(
            settings, textvariable=self.client_port_var, width=10
        )
        self.client_port_entry.grid(
            row=1, column=3, sticky="w", padx=(12, 0), pady=(10, 0)
        )

        tk.Label(settings, text="账号", bg=CARD, fg=MUTED, font=(FONT, 9)).grid(
            row=2, column=0, sticky="w", pady=(10, 0)
        )
        self.client_account_entry = ttk.Entry(
            settings, textvariable=self.client_account_var, width=26
        )
        self.client_account_entry.grid(
            row=2, column=1, sticky="w", padx=(12, 20), pady=(10, 0)
        )
        tk.Label(settings, text="密码", bg=CARD, fg=MUTED, font=(FONT, 9)).grid(
            row=2, column=2, sticky="w", pady=(10, 0)
        )
        self.client_password_entry = ttk.Entry(
            settings,
            textvariable=self.client_password_var,
            width=20,
            show="*",
        )
        self.client_password_entry.grid(
            row=2, column=3, sticky="w", padx=(12, 0), pady=(10, 0)
        )
        tk.Label(
            settings,
            text="主机窗口里会显示“局域网地址”，例如 192.168.3.117；账号密码必须与主机页设置一致。",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
        ).grid(row=3, column=0, columnspan=4, sticky="w", pady=(8, 0))

        actions = tk.Frame(outer, bg=CARD)
        actions.pack(fill="x", pady=(12, 0))
        self.client_start_btn = self._primary_button(actions, "连接主机", self._start_client)
        self.client_start_btn.pack(side="left")
        self.client_stop_btn = self._secondary_button(actions, "断开", self._stop_client)
        self.client_stop_btn.pack(side="left", padx=(10, 0))
        tk.Label(
            actions,
            text="断线自动重连 · 收到释放指令会自动松开按键",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
        ).pack(side="left", padx=(16, 0))

        self.client_status = self._status_card(outer)

    def _build_file_tab(self, parent) -> None:
        outer = tk.Frame(parent, bg=CARD)
        outer.pack(fill="both", expand=True, padx=22, pady=14)
        self.file_role_label = tk.Label(
            outer,
            text="文件摆渡（双向）",
            bg=CARD,
            fg=TEXT,
            font=(FONT, 11, "bold"),
            anchor="w",
        )
        self.file_role_label.pack(fill="x")
        self.file_intro = tk.Label(
            outer,
            text=(
                "把文件/文件夹拖到窗口，或选择后发送到另一台电脑。"
                "文件通过当前加密连接传输，保存到对方的 Downloads\\LAN Control。"
            ),
            bg=CARD,
            fg=MUTED,
            font=(FONT, 9),
            justify="left",
            wraplength=820,
            anchor="w",
        )
        self.file_intro.pack(fill="x", pady=(2, 8))

        self.file_sender = tk.Frame(outer, bg=CARD)
        self.file_sender.pack(fill="both", expand=True)
        self.file_drop = tk.Frame(
            self.file_sender,
            bg="#EFF6FF",
            highlightbackground="#93C5FD",
            highlightthickness=2,
            cursor="hand2",
        )
        self.file_drop.pack(fill="x", pady=(0, 8))
        drop_inner = tk.Frame(self.file_drop, bg="#EFF6FF")
        drop_inner.pack(fill="x", padx=16, pady=9)
        self.file_drop_title = tk.Label(
            drop_inner,
            text="拖放文件或文件夹到这里",
            bg="#EFF6FF",
            fg="#1D4ED8",
            font=(FONT, 10, "bold"),
            anchor="w",
        )
        self.file_drop_title.pack(anchor="w")
        self.file_drop_hint = tk.Label(
            drop_inner,
            text="也可以点击选择；文件夹会保留目录结构。",
            bg="#EFF6FF",
            fg="#60A5FA",
            font=(FONT, 8),
            anchor="w",
        )
        self.file_drop_hint.pack(anchor="w", pady=(1, 0))
        for widget in (self.file_drop, drop_inner, self.file_drop_title, self.file_drop_hint):
            widget.bind("<Button-1>", lambda _event: self._choose_files())

        list_frame = tk.Frame(self.file_sender, bg=CARD)
        list_frame.pack(fill="both", expand=True)
        self.file_tree = ttk.Treeview(
            list_frame,
            columns=("name", "where", "size"),
            show="headings",
            height=2,
            selectmode="extended",
        )
        self.file_tree.heading("name", text="名称")
        self.file_tree.heading("where", text="位置")
        self.file_tree.heading("size", text="大小")
        self.file_tree.column("name", width=220, minwidth=120, anchor="w")
        self.file_tree.column("where", width=430, minwidth=200, anchor="w")
        self.file_tree.column("size", width=90, minwidth=70, anchor="e")
        tree_scroll = ttk.Scrollbar(
            list_frame, orient="vertical", command=self.file_tree.yview
        )
        self.file_tree.configure(yscrollcommand=tree_scroll.set)
        self.file_tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

        actions = tk.Frame(self.file_sender, bg=CARD)
        actions.pack(fill="x", pady=(7, 0))
        self.file_add_file_btn = self._secondary_button(
            actions, "添加文件", self._choose_files, small=True
        )
        self.file_add_file_btn.pack(side="left")
        self.file_add_folder_btn = self._secondary_button(
            actions, "添加文件夹", self._choose_folder, small=True
        )
        self.file_add_folder_btn.pack(side="left", padx=(8, 0))
        self.file_remove_btn = self._secondary_button(
            actions, "移除选中", self._remove_pending, small=True
        )
        self.file_remove_btn.pack(side="left", padx=(8, 0))
        self.file_clear_btn = self._secondary_button(
            actions, "清空", self._clear_pending, small=True
        )
        self.file_clear_btn.pack(side="left", padx=(8, 0))
        self.file_send_btn = self._primary_button(
            actions, "发送到副机", self._send_pending
        )
        self.file_send_btn.pack(side="right")
        tk.Label(
            actions,
            text="大文件按 32 KB 分块流式发送",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
        ).pack(side="right", padx=(0, 12))

        self.file_progress = ttk.Progressbar(
            self.file_sender, orient="horizontal", mode="determinate", maximum=100
        )
        self.file_progress.pack(fill="x", pady=(9, 2))
        self.file_status_label = tk.Label(
            self.file_sender,
            text="选择文件后点击发送到副机。",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
            anchor="w",
            justify="left",
            wraplength=820,
        )
        self.file_status_label.pack(fill="x")

        self.file_receive_panel = tk.Frame(
            outer,
            bg="#F8FAFC",
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        self.file_receive_panel.pack(fill="x", pady=(10, 0))
        receive_inner = tk.Frame(self.file_receive_panel, bg="#F8FAFC")
        receive_inner.pack(fill="x", padx=14, pady=9)
        self.file_receive_title = tk.Label(
            receive_inner,
            text="本机接收文件夹",
            bg="#F8FAFC",
            fg=MUTED,
            font=(FONT, 9, "bold"),
            anchor="w",
        )
        self.file_receive_title.grid(row=0, column=0, sticky="w")
        self.file_receive_path = tk.Label(
            receive_inner,
            text=str(fileutil.get_receive_root()),
            bg="#F8FAFC",
            fg=TEXT,
            font=(MONO, 9),
            anchor="w",
            justify="left",
            wraplength=640,
        )
        self.file_receive_path.grid(row=0, column=1, sticky="w", padx=(12, 10))
        self.file_receive_detail = tk.Label(
            receive_inner,
            text="",
            bg="#F8FAFC",
            fg=MUTED,
            font=(FONT, 8),
            anchor="w",
            justify="left",
        )
        self.file_receive_detail.grid(row=1, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.file_receive_open_btn = self._secondary_button(
            receive_inner, "打开接收文件夹", self._open_receive_folder, small=True
        )
        self.file_receive_open_btn.grid(row=0, column=2, sticky="e")
        receive_inner.columnconfigure(1, weight=1)

    def _status_card(self, parent) -> dict:
        card = self._card_frame(parent)
        card.pack(fill="x", pady=(14, 0))
        inner = tk.Frame(card, bg=CARD)
        inner.pack(fill="x", padx=16, pady=13)
        dot = tk.Canvas(inner, width=20, height=20, bg=CARD, highlightthickness=0)
        dot_id = dot.create_oval(4, 4, 17, 17, fill=GRAY, outline="")
        dot.grid(row=0, column=0, rowspan=3, padx=(0, 11), sticky="n")
        title = tk.Label(
            inner,
            text="未启动",
            bg=CARD,
            fg=TEXT,
            font=(FONT, 13, "bold"),
            anchor="w",
        )
        title.grid(row=0, column=1, sticky="w")
        detail = tk.Label(
            inner,
            text="",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 9),
            anchor="w",
            justify="left",
            wraplength=760,
        )
        detail.grid(row=1, column=1, sticky="w", pady=(2, 0))
        hint = tk.Label(
            inner,
            text="",
            bg=CARD,
            fg=MUTED,
            font=(FONT, 8),
            anchor="w",
            justify="left",
            wraplength=760,
        )
        hint.grid(row=2, column=1, sticky="w", pady=(4, 0))
        inner.columnconfigure(1, weight=1)
        return {"dot": dot, "dot_id": dot_id, "title": title, "detail": detail, "hint": hint}

    def _build_log(self, parent) -> None:
        card = tk.Frame(
            parent, bg=LOG_BG, highlightbackground="#1E293B", highlightthickness=1
        )
        card.pack(fill="both", expand=True, pady=(0, 12))
        head = tk.Frame(card, bg=LOG_BG)
        head.pack(fill="x", padx=12, pady=(8, 0))
        tk.Label(
            head,
            text="运行日志",
            bg=LOG_BG,
            fg="#E2E8F0",
            font=(FONT, 9, "bold"),
        ).pack(side="left")
        tk.Button(
            head,
            text="清空",
            command=self._clear_log,
            bg=LOG_BG,
            fg="#94A3B8",
            activebackground="#1E293B",
            activeforeground="#E2E8F0",
            relief="flat",
            bd=0,
            font=(FONT, 8),
            cursor="hand2",
        ).pack(side="right")

        text_frame = tk.Frame(card, bg=LOG_BG)
        text_frame.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self.log_text = tk.Text(
            text_frame,
            bg=LOG_BG,
            fg=LOG_FG,
            insertbackground=LOG_FG,
            relief="flat",
            bd=0,
            font=(MONO, 9),
            wrap="word",
            state="disabled",
            padx=6,
            pady=4,
            height=9,
        )
        scroll = ttk.Scrollbar(text_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_footer(self) -> None:
        footer = tk.Frame(self.root, bg=BG)
        footer.pack(side="bottom", fill="x", padx=24, pady=(0, 14))
        left = tk.Frame(footer, bg=BG)
        left.pack(side="left", fill="x", expand=True)
        self.clipboard_check = ttk.Checkbutton(
            left,
            text="同步文本剪贴板",
            variable=self.clipboard_var,
            command=self._on_clipboard_toggle,
            style="Footer.TCheckbutton",
        )
        self.clipboard_check.pack(side="left", padx=(0, 12))
        tk.Label(
            left,
            text="静音 · 切换无提示音   |   输入/剪贴板加密传输",
            bg=BG,
            fg=MUTED,
            font=(FONT, 8),
            anchor="w",
        ).pack(side="left")
        for text, command in (
            ("诊断信息", self._show_diagnostics),
            ("使用说明", self._open_docs),
            ("防火墙放行", self._open_firewall),
        ):
            btn = self._secondary_button(footer, text, command, small=True)
            btn.pack(side="right", padx=(8, 0))

    # ------------------------------------------------------------------
    # file transfer
    # ------------------------------------------------------------------
    def _install_drop_target(self) -> None:
        try:
            _user32.GetAncestor.argtypes = [wt.HWND, wt.UINT]
            _user32.GetAncestor.restype = wt.HWND
            hwnd = _user32.GetAncestor(wt.HWND(self.root.winfo_id()), GA_ROOT)
            if not hwnd:
                hwnd = self.root.winfo_id()
            self._drop_hwnd = int(hwnd)
            self._drop_proc_ref = WNDPROC(self._drop_wndproc)
            _user32.SetWindowLongPtrW.argtypes = [
                wt.HWND,
                ctypes.c_int,
                ctypes.c_void_p,
            ]
            _user32.SetWindowLongPtrW.restype = ctypes.c_void_p
            _user32.CallWindowProcW.argtypes = [
                ctypes.c_void_p,
                wt.HWND,
                wt.UINT,
                wt.WPARAM,
                wt.LPARAM,
            ]
            _user32.CallWindowProcW.restype = ctypes.c_ssize_t
            _user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
            _user32.DefWindowProcW.restype = ctypes.c_ssize_t
            _shell32.DragAcceptFiles.argtypes = [wt.HWND, wt.BOOL]
            _shell32.DragQueryFileW.argtypes = [wt.HANDLE, wt.UINT, wt.LPWSTR, wt.UINT]
            _shell32.DragQueryFileW.restype = wt.UINT
            _shell32.DragFinish.argtypes = [wt.HANDLE]
            old = _user32.SetWindowLongPtrW(
                wt.HWND(hwnd),
                GWLP_WNDPROC,
                ctypes.cast(self._drop_proc_ref, ctypes.c_void_p),
            )
            if not old:
                self._drop_proc_ref = None
                self._ui_log("[文件] 拖放初始化失败，请使用“添加文件/文件夹”。")
                return
            self._old_wndproc = old
            _shell32.DragAcceptFiles(wt.HWND(hwnd), True)
            # Elevated windows normally reject drag/drop messages from a
            # medium-integrity Explorer.  Allow the legacy drop messages so
            # dragging into the window can still work.  (The add-file buttons
            # remain the reliable path if the shell still blocks the drop.)
            try:
                _user32.ChangeWindowMessageFilterEx.argtypes = [
                    wt.HWND,
                    wt.UINT,
                    wt.DWORD,
                    ctypes.c_void_p,
                ]
                _user32.ChangeWindowMessageFilterEx.restype = wt.BOOL
                for message in (WM_DROPFILES, 0x004A, 0x0049):  # DROPFILES, COPYDATA, COPYGLOBALDATA
                    _user32.ChangeWindowMessageFilterEx(
                        wt.HWND(hwnd), message, 1, None  # MSGFLT_ALLOW
                    )
            except Exception:
                pass
            self._ui_log("[文件] 可以把文件/文件夹直接拖到窗口。")
        except Exception:
            self._ui_log("[文件] 拖放初始化失败，请使用按钮添加文件。")
            traceback.print_exc()

    def _remove_drop_target(self) -> None:
        if self._drop_hwnd is None:
            return
        try:
            _shell32.DragAcceptFiles(wt.HWND(self._drop_hwnd), False)
        except Exception:
            pass
        if self._old_wndproc:
            try:
                _user32.SetWindowLongPtrW(
                    wt.HWND(self._drop_hwnd), GWLP_WNDPROC, self._old_wndproc
                )
            except Exception:
                pass
        self._drop_hwnd = None
        self._old_wndproc = None
        self._drop_proc_ref = None

    def _drop_wndproc(self, hwnd, message, wparam, lparam):
        if message == WM_DROPFILES:
            try:
                hdrop = wt.HANDLE(wparam)
                count = int(_shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0))
                self._ui_log(f"[文件] 收到拖放事件，{count} 个项目。")
                paths: list[str] = []
                for index in range(count):
                    length = int(_shell32.DragQueryFileW(hdrop, index, None, 0))
                    if length <= 0:
                        continue
                    buffer = ctypes.create_unicode_buffer(length + 1)
                    _shell32.DragQueryFileW(hdrop, index, buffer, length + 1)
                    paths.append(buffer.value)
                _shell32.DragFinish(hdrop)
                if paths:
                    # Do not touch Tk widgets while Explorer's OLE drag loop is
                    # still unwinding; process the drop a moment later.
                    self.root.after(
                        120,
                        lambda items=tuple(paths): self._on_files_dropped(items),
                    )
            except Exception as exc:
                self._ui_log(f"[文件] 处理拖放失败: {exc}")
                traceback.print_exc()
            return 0
        if self._old_wndproc:
            return _user32.CallWindowProcW(
                self._old_wndproc, hwnd, message, wparam, lparam
            )
        return _user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def _on_files_dropped(self, paths) -> None:
        self._ui_log(f"[文件] 拖入 {len(paths)} 个项目。")
        try:
            self._add_pending(paths, "拖放")
        except Exception as exc:
            traceback.print_exc()
            self._ui_log(f"[文件] 处理拖放失败: {exc}")

    def _choose_files(self) -> None:
        selected = filedialog.askopenfilenames(
            parent=self.root,
            title="选择要发送的文件",
            initialdir=str(app_dir()),
        )
        if selected:
            self._add_pending(selected, "选择")

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(
            parent=self.root,
            title="选择要发送的文件夹",
            initialdir=str(app_dir()),
            mustexist=True,
        )
        if selected:
            self._add_pending([selected], "选择")

    def _add_pending(self, paths, source: str) -> None:
        if self._file_active():
            self._ui_log("[文件] 正在发送文件，完成后再添加新的项目。")
            return
        added = 0
        for item in paths:
            path = Path(item)
            try:
                if not path.exists():
                    continue
                resolved = path.resolve()
            except OSError:
                continue
            if any(existing.resolve() == resolved for existing in self._pending_paths):
                continue
            self._pending_paths.append(path)
            added += 1
        if not added:
            if source == "拖放":
                self._ui_log("[文件] 拖入的项目不存在或已在列表中。")
            return
        self._rebuild_file_tree()
        self.notebook.select(self.file_tab)
        target = "副机" if self._service == "host" else (
            "主机" if self._service == "client" else "另一台电脑"
        )
        if self._file_connected():
            self._ui_log(f"[文件] 已加入 {added} 个项目，点击“发送到{target}”。")
        else:
            self._ui_log("[文件] 已加入队列；连接成功后可发送。")
        self._update_file_ui()

    def _rebuild_file_tree(self) -> None:
        if not hasattr(self, "file_tree"):
            return
        self.file_tree.delete(*self.file_tree.get_children())
        for index, path in enumerate(self._pending_paths):
            try:
                if path.is_dir():
                    size = "文件夹"
                else:
                    size = fileutil.human_size(path.stat().st_size)
            except OSError:
                size = "?"
            self.file_tree.insert(
                "", "end", iid=str(index), values=(path.name, str(path.parent), size)
            )

    def _remove_pending(self) -> None:
        if self._file_active():
            return
        selected = sorted((int(iid) for iid in self.file_tree.selection()), reverse=True)
        for index in selected:
            if 0 <= index < len(self._pending_paths):
                del self._pending_paths[index]
        self._rebuild_file_tree()
        self._update_file_ui()

    def _clear_pending(self) -> None:
        if self._file_active():
            return
        self._pending_paths.clear()
        self._rebuild_file_tree()
        self._update_file_ui()

    def _file_active(self) -> bool:
        if self._service == "host" and self._host_app is not None:
            return bool(self._host_app.file_snapshot().get("active"))
        if self._service == "client" and self._client is not None:
            return bool(self._client.file_snapshot().get("active"))
        return False

    def _file_connected(self) -> bool:
        if self._service == "host" and self._host_app is not None:
            return bool(self._host_app.status_snapshot().get("connected"))
        if self._service == "client" and self._client is not None:
            return self._client.status_snapshot().get("state") == "connected"
        return False

    def _send_pending(self) -> None:
        if not self._pending_paths:
            messagebox.showinfo("文件摆渡", "请先添加文件或文件夹。", parent=self.root)
            return
        if self._service == "host" and self._host_app is not None:
            ok, message = self._host_app.send_files(list(self._pending_paths))
            target = "副机"
        elif self._service == "client" and self._client is not None:
            ok, message = self._client.start_file_transfer(list(self._pending_paths))
            target = "主机"
        else:
            messagebox.showinfo(
                "文件摆渡",
                "请先启动主机或副机，并与另一台建立连接。",
                parent=self.root,
            )
            return
        if not ok:
            messagebox.showwarning("无法发送", message, parent=self.root)
            return
        self._ui_log(f"[文件] 开始发送到{target}，进度显示在文件页。")
        self._update_file_ui()

    def _update_file_ui(self) -> None:
        if not hasattr(self, "file_sender"):
            return
        role = self._service if self._service in ("host", "client") else "idle"
        if role != self._file_role:
            self._file_role = role
            if not self.file_sender.winfo_ismapped():
                self.file_sender.pack(
                    fill="both", expand=True, before=self.file_receive_panel
                )
            if role == "host":
                self.file_role_label.configure(text="主机 ↔ 副机 文件摆渡")
                self.file_intro.configure(
                    text="拖放/选择文件发送到副机；也能接收副机发来的文件。"
                    "管理员模式下若 Windows 阻止拖入，请用下方按钮选择。"
                )
                self.file_send_btn.configure(text="发送到副机")
            elif role == "client":
                self.file_role_label.configure(text="副机 ↔ 主机 文件摆渡")
                self.file_intro.configure(
                    text="拖放/选择文件发送到主机；也能接收主机发来的文件。"
                    "管理员模式下若 Windows 阻止拖入，请用下方按钮选择。"
                )
                self.file_send_btn.configure(text="发送到主机")
            else:
                self.file_role_label.configure(text="文件摆渡（双向）")
                self.file_intro.configure(
                    text="把文件/文件夹拖到窗口，或选择后添加到列表；"
                    "启动主机或副机后即可与另一台互传文件。"
                )
                self.file_send_btn.configure(text="发送到另一台")

        active = False
        connected = False
        snap: dict = {}
        if role == "host" and self._host_app is not None:
            snap = self._host_app.file_snapshot()
            active = bool(snap.get("active"))
            connected = bool(snap.get("connected"))
        elif role == "client" and self._client is not None:
            snap = self._client.file_snapshot()
            active = bool(snap.get("active"))
            connected = bool(snap.get("connected"))

        editable = not active
        for button in (
            self.file_add_file_btn,
            self.file_add_folder_btn,
            self.file_remove_btn,
            self.file_clear_btn,
        ):
            self._set_button_enabled(button, editable)
        can_send = (
            role in ("host", "client")
            and connected
            and bool(self._pending_paths)
            and not active
            and not self._stopping
        )
        self._set_button_enabled(self.file_send_btn, can_send, primary=True)

        drop_enabled = not active
        drop_bg = "#EFF6FF" if drop_enabled else "#F8FAFC"
        drop_border = "#93C5FD" if drop_enabled else BORDER
        drop_fg = "#1D4ED8" if drop_enabled else MUTED
        self.file_drop.configure(
            bg=drop_bg,
            highlightbackground=drop_border,
            cursor="hand2" if drop_enabled else "arrow",
        )
        for widget in (
            self.file_drop,
            self.file_drop_title,
            self.file_drop_hint,
        ):
            widget.configure(bg=drop_bg)
        self.file_drop_title.configure(
            text="拖放文件或文件夹到这里" if drop_enabled else "文件发送中，请稍候"
        )
        self.file_drop_title.configure(fg=drop_fg)
        self.file_drop_hint.configure(
            text="也可以点击选择；文件夹会保留目录结构。"
            if drop_enabled
            else "完成后再添加新的文件。"
        )

        status = ""
        progress = 0.0
        target = "副机" if role == "host" else ("主机" if role == "client" else "另一台电脑")
        if role in ("host", "client"):
            phase = snap.get("phase", "idle")
            if active:
                if phase == "preparing":
                    status = "正在扫描文件..."
                else:
                    total = int(snap.get("total", 0))
                    sent = int(snap.get("sent", 0))
                    progress = min(100.0, sent * 100.0 / total) if total else 0.0
                    status = (
                        f"正在发送 {snap.get('index', 0)}/{snap.get('count', 0)} · "
                        f"{snap.get('current', '')} · "
                        f"{fileutil.human_size(sent)} / {fileutil.human_size(total)}"
                    )
            elif phase == "done":
                progress = 100.0
                status = str(snap.get("message") or "发送完成")
            elif phase == "error":
                status = str(snap.get("message") or "发送失败")
            elif not connected:
                status = f"等待{target}连接；连接成功后可发送文件。"
            elif self._pending_paths:
                status = f"点击“发送到{target}”开始传输。"
            else:
                status = "拖入文件/文件夹，或使用左侧按钮添加。"
            if snap.get("errors"):
                status += f" · {len(snap['errors'])} 个项目被跳过"
        else:
            status = "启动主机或副机后即可与另一台互传文件。"
        self.file_status_label.configure(text=status)
        self.file_progress.configure(value=progress)

        self._update_receive_panel(role)

    def _update_receive_panel(self, role: str) -> None:
        if role == "host" and self._host_app is not None:
            data = self._host_app.receive_snapshot()
        elif role == "client" and self._client is not None:
            data = self._client.status_snapshot()
        else:
            data = {
                "receive_root": str(fileutil.get_receive_root()),
                "receive_batch": "",
                "receive_count": 0,
                "last_received": "",
            }
        root = data.get("receive_root") or str(fileutil.get_receive_root())
        batch = data.get("receive_batch") or ""
        count = int(data.get("receive_count") or 0)
        last = data.get("last_received") or ""
        self.file_receive_title.configure(text="本机接收文件夹")
        self.file_receive_path.configure(text=root)
        detail = f"已接收 {count} 个文件"
        if batch:
            detail += f" · 本批次: {Path(batch).name}"
        if last:
            detail += f" · 最新: {Path(last).name}"
        if role == "idle" and count == 0:
            detail = "启动主机或副机后，另一台发来的文件会保存到这里。"
        self.file_receive_detail.configure(text=detail)
        self._set_button_enabled(self.file_receive_open_btn, True)

    def _open_receive_folder(self) -> None:
        if self._service == "host" and self._host_app is not None:
            data = self._host_app.receive_snapshot()
            target = data.get("receive_batch") or data.get("receive_root") or fileutil.get_receive_root()
        elif self._service == "client" and self._client is not None:
            target = self._client.receive_batch or self._client.receive_root
        else:
            target = fileutil.get_receive_root()
        try:
            target = Path(target)
            target.mkdir(parents=True, exist_ok=True)
            os.startfile(str(target))  # type: ignore[attr-defined]
        except OSError as exc:
            messagebox.showerror("打开文件夹失败", str(exc), parent=self.root)

    # ------------------------------------------------------------------
    # clipboard text sync
    # ------------------------------------------------------------------
    def _on_clipboard_toggle(self) -> None:
        self._save_settings()
        self._clip_connected = False
        self._drain_clipboard()
        if self.clipboard_var.get():
            self._clip_last_seq = clipwin.sequence_number()
            self._ui_log("[剪贴板] 同步已开启（文本，双向）。")
        else:
            self._ui_log("[剪贴板] 同步已关闭。")

    def _clipboard_active(self) -> bool:
        if self._service == "host" and self._host_app is not None:
            return bool(self._host_app.status_snapshot().get("connected"))
        if self._service == "client" and self._client is not None:
            return self._client.status_snapshot().get("state") == "connected"
        return False

    def _take_remote_clipboard(self) -> str | None:
        if self._service == "host" and self._host_app is not None:
            return self._host_app.take_clipboard_text()
        if self._service == "client" and self._client is not None:
            return self._client.take_clipboard_text()
        return None

    def _send_remote_clipboard(self, text: str) -> bool:
        if self._service == "host" and self._host_app is not None:
            return self._host_app.send_clipboard_text(text)
        if self._service == "client" and self._client is not None:
            return self._client.send_clipboard_text(text)
        return False

    def _drain_clipboard(self) -> None:
        try:
            self._take_remote_clipboard()
        except Exception:
            pass

    def _clip_error(self, message: str) -> None:
        now = time.monotonic()
        if now - self._clip_last_error < 5.0:
            return
        self._clip_last_error = now
        self._ui_log(f"[剪贴板] {message}")

    def _poll_clipboard(self) -> None:
        if self._closing:
            return
        try:
            if not self.clipboard_var.get():
                self._clip_connected = False
                return
            if not self._clipboard_active():
                self._clip_connected = False
                return
            if not self._clip_connected:
                self._clip_connected = True
                self._clip_last_seq = clipwin.sequence_number()
                self._ui_log("[剪贴板] 已连接，同步新复制的文本。")

            remote = self._take_remote_clipboard()
            if remote is not None:
                data = remote.encode("utf-8")
                if 0 < len(data) <= protocol.MAX_CLIPBOARD_TEXT:
                    digest = hashlib.sha256(data).digest()
                    if (
                        digest != self._clip_last_sent
                        and digest != self._clip_last_applied
                    ):
                        if clipwin.write_text(remote):
                            self._clip_last_seq = clipwin.sequence_number()
                            self._clip_last_applied = digest
                            self._ui_log(
                                f"[剪贴板] 已接收 {len(remote)} 个字符。"
                            )
                        else:
                            self._clip_error("无法写入本机剪贴板（可能被其他程序占用）。")

            sequence = clipwin.sequence_number()
            if sequence != self._clip_last_seq:
                self._clip_last_seq = sequence
                text = clipwin.read_text()
                if text:
                    data = text.encode("utf-8")
                    if len(data) > protocol.MAX_CLIPBOARD_TEXT:
                        self._clip_error("复制内容超过 60 KB，未同步。")
                    elif data:
                        digest = hashlib.sha256(data).digest()
                        if digest != self._clip_last_applied:
                            if self._send_remote_clipboard(text):
                                self._clip_last_sent = digest
                                self._ui_log(
                                    f"[剪贴板] 已发送 {len(text)} 个字符。"
                                )
                            else:
                                self._clip_error("发送剪贴板失败。")
        except Exception as exc:
            self._clip_error(f"同步异常: {exc}")
        finally:
            if not self._closing:
                self.root.after(240, self._poll_clipboard)

    # ------------------------------------------------------------------
    # widget helpers
    # ------------------------------------------------------------------
    def _primary_button(self, parent, text: str, command) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=ACCENT,
            fg="white",
            activebackground=ACCENT_DARK,
            activeforeground="white",
            relief="flat",
            bd=0,
            padx=20,
            pady=8,
            font=(FONT, 10, "bold"),
            cursor="hand2",
            disabledforeground="#F1F5F9",
        )

    def _secondary_button(self, parent, text: str, command, small: bool = False) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg="#E2E8F0",
            fg=TEXT,
            activebackground="#CBD5E1",
            activeforeground=TEXT,
            relief="flat",
            bd=0,
            padx=12 if small else 16,
            pady=5 if small else 8,
            font=(FONT, 8 if small else 9),
            cursor="hand2",
            disabledforeground="#94A3B8",
        )

    def _link_button(self, parent, text: str, command) -> tk.Button:
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=CARD,
            fg=ACCENT,
            activebackground=CARD,
            activeforeground=ACCENT_DARK,
            relief="flat",
            bd=0,
            font=(FONT, 9, "underline"),
            cursor="hand2",
            padx=2,
            pady=0,
        )

    def _set_button_enabled(self, button: tk.Button, enabled: bool, primary: bool = False) -> None:
        button.configure(
            state="normal" if enabled else "disabled",
            bg=(ACCENT if primary else "#E2E8F0") if enabled else "#CBD5E1",
            fg=("white" if primary else TEXT) if enabled else ("#F1F5F9" if primary else "#64748B"),
        )

    def _set_status(self, card: dict, color: str, title: str, detail: str, hint: str) -> None:
        card["dot"].itemconfigure(card["dot_id"], fill=color)
        card["title"].configure(text=title)
        card["detail"].configure(text=detail)
        card["hint"].configure(text=hint)

    # ------------------------------------------------------------------
    # settings / key
    # ------------------------------------------------------------------
    def _load_settings(self) -> dict:
        try:
            data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
        return {}

    def _save_settings(self) -> None:
        try:
            host_password_enc = self._encode_saved_password(
                self.host_password_var.get()
            )
        except Exception as exc:
            host_password_enc = ""
            try:
                self._ui_log(f"[认证] 主机密码无法加密保存: {exc}")
            except Exception:
                pass
        data = {
            "host_account": self.host_account_var.get().strip(),
            "host_password_enc": host_password_enc,
            "host_port": self.host_port_var.get().strip(),
            "host_edge": self.host_edge_var.get(),
            "host_sensitivity": self.host_sens_var.get().strip(),
            "host_toggle": self.host_toggle_var.get().strip(),
            "client_host": self.client_host_var.get().strip(),
            "client_port": self.client_port_var.get().strip(),
            "client_account": self.client_account_var.get().strip(),
            "saved_devices": self._saved_devices,
            "last_device": self._last_device_key,
            "clipboard_sync": bool(self.clipboard_var.get()),
        }
        try:
            SETTINGS_FILE.write_text(
                json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError:
            pass

    # ------------------------------------------------------------------
    # account / password and saved devices
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_password(password: str) -> None:
        if not password:
            raise ValueError("请输入密码")
        if len(password) < 6:
            raise ValueError("密码至少 6 位")
        if len(password) > 128:
            raise ValueError("密码最多 128 位")

    def _credential_key(self, account_var, password_var) -> bytes:
        account = account_var.get().strip()
        password = password_var.get()
        if not account:
            raise ValueError("请输入账号")
        if len(account) > 64:
            raise ValueError("账号最多 64 个字符")
        self._validate_password(password)
        return derive_credential_key(account, password)

    def _refresh_device_combo(self) -> None:
        if not hasattr(self, "client_device_combo"):
            return
        self.client_device_combo.configure(
            values=[self._device_display(d) for d in self._saved_devices]
        )
        if self._last_device_key:
            for index, device in enumerate(self._saved_devices):
                if self._device_key(device) == self._last_device_key:
                    self.client_device_var.set(self._device_display(device))
                    self.client_device_combo.current(index)
                    return
        self.client_device_var.set("")

    def _device_by_key(self, key: str) -> dict | None:
        for device in self._saved_devices:
            if self._device_key(device) == key:
                return device
        return None

    def _on_device_selected(self, _event=None) -> None:
        index = self.client_device_combo.current()
        if index < 0 or index >= len(self._saved_devices):
            return
        device = self._saved_devices[index]
        self.client_host_var.set(device["host"])
        self.client_port_var.set(str(device["port"]))
        self.client_account_var.set(device["account"])
        self.client_password_var.set(
            self._decode_saved_password(device.get("password_enc", ""))
        )
        self._last_device_key = self._device_key(device)
        self.client_device_var.set(self._device_display(device))
        self._save_settings()
        self._ui_log("[认证] 已载入保存的设备（密码已解密到输入框）。")

    def _delete_selected_device(self) -> None:
        if not self._saved_devices:
            return
        index = self.client_device_combo.current()
        if index < 0 or index >= len(self._saved_devices):
            return
        device = self._saved_devices[index]
        removed_key = self._device_key(device)
        self._saved_devices = [
            d for d in self._saved_devices if self._device_key(d) != removed_key
        ]
        if self._last_device_key == removed_key:
            self._last_device_key = (
                self._device_key(self._saved_devices[0])
                if self._saved_devices
                else ""
            )
        self._refresh_device_combo()
        self._save_settings()
        self._ui_log("[认证] 已删除保存的设备。")

    def _remember_client_device(self) -> None:
        host = self.client_host_var.get().strip()
        account = self.client_account_var.get().strip()
        password = self.client_password_var.get()
        try:
            port = int(self.client_port_var.get().strip())
        except ValueError:
            return
        if not host or not account or not password or not (1 <= port <= 65535):
            return
        try:
            password_enc = self._encode_saved_password(password)
        except Exception as exc:
            self._ui_log(f"[认证] 无法加密保存设备密码: {exc}")
            return
        if not password_enc:
            return
        device = {
            "host": host,
            "port": port,
            "account": account,
            "password_enc": password_enc,
        }
        key = self._device_key(device)
        remaining = [
            d for d in self._saved_devices if self._device_key(d) != key
        ]
        self._saved_devices = ([device] + remaining)[:20]
        self._last_device_key = key
        self._refresh_device_combo()
        self._save_settings()
        self._ui_log(
            f"[认证] 已保存设备 {account} @ {host}:{port}（密码已加密）。"
        )

    # ------------------------------------------------------------------
    # validation
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_port(value: str) -> int:
        try:
            port = int(value.strip())
        except ValueError as exc:
            raise ValueError("端口必须是数字") from exc
        if not (1 <= port <= 65535):
            raise ValueError("端口必须在 1-65535 之间")
        return port

    @staticmethod
    def _parse_sensitivity(value: str) -> float:
        try:
            sens = float(value.strip())
        except ValueError as exc:
            raise ValueError("鼠标灵敏度必须是数字") from exc
        if not (0.1 <= sens <= 5.0):
            raise ValueError("鼠标灵敏度必须在 0.1-5.0 之间")
        return sens

    # ------------------------------------------------------------------
    # host service
    # ------------------------------------------------------------------
    def _start_host(self) -> None:
        if self._service is not None:
            return
        try:
            port = self._parse_port(self.host_port_var.get())
            sens = self._parse_sensitivity(self.host_sens_var.get())
            hotkey = parse_hotkey(self.host_toggle_var.get())
            edge = EDGE_MAP.get(self.host_edge_var.get(), None)
            key = self._credential_key(
                self.host_account_var, self.host_password_var
            )
            config = HostConfig(
                key=key,
                hotkey=hotkey,
                bind="0.0.0.0",
                port=port,
                edge=edge,
                sensitivity=sens,
                beep=False,
            )
        except (ValueError, HotkeyError) as exc:
            messagebox.showerror("无法启动主机", str(exc), parent=self.root)
            return
        self._save_settings()
        app = HostApp(config)
        self._host_app = app
        self._host_exit = None
        self._service = "host"
        self._stopping = False
        self._host_thread = threading.Thread(
            target=self._run_host, args=(app,), name="lancontrol-gui-host", daemon=True
        )
        self._host_thread.start()
        self._apply_running_ui()
        self._set_status(
            self.host_status,
            AMBER,
            "正在启动主机...",
            f"初始化输入捕获，并监听 TCP {port}。",
            "如果 Windows 防火墙弹窗，请选择允许。",
        )
        self._ui_log(
            f"[界面] 启动主机，端口 {port}，账号 {self.host_account_var.get().strip()}，"
            f"快捷键 {hotkey.display}，边缘 {edge or '关闭'}"
        )
        self.notebook.select(self.host_tab)

    def _run_host(self, app: HostApp) -> None:
        try:
            self._host_exit = app.run()
        except Exception as exc:
            self._host_exit = 1
            print(f"[界面] 主机运行异常: {exc}")
            traceback.print_exc()
            _write_crash("Host thread", type(exc), exc, exc.__traceback__)

    def _stop_host(self) -> None:
        app = self._host_app
        if app is None:
            return
        self._stopping = True
        self._apply_running_ui()
        self._set_status(
            self.host_status,
            AMBER,
            "正在停止主机...",
            "正在恢复本机输入并关闭连接。",
            "",
        )
        self._ui_log("[界面] 正在停止主机...")
        try:
            app.request_stop()
        except Exception:
            traceback.print_exc()

    def _update_host_running(self) -> None:
        app = self._host_app
        if app is None:
            return
        snap = app.status_snapshot()
        port = snap["port"]
        hotkey = snap["hotkey"]
        if self._stopping:
            self._set_status(
                self.host_status,
                AMBER,
                "正在停止主机...",
                "正在恢复本机输入并关闭连接。",
                "",
            )
            return
        if not snap["connected"]:
            ips = ", ".join(get_lan_ips()) or "未检测到"
            self.host_ip_label.configure(text=ips)
            self._set_status(
                self.host_status,
                AMBER,
                "等待副机连接",
                f"正在监听 TCP {port} · 本机 IP {ips}",
                "在副机输入上面的 IP，并输入与这里相同的账号密码。",
            )
            return
        peer = snap["peer_name"] or "副机"
        ip = snap["peer_ip"]
        screen = format_screen(snap["peer_screen"]) if snap["peer_screen"] else "?"
        rtt = snap["rtt_ms"]
        rtt_text = f"RTT {rtt:.1f} ms" if rtt is not None else "RTT 测量中"
        base = f"副机 {peer} ({ip}) · {screen} · {rtt_text}"
        if snap["remote"]:
            self._set_status(
                self.host_status,
                ACCENT,
                "正在控制副机",
                f"{base} · 已转发 {snap['forwarded']} 个事件",
                f"按 {hotkey} 返回本机；滚轮、键盘、鼠标键均已转发。",
            )
        else:
            self._set_status(
                self.host_status,
                GREEN,
                "已连接 · 本机控制",
                base,
                f"按 {hotkey} 接管副机；切换时不会发出提示音。",
            )

    def _finish_host(self) -> None:
        code = self._host_exit
        self._host_app = None
        self._host_thread = None
        self._host_exit = None
        self._service = None
        self._stopping = False
        self._apply_running_ui()
        if code:
            self._set_status(
                self.host_status,
                RED,
                "主机已停止",
                "启动或运行过程中出现错误，请查看下方日志。",
                "常见原因：端口被占用、防火墙阻止监听、输入捕获失败。",
            )
        else:
            self._set_status(
                self.host_status,
                GRAY,
                "未启动",
                "主机已停止，本机输入已恢复。",
                "可以修改设置后重新启动。",
            )
        self._ui_log("[界面] 主机已停止。")

    # ------------------------------------------------------------------
    # client service
    # ------------------------------------------------------------------
    def _start_client(self) -> None:
        if self._service is not None:
            return
        try:
            host = self.client_host_var.get().strip()
            if not host:
                raise ValueError("请输入主机的局域网 IP 地址")
            port = self._parse_port(self.client_port_var.get())
            key = self._credential_key(
                self.client_account_var, self.client_password_var
            )
        except ValueError as exc:
            messagebox.showerror("无法连接主机", str(exc), parent=self.root)
            return
        self._save_settings()
        self._client_saved_this_session = False
        client = InputClient(
            ClientConfig(host=host, port=port, key=key, reconnect=True, inject=True)
        )
        self._client = client
        self._client_exit = None
        self._service = "client"
        self._stopping = False
        self._client_thread = threading.Thread(
            target=self._run_client, args=(client,), name="lancontrol-gui-client", daemon=True
        )
        self._client_thread.start()
        self._apply_running_ui()
        self._set_status(
            self.client_status,
            AMBER,
            "正在连接主机...",
            f"目标 {host}:{port}",
            "请确认主机已启动，并允许 Windows 防火墙通过。",
        )
        self._ui_log(
            f"[界面] 连接主机 {host}:{port}，账号 {self.client_account_var.get().strip()}"
        )
        self.notebook.select(self.client_tab)

    def _run_client(self, client: InputClient) -> None:
        try:
            self._client_exit = client.run()
        except Exception as exc:
            self._client_exit = 1
            print(f"[界面] 副机运行异常: {exc}")
            traceback.print_exc()
            _write_crash("Client thread", type(exc), exc, exc.__traceback__)

    def _stop_client(self) -> None:
        client = self._client
        if client is None:
            return
        self._stopping = True
        self._apply_running_ui()
        self._set_status(
            self.client_status,
            AMBER,
            "正在断开...",
            "正在释放按键并关闭连接。",
            "",
        )
        self._ui_log("[界面] 正在断开主机...")
        try:
            client.stop()
        except Exception:
            traceback.print_exc()

    def _update_client_running(self) -> None:
        client = self._client
        if client is None:
            return
        snap = client.status_snapshot()
        state = snap["state"]
        target = snap["target"]
        err = snap["last_error"]
        if state == "connecting":
            self._set_status(
                self.client_status,
                AMBER,
                "正在连接主机...",
                f"目标 {target}",
                "主机需要先运行，并允许防火墙通过 TCP 端口。",
            )
        elif state == "connected":
            if not self._client_saved_this_session:
                self._client_saved_this_session = True
                self._remember_client_device()
            screen = format_screen(snap["peer_screen"]) if snap["peer_screen"] else "?"
            self._set_status(
                self.client_status,
                GREEN,
                "已连接 · 等待主机切换",
                f"主机 {snap['peer_name']} ({snap['peer_ip']}) · {screen}",
                "主机按 Ctrl+Alt+F12 或从屏幕边缘移入后，本机键鼠由主机控制。",
            )
        elif state == "retrying":
            self._set_status(
                self.client_status,
                AMBER,
                "连接断开，自动重试中...",
                f"目标 {target}" + (f" · {err}" if err else ""),
                "请检查主机是否运行、IP 是否正确、防火墙是否放行。",
            )
        elif state == "auth_failed":
            self._set_status(
                self.client_status,
                RED,
                "认证失败",
                err or "账号或密码错误。",
                "请确认副机输入的账号密码与主机「主机」页设置的一致。",
            )
        elif state in ("error", "disconnected"):
            self._set_status(
                self.client_status,
                RED if state == "error" else GRAY,
                "连接已断开" if state == "disconnected" else "连接失败",
                err or f"目标 {target}",
                "修改设置后可重新点击连接。",
            )
        elif state == "stopping" or self._stopping:
            self._set_status(
                self.client_status,
                AMBER,
                "正在断开...",
                "正在释放按键并关闭连接。",
                "",
            )
        else:
            self._set_status(
                self.client_status,
                AMBER,
                "正在启动...",
                f"目标 {target}",
                "",
            )

    def _finish_client(self) -> None:
        client = self._client
        state = client.status_snapshot()["state"] if client is not None else "stopped"
        last_error = client.status_snapshot()["last_error"] if client is not None else ""
        self._client = None
        self._client_thread = None
        self._client_exit = None
        self._service = None
        self._stopping = False
        self._apply_running_ui()
        if state == "auth_failed":
            self._set_status(
                self.client_status,
                RED,
                "认证失败",
                last_error,
                "请确认副机输入的账号密码与主机设置的一致；修改后可重新连接。",
            )
        elif state == "error":
            self._set_status(
                self.client_status,
                RED,
                "连接失败",
                last_error or "无法连接主机。",
                "检查主机 IP、端口、防火墙。",
            )
        else:
            self._set_status(
                self.client_status,
                GRAY,
                "未启动",
                "连接已断开。",
                "可以修改设置后重新连接。",
            )
        self._ui_log("[界面] 副机连接已停止。")

    # ------------------------------------------------------------------
    # idle statuses
    # ------------------------------------------------------------------
    def _update_host_idle(self) -> None:
        if self._service == "host":
            return
        self._set_status(
            self.host_status,
            GRAY,
            "未启动",
            "本机作为主机：键盘鼠标接在这台电脑。",
            "选择边缘切换方式，点击“启动主机”。切换提示音已关闭。",
        )

    def _update_client_idle(self) -> None:
        if self._service == "client":
            return
        self._set_status(
            self.client_status,
            GRAY,
            "未启动",
            "本机作为副机：接受主机的键盘鼠标控制。",
            "选择已保存设备，或输入主机 IP、账号密码后点击“连接主机”。",
        )

    # ------------------------------------------------------------------
    # service state
    # ------------------------------------------------------------------
    def _apply_running_ui(self) -> None:
        running = self._service is not None
        config_state = "disabled" if running else "normal"
        for widget in (
            self.host_port_entry,
            self.host_sens_entry,
            self.host_toggle_entry,
            self.host_account_entry,
            self.host_password_entry,
            self.client_host_entry,
            self.client_port_entry,
            self.client_account_entry,
            self.client_password_entry,
        ):
            widget.configure(state=config_state)
        self.host_edge_combo.configure(state="disabled" if running else "readonly")
        self.client_device_combo.configure(
            state="disabled" if running else "readonly"
        )
        self._set_button_enabled(self.client_device_delete_btn, not running)

        self._set_button_enabled(self.host_start_btn, not running, primary=True)
        self._set_button_enabled(self.client_start_btn, not running, primary=True)
        self._set_button_enabled(
            self.host_stop_btn, self._service == "host" and not self._stopping
        )
        self._set_button_enabled(
            self.client_stop_btn, self._service == "client" and not self._stopping
        )
        if hasattr(self, "file_sender"):
            self._update_file_ui()

    # ------------------------------------------------------------------
    # polling
    # ------------------------------------------------------------------
    def _poll_service(self) -> None:
        if self._closing:
            return
        try:
            if self._service == "host":
                thread = self._host_thread
                if thread is not None and thread.is_alive():
                    self._update_host_running()
                else:
                    self._finish_host()
            elif self._service == "client":
                thread = self._client_thread
                if thread is not None and thread.is_alive():
                    self._update_client_running()
                else:
                    self._finish_client()
            else:
                # Keep the last idle/error status visible instead of resetting
                # both cards every poll.
                ips = ", ".join(get_lan_ips()) or "未检测到"
                if self.host_ip_label.cget("text") != ips:
                    self.host_ip_label.configure(text=ips)
            self._update_file_ui()
        except Exception:
            traceback.print_exc()
        finally:
            if not self._closing:
                self.root.after(220, self._poll_service)

    def _poll_logs(self) -> None:
        if self._closing:
            return
        chunks: list[str] = []
        try:
            for _ in range(400):
                chunks.append(self._output.get_nowait())
        except queue.Empty:
            pass
        if chunks:
            self._append_console("".join(chunks))
        self.root.after(120, self._poll_logs)

    def _append_console(self, text: str) -> None:
        self._log_partial += text
        lines = self._log_partial.split("\n")
        self._log_partial = lines.pop()
        if not lines:
            return
        stamp = datetime.now().strftime("%H:%M:%S")
        rendered = "".join(
            f"[{stamp}] {line}\n" for line in lines if line.strip()
        )
        if not rendered:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", rendered)
        line_count = int(self.log_text.index("end-1c").split(".")[0])
        if line_count > 2600:
            self.log_text.delete("1.0", "600.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _ui_log(self, text: str) -> None:
        self._output.put(text + "\n")

    def _clear_log(self) -> None:
        self._log_partial = ""
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ------------------------------------------------------------------
    # tertiary actions
    # ------------------------------------------------------------------
    def _copy_ip(self) -> None:
        ips = get_lan_ips()
        if not ips:
            messagebox.showinfo("本机 IP", "未检测到可用的局域网 IPv4 地址。", parent=self.root)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(ips[0])
        self._ui_log(f"[界面] 已复制本机 IP: {ips[0]}")

    def _open_docs(self) -> None:
        for name in ("QUICKSTART.txt", "README.md"):
            path = app_dir() / name
            if path.is_file():
                try:
                    os.startfile(str(path))  # type: ignore[attr-defined]
                except OSError as exc:
                    messagebox.showerror("打开失败", str(exc), parent=self.root)
                return
        messagebox.showinfo(
            "使用说明",
            "没有找到 QUICKSTART.txt 或 README.md。\n请查看程序目录下的文档。",
            parent=self.root,
        )

    def _open_firewall(self) -> None:
        path = app_dir() / "allow-firewall.bat"
        if not path.is_file():
            messagebox.showerror(
                "找不到防火墙脚本",
                "allow-firewall.bat 不在程序目录中。",
                parent=self.root,
            )
            return
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", str(path), None, str(app_dir()), 1
        )
        if rc <= 32:
            messagebox.showinfo(
                "防火墙放行",
                "未启动防火墙放行脚本（可能取消了 UAC）。",
                parent=self.root,
            )

    def _show_diagnostics(self) -> None:
        top = tk.Toplevel(self.root)
        top.title("诊断信息 - LAN Control")
        top.geometry("640x440")
        top.transient(self.root)
        top.configure(bg=BG)
        frame = tk.Frame(top, bg=BG)
        frame.pack(fill="both", expand=True, padx=14, pady=12)
        text = tk.Text(
            frame,
            bg=CARD,
            fg=TEXT,
            relief="flat",
            font=(MONO, 9),
            wrap="word",
            padx=10,
            pady=8,
        )
        text.pack(fill="both", expand=True)
        lines = [
            f"LAN Control {__version__}",
            f"系统: {describe_platform()}",
            f"权限: {'管理员' if is_admin() else '普通用户'}",
            f"程序目录: {app_dir()}",
            f"本机屏幕: {get_virtual_screen_bounds()}",
            f"局域网 IP: {', '.join(get_lan_ips()) or '未检测到'}",
            f"认证方式: 账号密码（主机账号 {self.host_account_var.get().strip()}）",
            f"已保存设备: {len(self._saved_devices)} 个",
        ]
        lines += [
            f"崩溃日志: {_crash_log_path()}",
            "",
            "如果副机连不上:",
            "  1. 确认两台电脑在同一局域网，IP 输入正确；",
            "  2. 在主机上以管理员身份运行 allow-firewall.bat；",
            "  3. 副机输入的账号密码必须与主机「主机」页设置的一致。",
        ]
        text.insert("1.0", "\n".join(lines))
        text.configure(state="disabled")

        buttons = tk.Frame(top, bg=BG)
        buttons.pack(fill="x", padx=14, pady=(0, 12))
        copy_btn = self._secondary_button(
            buttons,
            "复制",
            lambda: (
                self.root.clipboard_clear(),
                self.root.clipboard_append(text.get("1.0", "end-1c")),
            ),
        )
        copy_btn.pack(side="left")
        self._secondary_button(buttons, "关闭", top.destroy).pack(side="right")

    # ------------------------------------------------------------------
    # misc
    # ------------------------------------------------------------------
    def _initial_hint(self) -> None:
        if self._service is not None:
            return
        if not self._lan_ips:
            self._ui_log("[界面] 未检测到局域网 IPv4 地址，请检查网络连接。")
        if not self.admin:
            self._ui_log(
                "[界面] 警告：当前不是管理员模式，控制管理员程序可能失败。"
            )

    def _tk_exception(self, exc_type, exc_value, exc_tb) -> None:
        try:
            self._ui_log(f"[界面] 错误: {exc_value}")
            traceback.print_exception(exc_type, exc_value, exc_tb)
            _write_crash("Tk callback", exc_type, exc_value, exc_tb)
        except Exception:
            pass

    def _on_close(self) -> None:
        if self._service is not None:
            if not messagebox.askokcancel(
                "退出 LAN Control",
                "当前正在运行。退出会停止共享并恢复本机输入。\n确定要退出吗？",
                parent=self.root,
            ):
                return
        self._closing = True
        self._save_settings()
        if self._host_app is not None:
            try:
                self._host_app.request_stop()
            except Exception:
                pass
        if self._client is not None:
            try:
                self._client.stop()
            except Exception:
                pass
        self._remove_drop_target()
        deadline = time.monotonic() + 1.6
        while time.monotonic() < deadline:
            host_alive = self._host_thread is not None and self._host_thread.is_alive()
            client_alive = self._client_thread is not None and self._client_thread.is_alive()
            if not host_alive and not client_alive:
                break
            try:
                self.root.update()
            except tk.TclError:
                break
            time.sleep(0.03)
        try:
            sys.stdout = self._orig_stdout
            sys.stderr = self._orig_stderr
        except Exception:
            pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass


def main() -> int:
    set_dpi_awareness()
    _prepare_crash_log()
    state = ensure_admin()
    if state == "relaunched":
        return 0
    if state != "ok":
        return 1
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        ctypes.windll.user32.MessageBoxW(
            None,
            f"无法创建图形界面:\n{exc}",
            "LAN Control",
            0x00000010,
        )
        return 1
    try:
        LanControlApp(root)
    except Exception as exc:
        try:
            traceback.print_exc()
            _write_crash("GUI startup", type(exc), exc, exc.__traceback__)
            messagebox.showerror("LAN Control", f"启动界面失败:\n{exc}", parent=root)
        except Exception:
            pass
        root.destroy()
        return 1
    root.mainloop()
    return 0
