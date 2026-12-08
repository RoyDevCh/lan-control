"""Windows input capture and injection.

Capture uses a global low-level mouse hook only to *block* events while the
remote machine has control.  The actual pointer movement comes from Raw Input
(WM_INPUT), which - unlike the low-level hook - still delivers exact relative
hardware deltas even when the hook swallows the event and freezes the local
cursor.  That gives two important properties:

  * no warp-to-centre tricks, no cursor jitter, no hover events leaking into
    local windows;
  * movement is measured in raw mouse counts, untouched by pointer
    acceleration, which is what makes 1:1 absolute remote positioning possible.

Injection uses SendInput.  Every synthetic event carries MAGIC_EXTRA_INFO.
The low-level keyboard hook can see that marker; Raw Input mouse events on
current Windows do not expose SendInput's dwExtraInfo, so running a host and a
client on the same desktop is intentionally unsupported.  (The host never
injects pointer input in normal operation, so this only matters for tests.)
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys
import threading
import time
import traceback
from typing import Protocol

from . import protocol
from .util import (
    MAGIC_EXTRA_INFO,
    get_virtual_screen_bounds,
    set_dpi_awareness,
)

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wt.WPARAM, wt.LPARAM)
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

# Hooks / messages
WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
HC_ACTION = 0
WM_QUIT = 0x0012
WM_INPUT = 0x00FF
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_RBUTTONDOWN = 0x0204
WM_RBUTTONUP = 0x0205
WM_MBUTTONDOWN = 0x0207
WM_MBUTTONUP = 0x0208
WM_MOUSEWHEEL = 0x020A
WM_XBUTTONDOWN = 0x020B
WM_XBUTTONUP = 0x020C
WM_MOUSEHWHEEL = 0x020E

# Keyboard hook flags
LLKHF_EXTENDED = 0x01
LLKHF_INJECTED = 0x10
LLKHF_ALTDOWN = 0x20
LLKHF_UP = 0x80

# Raw input
RID_INPUT = 0x10000003
RIDEV_INPUTSINK = 0x00000100
RIM_TYPEMOUSE = 0
MOUSE_MOVE_ABSOLUTE = 0x0001
MOUSE_VIRTUAL_DESKTOP = 0x0002
RI_MOUSE_LEFT_BUTTON_DOWN = 0x0001
RI_MOUSE_LEFT_BUTTON_UP = 0x0002
RI_MOUSE_RIGHT_BUTTON_DOWN = 0x0004
RI_MOUSE_RIGHT_BUTTON_UP = 0x0008
RI_MOUSE_MIDDLE_BUTTON_DOWN = 0x0010
RI_MOUSE_MIDDLE_BUTTON_UP = 0x0020
RI_MOUSE_BUTTON_4_DOWN = 0x0040
RI_MOUSE_BUTTON_4_UP = 0x0080
RI_MOUSE_BUTTON_5_DOWN = 0x0100
RI_MOUSE_BUTTON_5_UP = 0x0200
RI_MOUSE_WHEEL = 0x0400
RI_MOUSE_HWHEEL = 0x0800

# SendInput flags
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_XDOWN = 0x0080
MOUSEEVENTF_XUP = 0x0100
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_VIRTUALDESK = 0x4000
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
KEYEVENTF_SCANCODE = 0x0008

HWND_MESSAGE = wt.HWND(-3)
WM_DESTROY = 0x0002
SW_HIDE = 0

# Documented for callers.
RI_NAMES = {
    RI_MOUSE_LEFT_BUTTON_DOWN: (protocol.BTN_LEFT, True),
    RI_MOUSE_LEFT_BUTTON_UP: (protocol.BTN_LEFT, False),
    RI_MOUSE_RIGHT_BUTTON_DOWN: (protocol.BTN_RIGHT, True),
    RI_MOUSE_RIGHT_BUTTON_UP: (protocol.BTN_RIGHT, False),
    RI_MOUSE_MIDDLE_BUTTON_DOWN: (protocol.BTN_MIDDLE, True),
    RI_MOUSE_MIDDLE_BUTTON_UP: (protocol.BTN_MIDDLE, False),
    RI_MOUSE_BUTTON_4_DOWN: (protocol.BTN_X1, True),
    RI_MOUSE_BUTTON_4_UP: (protocol.BTN_X1, False),
    RI_MOUSE_BUTTON_5_DOWN: (protocol.BTN_X2, True),
    RI_MOUSE_BUTTON_5_UP: (protocol.BTN_X2, False),
}


class InputError(RuntimeError):
    pass


class InputHandler(Protocol):
    def on_key(self, scan: int, vk: int, extended: bool, down: bool, extra: int, flags: int) -> bool: ...
    def on_mouse_hook(self, message: int, extra: int) -> bool: ...
    def on_mouse_move(self, dx: int, dy: int, extra: int) -> None: ...
    def on_mouse_button(self, button: int, down: bool, extra: int) -> None: ...
    def on_mouse_wheel(self, vertical: int, horizontal: int, extra: int) -> None: ...


# ---------------------------------------------------------------------------
# ctypes structures / signatures
# ---------------------------------------------------------------------------


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wt.DWORD),
        ("scanCode", wt.DWORD),
        ("flags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", wt.POINT),
        ("mouseData", wt.DWORD),
        ("flags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class RAWINPUTDEVICE(ctypes.Structure):
    _fields_ = [
        ("usUsagePage", wt.USHORT),
        ("usUsage", wt.USHORT),
        ("dwFlags", wt.DWORD),
        ("hwndTarget", wt.HWND),
    ]


class RAWINPUTHEADER(ctypes.Structure):
    _fields_ = [
        ("dwType", wt.DWORD),
        ("dwSize", wt.DWORD),
        ("hDevice", wt.HANDLE),
        ("wParam", wt.WPARAM),
    ]


class _RawMouseButtonState(ctypes.Structure):
    _fields_ = [
        ("usButtonFlags", wt.USHORT),
        ("usButtonData", wt.USHORT),
    ]


class RAWMOUSE(ctypes.Structure):
    class _Buttons(ctypes.Union):
        _fields_ = [
            ("ulButtons", wt.ULONG),
            ("state", _RawMouseButtonState),
        ]

    _anonymous_ = ("buttons",)
    _fields_ = [
        ("usFlags", wt.USHORT),
        ("buttons", _Buttons),
        ("ulRawButtons", wt.ULONG),
        ("lLastX", wt.LONG),
        ("lLastY", wt.LONG),
        ("ulExtraInformation", ctypes.c_size_t),
    ]


def _signed_word(value: int) -> int:
    """Interpret the low 16 bits of an integer as a signed Windows SHORT."""
    return ctypes.c_short(value & 0xFFFF).value


def wheel_delta_from_buttons(raw_buttons: int) -> int:
    """RAWMOUSE's union packs usButtonFlags low and usButtonData high.

    Raw Input reports the wheel notch in the high word; this helper is kept
    separate so the signed conversion is easy to test.
    """
    return _signed_word((int(raw_buttons) >> 16) & 0xFFFF)


class RAWKEYBOARD(ctypes.Structure):
    _fields_ = [
        ("MakeCode", wt.USHORT),
        ("Flags", wt.USHORT),
        ("Reserved", wt.USHORT),
        ("VKey", wt.USHORT),
        ("Message", wt.UINT),
        ("ExtraInformation", wt.ULONG),
    ]


class RAWINPUT(ctypes.Structure):
    class _Data(ctypes.Union):
        _fields_ = [("mouse", RAWMOUSE), ("keyboard", RAWKEYBOARD)]

    _anonymous_ = ("data",)
    _fields_ = [("header", RAWINPUTHEADER), ("data", _Data)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wt.LONG),
        ("dy", wt.LONG),
        ("mouseData", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wt.WORD),
        ("wScan", wt.WORD),
        ("dwFlags", wt.DWORD),
        ("time", wt.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wt.DWORD), ("wParamL", wt.WORD), ("wParamH", wt.WORD)]


class INPUT(ctypes.Structure):
    class _Input(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]

    _anonymous_ = ("data",)
    _fields_ = [("type", wt.DWORD), ("data", _Input)]


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.UINT),
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
        ("hIconSm", wt.HICON),
    ]


def _bind() -> None:
    user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wt.HINSTANCE, wt.DWORD]
    user32.SetWindowsHookExW.restype = ctypes.c_void_p
    user32.CallNextHookEx.argtypes = [ctypes.c_void_p, ctypes.c_int, wt.WPARAM, wt.LPARAM]
    user32.CallNextHookEx.restype = ctypes.c_ssize_t
    user32.UnhookWindowsHookEx.argtypes = [ctypes.c_void_p]
    user32.UnhookWindowsHookEx.restype = wt.BOOL

    user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
    user32.GetMessageW.restype = wt.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    user32.PostThreadMessageW.argtypes = [wt.DWORD, wt.UINT, wt.WPARAM, wt.LPARAM]
    user32.PostThreadMessageW.restype = wt.BOOL

    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = wt.ATOM
    user32.UnregisterClassW.argtypes = [wt.LPCWSTR, wt.HINSTANCE]
    user32.UnregisterClassW.restype = wt.BOOL
    user32.CreateWindowExW.argtypes = [
        wt.DWORD,
        wt.LPCWSTR,
        wt.LPCWSTR,
        wt.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wt.HWND,
        wt.HMENU,
        wt.HINSTANCE,
        wt.LPVOID,
    ]
    user32.CreateWindowExW.restype = wt.HWND
    user32.DestroyWindow.argtypes = [wt.HWND]
    user32.DestroyWindow.restype = wt.BOOL
    user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t

    user32.RegisterRawInputDevices.argtypes = [ctypes.POINTER(RAWINPUTDEVICE), wt.UINT, wt.UINT]
    user32.RegisterRawInputDevices.restype = wt.BOOL
    user32.GetRawInputData.argtypes = [
        wt.HANDLE,
        wt.UINT,
        ctypes.c_void_p,
        ctypes.POINTER(wt.UINT),
        wt.UINT,
    ]
    user32.GetRawInputData.restype = wt.UINT

    user32.SendInput.argtypes = [wt.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    user32.SendInput.restype = wt.UINT
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wt.POINT)]
    user32.GetCursorPos.restype = wt.BOOL
    user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    user32.SetCursorPos.restype = wt.BOOL

    kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wt.HMODULE
    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wt.DWORD


_bind()


def get_cursor_pos() -> tuple[int, int]:
    point = wt.POINT()
    if not user32.GetCursorPos(ctypes.byref(point)):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(point.x), int(point.y)


def set_cursor_pos(x: int, y: int) -> None:
    if not user32.SetCursorPos(int(x), int(y)):
        raise ctypes.WinError(ctypes.get_last_error())


# ---------------------------------------------------------------------------
# Injection
# ---------------------------------------------------------------------------


class InputInjector:
    """Synthesises mouse/keyboard input on this computer."""

    def __init__(self) -> None:
        self._pressed_keys: dict[tuple[int, int, bool], None] = {}
        self._pressed_buttons: set[int] = set()
        self.last_error = 0

    def _send(self, item: INPUT) -> bool:
        sent = user32.SendInput(1, ctypes.byref(item), ctypes.sizeof(INPUT))
        if sent != 1:
            self.last_error = ctypes.get_last_error()
            return False
        self.last_error = 0
        return True

    # -- mouse ----------------------------------------------------------
    def move_absolute(self, x: int, y: int, bounds: tuple[int, int, int, int]) -> bool:
        left, top, width, height = bounds
        if width <= 0 or height <= 0:
            return False
        x = min(max(int(x), left), left + width - 1)
        y = min(max(int(y), top), top + height - 1)
        if width > 1:
            nx = int(round((x - left) * 65535.0 / (width - 1)))
        else:
            nx = 0
        if height > 1:
            ny = int(round((y - top) * 65535.0 / (height - 1)))
        else:
            ny = 0
        nx = min(max(nx, 0), 65535)
        ny = min(max(ny, 0), 65535)
        item = INPUT(type=INPUT_MOUSE)
        item.mi = MOUSEINPUT(
            nx,
            ny,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            0,
            MAGIC_EXTRA_INFO,
        )
        return self._send(item)

    def move_relative(self, dx: int, dy: int) -> bool:
        item = INPUT(type=INPUT_MOUSE)
        item.mi = MOUSEINPUT(int(dx), int(dy), 0, MOUSEEVENTF_MOVE, 0, MAGIC_EXTRA_INFO)
        return self._send(item)

    def button(self, button: int, down: bool) -> bool:
        mouse_data = 0
        if button == protocol.BTN_LEFT:
            flag = MOUSEEVENTF_LEFTDOWN if down else MOUSEEVENTF_LEFTUP
        elif button == protocol.BTN_RIGHT:
            flag = MOUSEEVENTF_RIGHTDOWN if down else MOUSEEVENTF_RIGHTUP
        elif button == protocol.BTN_MIDDLE:
            flag = MOUSEEVENTF_MIDDLEDOWN if down else MOUSEEVENTF_MIDDLEUP
        elif button == protocol.BTN_X1:
            flag = MOUSEEVENTF_XDOWN if down else MOUSEEVENTF_XUP
            mouse_data = 1
        elif button == protocol.BTN_X2:
            flag = MOUSEEVENTF_XDOWN if down else MOUSEEVENTF_XUP
            mouse_data = 2
        else:
            return False
        item = INPUT(type=INPUT_MOUSE)
        item.mi = MOUSEINPUT(0, 0, mouse_data, flag, 0, MAGIC_EXTRA_INFO)
        ok = self._send(item)
        if ok:
            if down:
                self._pressed_buttons.add(button)
            else:
                self._pressed_buttons.discard(button)
        return ok

    def wheel(self, vertical: int, horizontal: int) -> bool:
        ok = True
        if vertical:
            item = INPUT(type=INPUT_MOUSE)
            item.mi = MOUSEINPUT(
                0, 0, int(vertical) & 0xFFFFFFFF, MOUSEEVENTF_WHEEL, 0, MAGIC_EXTRA_INFO
            )
            ok = self._send(item) and ok
        if horizontal:
            item = INPUT(type=INPUT_MOUSE)
            item.mi = MOUSEINPUT(
                0, 0, int(horizontal) & 0xFFFFFFFF, MOUSEEVENTF_HWHEEL, 0, MAGIC_EXTRA_INFO
            )
            ok = self._send(item) and ok
        return ok

    # -- keyboard -------------------------------------------------------
    def key(self, scan: int, vk: int, extended: bool, down: bool) -> bool:
        flags = 0
        if extended:
            flags |= KEYEVENTF_EXTENDEDKEY
        if not down:
            flags |= KEYEVENTF_KEYUP
        if scan:
            flags |= KEYEVENTF_SCANCODE
            w_vk, w_scan = 0, scan & 0xFFFF
        else:
            w_vk, w_scan = vk & 0xFFFF, 0
        item = INPUT(type=INPUT_KEYBOARD)
        item.ki = KEYBDINPUT(w_vk, w_scan, flags, 0, MAGIC_EXTRA_INFO)
        ok = self._send(item)
        if ok:
            key_id = (int(scan), int(vk), bool(extended))
            if down:
                self._pressed_keys[key_id] = None
            else:
                self._pressed_keys.pop(key_id, None)
        return ok

    def release_all(self) -> None:
        """Release everything this injector may have left pressed."""
        for scan, vk, extended in list(self._pressed_keys.keys()):
            try:
                self.key(scan, vk, extended, False)
            except Exception:
                pass
        self._pressed_keys.clear()
        for button in list(self._pressed_buttons):
            try:
                self.button(button, False)
            except Exception:
                pass
        self._pressed_buttons.clear()


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


class RawInputCapture:
    """A message-loop thread owning the hooks and the raw-input window."""

    def __init__(self, handler: InputHandler):
        self._handler = handler
        self._thread: threading.Thread | None = None
        self._thread_id = 0
        self._ready = threading.Event()
        self._stop = threading.Event()
        self._error: BaseException | None = None
        self._hook_keyboard: int | None = None
        self._hook_mouse: int | None = None
        self._hwnd: int | None = None
        self._class_name = ""
        self._hinstance = None
        self._last_abs: tuple[int, int] | None = None
        self._last_abs_mode: int | None = None
        self._input_buffer = ctypes.create_string_buffer(256)
        self._raw_size = wt.UINT(256)
        self._error_times: list[float] = []

        # Keep ctypes callbacks alive for the lifetime of the object.
        self._wndproc_ref = None
        self._keyboard_proc_ref = None
        self._mouse_proc_ref = None

    # -- lifecycle ------------------------------------------------------
    def start(self, timeout: float = 5.0) -> None:
        if self._thread is not None:
            raise InputError("capture already started")
        set_dpi_awareness()
        self._thread = threading.Thread(target=self._thread_main, name="lancontrol-input", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout):
            raise InputError("input capture thread did not start")
        if self._error is not None:
            raise InputError(f"input capture failed: {self._error}")

    def stop(self, timeout: float = 3.0) -> None:
        if self._thread is None:
            return
        self._stop.set()
        if self._thread_id:
            user32.PostThreadMessageW(self._thread_id, WM_QUIT, 0, 0)
        self._thread.join(timeout)
        self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # -- callbacks ------------------------------------------------------
    def _report_error(self, exc: BaseException) -> None:
        now = time.monotonic()
        self._error_times = [t for t in self._error_times if now - t < 1.0]
        if self._error_times:
            return
        self._error_times.append(now)
        print(f"[input] internal error: {exc}", file=sys.stderr)
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)

    def _keyboard_proc(self, code: int, wparam: int, lparam: int) -> int:
        if code == HC_ACTION:
            try:
                info = ctypes.cast(lparam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                down = wparam in (WM_KEYDOWN, WM_SYSKEYDOWN)
                if down or wparam in (WM_KEYUP, WM_SYSKEYUP):
                    block = self._handler.on_key(
                        int(info.scanCode),
                        int(info.vkCode),
                        bool(info.flags & LLKHF_EXTENDED),
                        down,
                        int(info.dwExtraInfo),
                        int(info.flags),
                    )
                    if block:
                        return 1
            except Exception as exc:  # never let an exception escape a hook
                self._report_error(exc)
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def _mouse_proc(self, code: int, wparam: int, lparam: int) -> int:
        if code == HC_ACTION:
            try:
                info = ctypes.cast(lparam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if self._handler.on_mouse_hook(int(wparam), int(info.dwExtraInfo)):
                    return 1
            except Exception as exc:
                self._report_error(exc)
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def _wndproc(self, hwnd, message, wparam, lparam):
        if message == WM_INPUT:
            try:
                self._on_raw_input(lparam)
            except Exception as exc:
                self._report_error(exc)
            return 0
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    # -- raw input ------------------------------------------------------
    def _on_raw_input(self, lparam) -> None:
        self._raw_size = wt.UINT(ctypes.sizeof(self._input_buffer))
        result = user32.GetRawInputData(
            wt.HANDLE(lparam),
            RID_INPUT,
            self._input_buffer,
            ctypes.byref(self._raw_size),
            ctypes.sizeof(RAWINPUTHEADER),
        )
        if result == 0 or result == 0xFFFFFFFF:
            return
        raw = ctypes.cast(self._input_buffer, ctypes.POINTER(RAWINPUT)).contents
        if raw.header.dwType != RIM_TYPEMOUSE:
            return
        mouse = raw.mouse
        extra = int(mouse.ulExtraInformation)
        us_flags = int(mouse.usFlags)

        if us_flags & MOUSE_MOVE_ABSOLUTE:
            left, top, width, height = get_virtual_screen_bounds()
            if mouse.usFlags & MOUSE_VIRTUAL_DESKTOP:
                origin_x, origin_y, w, h = left, top, width, height
            else:
                w, h = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
                origin_x, origin_y = 0, 0
            x = origin_x + int(round(int(mouse.lLastX) * max(0, w - 1) / 65535.0))
            y = origin_y + int(round(int(mouse.lLastY) * max(0, h - 1) / 65535.0))
            mode = (w, h, origin_x, origin_y)
            if self._last_abs is None or self._last_abs_mode != mode:
                dx = dy = 0
            else:
                dx = x - self._last_abs[0]
                dy = y - self._last_abs[1]
            self._last_abs = (x, y)
            self._last_abs_mode = mode
        else:
            dx, dy = int(mouse.lLastX), int(mouse.lLastY)
            self._last_abs = None
            self._last_abs_mode = None

        if dx or dy:
            self._handler.on_mouse_move(dx, dy, extra)

        raw_buttons = int(mouse.ulButtons)
        button_flags = raw_buttons & 0xFFFF
        if button_flags:
            for bit, (button, down) in RI_NAMES.items():
                if button_flags & bit:
                    self._handler.on_mouse_button(button, down, extra)
            if button_flags & RI_MOUSE_WHEEL:
                self._handler.on_mouse_wheel(
                    wheel_delta_from_buttons(raw_buttons), 0, extra
                )
            if button_flags & RI_MOUSE_HWHEEL:
                self._handler.on_mouse_wheel(
                    0, wheel_delta_from_buttons(raw_buttons), extra
                )

    # -- thread ---------------------------------------------------------
    def _thread_main(self) -> None:
        self._thread_id = kernel32.GetCurrentThreadId()
        hinstance = kernel32.GetModuleHandleW(None)
        self._hinstance = hinstance
        class_name = f"LanControlRawInput_{os.getpid()}_{id(self)}_{int(time.time() * 1000)}"
        self._class_name = class_name
        wndproc = WNDPROC(self._wndproc)
        self._wndproc_ref = wndproc
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = wndproc
        wc.hInstance = hinstance
        wc.lpszClassName = class_name
        if not user32.RegisterClassExW(ctypes.byref(wc)):
            self._error = ctypes.WinError(ctypes.get_last_error())
            self._ready.set()
            return

        hwnd = user32.CreateWindowExW(
            0, class_name, "LAN Control raw input", 0, 0, 0, 0, 0, HWND_MESSAGE, None, hinstance, None
        )
        if not hwnd:
            self._error = ctypes.WinError(ctypes.get_last_error())
            user32.UnregisterClassW(class_name, hinstance)
            self._ready.set()
            return
        self._hwnd = hwnd

        rid = RAWINPUTDEVICE(1, 2, RIDEV_INPUTSINK, hwnd)  # generic mouse
        if not user32.RegisterRawInputDevices(ctypes.byref(rid), 1, ctypes.sizeof(RAWINPUTDEVICE)):
            self._error = ctypes.WinError(ctypes.get_last_error())
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(class_name, hinstance)
            self._ready.set()
            return

        keyboard_proc = HOOKPROC(self._keyboard_proc)
        mouse_proc = HOOKPROC(self._mouse_proc)
        self._keyboard_proc_ref = keyboard_proc
        self._mouse_proc_ref = mouse_proc
        self._hook_keyboard = user32.SetWindowsHookExW(WH_KEYBOARD_LL, keyboard_proc, None, 0)
        self._hook_mouse = user32.SetWindowsHookExW(WH_MOUSE_LL, mouse_proc, None, 0)
        if not self._hook_keyboard or not self._hook_mouse:
            self._error = ctypes.WinError(ctypes.get_last_error())
            self._cleanup()
            self._ready.set()
            return

        self._ready.set()
        msg = wt.MSG()
        try:
            while not self._stop.is_set():
                result = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if result == 0 or result == -1:
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        try:
            if self._hook_keyboard:
                user32.UnhookWindowsHookEx(self._hook_keyboard)
            if self._hook_mouse:
                user32.UnhookWindowsHookEx(self._hook_mouse)
        finally:
            self._hook_keyboard = None
            self._hook_mouse = None
            if self._hwnd:
                user32.DestroyWindow(self._hwnd)
                self._hwnd = None
            if self._class_name and self._hinstance:
                user32.UnregisterClassW(self._class_name, self._hinstance)
            self._thread_id = 0


def key_name(vk: int) -> str:
    """Small helper for debug output."""
    if 0x30 <= vk <= 0x39:
        return chr(vk)
    if 0x41 <= vk <= 0x5A:
        return chr(vk)
    if 0x70 <= vk <= 0x87:
        return f"F{vk - 0x6F}"
    return f"VK_{vk:02X}"
