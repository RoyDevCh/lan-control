"""Tests that need an interactive Windows desktop (they briefly move the cursor)."""

import ctypes
import ctypes.wintypes as wt
import threading
import time
import unittest

from lanctl import protocol
from lanctl.util import MAGIC_EXTRA_INFO, get_virtual_screen_bounds, set_dpi_awareness
from lanctl.wininput import (
    InputInjector,
    RawInputCapture,
    WNDCLASSEXW,
    WNDPROC,
    get_cursor_pos,
    set_cursor_pos,
    user32,
    wheel_delta_from_buttons,
)
from lanctl.wininput import kernel32


class RecordingHandler:
    def __init__(self):
        self.moves = []
        self.buttons = []
        self.wheels = []
        self.keys = []
        self.block_mouse = False
        self.block_keys = False

    def on_key(self, scan, vk, extended, down, extra, flags):
        self.keys.append((scan, vk, extended, down, extra))
        return self.block_keys

    def on_mouse_hook(self, message, extra):
        return self.block_mouse

    def on_mouse_move(self, dx, dy, extra):
        self.moves.append((dx, dy, extra))

    def on_mouse_button(self, button, down, extra):
        self.buttons.append((button, down, extra))

    def on_mouse_wheel(self, vertical, horizontal, extra):
        self.wheels.append((vertical, horizontal, extra))


class CaptureInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        set_dpi_awareness()

    def setUp(self):
        self.original_cursor = get_cursor_pos()
        self.bounds = get_virtual_screen_bounds()
        self.handler = RecordingHandler()
        self.capture = RawInputCapture(self.handler)
        self.capture.start()

    def tearDown(self):
        try:
            self.capture.stop()
        finally:
            set_cursor_pos(*self.original_cursor)
        time.sleep(0.05)

    def _center(self):
        b = self.bounds
        return b[0] + b[2] // 2, b[1] + b[3] // 2

    def test_absolute_injection(self):
        injector = InputInjector()
        x, y = self._center()
        self.assertTrue(injector.move_absolute(x, y, self.bounds))
        time.sleep(0.08)
        actual = get_cursor_pos()
        self.assertLessEqual(abs(actual[0] - x), 1, (actual, x, y))
        self.assertLessEqual(abs(actual[1] - y), 1, (actual, x, y))
        self.assertTrue(injector.move_absolute(self.bounds[0] + 10, self.bounds[1] + 10, self.bounds))
        time.sleep(0.08)
        actual = get_cursor_pos()
        # Normalised absolute coordinates quantise to roughly one pixel.
        self.assertLessEqual(abs(actual[0] - (self.bounds[0] + 10)), 1)
        self.assertLessEqual(abs(actual[1] - (self.bounds[1] + 10)), 1)

    def test_wheel_delta_parsing(self):
        # RI_MOUSE_WHEEL in the low word; a signed notch in the high word.
        self.assertEqual(wheel_delta_from_buttons(0x00780400), 120)
        self.assertEqual(wheel_delta_from_buttons(0xFF880400), -120)
        self.assertEqual(wheel_delta_from_buttons(0x00000400), 0)
        self.assertEqual(wheel_delta_from_buttons(0xFF880800), -120)  # horizontal

    def test_wheel_capture_roundtrip(self):
        # Put a temporary topmost window under the pointer so the synthetic
        # wheel cannot scroll whatever application happens to be focused.
        window = ClickWindow()
        try:
            self.assertIsNotNone(window.hwnd)
            set_cursor_pos(300, 250)
            time.sleep(0.15)
            self.handler.wheels.clear()
            injector = InputInjector()
            self.assertTrue(injector.wheel(120, 0))
            time.sleep(0.12)
            self.assertTrue(injector.wheel(-120, 0))
            time.sleep(0.15)
        finally:
            window.close()
        self.assertIn((120, 0, 0), self.handler.wheels)
        self.assertIn((-120, 0, 0), self.handler.wheels)

    def test_raw_motion_and_extra_info(self):
        self.handler.moves.clear()
        injector = InputInjector()
        for _ in range(5):
            self.assertTrue(injector.move_relative(17, -9))
            time.sleep(0.01)
        time.sleep(0.1)
        self.assertGreaterEqual(len(self.handler.moves), 5)
        total_x = sum(dx for dx, _, _ in self.handler.moves)
        total_y = sum(dy for _, dy, _ in self.handler.moves)
        self.assertEqual((total_x, total_y), (85, -45))
        # Raw Input does not surface SendInput's dwExtraInfo for mouse events;
        # this assertion documents that platform behaviour.
        self.assertTrue(all(extra == 0 for _, _, extra in self.handler.moves), self.handler.moves[:3])

    def test_blocked_motion_still_has_raw_deltas(self):
        x, y = self._center()
        set_cursor_pos(x, y)
        time.sleep(0.05)
        self.handler.moves.clear()
        self.handler.block_mouse = True
        injector = InputInjector()
        for _ in range(6):
            injector.move_relative(13, 11)
            time.sleep(0.01)
        time.sleep(0.12)
        self.handler.block_mouse = False
        time.sleep(0.05)
        self.assertEqual(get_cursor_pos(), (x, y))
        self.assertGreaterEqual(len(self.handler.moves), 6)
        # A human can move the physical mouse while this test runs, so only
        # assert that blocked raw motion was delivered, not an exact sum.
        self.assertTrue(any(dx or dy for dx, dy, _ in self.handler.moves))

    def test_keyboard_capture(self):
        self.handler.keys.clear()
        injector = InputInjector()
        vk_f24 = 0x87
        scan = user32.MapVirtualKeyW(vk_f24, 0) & 0xFF
        self.assertTrue(injector.key(scan, vk_f24, False, True))
        time.sleep(0.05)
        self.assertTrue(injector.key(scan, vk_f24, False, False))
        time.sleep(0.1)
        downs = [k for k in self.handler.keys if k[3]]
        ups = [k for k in self.handler.keys if not k[3]]
        self.assertTrue(any(k[1] == vk_f24 and k[4] == MAGIC_EXTRA_INFO for k in downs), self.handler.keys)
        self.assertTrue(any(k[1] == vk_f24 and k[4] == MAGIC_EXTRA_INFO for k in ups), self.handler.keys)

    def test_release_all_clears_state(self):
        injector = InputInjector()
        self.assertTrue(injector.key(0x76, 0x87, False, True))
        self.assertTrue(injector._pressed_keys)
        injector.release_all()
        self.assertFalse(injector._pressed_keys)
        self.assertFalse(injector._pressed_buttons)


class ClickWindow:
    """A temporary no-activate topmost window used to receive a synthetic click."""

    def __init__(self):
        self.messages = []
        self.hwnd = None
        self.tid = 0
        self._ready = threading.Event()
        self._proc_ref = WNDPROC(self._proc)
        self._class_name = f"LanCtlClickTest_{id(self)}"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(3)

    def _proc(self, hwnd, msg, wparam, lparam):
        if msg in (0x0201, 0x0202):  # WM_LBUTTONDOWN / WM_LBUTTONUP
            self.messages.append(msg)
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run(self):
        hinstance = kernel32.GetModuleHandleW(None)
        cls = WNDCLASSEXW()
        cls.cbSize = ctypes.sizeof(WNDCLASSEXW)
        cls.hInstance = hinstance
        cls.lpfnWndProc = self._proc_ref
        cls.lpszClassName = self._class_name
        if not user32.RegisterClassExW(ctypes.byref(cls)):
            return
        self.hwnd = user32.CreateWindowExW(
            0x00000008 | 0x00000080 | 0x08000000,  # topmost, toolwindow, noactivate
            self._class_name,
            "LAN Control click test",
            0x80000000 | 0x10000000,  # popup | visible
            100,
            100,
            400,
            300,
            None,
            None,
            hinstance,
            None,
        )
        self.tid = kernel32.GetCurrentThreadId()
        if self.hwnd:
            user32.ShowWindow(self.hwnd, 4)  # SW_SHOWNOACTIVATE
            user32.SetWindowPos(self.hwnd, wt.HWND(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)
        self._ready.set()
        msg = wt.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        if self.hwnd:
            user32.DestroyWindow(self.hwnd)
        user32.UnregisterClassW(self._class_name, hinstance)

    def close(self):
        if self.tid:
            user32.PostThreadMessageW(self.tid, 0x0012, 0, 0)
        self._thread.join(2)


class ClickInjectionTests(unittest.TestCase):
    def test_left_click_is_delivered(self):
        original = get_cursor_pos()
        window = ClickWindow()
        try:
            self.assertIsNotNone(window.hwnd, "temporary test window was not created")
            set_cursor_pos(300, 250)
            time.sleep(0.15)
            injector = InputInjector()
            self.assertTrue(injector.button(protocol.BTN_LEFT, True))
            time.sleep(0.03)
            self.assertTrue(injector.button(protocol.BTN_LEFT, False))
            time.sleep(0.2)
            self.assertIn(0x0201, window.messages)
            self.assertIn(0x0202, window.messages)
        finally:
            window.close()
            set_cursor_pos(*original)
            time.sleep(0.05)


if __name__ == "__main__":
    unittest.main(verbosity=2)
