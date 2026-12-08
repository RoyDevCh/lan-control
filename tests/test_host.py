import time
import unittest

from lanctl import protocol
from lanctl.crypto import PeerInfo
from lanctl.host import HostConfig, HostController
from lanctl.hotkey import parse_hotkey
from lanctl.util import get_virtual_screen_bounds
from lanctl.wininput import get_cursor_pos, set_cursor_pos


class FakeConnection:
    def __init__(self, screen=(0, 0, 1920, 1080)):
        self.peer = PeerInfo("fake-client", screen)
        self.alive = True
        self.frames = []
        self.rtt_ms = 0.42
        self.events_sent = 0
        self.address = ("127.0.0.1", 12345)

    def send(self, payload):
        if not self.alive:
            return False
        self.frames.append(payload)
        self.events_sent += 1
        return True

    def decoded(self):
        return [protocol.decode(frame) for frame in self.frames]

    def clear(self):
        self.frames.clear()


def make_controller(edge=None, screen=(0, 0, 1920, 1080)):
    config = HostConfig(
        key=b"x" * 32,
        hotkey=parse_hotkey("ctrl+alt+f12"),
        edge=edge,
        sensitivity=1.0,
        beep=False,
    )
    controller = HostController(config)
    conn = FakeConnection(screen)
    controller.attach(conn)
    return controller, conn


def key(controller, vk, scan=0, down=True, extended=False):
    return controller.on_key(scan, vk, extended, down, 0, 0)


VK_LCONTROL = 0xA2
VK_LMENU = 0xA4
VK_F12 = 0x7B
VK_B = 0x42


class HotkeyTests(unittest.TestCase):
    def test_toggle_and_forwarding(self):
        controller, conn = make_controller()
        self.assertFalse(controller.remote)
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D))  # passed locally
        self.assertFalse(key(controller, VK_LMENU, 0x38))
        self.assertTrue(key(controller, VK_F12, 0x58))  # swallowed / toggles
        self.assertTrue(controller.remote)
        self.assertEqual(conn.decoded(), [(protocol.MSG_ABS, (960, 540))])

        # Releasing the modifiers that were held before the switch must go to
        # the local desktop, not to the remote (which never saw their press).
        self.assertTrue(key(controller, VK_F12, 0x58, down=False))
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D, down=False))
        self.assertFalse(key(controller, VK_LMENU, 0x38, down=False))
        self.assertTrue(controller.remote)
        self.assertEqual(len(conn.frames), 1)

        conn.clear()
        self.assertTrue(key(controller, 0x41, 0x1E))
        self.assertTrue(key(controller, 0x41, 0x1E, down=False))
        self.assertEqual(
            conn.decoded(),
            [
                (protocol.MSG_KEY, (0x1E, 0x41, False, True)),
                (protocol.MSG_KEY, (0x1E, 0x41, False, False)),
            ],
        )

        conn.clear()
        controller.on_mouse_move(10, -5, 0)
        controller.on_mouse_button(protocol.BTN_LEFT, True, 0)
        controller.on_mouse_button(protocol.BTN_LEFT, False, 0)
        controller.on_mouse_wheel(120, 0, 0)
        self.assertEqual(
            conn.decoded(),
            [
                (protocol.MSG_ABS, (970, 535)),
                (protocol.MSG_BUTTON, (protocol.BTN_LEFT, True)),
                (protocol.MSG_BUTTON, (protocol.BTN_LEFT, False)),
                (protocol.MSG_WHEEL, (120, 0)),
            ],
        )

        # Return with the hotkey. The ctrl/alt presses that happened while
        # remote are forwarded, then release-all cleans them up.
        conn.clear()
        self.assertTrue(key(controller, VK_LCONTROL, 0x1D))
        self.assertTrue(key(controller, VK_LMENU, 0x38))
        self.assertTrue(key(controller, VK_F12, 0x58))
        self.assertFalse(controller.remote)
        decoded = conn.decoded()
        self.assertIn((protocol.MSG_KEY, (0x1D, VK_LCONTROL, False, True)), decoded)
        self.assertIn((protocol.MSG_KEY, (0x38, VK_LMENU, False, True)), decoded)
        self.assertEqual(decoded[-1], (protocol.MSG_RELEASE_ALL, ()))
        self.assertTrue(key(controller, VK_F12, 0x58, down=False))

    def test_key_held_across_entry(self):
        controller, conn = make_controller()
        self.assertFalse(key(controller, VK_B, 0x30))  # local down passed through
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D))
        self.assertFalse(key(controller, VK_LMENU, 0x38))
        self.assertTrue(key(controller, VK_F12, 0x58))
        self.assertTrue(controller.remote)
        conn.clear()
        # Auto-repeat of the held B is swallowed; its release goes local.
        self.assertTrue(key(controller, VK_B, 0x30))
        self.assertFalse(key(controller, VK_B, 0x30, down=False))
        self.assertEqual(conn.frames, [])

    def test_no_connection_is_safe(self):
        controller, conn = make_controller()
        conn.alive = False
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D))
        self.assertFalse(key(controller, VK_LMENU, 0x38))
        self.assertTrue(key(controller, VK_F12, 0x58))
        self.assertFalse(controller.remote)
        self.assertEqual(conn.frames, [])

    def test_plain_f12_while_remote_is_forwarded(self):
        controller, conn = make_controller()
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D))
        self.assertFalse(key(controller, VK_LMENU, 0x38))
        self.assertTrue(key(controller, VK_F12, 0x58))
        self.assertTrue(key(controller, VK_F12, 0x58, down=False))
        self.assertFalse(key(controller, VK_LCONTROL, 0x1D, down=False))
        self.assertFalse(key(controller, VK_LMENU, 0x38, down=False))
        conn.clear()
        self.assertTrue(key(controller, VK_F12, 0x58))
        self.assertTrue(key(controller, VK_F12, 0x58, down=False))
        self.assertEqual(
            conn.decoded(),
            [
                (protocol.MSG_KEY, (0x58, VK_F12, False, True)),
                (protocol.MSG_KEY, (0x58, VK_F12, False, False)),
            ],
        )


class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.bounds = get_virtual_screen_bounds()
        self.original_cursor = get_cursor_pos()

    def tearDown(self):
        set_cursor_pos(*self.original_cursor)
        time.sleep(0.05)

    def test_edge_entry_and_return(self):
        controller, conn = make_controller(edge="right", screen=(0, 0, 1920, 1080))
        hl, ht, hw, hh = self.bounds
        set_cursor_pos(hl + hw - 1, 700)
        time.sleep(0.03)
        controller.on_mouse_move(5, 0, 0)
        self.assertTrue(controller.remote)
        frames = conn.decoded()
        self.assertEqual(frames[0][0], protocol.MSG_ABS)
        x, y = frames[0][1]
        self.assertEqual(x, 0)
        self.assertAlmostEqual(y, round((700 - ht) / max(1, hh - 1) * 1079), delta=1)

        # Move left off the remote's left edge: return, release, and reposition
        # the local cursor just inside the configured right edge.
        conn.clear()
        controller.on_mouse_move(-1, 0, 0)
        self.assertFalse(controller.remote)
        self.assertEqual(conn.decoded()[-1], (protocol.MSG_RELEASE_ALL, ()))
        cx, cy = get_cursor_pos()
        self.assertEqual(cx, hl + hw - 1 - 4)

        # The guard must stop an immediate re-entry while still near the edge.
        conn.clear()
        controller.on_mouse_move(3, 0, 0)
        self.assertFalse(controller.remote)
        self.assertEqual(conn.frames, [])

    def test_edge_does_not_trigger_inward(self):
        controller, conn = make_controller(edge="right")
        hl, ht, hw, hh = self.bounds
        set_cursor_pos(hl + hw - 1, 400)
        controller.on_mouse_move(-5, 0, 0)
        self.assertFalse(controller.remote)
        self.assertEqual(conn.frames, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
