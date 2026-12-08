import unittest

from lanctl.hotkey import HotkeyError, current_modifiers, parse_hotkey

VK_LCONTROL = 0xA2
VK_LMENU = 0xA4
VK_LSHIFT = 0xA0
VK_F12 = 0x7B


class HotkeyTests(unittest.TestCase):
    def test_default(self):
        hk = parse_hotkey("ctrl+alt+f12")
        self.assertEqual(hk.vk, VK_F12)
        self.assertEqual(hk.mods, frozenset({"ctrl", "alt"}))
        self.assertEqual(hk.display, "Ctrl+Alt+F12")
        self.assertTrue(hk.matches({VK_LCONTROL, VK_LMENU, VK_F12}))
        self.assertFalse(hk.matches({VK_LCONTROL, VK_F12}))
        self.assertFalse(hk.matches({VK_LMENU, VK_F12}))

    def test_aliases_and_extra_modifier(self):
        hk = parse_hotkey("control+menu+shift+scrolllock")
        self.assertEqual(hk.vk, 0x91)
        self.assertEqual(hk.mods, frozenset({"ctrl", "alt", "shift"}))
        self.assertEqual(hk.display, "Ctrl+Alt+Shift+SCROLLLOCK")
        self.assertTrue(hk.matches({VK_LCONTROL, VK_LMENU, VK_LSHIFT}))

    def test_single_key(self):
        hk = parse_hotkey("f9")
        self.assertEqual(hk.vk, 0x78)
        self.assertEqual(hk.display, "F9")
        self.assertTrue(hk.matches(set()))

    def test_invalid(self):
        for spec in ("", "ctrl", "ctrl+", "ctrl+nonsense", "ctrl+alt+windows"):
            with self.assertRaises(HotkeyError, msg=spec):
                parse_hotkey(spec)

    def test_current_modifiers(self):
        mods = current_modifiers({VK_LCONTROL, 0x5B})
        self.assertEqual(mods, {"ctrl", "win"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
