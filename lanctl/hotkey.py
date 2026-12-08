"""Hotkey parsing and modifier-state helpers."""

from __future__ import annotations

from dataclasses import dataclass

MODIFIER_VKS = {
    "ctrl": {0x11, 0xA2, 0xA3},   # VK_CONTROL, L/R
    "alt": {0x12, 0xA4, 0xA5},    # VK_MENU, L/R
    "shift": {0x10, 0xA0, 0xA1},  # VK_SHIFT, L/R
    "win": {0x5B, 0x5C},          # L/R Windows
}

MODIFIER_ORDER = ("ctrl", "alt", "shift", "win")

_MOD_ALIASES = {
    "ctrl": "ctrl",
    "control": "ctrl",
    "ctl": "ctrl",
    "alt": "alt",
    "menu": "alt",
    "shift": "shift",
    "shft": "shift",
    "win": "win",
    "windows": "win",
    "logo": "win",
    "super": "win",
    "meta": "win",
}

_KEY_VKS: dict[str, int] = {
    "backspace": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "return": 0x0D,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "pgup": 0x21,
    "pageup": 0x21,
    "pgdn": 0x22,
    "pagedown": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "insert": 0x2D,
    "ins": 0x2D,
    "delete": 0x2E,
    "del": 0x2E,
    "printscreen": 0x2C,
    "prtsc": 0x2C,
    "pause": 0x13,
    "break": 0x13,
    "numlock": 0x90,
    "capslock": 0x14,
    "scrolllock": 0x91,
    "semicolon": 0xBA,
    "equals": 0xBB,
    "comma": 0xBC,
    "minus": 0xBD,
    "period": 0xBE,
    "slash": 0xBF,
    "grave": 0xC0,
    "bracketleft": 0xDB,
    "backslash": 0xDC,
    "bracketright": 0xDD,
    "quote": 0xDE,
    ";": 0xBA,
    "=": 0xBB,
    ",": 0xBC,
    "-": 0xBD,
    ".": 0xBE,
    "/": 0xBF,
    "`": 0xC0,
    "[": 0xDB,
    "\\": 0xDC,
    "]": 0xDD,
    "'": 0xDE,
}

for _i in range(1, 25):
    _KEY_VKS[f"f{_i}"] = 0x6F + _i
for _ch in "abcdefghijklmnopqrstuvwxyz":
    _KEY_VKS[_ch] = ord(_ch.upper())
for _digit in "0123456789":
    _KEY_VKS[_digit] = ord(_digit)


class HotkeyError(ValueError):
    pass


@dataclass(frozen=True)
class Hotkey:
    vk: int
    mods: frozenset[str]
    display: str

    def matches(self, pressed_vks: set[int]) -> bool:
        available = current_modifiers(pressed_vks)
        return self.mods.issubset(available)


def parse_hotkey(spec: str) -> Hotkey:
    text = (spec or "").strip().lower().replace(" ", "")
    if not text:
        raise HotkeyError("快捷键不能为空")
    parts = [p for p in text.split("+") if p]
    if not parts:
        raise HotkeyError(f"无法解析快捷键: {spec}")
    key_token = parts[-1]
    mod_tokens = parts[:-1]

    if key_token in _MOD_ALIASES:
        raise HotkeyError("快捷键不能只是一个修饰键")

    if key_token.startswith("0x"):
        try:
            vk = int(key_token, 16)
        except ValueError as exc:
            raise HotkeyError(f"无效的虚拟键码: {key_token}") from exc
        if not (0 < vk <= 0xFE):
            raise HotkeyError("虚拟键码超出范围")
        key_display = f"0x{vk:02X}"
    elif key_token in _KEY_VKS:
        vk = _KEY_VKS[key_token]
        key_display = key_token.upper() if len(key_token) == 1 or key_token.startswith("f") else key_token.upper()
    else:
        raise HotkeyError(f"未知的按键: {key_token}")

    mods: set[str] = set()
    for token in mod_tokens:
        canonical = _MOD_ALIASES.get(token)
        if canonical is None:
            raise HotkeyError(f"未知的修饰键: {token}")
        mods.add(canonical)

    display = "+".join(
        [m.capitalize() for m in MODIFIER_ORDER if m in mods] + [key_display]
    )
    return Hotkey(vk=vk, mods=frozenset(mods), display=display)


def current_modifiers(pressed_vks: set[int]) -> set[str]:
    available: set[str] = set()
    for name, vks in MODIFIER_VKS.items():
        if pressed_vks & vks:
            available.add(name)
    return available
