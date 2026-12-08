"""Protect locally stored secrets with Windows DPAPI.

The host password is persisted as a DPAPI-protected blob in the GUI settings;
the client password is not persisted.  DPAPI is scoped to the current Windows
user, so a copied settings file cannot be decrypted by another account.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt

crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_ENTROPY = b"LAN Control credential storage v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


crypt32.CryptProtectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    wt.LPCWSTR,
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptProtectData.restype = wt.BOOL
crypt32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(DATA_BLOB),
    ctypes.POINTER(wt.LPWSTR),
    ctypes.POINTER(DATA_BLOB),
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(DATA_BLOB),
]
crypt32.CryptUnprotectData.restype = wt.BOOL

kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.LocalFree.restype = ctypes.c_void_p


def _make_blob(data: bytes):
    buffer = ctypes.create_string_buffer(data, len(data))
    blob = DATA_BLOB(
        len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
    )
    return blob, buffer


def _free(pointer) -> None:
    if pointer:
        kernel32.LocalFree(ctypes.cast(pointer, ctypes.c_void_p))


def protect(data: bytes) -> bytes:
    """Return a DPAPI-encrypted blob for *data*."""
    if not data:
        raise ValueError("cannot protect empty data")
    in_blob, _in_buffer = _make_blob(data)
    entropy_blob, _entropy_buffer = _make_blob(_ENTROPY)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _free(out_blob.pbData)


def unprotect(data: bytes) -> bytes:
    """Decrypt a blob created by :func:`protect` for this Windows user."""
    if not data:
        raise ValueError("cannot unprotect empty data")
    in_blob, _in_buffer = _make_blob(data)
    entropy_blob, _entropy_buffer = _make_blob(_ENTROPY)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _free(out_blob.pbData)
