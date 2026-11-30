"""MobSF credentials in Windows Credential Manager, scoped to the server URL."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from hashlib import sha256

_GENERIC = 1
_LOCAL_MACHINE = 2
_NOT_FOUND = 1168


class _Credential(ctypes.Structure):
    _fields_ = [
        ("flags", wintypes.DWORD),
        ("kind", wintypes.DWORD),
        ("target", wintypes.LPWSTR),
        ("comment", wintypes.LPWSTR),
        ("last_written", wintypes.FILETIME),
        ("size", wintypes.DWORD),
        ("blob", ctypes.POINTER(ctypes.c_ubyte)),
        ("persist", wintypes.DWORD),
        ("attributes_count", wintypes.DWORD),
        ("attributes", ctypes.c_void_p),
        ("alias", wintypes.LPWSTR),
        ("username", wintypes.LPWSTR),
    ]


def _target(url: str) -> str:
    digest = sha256(url.rstrip("/").encode("utf-8")).hexdigest()
    return f"MobiQube/MobSF/{digest}"


def _api():
    if sys.platform != "win32":
        raise OSError(
            "Credential Manager is unavailable. Set MOBIQUBE_MOBSF_API_KEY in the environment."
        )
    api = ctypes.WinDLL("Advapi32", use_last_error=True)
    credential_ptr = ctypes.POINTER(_Credential)
    api.CredReadW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(credential_ptr),
    ]
    api.CredReadW.restype = wintypes.BOOL
    api.CredWriteW.argtypes = [credential_ptr, wintypes.DWORD]
    api.CredWriteW.restype = wintypes.BOOL
    api.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    api.CredDeleteW.restype = wintypes.BOOL
    api.CredFree.argtypes = [ctypes.c_void_p]
    api.CredFree.restype = None
    return api


def read_mobsf_key(url: str) -> str | None:
    if sys.platform != "win32":
        return None
    api = _api()
    response = ctypes.POINTER(_Credential)()
    if not api.CredReadW(_target(url), _GENERIC, 0, ctypes.byref(response)):
        error = ctypes.get_last_error()
        if error == _NOT_FOUND:
            return None
        raise ctypes.WinError(error)
    try:
        credential = response.contents
        return ctypes.string_at(credential.blob, credential.size).decode("utf-8")
    finally:
        api.CredFree(response)


def write_mobsf_key(url: str, key: str | None) -> None:
    api = _api()
    target = _target(url)
    if key is None:
        if not api.CredDeleteW(target, _GENERIC, 0):
            error = ctypes.get_last_error()
            if error != _NOT_FOUND:
                raise ctypes.WinError(error)
        return
    raw = key.encode("utf-8")
    blob = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    credential = _Credential(kind=_GENERIC, target=target, size=len(raw), blob=blob,
                             persist=_LOCAL_MACHINE, username="MobSF")
    if not api.CredWriteW(ctypes.byref(credential), 0):
        raise ctypes.WinError(ctypes.get_last_error())
