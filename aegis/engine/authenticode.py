"""Authenticode verification through the Windows ``WinVerifyTrust`` API.

The check is intentionally tiny and dependency-free: it opens no handles and
never executes the file.  On non-Windows platforms it reports ``unavailable``
so the rest of Aegis keeps working unchanged.
"""

from __future__ import annotations

import ctypes
import os

__all__ = ["verify_authenticode", "is_available"]

_ACTION_GENERIC_VERIFY_V2 = "{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}"

# WinVerifyTrust status codes we want to explain to the user.
_STATUS_TEXT = {
    0x00000000: "valid",
    0x800B0100: "no-signature",
    0x800B0101: "expired",
    0x800B0109: "untrusted-root",
    0x800B010A: "untrusted-chain",
    0x800B010C: "revoked",
    0x800B010E: "revocation-unavailable",
    0x80096010: "bad-digest",
    0x80096019: "bad-format",
    0x800B0001: "provider-unknown",
    0x80092003: "file-error",
}

_BAD_STATUSES = {
    "untrusted-root",
    "untrusted-chain",
    "revoked",
    "bad-digest",
    "bad-format",
}

# WINTRUST_DATA constants.
_WTD_UI_NONE = 2
_WTD_REVOKE_NONE = 0
_WTD_CHOICE_FILE = 1
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_PROV_FLAGS = 0x10 | 0x1000  # revoke none | cache-only URL retrieval


def is_available() -> bool:
    return os.name == "nt"


if os.name == "nt":  # pragma: no cover - exercised only on Windows

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class _WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pcwszFilePath", ctypes.c_wchar_p),
            ("hFile", ctypes.c_void_p),
            ("pgKnownSubject", ctypes.POINTER(_GUID)),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", ctypes.c_uint32),
            ("fdwRevocationChecks", ctypes.c_uint32),
            ("dwUnionChoice", ctypes.c_uint32),
            ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
            ("dwStateAction", ctypes.c_uint32),
            ("hWVTStateData", ctypes.c_void_p),
            ("pwszURLReference", ctypes.c_wchar_p),
            ("dwProvFlags", ctypes.c_uint32),
            ("dwUIContext", ctypes.c_uint32),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    def _guid(hex_string: str) -> "_GUID":
        cleaned = hex_string.strip("{}")
        parts = cleaned.split("-")
        if len(parts) != 5:
            raise ValueError(f"invalid GUID: {hex_string}")
        return _GUID(
            int(parts[0], 16),
            int(parts[1], 16),
            int(parts[2], 16),
            (ctypes.c_ubyte * 8)(*bytes.fromhex(parts[3] + parts[4])),
        )

    _ACTION_GUID = _guid(_ACTION_GENERIC_VERIFY_V2)


def verify_authenticode(path: str) -> dict[str, object]:
    """Return ``{status, signer, message, available}`` for *path*.

    ``status`` is one of ``valid``, ``no-signature``, ``untrusted-root``,
    ``untrusted-chain``, ``expired``, ``revoked``, ``bad-digest``,
    ``bad-format``, ``provider-unknown``, ``file-error``, ``error`` or
    ``unavailable``.
    """
    result: dict[str, object] = {
        "available": is_available(),
        "status": "unavailable",
        "signer": "",
        "message": "",
    }
    if not is_available():
        return result
    if not os.path.isfile(path):
        result["status"] = "file-error"
        return result

    try:  # pragma: no cover - Windows only
        file_info = _WINTRUST_FILE_INFO(
            ctypes.sizeof(_WINTRUST_FILE_INFO), os.path.abspath(path), None, None
        )
        trust_data = _WINTRUST_DATA(
            ctypes.sizeof(_WINTRUST_DATA),
            None,
            None,
            _WTD_UI_NONE,
            _WTD_REVOKE_NONE,
            _WTD_CHOICE_FILE,
            ctypes.pointer(file_info),
            _WTD_STATEACTION_VERIFY,
            None,
            None,
            _WTD_PROV_FLAGS,
            0,
            None,
        )
        wintrust = ctypes.windll.wintrust  # type: ignore[attr-defined]
        code = int(
            wintrust.WinVerifyTrust(
                ctypes.c_void_p(0),
                ctypes.byref(_ACTION_GUID),
                ctypes.byref(trust_data),
            )
        )
        trust_data.dwStateAction = _WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(
            ctypes.c_void_p(0),
            ctypes.byref(_ACTION_GUID),
            ctypes.byref(trust_data),
        )
        status = _STATUS_TEXT.get(code & 0xFFFFFFFF, f"error-0x{code & 0xFFFFFFFF:08X}")
        result["status"] = status
        result["message"] = status
    except Exception as exc:  # pragma: no cover - defensive
        result["status"] = "error"
        result["message"] = str(exc)
    return result


def is_bad_status(status: object) -> bool:
    return str(status) in _BAD_STATUSES
