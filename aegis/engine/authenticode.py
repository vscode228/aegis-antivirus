"""Authenticode verification through the Windows ``WinVerifyTrust`` API.

Two signature kinds are supported:

* **embedded** вЂ” the PE carries a certificate table (``WIN_CERTIFICATE``);
* **catalog** вЂ” the file is signed by a Windows catalog (``.cat``), which is
  how Microsoft signs many System32 components.

Catalog verification is important for false-positive control: a genuine
``notepad.exe`` has no embedded signature at all, so treating it as
"unsigned" makes every string rule inside it look suspicious.  On non-Windows
platforms the helper reports ``unavailable`` and the rest of Aegis keeps
working unchanged.
"""

from __future__ import annotations

import ctypes
import os
from typing import Any

__all__ = ["verify_authenticode", "is_available", "is_bad_status"]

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

# A broken or forged signature is a real signal.  A missing or expired
# signature is normal for self-built software and must not raise the verdict.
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
_WTD_CHOICE_CATALOG = 2
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_WTD_PROV_FLAGS = 0x1000  # cache-only URL retrieval

_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_ERROR_NOT_FOUND = 1168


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

    class _CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("wszCatalogFile", ctypes.c_wchar * 260),
        ]

    class _WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("dwCatalogVersion", ctypes.c_uint32),
            ("pcwszCatalogFilePath", ctypes.c_wchar_p),
            ("pcwszMemberTag", ctypes.c_wchar_p),
            ("pcwszMemberFilePath", ctypes.c_wchar_p),
            ("hMemberFile", ctypes.c_void_p),
            ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
            ("cbCalculatedFileHash", ctypes.c_uint32),
            ("pcCatalogContext", ctypes.c_void_p),
            ("hCatAdmin", ctypes.c_void_p),
        ]

    class _WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", ctypes.c_uint32),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", ctypes.c_uint32),
            ("fdwRevocationChecks", ctypes.c_uint32),
            ("dwUnionChoice", ctypes.c_uint32),
            ("pUnion", ctypes.c_void_p),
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

    _KERNEL32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    _WINTRUST = ctypes.windll.crypt32  # type: ignore[attr-defined]
    _WINTRUST = ctypes.windll.wintrust  # type: ignore[attr-defined]

    _KERNEL32.CreateFileW.restype = ctypes.c_void_p
    _KERNEL32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    _KERNEL32.CloseHandle.argtypes = [ctypes.c_void_p]

    _WINTRUST.CryptCATAdminAcquireContext.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _WINTRUST.CryptCATAdminAcquireContext.restype = ctypes.c_bool
    _WINTRUST.CryptCATAdminReleaseContext.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _WINTRUST.CryptCATAdminReleaseContext.restype = ctypes.c_bool
    _WINTRUST.CryptCATAdminEnumCatalogFromHash.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _WINTRUST.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
    _WINTRUST.CryptCATAdminReleaseCatalogContext.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _WINTRUST.CryptCATAdminReleaseCatalogContext.restype = ctypes.c_bool
    _WINTRUST.CryptCATCatalogInfoFromContext.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_CATALOG_INFO),
        ctypes.c_uint32,
    ]
    _WINTRUST.CryptCATCatalogInfoFromContext.restype = ctypes.c_bool

    _WINTRUST.WinVerifyTrust.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
    ]
    _WINTRUST.WinVerifyTrust.restype = ctypes.c_long

    def _new_trust_data(union_choice: int, union_ptr: ctypes.c_void_p) -> "_WINTRUST_DATA":
        return _WINTRUST_DATA(
            ctypes.sizeof(_WINTRUST_DATA),
            None,
            None,
            _WTD_UI_NONE,
            _WTD_REVOKE_NONE,
            union_choice,
            union_ptr,
            _WTD_STATEACTION_VERIFY,
            None,
            None,
            _WTD_PROV_FLAGS,
            0,
            None,
        )

    def _run_verify(trust_data: "_WINTRUST_DATA") -> int:
        code = int(
            _WINTRUST.WinVerifyTrust(
                ctypes.c_void_p(0),
                ctypes.byref(_ACTION_GUID),
                ctypes.byref(trust_data),
            )
        )
        trust_data.dwStateAction = _WTD_STATEACTION_CLOSE
        _WINTRUST.WinVerifyTrust(
            ctypes.c_void_p(0),
            ctypes.byref(_ACTION_GUID),
            ctypes.byref(trust_data),
        )
        return code & 0xFFFFFFFF

    def _verify_embedded(path: str) -> int:
        file_info = _WINTRUST_FILE_INFO(
            ctypes.sizeof(_WINTRUST_FILE_INFO), os.path.abspath(path), None, None
        )
        trust_data = _new_trust_data(
            _WTD_CHOICE_FILE,
            ctypes.cast(ctypes.pointer(file_info), ctypes.c_void_p),
        )
        return _run_verify(trust_data)

    def _calc_catalog_hash(cat_admin: ctypes.c_void_p, handle: ctypes.c_void_p) -> tuple[Any, int] | None:
        size = ctypes.c_uint32(0)
        calc = getattr(_WINTRUST, "CryptCATAdminCalcHashFromFileHandle2", None)
        if calc is not None:
            calc.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_ubyte),
                ctypes.c_uint32,
            ]
            calc.restype = ctypes.c_bool
            calc(cat_admin, handle, ctypes.byref(size), None, 0)
            if not size.value:
                return None
            buffer = (ctypes.c_ubyte * size.value)()
            if not calc(cat_admin, handle, ctypes.byref(size), buffer, 0):
                return None
            return buffer, int(size.value)
        legacy = getattr(_WINTRUST, "CryptCATAdminCalcHashFromFileHandle", None)
        if legacy is None:
            return None
        legacy.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_uint32,
        ]
        legacy.restype = ctypes.c_bool
        legacy(handle, ctypes.byref(size), None, 0)
        if not size.value:
            return None
        buffer = (ctypes.c_ubyte * size.value)()
        if not legacy(handle, ctypes.byref(size), buffer, 0):
            return None
        return buffer, int(size.value)

    def _verify_catalog(path: str) -> int | None:
        """Return a WinVerifyTrust status for a catalog-signed file.

        ``None`` means "no catalog entry exists", which is different from a
        broken signature.
        """
        handle = _KERNEL32.CreateFileW(
            os.path.abspath(path),
            _GENERIC_READ,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            0,
            None,
        )
        if not handle or handle == _INVALID_HANDLE_VALUE:
            return None
        cat_admin = ctypes.c_void_p()
        cat_context = ctypes.c_void_p()
        try:
            if not _WINTRUST.CryptCATAdminAcquireContext(
                ctypes.byref(cat_admin), None, 0
            ):
                return None
            calculated = _calc_catalog_hash(cat_admin, handle)
            if calculated is None:
                return None
            buffer, hash_size = calculated
            cat_context = _WINTRUST.CryptCATAdminEnumCatalogFromHash(
                cat_admin, buffer, hash_size, 0, None
            )
            if not cat_context:
                if int(_KERNEL32.GetLastError()) == _ERROR_NOT_FOUND:
                    return None
                return None
            catalog_info = _CATALOG_INFO()
            catalog_info.cbStruct = ctypes.sizeof(_CATALOG_INFO)
            if not _WINTRUST.CryptCATCatalogInfoFromContext(
                cat_context, ctypes.byref(catalog_info), 0
            ):
                return None
            member_tag = bytes(buffer[:hash_size]).hex()
            catalog_trust = _WINTRUST_CATALOG_INFO()
            catalog_trust.cbStruct = ctypes.sizeof(_WINTRUST_CATALOG_INFO)
            catalog_trust.pcwszCatalogFilePath = catalog_info.wszCatalogFile
            catalog_trust.pcwszMemberTag = member_tag
            catalog_trust.pcwszMemberFilePath = os.path.abspath(path)
            catalog_trust.hMemberFile = handle
            catalog_trust.pbCalculatedFileHash = buffer
            catalog_trust.cbCalculatedFileHash = hash_size
            catalog_trust.hCatAdmin = cat_admin
            trust_data = _new_trust_data(
                _WTD_CHOICE_CATALOG,
                ctypes.cast(ctypes.pointer(catalog_trust), ctypes.c_void_p),
            )
            return _run_verify(trust_data)
        finally:
            if cat_context:
                _WINTRUST.CryptCATAdminReleaseCatalogContext(cat_admin, cat_context, 0)
            if cat_admin:
                _WINTRUST.CryptCATAdminReleaseContext(cat_admin, 0)
            _KERNEL32.CloseHandle(handle)


def verify_authenticode(path: str) -> dict[str, object]:
    """Return ``{status, signer, message, available, kind}`` for *path*.

    ``status`` is one of ``valid``, ``no-signature``, ``untrusted-root``,
    ``untrusted-chain``, ``expired``, ``revoked``, ``bad-digest``,
    ``bad-format``, ``provider-unknown``, ``file-error``, ``error`` or
    ``unavailable``.  ``kind`` is ``embedded``, ``catalog`` or ``""``.
    """
    result: dict[str, object] = {
        "available": is_available(),
        "status": "unavailable",
        "signer": "",
        "message": "",
        "kind": "",
    }
    if not is_available():
        return result
    if not os.path.isfile(path):
        result["status"] = "file-error"
        return result

    try:  # pragma: no cover - Windows only
        code = _verify_embedded(path)
        status = _STATUS_TEXT.get(code, f"error-0x{code:08X}")
        if status == "no-signature":
            catalog_code = _verify_catalog(path)
            if catalog_code is not None:
                catalog_status = _STATUS_TEXT.get(
                    catalog_code, f"error-0x{catalog_code:08X}"
                )
                result["status"] = catalog_status
                result["kind"] = "catalog" if catalog_status == "valid" else ""
                result["message"] = catalog_status
                return result
        result["status"] = status
        result["kind"] = "embedded" if status == "valid" else ""
        result["message"] = status
    except Exception as exc:  # pragma: no cover - defensive
        result["status"] = "error"
        result["message"] = str(exc)
    return result


def is_bad_status(status: object) -> bool:
    return str(status) in _BAD_STATUSES

