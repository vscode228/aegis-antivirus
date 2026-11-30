"""Shared helpers: a tiny synthetic PE builder and temp-directory utilities."""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Iterable


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_pe(
    *,
    machine: int = 0x8664,
    subsystem: int = 3,
    timestamp: int = 0x5F000000,
    imports: bool = True,
    signed: bool = False,
    dotnet: bool = False,
    tls: bool = False,
    section_name: str = ".text",
    section_flags: int = 0x60000020,  # code | execute | read
    payload: bytes = b"\x90" * 16,
    overlay: bytes = b"",
) -> bytes:
    """Build a minimal but structurally valid PE image.

    The result is enough for :func:`aegis.engine.pe.parse_pe` to inspect
    headers, one section and (optionally) a single import.
    """
    file_alignment = 0x200
    section_alignment = 0x1000
    dos_size = 0x40
    pe_offset = dos_size
    optional_size = 240  # PE32+
    coff_size = 20
    section_table_offset = pe_offset + 4 + coff_size + optional_size
    headers_size = _align(section_table_offset + 40, file_alignment)
    raw_offset = headers_size
    virtual_address = 0x1000

    body = bytearray()
    import_rva = 0
    import_size = 0
    if imports:
        # Layout inside the section: descriptor (0x00), DLL name (0x30),
        # thunk table (0x40), hint/name (0x60).
        import_rva = virtual_address
        body = bytearray(b"\0" * 0x30)
        struct.pack_into(
            "<IIIII",
            body,
            0x00,
            virtual_address + 0x40,  # original first thunk
            0,
            0,
            virtual_address + 0x30,  # DLL name RVA
            virtual_address + 0x40,  # first thunk
        )
        body[0x30 : 0x30 + 13] = b"KERNEL32.dll\0"
        body.extend(b"\0" * (0x40 - len(body)))
        body.extend(struct.pack("<Q", virtual_address + 0x60))
        body.extend(b"\0" * 8)
        body.extend(b"\0" * (0x60 - len(body)))
        body.extend(struct.pack("<H", 0) + b"CreateFileW\0")
        import_size = 40
    body.extend(payload)
    raw_size = _align(len(body), file_alignment)
    body.extend(b"\0" * (raw_size - len(body)))

    data = bytearray(headers_size + raw_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset : pe_offset + 4] = b"PE\0\0"

    coff = pe_offset + 4
    struct.pack_into("<H", data, coff, machine)
    struct.pack_into("<H", data, coff + 2, 1)  # number of sections
    struct.pack_into("<I", data, coff + 4, timestamp)
    struct.pack_into("<H", data, coff + 16, optional_size)
    struct.pack_into("<H", data, coff + 18, 0x0022)  # executable | large address aware

    opt = coff + coff_size
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<B", data, opt + 2, 14)
    struct.pack_into("<I", data, opt + 16, virtual_address)  # entry point
    struct.pack_into("<Q", data, opt + 24, 0x140000000)  # image base
    struct.pack_into("<I", data, opt + 32, section_alignment)
    struct.pack_into("<I", data, opt + 36, file_alignment)
    struct.pack_into("<I", data, opt + 56, 0x2000)  # size of image
    struct.pack_into("<I", data, opt + 60, headers_size)  # size of headers
    struct.pack_into("<H", data, opt + 68, subsystem)
    struct.pack_into("<I", data, opt + 108, 16)  # number of directories
    dir_start = opt + 112
    if imports:
        struct.pack_into("<II", data, dir_start + 8, import_rva, import_size)
    if dotnet:
        struct.pack_into("<II", data, dir_start + 14 * 8, virtual_address + 0x40, 0x48)
    if tls:
        struct.pack_into("<II", data, dir_start + 9 * 8, virtual_address + 0x40, 0x18)
    if signed:
        cert_offset = headers_size + raw_size
        cert = b"\x00" * 0x80
        struct.pack_into("<II", data, dir_start + 4 * 8, cert_offset, len(cert))
        data.extend(cert)

    section = section_table_offset
    name = section_name.encode("ascii")[:8]
    data[section : section + len(name)] = name
    struct.pack_into("<I", data, section + 8, len(body))  # virtual size
    struct.pack_into("<I", data, section + 12, virtual_address)
    struct.pack_into("<I", data, section + 16, raw_size)
    struct.pack_into("<I", data, section + 20, raw_offset)
    struct.pack_into("<I", data, section + 36, section_flags)

    data[raw_offset : raw_offset + raw_size] = body
    return bytes(data) + overlay


def write_signature_file(
    directory: Path,
    *,
    rules: Iterable[dict] | None = None,
    hashes: dict[str, dict[str, dict]] | None = None,
    name: str = "test.json",
) -> Path:
    """Write a JSON signature file and return its path."""
    import json

    directory.mkdir(parents=True, exist_ok=True)
    payload: dict[str, object] = {}
    if rules:
        payload["rules"] = list(rules)
    if hashes:
        payload["hashes"] = hashes
    path = directory / name
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def touch(path: Path, data: bytes = b"hello", mtime: float | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path
