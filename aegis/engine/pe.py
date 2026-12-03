"""Minimal, dependency-free PE (Portable Executable) parser.

Only what a scanner needs: headers, sections, imports, exports, overlay,
signing and a few packer fingerprints. It never executes or maps the file and
it is deliberately forgiving: malformed input returns ``valid: False`` instead
of raising.
"""

from __future__ import annotations

import datetime as _dt
import struct
from typing import Any

from .entropy import shannon_entropy

MACHINES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "IA-64",
}

SUBSYSTEMS = {
    1: "native",
    2: "gui",
    3: "console",
    7: "posix",
    9: "windows-ce",
    10: "efi",
    11: "driver",
    12: "runtime",
    14: "xbox",
    16: "boot",
}

SECTION_FLAGS = {
    0x00000020: "code",
    0x00000040: "initialized-data",
    0x00000080: "uninitialized-data",
    0x02000000: "discardable",
    0x04000000: "not-cached",
    0x08000000: "not-paged",
    0x10000000: "shared",
    0x20000000: "execute",
    0x40000000: "read",
    0x80000000: "write",
}

PACKER_SECTIONS = {
    "upx0": "UPX",
    "upx1": "UPX",
    "upx2": "UPX",
    "upx!": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".themida": "Themida",
    ".winlice": "Themida",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".petite": "Petite",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".neolite": "NeoLite",
    ".enigma1": "Enigma",
    ".enigma2": "Enigma",
    ".mpress1": "MPRESS",
    ".mpress2": "MPRESS",
    ".packed": "Generic packer",
}

MAX_SECTIONS = 96
MAX_DLLS = 64
MAX_IMPORTS_PER_DLL = 512


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _cstr(data: bytes, offset: int, limit: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", "replace").strip()


def _decode_section_name(raw: bytes) -> str:
    name = raw.split(b"\0", 1)[0]
    if not name:
        return ""
    try:
        text = name.decode("ascii")
    except UnicodeDecodeError:
        return "0x" + name.hex()
    if not all(32 <= ord(ch) < 127 for ch in text):
        return "0x" + name.hex()
    return text


def _rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> int | None:
    if rva <= 0:
        return None
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta < section["raw_size"]:
                return section["raw_offset"] + delta
            return None
    return None


def _entropy_of(data: bytes, offset: int, size: int) -> float:
    if size <= 0 or offset < 0 or offset >= len(data):
        return 0.0
    return shannon_entropy(data[offset : offset + size])


def is_pe(data: bytes) -> bool:
    return len(data) >= 0x40 and data[:2] == b"MZ"


def import_hash(imports: dict[str, list[str]]) -> str:
    """Compute the standard imphash (md5 of sorted import list).

    Mirrors the widely used ``pefile`` algorithm: ``dll.function`` pairs are
    lowercased, the DLL extension is dropped and ordinals become ``ordN``.
    """
    if not imports:
        return ""
    import hashlib

    parts: list[str] = []
    for dll, functions in imports.items():
        name = dll.lower()
        for suffix in (".dll", ".ocx", ".sys", ".drv"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
                break
        for function in functions:
            lower = function.lower()
            if lower.startswith("ordinal_"):
                lower = "ord" + lower[len("ordinal_"):]
            parts.append(f"{name}.{lower}")
    if not parts:
        return ""
    return hashlib.md5(",".join(parts).encode("utf-8")).hexdigest()


def parse_pe(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "valid": False,
        "error": "",
        "machine": "",
        "machine_id": 0,
        "is_64bit": False,
        "is_dll": False,
        "timestamp": 0,
        "compiled_at": "",
        "subsystem": "",
        "entry_point": 0,
        "image_base": 0,
        "size_of_image": 0,
        "size_of_headers": 0,
        "sections": [],
        "imports": {},
        "import_count": 0,
        "dll_count": 0,
        "imphash": "",
        "export_count": 0,
        "overlay_size": 0,
        "signed": False,
        "signature_size": 0,
        "has_tls": False,
        "has_debug": False,
        "has_resources": False,
        "is_dotnet": False,
        "is_driver": False,
        "packer": "",
        "max_section_entropy": 0.0,
        "wx_sections": [],
        "entry_section": "",
        "warnings": [],
    }

    if len(data) < 0x40:
        result["error"] = "file is too small to be a PE"
        return result
    if data[:2] != b"MZ":
        result["error"] = "missing MZ header"
        return result

    pe_offset = _u32(data, 0x3C)
    if pe_offset < 0x40 or pe_offset + 24 > len(data):
        result["error"] = "invalid e_lfanew"
        return result
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        result["error"] = "missing PE signature"
        return result

    coff = pe_offset + 4
    machine = _u16(data, coff)
    section_count = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    optional_size = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)

    opt = coff + 20
    if opt + optional_size > len(data) or optional_size < 96:
        result["error"] = "truncated optional header"
        return result
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        result["error"] = f"unknown optional header magic 0x{magic:04X}"
        return result

    is64 = magic == 0x20B
    result["is_64bit"] = is64
    result["machine_id"] = machine
    result["machine"] = MACHINES.get(machine, f"unknown (0x{machine:04X})")
    result["timestamp"] = timestamp
    result["is_dll"] = bool(characteristics & 0x2000)

    if timestamp:
        try:
            result["compiled_at"] = _dt.datetime.fromtimestamp(
                timestamp, tz=_dt.timezone.utc
            ).isoformat()
        except (OverflowError, OSError, ValueError):
            result["compiled_at"] = ""

    result["entry_point"] = _u32(data, opt + 16)
    if is64:
        result["image_base"] = _u64(data, opt + 24)
        result["size_of_image"] = _u32(data, opt + 56)
        result["size_of_headers"] = _u32(data, opt + 60)
        subsystem = _u16(data, opt + 68)
        dir_count = _u32(data, opt + 108)
        dir_start = opt + 112
    else:
        result["image_base"] = _u32(data, opt + 28)
        result["size_of_image"] = _u32(data, opt + 56)
        result["size_of_headers"] = _u32(data, opt + 60)
        subsystem = _u16(data, opt + 68)
        dir_count = _u32(data, opt + 92)
        dir_start = opt + 96

    result["subsystem"] = SUBSYSTEMS.get(subsystem, f"unknown ({subsystem})")
    result["is_driver"] = subsystem == 1 or subsystem == 11

    directories: dict[int, tuple[int, int]] = {}
    available = min(int(dir_count), 16, max(0, (len(data) - dir_start) // 8))
    for index in range(available):
        base = dir_start + index * 8
        directories[index] = (_u32(data, base), _u32(data, base + 4))

    # -- sections ------------------------------------------------------
    if section_count > MAX_SECTIONS:
        result["warnings"].append(f"too many sections ({section_count})")
        section_count = MAX_SECTIONS
    section_start = opt + optional_size
    if section_start + section_count * 40 > len(data):
        result["error"] = "truncated section table"
        return result

    sections: list[dict[str, Any]] = []
    for index in range(section_count):
        base = section_start + index * 40
        name = _decode_section_name(data[base : base + 8])
        virtual_size = _u32(data, base + 8)
        virtual_address = _u32(data, base + 12)
        raw_size = _u32(data, base + 16)
        raw_offset = _u32(data, base + 20)
        flags = _u32(data, base + 36)
        entropy = _entropy_of(data, raw_offset, raw_size)
        sections.append(
            {
                "name": name,
                "virtual_address": virtual_address,
                "virtual_size": virtual_size,
                "raw_offset": raw_offset,
                "raw_size": raw_size,
                "characteristics": flags,
                "flags": [label for bit, label in SECTION_FLAGS.items() if flags & bit],
                "entropy": round(entropy, 3),
                "executable": bool(flags & 0x20000000),
                "writable": bool(flags & 0x80000000),
                "readable": bool(flags & 0x40000000),
            }
        )
    result["sections"] = sections
    result["max_section_entropy"] = round(
        max((s["entropy"] for s in sections), default=0.0), 3
    )
    result["wx_sections"] = [
        s["name"] for s in sections if s["executable"] and s["writable"]
    ]

    for section in sections:
        packer = PACKER_SECTIONS.get(section["name"].lower())
        if packer:
            result["packer"] = packer
            break

    entry = result["entry_point"]
    for section in sections:
        span = max(section["virtual_size"], section["raw_size"])
        if section["virtual_address"] <= entry < section["virtual_address"] + span:
            result["entry_section"] = section["name"]
            break
    if entry and not result["entry_section"]:
        result["warnings"].append("entry point outside all sections")

    # -- imports -------------------------------------------------------
    imports: dict[str, list[str]] = {}
    import_rva, import_size = directories.get(1, (0, 0))
    if import_rva and import_size:
        offset = _rva_to_offset(import_rva, sections)
        guard = 0
        while (
            offset is not None
            and offset + 20 <= len(data)
            and len(imports) < MAX_DLLS
            and guard < MAX_DLLS
        ):
            guard += 1
            oft, tds, forwarder, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, offset
            )
            if not any((oft, tds, forwarder, name_rva, first_thunk)):
                break
            name_offset = _rva_to_offset(name_rva, sections)
            dll_name = _cstr(data, name_offset) if name_offset is not None else ""
            if not dll_name:
                dll_name = f"dll_{len(imports)}"
            thunk_rva = oft or first_thunk
            thunk_offset = _rva_to_offset(thunk_rva, sections)
            functions: list[str] = []
            step = 8 if is64 else 4
            seen = 0
            while (
                thunk_offset is not None
                and thunk_offset + step <= len(data)
                and seen < MAX_IMPORTS_PER_DLL
            ):
                value = _u64(data, thunk_offset) if is64 else _u32(data, thunk_offset)
                if value == 0:
                    break
                ordinal_mask = 1 << 63 if is64 else 1 << 31
                if value & ordinal_mask:
                    functions.append(f"ordinal_{value & 0xFFFF}")
                else:
                    hint_offset = _rva_to_offset(value & 0x7FFFFFFF, sections)
                    if hint_offset is not None:
                        functions.append(_cstr(data, hint_offset + 2) or "?")
                thunk_offset += step
                seen += 1
            imports[dll_name.lower()] = functions
            offset += 20

    result["imports"] = imports
    result["dll_count"] = len(imports)
    result["import_count"] = sum(len(v) for v in imports.values())
    result["imphash"] = import_hash(imports)

    # -- exports, directories, overlay ---------------------------------
    export_rva, export_size = directories.get(0, (0, 0))
    if export_rva and export_size:
        export_offset = _rva_to_offset(export_rva, sections)
        if export_offset is not None and export_offset + 28 <= len(data):
            result["export_count"] = _u32(data, export_offset + 24)

    result["signed"] = directories.get(4, (0, 0))[1] > 0
    result["signature_size"] = directories.get(4, (0, 0))[1]
    result["has_tls"] = directories.get(9, (0, 0))[0] > 0
    result["has_debug"] = directories.get(6, (0, 0))[0] > 0
    result["has_resources"] = directories.get(2, (0, 0))[0] > 0
    result["is_dotnet"] = directories.get(14, (0, 0))[0] > 0

    if sections:
        section_end = max(
            (s["raw_offset"] + s["raw_size"] for s in sections), default=0
        )
    else:
        section_end = 0
    cert_offset, cert_size = directories.get(4, (0, 0))
    cert_end = cert_offset + cert_size if cert_offset and cert_size else 0
    end = max(section_end, cert_end)
    result["overlay_size"] = max(0, len(data) - end) if end else 0

    result["valid"] = True
    return result


def pe_rule_text(pe: dict[str, Any] | None) -> str:
    """Flatten PE facts into lowercase tokens that string rules can match.

    Example tokens: ``signed:no``, ``packer:upx``, ``import:virtualalloc``,
    ``dll:ws2_32.dll``, ``section:.text``, ``entropy:7.80``, ``wx:yes``.
    """
    if not pe or not pe.get("valid"):
        return ""
    parts: list[str] = [
        f"machine:{pe.get('machine', '')}",
        f"subsystem:{pe.get('subsystem', '')}",
        f"signed:{'yes' if pe.get('signed') else 'no'}",
        f"dotnet:{'yes' if pe.get('is_dotnet') else 'no'}",
        f"dll:{'yes' if pe.get('is_dll') else 'no'}",
        f"driver:{'yes' if pe.get('is_driver') else 'no'}",
        f"tls:{'yes' if pe.get('has_tls') else 'no'}",
        f"debug:{'yes' if pe.get('has_debug') else 'no'}",
        f"packer:{str(pe.get('packer', '')).lower()}",
        f"entropy:{float(pe.get('max_section_entropy') or 0.0):.2f}",
        f"overlay:{int(pe.get('overlay_size') or 0)}",
        f"wx:{'yes' if pe.get('wx_sections') else 'no'}",
        f"imports:{int(pe.get('import_count') or 0)}",
        f"dlls:{int(pe.get('dll_count') or 0)}",
        f"exports:{int(pe.get('export_count') or 0)}",
    ]
    for section in pe.get("sections") or []:
        name = str(section.get("name", "")).lower()
        if name:
            parts.append(f"section:{name}")
    for dll, functions in (pe.get("imports") or {}).items():
        parts.append(f"dll:{dll}")
        for function in functions:
            parts.append(f"import:{function.lower()}")
    return "\n".join(parts)


def imported_functions(pe: dict[str, Any] | None) -> set[str]:
    if not pe or not pe.get("valid"):
        return set()
    names: set[str] = set()
    for functions in (pe.get("imports") or {}).values():
        for function in functions:
            names.add(str(function).lower())
    return names


def imported_dlls(pe: dict[str, Any] | None) -> set[str]:
    if not pe or not pe.get("valid"):
        return set()
    return {str(name).lower() for name in (pe.get("imports") or {})}
