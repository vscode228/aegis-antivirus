"""Minimal PE parser against synthetic binaries."""

from __future__ import annotations

import unittest

from aegis.engine.pe import (
    imported_dlls,
    imported_functions,
    is_pe,
    parse_pe,
    pe_rule_text,
)
from tests.helpers import build_pe


class PeParserTests(unittest.TestCase):
    def test_minimal_pe(self) -> None:
        pe = parse_pe(build_pe())
        self.assertTrue(pe["valid"], pe.get("error"))
        self.assertEqual(pe["machine"], "x86-64")
        self.assertTrue(pe["is_64bit"])
        self.assertFalse(pe["is_dll"])
        self.assertEqual(pe["subsystem"], "console")
        self.assertEqual(pe["entry_point"], 0x1000)
        self.assertEqual(len(pe["sections"]), 1)
        section = pe["sections"][0]
        self.assertEqual(section["name"], ".text")
        self.assertTrue(section["executable"])
        self.assertFalse(section["writable"])
        self.assertGreater(pe["max_section_entropy"], 0.0)
        self.assertEqual(pe["entry_section"], ".text")
        self.assertFalse(pe["signed"])

    def test_imports_are_parsed(self) -> None:
        pe = parse_pe(build_pe(imports=True))
        self.assertEqual(pe["dll_count"], 1)
        self.assertEqual(pe["import_count"], 1)
        self.assertIn("kernel32.dll", pe["imports"])
        self.assertEqual(pe["imports"]["kernel32.dll"], ["CreateFileW"])
        self.assertIn("createfilew", imported_functions(pe))
        self.assertIn("kernel32.dll", imported_dlls(pe))

    def test_no_imports(self) -> None:
        pe = parse_pe(build_pe(imports=False))
        self.assertTrue(pe["valid"])
        self.assertEqual(pe["import_count"], 0)
        self.assertEqual(imported_functions(pe), set())
        self.assertEqual(imported_dlls(pe), set())
        self.assertEqual(pe["imphash"], "")

    def test_imphash(self) -> None:
        pe = parse_pe(build_pe(imports=True))
        # md5("kernel32.createfilew")
        self.assertEqual(pe["imphash"], "4fe4cbe3f1eef29244a0a0b01016c849")

    def test_signature_directory(self) -> None:
        pe = parse_pe(build_pe(signed=True))
        self.assertTrue(pe["signed"])
        self.assertEqual(pe["signature_size"], 0x80)

    def test_dotnet_and_tls(self) -> None:
        pe = parse_pe(build_pe(dotnet=True, tls=True))
        self.assertTrue(pe["is_dotnet"])
        self.assertTrue(pe["has_tls"])

    def test_driver_subsystem(self) -> None:
        pe = parse_pe(build_pe(subsystem=1))
        self.assertTrue(pe["is_driver"])

    def test_packer_section_name(self) -> None:
        pe = parse_pe(build_pe(section_name="UPX0"))
        self.assertEqual(pe["packer"], "UPX")

    def test_wx_section(self) -> None:
        pe = parse_pe(build_pe(section_flags=0xE0000020))
        self.assertIn(".text", pe["wx_sections"])

    def test_overlay(self) -> None:
        pe = parse_pe(build_pe(overlay=b"X" * 4096))
        self.assertGreaterEqual(pe["overlay_size"], 4096)

    def test_rule_text(self) -> None:
        text = pe_rule_text(parse_pe(build_pe()))
        self.assertIn("machine:x86-64", text)
        self.assertIn("signed:no", text)
        self.assertIn("section:.text", text)
        self.assertIn("import:createfilew", text)

    def test_invalid_inputs(self) -> None:
        self.assertFalse(parse_pe(b"")["valid"])
        self.assertFalse(parse_pe(b"MZ")["valid"])
        self.assertFalse(parse_pe(b"not a pe")["valid"])
        broken = bytearray(build_pe())
        broken[0x40:0x44] = b"XXXX"
        self.assertFalse(parse_pe(bytes(broken))["valid"])

    def test_is_pe(self) -> None:
        self.assertTrue(is_pe(build_pe()))
        self.assertFalse(is_pe(b"MZ"))
        self.assertFalse(is_pe(b"hello world"))


if __name__ == "__main__":
    unittest.main()
