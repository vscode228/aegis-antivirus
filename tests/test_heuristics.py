"""Heuristics for files and processes."""

from __future__ import annotations

import unittest

from aegis.engine.heuristics import (
    GENERIC_PE_HITS,
    evaluate_file,
    evaluate_process,
)
from tests.helpers import build_pe


def ids(hits) -> set[str]:
    return {hit.rule_id for hit in hits}


class FileHeuristicTests(unittest.TestCase):
    def test_double_extension(self) -> None:
        hits = evaluate_file(r"C:\Users\demo\invoice.pdf.exe")
        self.assertIn("HEUR-DOUBLE-EXT", ids(hits))

    def test_right_to_left_override(self) -> None:
        hits = evaluate_file("photo\u202egpj.exe")
        self.assertIn("HEUR-RLO", ids(hits))

    def test_user_writable_location(self) -> None:
        hits = evaluate_file(r"C:\Users\demo\Downloads\setup.exe")
        self.assertIn("HEUR-USER-WRITABLE", ids(hits))

    def test_fake_document(self) -> None:
        pe = {"valid": True, "sections": [], "imports": {}}
        hits = evaluate_file(r"C:\Users\demo\report.pdf", pe=pe)
        self.assertIn("HEUR-FAKE-DOC", ids(hits))

    def test_hidden_executable(self) -> None:
        hits = evaluate_file(r"C:\Users\demo\tool.exe", attributes=0x2)
        self.assertIn("HEUR-HIDDEN", ids(hits))

    def test_clean_text_file(self) -> None:
        self.assertEqual(evaluate_file(r"C:\Users\demo\notes.txt"), [])

    def test_pe_structure_hits(self) -> None:
        pe = {
            "valid": True,
            "packer": "UPX",
            "wx_sections": [".text"],
            "max_section_entropy": 7.8,
            "overlay_size": 2 * 1024 * 1024,
            "import_count": 0,
            "is_dotnet": False,
            "warnings": ["entry point outside all sections"],
            "has_tls": True,
            "sections": [],
            "imports": {},
            "signed": False,
            "timestamp": 0,
        }
        hits = evaluate_file(r"C:\Users\demo\packed.exe", size=4 * 1024 * 1024, pe=pe)
        found = ids(hits)
        for expected in (
            "HEUR-PACKER",
            "HEUR-WX",
            "HEUR-ENTROPY",
            "HEUR-OVERLAY",
            "HEUR-NO-IMPORTS",
            "HEUR-ENTRY",
            "HEUR-TLS",
            "HEUR-UNSIGNED",
            "HEUR-NO-TIMESTAMP",
        ):
            self.assertIn(expected, found)

    def test_import_based_hits(self) -> None:
        pe = {
            "valid": True,
            "sections": [],
            "signed": True,
            "timestamp": 1,
            "import_count": 6,
            "imports": {
                "kernel32.dll": [
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ],
                "user32.dll": ["SetWindowsHookExW", "GetAsyncKeyState", "SendInput"],
                "wininet.dll": ["InternetOpenUrlA"],
                "ws2_32.dll": ["connect", "send"],
            },
        }
        hits = evaluate_file(r"C:\Users\demo\implant.exe", pe=pe)
        found = ids(hits)
        self.assertIn("HEUR-INJECTION", found)
        self.assertIn("HEUR-KEYLOG", found)
        self.assertIn("HEUR-NETWORK", found)

    def test_parse_synthetic_pe(self) -> None:
        from aegis.engine.pe import parse_pe

        pe = parse_pe(build_pe(imports=True))
        hits = evaluate_file(r"C:\Users\demo\sample.exe", pe=pe)
        self.assertIn("HEUR-UNSIGNED", ids(hits))
        self.assertNotIn("HEUR-NO-IMPORTS", ids(hits))

    def _shim_pe(self) -> dict:
        # Microsoft compatibility shims import injection, keylogging and
        # service APIs; the same imports in an unknown binary are suspicious.
        return {
            "valid": True,
            "sections": [],
            "signed": True,
            "timestamp": 1,
            "import_count": 6,
            "imports": {
                "kernel32.dll": [
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ],
                "user32.dll": ["SetWindowsHookExW", "GetAsyncKeyState", "SendInput"],
            },
        }

    def test_signed_system_component_generic_hits_are_informational(self) -> None:
        hits = evaluate_file(
            r"C:\Windows\System32\AcGenral.dll", pe=self._shim_pe()
        )
        self.assertTrue(hits)
        for hit in hits:
            self.assertIn(hit.rule_id, GENERIC_PE_HITS, hit.rule_id)
            self.assertEqual(hit.score, 0, hit.rule_id)
            self.assertEqual(hit.severity, "info", hit.rule_id)

    def test_signed_component_outside_system_dirs_is_still_scored(self) -> None:
        hits = evaluate_file(r"C:\Users\demo\implant.exe", pe=self._shim_pe())
        self.assertIn("HEUR-INJECTION", ids(hits))
        self.assertTrue(any(hit.score > 0 for hit in hits))


class ProcessHeuristicTests(unittest.TestCase):
    def test_masquerading_system_process(self) -> None:
        hits = evaluate_process("svchost.exe", r"C:\Users\demo\AppData\svchost.exe")
        self.assertIn("HEUR-MASQUERADE", ids(hits))

    def test_real_system_path_is_fine(self) -> None:
        hits = evaluate_process(
            "svchost.exe", r"C:\Windows\System32\svchost.exe"
        )
        self.assertNotIn("HEUR-MASQUERADE", ids(hits))

    def test_process_from_temp(self) -> None:
        hits = evaluate_process("payload.exe", r"C:\Users\demo\AppData\Local\Temp\payload.exe")
        self.assertIn("HEUR-PROC-TEMP", ids(hits))

    def test_regular_process(self) -> None:
        self.assertEqual(evaluate_process("notepad.exe", r"C:\Windows\notepad.exe"), [])


if __name__ == "__main__":
    unittest.main()
