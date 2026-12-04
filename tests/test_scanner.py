"""Scanner orchestration: rules, hashes, cache, allowlist, quarantine."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from aegis.db import Storage
from aegis.models import Finding
from aegis.quarantine import Quarantine
from aegis.scanner import (
    ScanOptions,
    Scanner,
    _apply_binary_noise_context,
    _apply_trust_context,
    _trusted_pe_context,
    combine_score,
)
from aegis.signatures import SignatureStore
from tests.helpers import write_signature_file

MARKER = "AEGIS_TEST_MARKER"
MARKER_RULE = {
    "id": "TEST-MARKER",
    "name": "Test marker",
    "severity": "critical",
    "score": 90,
    "scope": "strings",
    "any": [MARKER],
}


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.target = self.root / "target"
        self.target.mkdir()
        self.storage = Storage(self.root / "test.db")
        self.sigs = self.root / "sigs"
        write_signature_file(self.sigs, rules=[MARKER_RULE])
        self.store = SignatureStore(
            builtin_dir=self.sigs, user_dir=self.root / "user"
        )
        self.scanner = Scanner(
            self.storage, self.store, self_paths=[str(self.sigs)]
        )

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def _write(self, name: str, data: bytes) -> Path:
        path = self.target / name
        path.write_bytes(data)
        return path

    def test_clean_file(self) -> None:
        path = self._write("clean.txt", b"hello world")
        result = self.scanner.scan_file(
            str(path), ScanOptions(use_cache=False, scan_archives=False)
        )
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.findings, [])
        self.assertTrue(result.sha256)
        self.assertGreaterEqual(result.duration_ms, 0)

    def test_rule_detection(self) -> None:
        path = self._write("bad.txt", f"prefix {MARKER} suffix".encode())
        result = self.scanner.scan_file(
            str(path), ScanOptions(use_cache=False, scan_archives=False)
        )
        self.assertEqual(result.verdict, "malicious")
        self.assertGreaterEqual(result.score, 70)
        self.assertIn("TEST-MARKER", {f.rule_id for f in result.findings})

    def test_hash_detection(self) -> None:
        payload = b"hash detection payload"
        digest = hashlib.sha256(payload).hexdigest()
        sigs = self.root / "hash-sigs"
        write_signature_file(
            sigs,
            hashes={
                "sha256": {
                    digest: {
                        "name": "TestHash",
                        "severity": "critical",
                        "score": 100,
                    }
                }
            },
        )
        store = SignatureStore(builtin_dir=sigs, user_dir=self.root / "user2")
        scanner = Scanner(self.storage, store, self_paths=[str(sigs)])
        path = self._write("hash.bin", payload)
        result = scanner.scan_file(
            str(path), ScanOptions(use_cache=False, scan_archives=False)
        )
        self.assertEqual(result.verdict, "malicious")
        self.assertEqual(result.signature, "TestHash")
        self.assertIn("SIG-SHA256", {f.rule_id for f in result.findings})

    def test_imphash_detection(self) -> None:
        from tests.helpers import build_pe

        imphash = "4fe4cbe3f1eef29244a0a0b01016c849"  # kernel32.createfilew
        sigs = self.root / "imp-sigs"
        write_signature_file(
            sigs,
            hashes={
                "imphash": {
                    imphash: {
                        "name": "TestImphash",
                        "severity": "high",
                        "score": 70,
                    }
                }
            },
        )
        store = SignatureStore(builtin_dir=sigs, user_dir=self.root / "user-imp")
        scanner = Scanner(self.storage, store, self_paths=[str(sigs)])
        path = self._write("sample.exe", build_pe(imports=True))
        result = scanner.scan_file(
            str(path), ScanOptions(use_cache=False, scan_archives=False)
        )
        self.assertEqual(result.signature, "TestImphash")
        self.assertIn("SIG-IMPHASH", {f.rule_id for f in result.findings})
        self.assertGreaterEqual(result.score, 70)

    def test_valid_signature_demotes_soft_findings(self) -> None:
        findings = [
            Finding("HEUR-WX", "WX", "high", 26),
            Finding("AEG-CMD-003", "Download", "high", 50),
            Finding("SIG-SHA256", "Hash", "critical", 100),
            Finding("YARA-Test", "Yara", "high", 60),
            Finding("IOC-MATCH", "IOC", "high", 45),
            Finding("AUTHENTICODE-OK", "Signed", "info", 0),
        ]
        adjusted = _apply_trust_context(
            findings, r"C:\Users\test\setup.exe", None, "valid"
        )
        by_id = {finding.rule_id: finding for finding in adjusted}
        self.assertEqual(by_id["HEUR-WX"].score, 0)
        self.assertEqual(by_id["AEG-CMD-003"].severity, "info")
        self.assertEqual(by_id["SIG-SHA256"].score, 100)
        self.assertEqual(by_id["YARA-Test"].score, 60)
        self.assertEqual(by_id["IOC-MATCH"].score, 45)

    def test_allowlist_overrides_detection(self) -> None:
        payload = b"hash detection payload"
        digest = hashlib.sha256(payload).hexdigest()
        sigs = self.root / "hash-sigs"
        write_signature_file(
            sigs,
            hashes={
                "sha256": {digest: {"name": "TestHash", "score": 100}}
            },
        )
        store = SignatureStore(builtin_dir=sigs, user_dir=self.root / "user3")
        scanner = Scanner(self.storage, store, self_paths=[str(sigs)])
        self.storage.add_allow(digest, note="trusted")
        path = self._write("allowed.bin", payload)
        result = scanner.scan_file(
            str(path), ScanOptions(use_cache=False, scan_archives=False)
        )
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.findings[0].rule_id, "ALLOWLIST")

    def test_cache_roundtrip(self) -> None:
        path = self._write("clean.txt", b"cache me")
        options = ScanOptions(use_cache=True, scan_archives=False)
        first = self.scanner.scan_file(str(path), options)
        self.assertFalse(first.cached)
        second = self.scanner.scan_file(str(path), options)
        self.assertTrue(second.cached)
        self.assertEqual(second.verdict, first.verdict)
        self.assertEqual(second.sha256, first.sha256)

    def test_scan_paths_summary(self) -> None:
        self._write("clean.txt", b"clean")
        self._write("bad.txt", f"{MARKER}".encode())
        summary = self.scanner.scan_paths(
            [str(self.target)],
            ScanOptions(use_cache=False, scan_archives=False),
            kind="folder",
        )
        self.assertEqual(summary.status, "done")
        self.assertEqual(summary.files, 2)
        self.assertEqual(summary.detections, 1)
        self.assertEqual(len(summary.results), 2)
        self.assertEqual(len(self.storage.get_results(summary.scan_id)), 2)
        scan = self.storage.get_scan(summary.scan_id)
        self.assertEqual(scan["status"], "done")
        self.assertEqual(scan["files"], 2)

    def test_auto_quarantine(self) -> None:
        quarantine = Quarantine(self.storage, self.root / "quarantine")
        scanner = Scanner(
            self.storage,
            self.store,
            quarantine=quarantine,
            self_paths=[str(self.sigs)],
        )
        path = self._write("bad.txt", f"{MARKER}".encode())
        result = scanner.scan_file(
            str(path),
            ScanOptions(use_cache=False, auto_quarantine=True, scan_archives=False),
        )
        self.assertTrue(result.quarantined)
        self.assertIsNotNone(result.quarantine_id)
        self.assertFalse(path.exists())
        self.assertEqual(quarantine.stats()["active"], 1)

    def test_large_file_is_skipped(self) -> None:
        path = self._write("big.bin", b"\x00" * (2 * 1024 * 1024))
        result = self.scanner.scan_file(
            str(path),
            ScanOptions(use_cache=False, max_file_size_mb=1, scan_archives=False),
        )
        self.assertTrue(result.skipped)
        self.assertEqual(result.verdict, "clean")
        self.assertIn("лимит", result.error)

    def test_missing_file_is_error(self) -> None:
        result = self.scanner.scan_file(
            str(self.target / "nope.bin"), ScanOptions(use_cache=False)
        )
        self.assertEqual(result.verdict, "error")
        self.assertTrue(result.error)

    def test_scan_bytes(self) -> None:
        result = self.scanner.scan_bytes(
            "in-memory", f"{MARKER}".encode(), ScanOptions(use_cache=False)
        )
        self.assertEqual(result.verdict, "malicious")
        self.assertEqual(result.path, "in-memory")

    def test_iter_files_skips_excluded(self) -> None:
        self._write("keep.txt", b"a")
        self._write("skip.tmp", b"b")
        nested = self.target / "node_modules"
        nested.mkdir()
        (nested / "dep.js").write_text("x", encoding="utf-8")
        options = ScanOptions(
            use_cache=False,
            excluded_dirs=["node_modules"],
            excluded_extensions=[".tmp"],
        )
        found = {Path(p).name for p in self.scanner.iter_files(str(self.target), options)}
        self.assertEqual(found, {"keep.txt"})

    def test_max_files_limit(self) -> None:
        for index in range(5):
            self._write(f"file{index}.txt", b"x")
        summary = self.scanner.scan_paths(
            [str(self.target)],
            ScanOptions(use_cache=False, max_files=2, scan_archives=False),
        )
        self.assertEqual(summary.files, 2)

    def test_scan_paths_requires_targets(self) -> None:
        with self.assertRaises(ValueError):
            self.scanner.scan_paths([], ScanOptions())

    def test_options_from_settings(self) -> None:
        from aegis.config import Settings

        settings = Settings(
            auto_quarantine=True,
            max_file_size_mb=7,
            excluded_dirs=["x"],
        )
        options = ScanOptions.from_settings(settings, use_cache=False)
        self.assertTrue(options.auto_quarantine)
        self.assertFalse(options.use_cache)
        self.assertEqual(options.max_file_size_mb, 7)
        self.assertEqual(options.excluded_dirs, ["x"])

    def test_combine_score(self) -> None:
        self.assertEqual(combine_score([]), 0)
        self.assertEqual(
            combine_score([Finding("a", "a", "high", 50), Finding("b", "b", "low", 40)]),
            64,
        )
        self.assertEqual(
            combine_score([Finding("a", "a", "critical", 100), Finding("b", "b", "critical", 100)]),
            100,
        )


class TrustedContextTests(unittest.TestCase):
    def test_system32_is_trusted_even_without_embedded_signature(self) -> None:
        pe = {"valid": True, "signed": False}
        self.assertTrue(
            _trusted_pe_context(r"C:\Windows\System32\catsrv.dll", pe)
        )
        self.assertTrue(
            _trusted_pe_context(r"C:\Windows\SysWOW64\catsrv.dll", pe)
        )
        self.assertTrue(
            _trusted_pe_context(r"C:\Windows\WinSxS\amd64_x\catsrv.dll", pe)
        )

    def test_program_files_requires_embedded_signature(self) -> None:
        self.assertFalse(
            _trusted_pe_context(
                r"C:\Program Files\App\app.exe", {"valid": True, "signed": False}
            )
        )
        self.assertTrue(
            _trusted_pe_context(
                r"C:\Program Files\App\app.exe", {"valid": True, "signed": True}
            )
        )

    def test_invalid_or_external_pe_is_not_trusted(self) -> None:
        self.assertFalse(
            _trusted_pe_context(r"C:\Windows\System32\x.dll", {"valid": False})
        )
        self.assertFalse(
            _trusted_pe_context(
                r"C:\Users\Public\evil.exe", {"valid": True, "signed": True}
            )
        )

    def test_trust_context_keeps_hashes_but_demotes_rules(self) -> None:
        findings = [
            Finding("AEG-CRED-002", "LSASS dump", "high", 60),
            Finding("SIG-SHA256", "Known malware", "critical", 100),
            Finding("HEUR-UNSIGNED", "unsigned", "info", 0),
        ]
        adjusted = _apply_trust_context(
            findings,
            r"C:\Windows\System32\catsrv.dll",
            {"valid": True, "signed": False},
        )
        self.assertEqual(adjusted[0].severity, "info")
        self.assertEqual(adjusted[0].score, 0)
        self.assertEqual(adjusted[1].severity, "critical")
        self.assertEqual(adjusted[1].score, 100)
        self.assertEqual(adjusted[2].severity, "info")

    def test_trust_context_does_not_touch_user_files(self) -> None:
        finding = Finding("AEG-CRED-002", "LSASS dump", "high", 60)
        adjusted = _apply_trust_context(
            [finding], r"C:\Users\Public\evil.exe", {"valid": True, "signed": False}
        )
        self.assertEqual(adjusted[0].severity, "high")
        self.assertEqual(adjusted[0].score, 60)


class BinaryNoiseTests(unittest.TestCase):
    def test_base64_noise_is_suppressed_inside_pe(self) -> None:
        findings = [
            Finding("AEG-EVAS-001", "Длинный Base64-блок", "low", 0),
            Finding("HEUR-WX", "WX", "medium", 18),
        ]
        adjusted = _apply_binary_noise_context(
            findings,
            path=r"C:\Users\Public\setup.exe",
            data=b"MZ" + b"\x00" * 64,
            pe_valid=True,
            strings_text="00010203040506070809",
        )
        self.assertEqual([f.rule_id for f in adjusted], ["HEUR-WX"])

    def test_base64_is_kept_for_encoded_script(self) -> None:
        findings = [Finding("AEG-EVAS-001", "Длинный Base64-блок", "low", 0)]
        adjusted = _apply_binary_noise_context(
            findings,
            path=r"C:\Users\Public\payload.ps1",
            data=b"powershell -enc AAAA",
            pe_valid=False,
            strings_text="FromBase64String('AAAA')",
        )
        self.assertEqual([f.rule_id for f in adjusted], ["AEG-EVAS-001"])


if __name__ == "__main__":
    unittest.main()
