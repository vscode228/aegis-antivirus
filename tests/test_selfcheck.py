"""Tests for integrity self-check and tamper detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.selfcheck import (
    build_manifest,
    init_manifest,
    load_manifest,
    self_check,
    write_manifest,
)


class SelfCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name) / "app"
        self.root.mkdir()
        (self.root / "main.py").write_text("print('aegis')\n", encoding="utf-8")
        (self.root / "data.json").write_text('{"a": 1}\n', encoding="utf-8")
        self.manifest = Path(self._temp.name) / "manifest.json"

    def tearDown(self) -> None:
        self._temp.cleanup()

    def test_manifest_roundtrip(self) -> None:
        manifest = build_manifest([str(self.root)])
        self.assertEqual(len(manifest["files"]), 2)
        write_manifest(manifest, self.manifest)
        loaded = load_manifest(self.manifest)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["files"], manifest["files"])

    def test_clean_check(self) -> None:
        init_manifest([str(self.root)], self.manifest)
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertTrue(report.ok)
        self.assertEqual(report.failures, [])

    def test_modified_file_fails(self) -> None:
        init_manifest([str(self.root)], self.manifest)
        (self.root / "main.py").write_text("print('evil')\n", encoding="utf-8")
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertFalse(report.ok)
        self.assertIn("SELF-FILE-CHANGED", {item.rule_id for item in report.failures})

    def test_missing_file_fails(self) -> None:
        init_manifest([str(self.root)], self.manifest)
        (self.root / "data.json").unlink()
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertIn("SELF-FILE-MISSING", {item.rule_id for item in report.failures})

    def test_extra_file_warns(self) -> None:
        init_manifest([str(self.root)], self.manifest)
        (self.root / "extra.py").write_text("print('new')\n", encoding="utf-8")
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertTrue(report.ok)
        self.assertIn("SELF-EXTRA-FILES", {item.rule_id for item in report.warnings})

    def test_missing_manifest_warns(self) -> None:
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertIn("SELF-NO-MANIFEST", {item.rule_id for item in report.items})
        self.assertTrue(report.ok)
        self.assertEqual(report.status, "warn")

    def test_report_json(self) -> None:
        init_manifest([str(self.root)], self.manifest)
        report = self_check(
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        data = report.to_dict()
        self.assertTrue(data["ok"])
        self.assertIn("items", data)
        self.assertIn("Самопроверка", report.summary_text())

    def test_fake_database_failure(self) -> None:
        class BrokenStorage:
            def integrity_check(self) -> str:
                return "database disk image is malformed"

        init_manifest([str(self.root)], self.manifest)
        report = self_check(
            storage=BrokenStorage(),
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertFalse(report.ok)
        self.assertIn("SELF-DB", {item.rule_id for item in report.failures})

    def test_fake_signatures(self) -> None:
        class Store:
            def stats(self) -> dict:
                return {"rules": 12, "version": "test", "errors": []}

        report = self_check(
            signatures=Store(),
            manifest_path=self.manifest,
            watch_paths=[str(self.root)],
            check_canary=False,
        )
        self.assertIn("SELF-SIGNATURES-OK", {item.rule_id for item in report.items})


if __name__ == "__main__":
    unittest.main()
