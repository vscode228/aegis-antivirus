"""Command line interface smoke tests."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from aegis.cli import main


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.db = str(self.root / "cli.db")
        self.target = self.root / "target"
        self.target.mkdir()
        (self.target / "clean.txt").write_text("nothing to see", encoding="utf-8")

    def tearDown(self) -> None:
        self._temp.cleanup()

    def run_cli(self, *args: str) -> tuple[int, str]:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["--db", self.db, *args])
        return code, buffer.getvalue()

    def test_version(self) -> None:
        code, output = self.run_cli("version")
        self.assertEqual(code, 0)
        self.assertIn("Aegis", output)

    def test_no_command_prints_help(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main([])
        self.assertEqual(code, 0)
        self.assertIn("usage", buffer.getvalue().lower())

    def test_scan_clean_json(self) -> None:
        code, output = self.run_cli(
            "scan", str(self.target), "--no-report", "--json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["detections"], 0)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["status"], "done")

    def test_scan_missing_target(self) -> None:
        code, output = self.run_cli(
            "scan", str(self.root / "missing"), "--no-report", "--json"
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["files"], 0)

    def test_history_json(self) -> None:
        self.run_cli("scan", str(self.target), "--no-report", "--json")
        code, output = self.run_cli("history", "--json")
        self.assertEqual(code, 0)
        scans = json.loads(output)
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["files"], 1)

    def test_report_missing_scan(self) -> None:
        code, output = self.run_cli("report", "999")
        self.assertEqual(code, 1)
        self.assertIn("не найден", output)

    def test_allowlist_roundtrip(self) -> None:
        digest = "a" * 64
        code, output = self.run_cli("allow", "add", digest, "--note", "test")
        self.assertEqual(code, 0)
        self.assertIn(digest, output)
        code, output = self.run_cli("allow", "list")
        self.assertEqual(code, 0)
        self.assertIn(digest, output)
        code, output = self.run_cli("allow", "remove", "1")
        self.assertEqual(code, 0)
        self.assertIn("удалена", output)
        code, output = self.run_cli("allow", "remove", "1")
        self.assertEqual(code, 1)

    def test_allowlist_validation(self) -> None:
        code, output = self.run_cli("allow", "add", "not-a-hash")
        self.assertEqual(code, 2)
        self.assertIn("SHA-256", output)

    def test_signatures_json(self) -> None:
        code, output = self.run_cli("signatures", "--json")
        payload = json.loads(output)
        self.assertIn("rules", payload)
        self.assertGreater(payload["rules"], 0)
        self.assertIn(code, (0, 1))

    def test_quarantine_empty(self) -> None:
        code, output = self.run_cli("quarantine", "list")
        self.assertEqual(code, 0)
        self.assertIn("пуст", output)

    def test_quarantine_missing_item(self) -> None:
        code, output = self.run_cli("quarantine", "delete", "999")
        self.assertEqual(code, 1)
        self.assertIn("не найден", output)


if __name__ == "__main__":
    unittest.main()
