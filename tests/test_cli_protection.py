"""CLI tests for guard, web and selfcheck commands."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from aegis.cli import main


class ProtectionCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.db = str(self.root / "cli.db")
        self.watch = self.root / "watch"
        self.watch.mkdir()
        (self.watch / "main.py").write_text("print('aegis')\n", encoding="utf-8")
        self.manifest = self.root / "manifest.json"

    def tearDown(self) -> None:
        self._temp.cleanup()

    def run_cli(self, *args: str) -> tuple[int, str]:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["--db", self.db, *args])
        return code, buffer.getvalue()

    def test_web_clean(self) -> None:
        code, output = self.run_cli("web", "https://example.com/", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["verdict"], "clean")

    def test_web_malicious(self) -> None:
        code, output = self.run_cli("web", "javascript:alert(1)", "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)["verdict"], "malicious")

    def test_web_human_output(self) -> None:
        code, output = self.run_cli("web", "http://paypal.com.login.xyz/")
        self.assertIn(code, (1, 2))
        self.assertIn("Вердикт", output)

    def test_selfcheck_init_and_verify(self) -> None:
        code, output = self.run_cli(
            "selfcheck",
            "--init",
            "--paths",
            str(self.watch),
            "--manifest",
            str(self.manifest),
            "--json",
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["files"], 1)

        code, output = self.run_cli(
            "selfcheck",
            "--manifest",
            str(self.manifest),
            "--paths",
            str(self.watch),
            "--no-storage",
            "--no-signatures",
            "--no-canary",
            "--json",
        )
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertTrue(report["ok"])

    def test_selfcheck_detects_tamper(self) -> None:
        self.run_cli(
            "selfcheck",
            "--init",
            "--paths",
            str(self.watch),
            "--manifest",
            str(self.manifest),
        )
        (self.watch / "main.py").write_text("print('evil')\n", encoding="utf-8")
        code, output = self.run_cli(
            "selfcheck",
            "--manifest",
            str(self.manifest),
            "--paths",
            str(self.watch),
            "--no-storage",
            "--no-signatures",
            "--no-canary",
            "--json",
        )
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(output)["ok"])

    def test_guard_once(self) -> None:
        code, output = self.run_cli(
            "guard",
            str(self.watch),
            "--once",
            "--no-canary",
            "--no-behavior",
            "--json",
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["alerts"], [])
        self.assertFalse(payload["stats"]["running"])


if __name__ == "__main__":
    unittest.main()
