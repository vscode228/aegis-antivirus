"""Tests for ransomware canary files."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.canary import CanaryManager


class CanaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.documents = self.root / "Documents"
        self.desktop = self.root / "Desktop"
        self.documents.mkdir()
        self.desktop.mkdir()
        self.manager = CanaryManager(self.root / "canary.json")

    def tearDown(self) -> None:
        self._temp.cleanup()

    def test_install_and_verify(self) -> None:
        created = self.manager.install([str(self.documents)])
        self.assertEqual(len(created), 1)
        self.assertTrue(Path(created[0].path).is_file())
        self.assertTrue((self.root / "canary.json").is_file())
        self.assertEqual(self.manager.verify(), [])
        status = self.manager.status()
        self.assertEqual(status["installed"], 1)
        self.assertEqual(status["present"], 1)

    def test_install_is_idempotent(self) -> None:
        self.manager.install([str(self.documents)])
        again = self.manager.install([str(self.documents)])
        self.assertEqual(again, [])
        self.assertEqual(len(self.manager.files), 1)

    def test_modified_file_is_detected(self) -> None:
        created = self.manager.install([str(self.documents)])
        Path(created[0].path).write_bytes(b"encrypted by ransomware")
        alerts = self.manager.verify()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "modified")
        self.assertEqual(alerts[0].severity, "critical")

    def test_deleted_file_is_detected(self) -> None:
        created = self.manager.install([str(self.documents)])
        Path(created[0].path).unlink()
        alerts = self.manager.verify()
        self.assertEqual(alerts[0].kind, "missing")

    def test_manifest_roundtrip(self) -> None:
        created = self.manager.install([str(self.documents), str(self.desktop)])
        self.assertEqual(len(created), 2)
        reloaded = CanaryManager(self.root / "canary.json")
        self.assertTrue(reloaded.load())
        self.assertEqual(len(reloaded.files), 2)
        self.assertEqual(reloaded.verify(), [])

    def test_remove(self) -> None:
        created = self.manager.install([str(self.documents)])
        removed = self.manager.remove()
        self.assertEqual(removed, 1)
        self.assertFalse(Path(created[0].path).exists())
        self.assertFalse((self.root / "canary.json").exists())
        self.assertEqual(self.manager.status()["installed"], 0)

    def test_alert_title(self) -> None:
        created = self.manager.install([str(self.documents)])
        Path(created[0].path).unlink()
        alert = self.manager.verify()[0]
        self.assertIn("удал", alert.title.lower())
        self.assertIn("kind", alert.to_dict())


if __name__ == "__main__":
    unittest.main()
