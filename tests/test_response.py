"""Manual response actions: quarantine, restore and safe failure paths."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.db import Storage
from aegis.quarantine import Quarantine
from aegis.response import (
    ResponseError,
    kill_process,
    quarantine_path,
    restore_quarantine,
)


class ResponseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.storage = Storage(self.root / "response.db")

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def test_invalid_pid_is_rejected(self) -> None:
        for value in (0, -5):
            with self.assertRaises(ResponseError):
                kill_process(value)

    def test_nonexistent_pid_fails_cleanly(self) -> None:
        with self.assertRaises(ResponseError):
            kill_process(2_147_483_000)

    def test_quarantine_and_restore(self) -> None:
        sample = self.root / "suspicious.txt"
        sample.write_text("synthetic response fixture", encoding="utf-8")
        store_dir = self.root / "quarantine"
        result = quarantine_path(
            self.storage,
            sample,
            threat_name="Test.Response",
            note="unit test",
            directory=store_dir,
        )
        self.assertFalse(sample.exists())
        self.assertEqual(result["threat_name"], "Test.Response")
        self.assertTrue(result["sha256"])

        item = self.storage.get_quarantine(int(result["id"]))
        self.assertIsNotNone(item)
        self.assertEqual(item["status"], "active")

        restored = restore_quarantine(
            self.storage,
            int(result["id"]),
            directory=store_dir,
        )
        self.assertTrue(Path(restored).is_file())
        self.assertEqual(
            Path(restored).read_text(encoding="utf-8"), "synthetic response fixture"
        )

    def test_missing_file_is_reported(self) -> None:
        with self.assertRaises(ResponseError):
            quarantine_path(self.storage, self.root / "nope.txt")

    def test_restore_unknown_item_fails(self) -> None:
        with self.assertRaises(ResponseError):
            restore_quarantine(self.storage, 999999)


if __name__ == "__main__":
    unittest.main()
