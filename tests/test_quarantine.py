"""Quarantine storage, verification, restore and purge."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.db import Storage
from aegis.models import Finding
from aegis.quarantine import Quarantine


class QuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.storage = Storage(self.root / "test.db")
        self.directory = self.root / "quarantine"
        self.quarantine = Quarantine(self.storage, self.directory)

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def _source(self, name: str = "malware.exe", payload: bytes = b"MZpayload") -> Path:
        path = self.root / "source" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def test_quarantine_moves_and_verifies(self) -> None:
        source = self._source()
        item = self.quarantine.quarantine_file(
            source,
            "Test:Threat",
            severity="high",
            findings=[Finding("R", "N", "high", 80)],
        )
        self.assertFalse(source.exists())
        self.assertEqual(item["status"], "active")
        self.assertEqual(item["threat_name"], "Test:Threat")
        self.assertEqual(item["findings"][0]["rule_id"], "R")
        stored = self.directory / item["stored_name"]
        self.assertTrue(stored.is_file())
        self.assertTrue(item["stored_name"].endswith(".qtn"))
        self.assertTrue(self.quarantine.verify(item["id"]))
        self.assertEqual(self.quarantine.stats()["active"], 1)
        self.assertEqual(self.quarantine.stats()["bytes"], len(b"MZpayload"))

    def test_restore_roundtrip(self) -> None:
        payload = b"MZ restored payload" * 10
        source = self._source(payload=payload)
        item = self.quarantine.quarantine_file(source, "Test")
        restored = self.quarantine.restore(item["id"])
        self.assertEqual(restored, source)
        self.assertEqual(restored.read_bytes(), payload)
        self.assertEqual(self.storage.get_quarantine(item["id"])["status"], "restored")
        self.assertFalse((self.directory / item["stored_name"]).exists())
        with self.assertRaises(ValueError):
            self.quarantine.restore(item["id"])

    def test_restore_collision_gets_new_name(self) -> None:
        source = self._source(payload=b"first")
        first = self.quarantine.quarantine_file(source, "Test")
        source.write_bytes(b"second")
        second = self.quarantine.quarantine_file(source, "Test")
        self.quarantine.restore(first["id"])
        restored = self.quarantine.restore(second["id"])
        self.assertNotEqual(restored, source)
        self.assertIn("restored 1", restored.name)
        self.assertEqual(restored.read_bytes(), b"second")

    def test_restore_overwrite(self) -> None:
        source = self._source(payload=b"payload")
        item = self.quarantine.quarantine_file(source, "Test")
        source.write_bytes(b"current")
        restored = self.quarantine.restore(item["id"], overwrite=True)
        self.assertEqual(restored.read_bytes(), b"payload")

    def test_restore_missing_item(self) -> None:
        with self.assertRaises(KeyError):
            self.quarantine.restore(9999)

    def test_delete(self) -> None:
        item = self.quarantine.quarantine_file(self._source(), "Test")
        self.assertTrue(self.quarantine.delete(item["id"]))
        self.assertEqual(self.storage.get_quarantine(item["id"])["status"], "deleted")
        self.assertFalse(self.quarantine.delete(9999))

    def test_verify_detects_corruption(self) -> None:
        item = self.quarantine.quarantine_file(self._source(), "Test")
        stored = self.directory / item["stored_name"]
        stored.write_bytes(b"corrupted")
        self.assertFalse(self.quarantine.verify(item["id"]))

    def test_verify_missing_payload(self) -> None:
        item = self.quarantine.quarantine_file(self._source(), "Test")
        (self.directory / item["stored_name"]).unlink()
        self.assertFalse(self.quarantine.verify(item["id"]))
        self.assertFalse(self.quarantine.verify(9999))

    def test_purge_expired(self) -> None:
        item = self.quarantine.quarantine_file(self._source(), "Test")
        self.storage._exec(
            "UPDATE quarantine SET created_at=? WHERE id=?",
            (0.0, item["id"]),
        )
        self.assertEqual(self.quarantine.purge_expired(1), 1)
        self.assertEqual(self.storage.get_quarantine(item["id"])["status"], "deleted")

    def test_missing_source(self) -> None:
        with self.assertRaises(FileNotFoundError):
            self.quarantine.quarantine_file(self.root / "nope.exe", "Test")

    def test_key_is_persisted(self) -> None:
        self.assertEqual(self.storage.get_meta("quarantine_key"), self.quarantine._key.hex())
        other = Quarantine(self.storage, self.directory)
        self.assertEqual(other._key, self.quarantine._key)


if __name__ == "__main__":
    unittest.main()
