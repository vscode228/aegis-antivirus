"""SQLite storage: scans, results, cache, allowlist, events, quarantine."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from aegis.db import Storage
from aegis.models import FileScan, Finding


class StorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self._temp.name) / "test.db")

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def test_scan_lifecycle(self) -> None:
        scan_id = self.storage.add_scan(r"C:\demo", "quick")
        scan = self.storage.get_scan(scan_id)
        self.assertIsNotNone(scan)
        self.assertEqual(scan["status"], "running")
        self.storage.finish_scan(
            scan_id,
            files=10,
            detections=2,
            suspicious=1,
            errors=1,
            skipped=3,
            status="done",
        )
        scan = self.storage.get_scan(scan_id)
        self.assertEqual(scan["status"], "done")
        self.assertEqual(scan["files"], 10)
        self.assertIsNotNone(scan["finished_at"])
        self.assertEqual(len(self.storage.list_scans()), 1)
        stats = self.storage.stats()
        self.assertEqual(stats["scans"], 1)
        self.assertEqual(stats["files"], 10)
        self.assertEqual(stats["detections"], 2)

    def test_results_and_threats(self) -> None:
        scan_id = self.storage.add_scan("target")
        malicious = FileScan(
            path=r"C:\bad.exe",
            size=10,
            mtime=1.0,
            sha256="a" * 64,
            verdict="malicious",
            score=95,
            findings=[Finding("R", "Threat", "critical", 95)],
            iocs={"urls": ["http://x"]},
            archive={"kind": "zip"},
            process={"pid": 1},
        )
        self.storage.add_result(scan_id, malicious)
        self.storage.add_result(
            scan_id, {"path": r"C:\clean.txt", "name": "clean.txt", "verdict": "clean"}
        )
        results = self.storage.get_results(scan_id)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["verdict"], "malicious")
        self.assertEqual(results[0]["findings"][0]["name"], "Threat")
        self.assertEqual(results[0]["iocs"]["urls"], ["http://x"])
        self.assertEqual(results[0]["archive"]["kind"], "zip")
        self.assertEqual(results[0]["process"]["pid"], 1)
        threats = self.storage.recent_threats()
        self.assertEqual(len(threats), 1)
        filtered = self.storage.get_results(scan_id, verdicts=["clean"])
        self.assertEqual(len(filtered), 1)
        self.assertEqual(len(self.storage.get_results(scan_id, limit=1)), 1)

    def test_delete_scan_cascades(self) -> None:
        scan_id = self.storage.add_scan("target")
        self.storage.add_result(scan_id, {"path": "a"})
        self.assertTrue(self.storage.delete_scan(scan_id))
        self.assertEqual(self.storage.get_results(scan_id), [])
        self.assertFalse(self.storage.delete_scan(9999))

    def test_cache(self) -> None:
        result = FileScan(
            path=r"C:\file.bin",
            size=5,
            mtime=10.0,
            sha256="b" * 64,
            sha1="c" * 40,
            md5="d" * 32,
            verdict="suspicious",
            score=55,
            findings=[Finding("R", "N", "medium", 55)],
        )
        self.storage.put_cache(result, "sig-v1")
        cached = self.storage.get_cache(r"C:\file.bin", 5, 10.0, "sig-v1")
        self.assertIsNotNone(cached)
        self.assertEqual(cached["verdict"], "suspicious")
        self.assertEqual(cached["findings"][0]["rule_id"], "R")
        self.assertIsNone(self.storage.get_cache(r"C:\file.bin", 5, 10.0, "sig-v2"))
        self.assertEqual(self.storage.clear_cache(), 1)
        self.assertIsNone(self.storage.get_cache(r"C:\file.bin", 5, 10.0, "sig-v1"))

    def test_cache_requires_hash(self) -> None:
        self.storage.put_cache(FileScan(path="a"), "v")
        self.assertEqual(self.storage.stats()["cache"], 0)

    def test_prune_cache(self) -> None:
        self.storage.put_cache(FileScan(path="a", sha256="e" * 64), "v")
        self.storage._exec("UPDATE cache SET scanned_at=?", (time.time() - 90 * 86400,))
        self.assertEqual(self.storage.prune_cache(30), 1)

    def test_allowlist(self) -> None:
        digest = "f" * 64
        self.storage.add_allow(digest, note="trusted")
        self.assertTrue(self.storage.is_allowed(digest.upper()))
        self.assertFalse(self.storage.is_allowed("0" * 64))
        self.assertFalse(self.storage.is_allowed(""))
        items = self.storage.list_allow()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["note"], "trusted")
        self.assertTrue(self.storage.remove_allow(items[0]["id"]))
        self.assertFalse(self.storage.is_allowed(digest))

    def test_events(self) -> None:
        self.storage.log_event("hello", "warning", "test")
        events = self.storage.list_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["message"], "hello")
        self.assertEqual(events[0]["level"], "warning")
        self.assertEqual(self.storage.clear_events(), 1)
        self.assertEqual(self.storage.list_events(), [])

    def test_meta(self) -> None:
        self.assertEqual(self.storage.get_meta("missing", "fallback"), "fallback")
        self.storage.set_meta("key", "value")
        self.assertEqual(self.storage.get_meta("key"), "value")
        self.storage.set_meta("key", "value2")
        self.assertEqual(self.storage.get_meta("key"), "value2")

    def test_quarantine_records(self) -> None:
        item_id = self.storage.add_quarantine(
            original_path=r"C:\bad.exe",
            stored_name="stored.qtn",
            sha256="a" * 64,
            size=10,
            threat_name="Test",
            findings=[{"rule_id": "R"}],
        )
        item = self.storage.get_quarantine(item_id)
        self.assertEqual(item["status"], "active")
        self.assertEqual(item["findings"][0]["rule_id"], "R")
        self.assertEqual(len(self.storage.list_quarantine()), 1)
        self.storage.mark_restored(item_id)
        self.assertEqual(self.storage.get_quarantine(item_id)["status"], "restored")
        self.assertEqual(self.storage.list_quarantine(), [])
        self.assertEqual(len(self.storage.list_quarantine(active_only=False)), 1)
        self.storage.mark_deleted(item_id)
        self.assertEqual(self.storage.get_quarantine(item_id)["status"], "deleted")
        self.assertIsNone(self.storage.get_quarantine(9999))

    def test_maintenance(self) -> None:
        self.assertEqual(self.storage.integrity_check(), "ok")
        self.storage.vacuum()

    def test_context_manager(self) -> None:
        with Storage(Path(self._temp.name) / "ctx.db") as storage:
            storage.add_scan("x")
        # Reopening must work after close.
        with Storage(Path(self._temp.name) / "ctx.db") as storage:
            self.assertEqual(len(storage.list_scans()), 1)


if __name__ == "__main__":
    unittest.main()
