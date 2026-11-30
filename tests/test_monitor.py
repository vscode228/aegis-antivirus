"""Polling directory monitor."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

from aegis.monitor import DirectoryMonitor, FileEvent


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.watch = self.root / "watch"
        self.watch.mkdir()

    def tearDown(self) -> None:
        self._temp.cleanup()

    def test_snapshot_and_prime(self) -> None:
        (self.watch / "a.txt").write_text("a", encoding="utf-8")
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        snapshot = monitor.snapshot()
        self.assertIn(str(self.watch / "a.txt"), snapshot)
        self.assertEqual(monitor.poll_once(), [])
        self.assertEqual(monitor.poll_once(), [])

    def test_created_event_needs_stable_poll(self) -> None:
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        monitor.poll_once()
        path = self.watch / "new.txt"
        path.write_text("hello", encoding="utf-8")
        self.assertEqual(monitor.poll_once(), [])
        events = monitor.poll_once()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "created")
        self.assertEqual(events[0].path, str(path))
        self.assertEqual(events[0].size, 5)

    def test_modified_event(self) -> None:
        path = self.watch / "file.txt"
        path.write_text("one", encoding="utf-8")
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        monitor.poll_once()
        path.write_text("a much longer payload", encoding="utf-8")
        os.utime(path, (time.time() + 5, time.time() + 5))
        self.assertEqual(monitor.poll_once(), [])
        events = monitor.poll_once()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "modified")

    def test_callback_and_counters(self) -> None:
        seen: list[FileEvent] = []
        monitor = DirectoryMonitor(
            [str(self.watch)], interval=0.5, on_event=seen.append
        )
        monitor.poll_once()
        (self.watch / "event.txt").write_text("x", encoding="utf-8")
        monitor.poll_once()
        monitor.poll_once()
        self.assertEqual(len(seen), 1)
        self.assertEqual(monitor.events_seen, 1)
        self.assertIsNotNone(monitor.last_event)
        self.assertEqual(monitor.stats()["events"], 1)

    def test_callback_errors_are_captured(self) -> None:
        def boom(_event: FileEvent) -> None:
            raise RuntimeError("callback failed")

        monitor = DirectoryMonitor([str(self.watch)], interval=0.5, on_event=boom)
        monitor.poll_once()
        (self.watch / "event.txt").write_text("x", encoding="utf-8")
        monitor.poll_once()
        monitor.poll_once()
        self.assertIn("callback failed", monitor.last_error)

    def test_excluded_directory(self) -> None:
        skipped = self.watch / "node_modules"
        skipped.mkdir()
        (skipped / "dep.js").write_text("x", encoding="utf-8")
        (self.watch / "keep.txt").write_text("x", encoding="utf-8")
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        snapshot = monitor.snapshot()
        names = {Path(path).name for path in snapshot}
        self.assertEqual(names, {"keep.txt"})

    def test_excludes_fragment(self) -> None:
        ignored = self.watch / "cache-dir"
        ignored.mkdir()
        (ignored / "a.bin").write_text("x", encoding="utf-8")
        monitor = DirectoryMonitor(
            [str(self.watch)], interval=0.5, excludes=["cache-dir"]
        )
        self.assertEqual(monitor.snapshot(), {})

    def test_self_paths_are_skipped(self) -> None:
        (self.watch / "a.txt").write_text("x", encoding="utf-8")
        monitor = DirectoryMonitor(
            [str(self.watch)], interval=0.5, self_paths=[str(self.watch)]
        )
        self.assertEqual(monitor.snapshot(), {})

    def test_start_stop(self) -> None:
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        self.assertFalse(monitor.running)
        self.assertTrue(monitor.start())
        self.assertTrue(monitor.running)
        self.assertFalse(monitor.start())
        monitor.stop()
        self.assertFalse(monitor.running)

    def test_set_paths_resets_state(self) -> None:
        other = self.root / "other"
        other.mkdir()
        (other / "b.txt").write_text("x", encoding="utf-8")
        monitor = DirectoryMonitor([str(self.watch)], interval=0.5)
        monitor.poll_once()
        monitor.set_paths([str(other)])
        snapshot = monitor.snapshot()
        self.assertIn(str(other / "b.txt"), snapshot)

    def test_event_serialisation(self) -> None:
        event = FileEvent(path="a", kind="created", size=3, mtime=1.0, ts=2.0)
        self.assertEqual(event.to_dict()["kind"], "created")
        self.assertEqual(event.to_dict()["ts"], 2.0)

    def test_missing_root_is_ignored(self) -> None:
        monitor = DirectoryMonitor([str(self.root / "missing")], interval=0.5)
        self.assertEqual(monitor.snapshot(), {})


if __name__ == "__main__":
    unittest.main()
