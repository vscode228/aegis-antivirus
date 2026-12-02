"""Tests for the real-time watcher and native buffer parser."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from aegis.realtime import NativeEvent, RealtimeWatcher, parse_notify_buffer


def notify_record(name: str, action: int, next_offset: int) -> bytes:
    raw = name.encode("utf-16-le")
    return struct.pack("<III", next_offset, action, len(raw)) + raw


class NotifyParserTests(unittest.TestCase):
    def test_single_record(self) -> None:
        payload = notify_record("evil.exe", 1, 0)
        events = parse_notify_buffer(payload, r"C:\Users\Test")
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].path.endswith("evil.exe"))
        self.assertEqual(events[0].action, "created")

    def test_two_records(self) -> None:
        first = notify_record("a.txt", 3, 0)
        second = notify_record("b.txt", 5, 0)
        first = notify_record("a.txt", 3, len(first))
        events = parse_notify_buffer(first + second, r"C:\Data")
        self.assertEqual([event.action for event in events], ["modified", "created"])

    def test_truncated_buffer(self) -> None:
        payload = notify_record("evil.exe", 1, 0)[:7]
        self.assertEqual(parse_notify_buffer(payload, r"C:\Data"), [])

    def test_rename_actions(self) -> None:
        payload = notify_record("old.txt", 4, 0)
        events = parse_notify_buffer(payload, r"C:\Data")
        self.assertEqual(events[0].action, "removed")


class RealtimeWatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)

    def tearDown(self) -> None:
        self._temp.cleanup()

    def test_baseline_then_created_file(self) -> None:
        existing = self.root / "old.txt"
        existing.write_text("old", encoding="utf-8")
        events = []
        watcher = RealtimeWatcher(
            [str(self.root)], use_native=False, on_event=events.append
        )
        self.assertEqual(watcher.poll_snapshot(), [])  # baseline
        fresh = self.root / "new.txt"
        fresh.write_text("hello", encoding="utf-8")
        found = watcher.poll_snapshot()
        self.assertEqual(found, [str(fresh)])
        emitted = watcher.process_pending(force=True)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0].path, str(fresh))
        self.assertEqual(len(events), 1)
        self.assertEqual(watcher.events_seen, 1)

    def test_self_path_is_skipped(self) -> None:
        watcher = RealtimeWatcher(
            [str(self.root)], use_native=False, self_paths=[str(self.root)]
        )
        (self.root / "ignored.txt").write_text("x", encoding="utf-8")
        self.assertEqual(watcher.poll_snapshot(), [])

    def test_modified_file_updates_pending(self) -> None:
        watcher = RealtimeWatcher([str(self.root)], use_native=False)
        watcher.poll_snapshot()
        target = self.root / "grow.bin"
        target.write_bytes(b"a")
        watcher.poll_snapshot()
        target.write_bytes(b"a" * 100)
        watcher.poll_snapshot()
        emitted = watcher.process_pending(force=True)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0].size, 100)

    def test_native_event_is_queued(self) -> None:
        watcher = RealtimeWatcher([str(self.root)], use_native=False)
        target = self.root / "native.txt"
        target.write_text("data", encoding="utf-8")
        watcher.handle_native(NativeEvent(path=str(target), action="created"))
        emitted = watcher.process_pending(force=True)
        self.assertEqual(len(emitted), 1)

    def test_stats(self) -> None:
        watcher = RealtimeWatcher([str(self.root)], use_native=False)
        stats = watcher.stats()
        self.assertFalse(stats["running"])
        self.assertFalse(stats["native"])
        self.assertEqual(stats["events"], 0)


if __name__ == "__main__":
    unittest.main()
