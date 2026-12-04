"""Tests for the unified guard daemon."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.behavior import ProcessRecord
from aegis.config import Settings
from aegis.guard import Guard
from aegis.models import FileScan, Finding
from aegis.monitor import FileEvent


class FakeStorage:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, str]] = []

    def log_event(self, message: str, level: str = "info", category: str = "app") -> int:
        self.events.append((message, level, category))
        return len(self.events)


class FakeScanner:
    def __init__(self, verdict: str = "malicious") -> None:
        self.verdict = verdict
        self.scanned: list[str] = []

    def scan_file(self, path: str, options: object) -> FileScan:
        self.scanned.append(path)
        if self.verdict == "clean":
            return FileScan(path=path, verdict="clean")
        return FileScan(
            path=path,
            verdict=self.verdict,
            score=92,
            findings=[
                Finding(
                    rule_id="TEST",
                    name="Synthetic threat",
                    severity="critical",
                    score=92,
                    description="test",
                    evidence="test",
                    technique="T1204",
                )
            ],
        )


class GuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.storage = FakeStorage()
        self.settings = Settings(guard_canary=False, realtime_native=False)

    def tearDown(self) -> None:
        self._temp.cleanup()

    def make_guard(self, scanner: FakeScanner, **kwargs) -> Guard:
        guard = Guard(
            self.storage,
            scanner,
            self.settings,
            paths=[str(self.root)],
            use_native=False,
            canary=False,
            **kwargs,
        )
        return guard

    def test_file_detection_creates_alert(self) -> None:
        alerts = []
        guard = self.make_guard(FakeScanner())
        guard.on_alert = alerts.append
        guard._on_file(FileEvent(str(self.root / "evil.exe"), "created", 10, 1.0))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "file")
        self.assertEqual(alerts[0].severity, "critical")
        self.assertEqual(guard.files_scanned, 1)
        self.assertTrue(any(category == "file" for _, _, category in self.storage.events))

    def test_clean_file_does_not_alert(self) -> None:
        guard = self.make_guard(FakeScanner(verdict="clean"))
        guard._on_file(FileEvent(str(self.root / "ok.txt"), "created", 2, 1.0))
        self.assertEqual(guard.alerts, [])
        self.assertEqual(guard.files_scanned, 1)

    def test_process_detection_creates_alert(self) -> None:
        alerts = []
        guard = self.make_guard(FakeScanner())
        guard.on_alert = alerts.append
        guard.behavior.collector = lambda: [
            ProcessRecord(
                pid=42,
                ppid=1,
                name="vssadmin.exe",
                command="vssadmin delete shadows /all /quiet",
                created="x",
            )
        ]
        events = guard.run_once()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kind, "process")
        self.assertGreaterEqual(guard.stats()["behavior_stats"]["events"], 1)

    def test_stats_when_disabled(self) -> None:
        guard = self.make_guard(FakeScanner(), behavior=False)
        stats = guard.stats()
        self.assertFalse(stats["running"])
        self.assertFalse(stats["behavior"])
        self.assertEqual(stats["canary_stats"]["installed"], 0)

    def test_run_once_is_safe_without_components(self) -> None:
        guard = self.make_guard(FakeScanner(), behavior=False)
        self.assertEqual(guard.run_once(), [])
        self.assertEqual(guard.stats()["files_scanned"], 0)

    def test_network_finding_creates_alert(self) -> None:
        alerts = []
        guard = self.make_guard(FakeScanner(), behavior=False, network=False)
        guard.on_alert = alerts.append
        guard._on_network(
            {
                "rule_id": "NET-C2-CONNECTION",
                "name": "Подключение к известному C2",
                "severity": "high",
                "score": 65,
                "evidence": "203.0.113.7:443 pid=42 ESTABLISHED",
                "remote_ip": "203.0.113.7",
            }
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].kind, "network")
        self.assertEqual(alerts[0].severity, "high")
        self.assertIn("203.0.113.7", alerts[0].detail)
        self.assertTrue(any(category == "network" for _, _, category in self.storage.events))

    def test_network_is_disabled_by_default(self) -> None:
        guard = self.make_guard(FakeScanner(), behavior=False)
        self.assertFalse(guard.stats()["network"])
        self.assertFalse(guard.stats()["network_stats"]["running"])


if __name__ == "__main__":
    unittest.main()
