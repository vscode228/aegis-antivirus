"""Typed result models."""

from __future__ import annotations

import unittest

from aegis.models import Finding, FileScan, ScanSummary


class FindingTests(unittest.TestCase):
    def test_roundtrip(self) -> None:
        finding = Finding(
            rule_id="R-1",
            name="Test",
            severity="high",
            score=42,
            description="desc",
            evidence="evidence",
            technique="T1059",
        )
        restored = Finding.from_dict(finding.to_dict())
        self.assertEqual(restored, finding)

    def test_defaults(self) -> None:
        finding = Finding.from_dict({"rule_id": "x", "name": "y"})
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.score, 0)


class FileScanTests(unittest.TestCase):
    def test_name(self) -> None:
        self.assertEqual(FileScan(path=r"C:\dir\file.exe").name, "file.exe")
        self.assertEqual(FileScan(path="C:\\dir\\").name, "dir")

    def test_top_finding(self) -> None:
        low = Finding("L", "low", "low", 10)
        high = Finding("H", "high", "high", 50)
        middle = Finding("M", "middle", "medium", 50)
        result = FileScan(path="a", findings=[low, high, middle])
        top = result.top_finding()
        self.assertIsNotNone(top)
        self.assertEqual(top.rule_id, "H")
        self.assertIsNone(FileScan(path="a").top_finding())

    def test_roundtrip(self) -> None:
        result = FileScan(
            path=r"C:\a.exe",
            size=100,
            mtime=1.5,
            sha256="a" * 64,
            verdict="malicious",
            score=90,
            findings=[Finding("R", "N", "high", 90)],
            pe={"valid": True},
            signature="Test",
            iocs={"urls": ["http://x"]},
            archive={"kind": "zip"},
            process={"pid": 1},
            quarantined=True,
            quarantine_id=3,
        )
        restored = FileScan.from_dict(result.to_dict())
        self.assertEqual(restored.path, result.path)
        self.assertEqual(restored.findings, result.findings)
        self.assertEqual(restored.iocs, result.iocs)
        self.assertEqual(restored.quarantine_id, 3)
        self.assertTrue(restored.quarantined)


class ScanSummaryTests(unittest.TestCase):
    def test_duration(self) -> None:
        summary = ScanSummary(
            scan_id=1, target="t", kind="folder", started_at=100.0, finished_at=160.0
        )
        self.assertEqual(summary.duration_s, 60.0)
        summary.finished_at = 0.0
        self.assertEqual(summary.duration_s, 0.0)

    def test_to_dict(self) -> None:
        summary = ScanSummary(
            scan_id=7,
            target="t",
            kind="quick",
            started_at=10.0,
            finished_at=12.5,
            files=4,
            detections=1,
            results=[FileScan(path="a")],
        )
        data = summary.to_dict()
        self.assertEqual(data["scan_id"], 7)
        self.assertEqual(data["duration_s"], 2.5)
        self.assertNotIn("results", data)
        with_results = summary.to_dict(include_results=True)
        self.assertEqual(len(with_results["results"]), 1)


if __name__ == "__main__":
    unittest.main()
