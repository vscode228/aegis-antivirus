"""HTML/JSON report rendering and persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis.models import FileScan, Finding, ScanSummary
from aegis.report import (
    fmt_duration,
    fmt_size,
    fmt_time,
    load_summary,
    render_html,
    write_json_report,
    write_report,
)


def sample_summary() -> ScanSummary:
    malicious = FileScan(
        path=r"C:\demo\<script>.exe",
        size=2048,
        verdict="malicious",
        score=95,
        sha256="a" * 64,
        signature="Test:Threat",
        findings=[
            Finding(
                rule_id="R-1",
                name="<script>alert(1)</script>",
                severity="critical",
                score=95,
                description="desc",
                evidence="evidence",
                technique="T1059",
            )
        ],
        iocs={"urls": ["http://example.test/x"]},
        pe={"valid": True, "machine": "x86-64", "sections": [], "imports": {}},
    )
    suspicious = FileScan(path="b.txt", verdict="suspicious", score=50)
    error = FileScan(path="c.bin", verdict="error", error="access denied")
    return ScanSummary(
        scan_id=12,
        target=r"C:\demo",
        kind="folder",
        started_at=1_700_000_000.0,
        finished_at=1_700_000_090.0,
        files=4,
        detections=1,
        suspicious=1,
        errors=1,
        skipped=2,
        status="done",
        results=[malicious, suspicious, error],
    )


class FormatTests(unittest.TestCase):
    def test_fmt_size(self) -> None:
        self.assertEqual(fmt_size(0), "0 Б")
        self.assertEqual(fmt_size(1024), "1.0 КБ")
        self.assertEqual(fmt_size(1536), "1.5 КБ")
        self.assertEqual(fmt_size(1024 * 1024), "1.0 МБ")

    def test_fmt_duration(self) -> None:
        self.assertEqual(fmt_duration(0), "0.0 с")
        self.assertEqual(fmt_duration(59), "59.0 с")
        self.assertEqual(fmt_duration(60), "1 мин")
        self.assertEqual(fmt_duration(90), "1 мин 30 с")
        self.assertEqual(fmt_duration(3600), "1 ч")
        self.assertEqual(fmt_duration(3660), "1 ч 1 мин")

    def test_fmt_time(self) -> None:
        self.assertEqual(fmt_time(0), "—")
        self.assertTrue(fmt_time(1_700_000_000.0))


class RenderTests(unittest.TestCase):
    def test_html_escapes_content(self) -> None:
        document = render_html(sample_summary())
        self.assertIn("<!DOCTYPE html>", document)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", document)
        self.assertNotIn("<script>alert(1)</script>", document)
        self.assertIn("Test:Threat", document)
        self.assertIn("T1059", document)
        self.assertIn("http://example.test/x", document)

    def test_html_without_findings(self) -> None:
        summary = ScanSummary(
            scan_id=1, target="clean", kind="quick", started_at=1.0, finished_at=2.0
        )
        document = render_html(summary)
        self.assertIn("Угроз не найдено", document)
        self.assertIn("Угроз и подозрительных файлов не найдено", document)

    def test_write_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.html"
            summary = sample_summary()
            written = write_report(path, summary)
            self.assertEqual(written, path)
            self.assertTrue(path.is_file())
            self.assertEqual(summary.report_path, str(path))

    def test_write_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.json"
            write_json_report(path, sample_summary())
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["scan_id"], 12)
            self.assertEqual(payload["app"]["name"], "Aegis")
            self.assertEqual(len(payload["results"]), 3)


class LoadSummaryTests(unittest.TestCase):
    def test_load_from_storage(self) -> None:
        from aegis.db import Storage

        with tempfile.TemporaryDirectory() as temp:
            storage = Storage(Path(temp) / "db.sqlite")
            try:
                scan_id = storage.add_scan("target", "quick")
                storage.add_result(
                    scan_id,
                    FileScan(
                        path="bad.exe",
                        verdict="malicious",
                        score=90,
                        findings=[Finding("R", "N", "high", 90)],
                    ),
                )
                storage.finish_scan(
                    scan_id,
                    files=1,
                    detections=1,
                    suspicious=0,
                    status="done",
                )
                summary = load_summary(storage, scan_id)
                self.assertIsNotNone(summary)
                self.assertEqual(summary.scan_id, scan_id)
                self.assertEqual(summary.detections, 1)
                self.assertEqual(len(summary.results), 1)
                self.assertEqual(summary.results[0].verdict, "malicious")
                self.assertIsNone(load_summary(storage, 9999))
            finally:
                storage.close()


if __name__ == "__main__":
    unittest.main()
