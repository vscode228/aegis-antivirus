"""System posture audit: scoring, parsers and report model."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis.system_audit import (
    AuditItem,
    AuditReport,
    audit_system,
    command_target,
    evaluate_entry,
    parse_hosts,
    parse_task_objects,
    parse_task_xml,
    risk_for,
    write_audit_report,
)

TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\\Demo\\Updater</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-21-0</UserId></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-enc AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Arguments>
    </Exec>
  </Actions>
</Task>
"""


class ScoringTests(unittest.TestCase):
    def test_risk_bands(self) -> None:
        self.assertEqual(risk_for(0), "low")
        self.assertEqual(risk_for(24), "low")
        self.assertEqual(risk_for(25), "medium")
        self.assertEqual(risk_for(44), "medium")
        self.assertEqual(risk_for(45), "high")
        self.assertEqual(risk_for(69), "high")
        self.assertEqual(risk_for(70), "critical")

    def test_clean_system_entry(self) -> None:
        item = evaluate_entry(
            "autorun",
            "OneDrive",
            r'"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background',
            r"HKCU\...\Run",
            exists=True,
        )
        self.assertEqual(item.score, 0)
        self.assertEqual(item.issues, [])
        self.assertEqual(item.risk, "low")

    def test_temp_path_is_medium(self) -> None:
        item = evaluate_entry(
            "autorun",
            "updater",
            r"C:\Users\demo\AppData\Local\Temp\updater.exe",
            "HKCU",
        )
        self.assertGreaterEqual(item.score, 25)
        self.assertEqual(item.risk, "medium")
        self.assertTrue(any("временной" in issue for issue in item.issues))

    def test_encoded_powershell_is_high(self) -> None:
        item = evaluate_entry(
            "task",
            "Updater",
            "powershell.exe -w hidden -enc AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            r"\Demo\Updater",
        )
        self.assertGreaterEqual(item.score, 45)
        self.assertIn(item.risk, ("high", "critical"))
        self.assertTrue(any("закодированной" in issue for issue in item.issues))

    def test_network_command_is_flagged(self) -> None:
        item = evaluate_entry(
            "autorun", "loader", r"mshta.exe https://example.test/a.hta", "HKCU"
        )
        self.assertGreaterEqual(item.score, 35)
        self.assertTrue(any("сети" in issue for issue in item.issues))

    def test_disabled_entry_has_no_score(self) -> None:
        item = evaluate_entry(
            "task",
            "Old updater",
            r"C:\Users\demo\AppData\Local\Temp\old.exe",
            "task",
            enabled=False,
        )
        self.assertEqual(item.score, 0)
        self.assertEqual(item.risk, "low")

    def test_missing_file_is_noted(self) -> None:
        item = evaluate_entry(
            "service",
            "Ghost",
            r"C:\Program Files\Ghost\ghost.exe",
            "service",
            exists=False,
        )
        self.assertTrue(any("не найден" in issue for issue in item.issues))

    def test_command_target(self) -> None:
        self.assertEqual(
            command_target(r'"C:\Program Files\App\app.exe" --silent'),
            r"C:\Program Files\App\app.exe",
        )
        self.assertEqual(
            command_target(r"C:\Windows\System32\svchost.exe -k netsvcs"),
            r"C:\Windows\System32\svchost.exe",
        )
        self.assertEqual(command_target("update.exe /quiet"), "update.exe")
        self.assertEqual(command_target(""), "")


class HostsTests(unittest.TestCase):
    def test_default_entries_are_ignored(self) -> None:
        text = "127.0.0.1 localhost\n::1 localhost\n# comment\n"
        self.assertEqual(parse_hosts(text, "hosts"), [])

    def test_external_redirect_and_security_domain(self) -> None:
        text = (
            "127.0.0.1 localhost\n"
            "0.0.0.0 ads.example.com\n"
            "1.2.3.4 update.microsoft.com\n"
        )
        items = parse_hosts(text, "hosts")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].category, "hosts")
        self.assertLess(items[0].score, 25)
        self.assertGreaterEqual(items[1].score, 45)
        self.assertTrue(any("security" in issue for issue in items[1].issues))


class TaskXmlTests(unittest.TestCase):
    def test_exec_action_is_parsed(self) -> None:
        items = parse_task_xml(TASK_XML, r"\Demo\Updater", "Updater")
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item.category, "task")
        self.assertEqual(item.name, "Updater")
        self.assertIn("powershell.exe", item.command)
        self.assertIn("S-1-5-21-0", " ".join(item.issues))
        self.assertEqual(item.technique, "T1053.005")
        self.assertGreaterEqual(item.score, 45)

    def test_disabled_task(self) -> None:
        text = TASK_XML.replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>")
        items = parse_task_xml(text, r"\Demo\Updater", "Updater")
        self.assertEqual(len(items), 1)
        self.assertFalse(items[0].enabled)
        self.assertEqual(items[0].score, 0)
        self.assertIn("задача отключена", items[0].issues)

    def test_broken_xml_returns_empty(self) -> None:
        self.assertEqual(parse_task_xml("<Task", "x", "x"), [])

    def test_powershell_records(self) -> None:
        payload = [
            {
                "Name": "Updater",
                "Path": "\\Demo\\",
                "State": "Ready",
                "Command": "C:\\Program Files\\Demo\\updater.exe",
                "Arguments": "--silent",
                "User": "SYSTEM",
            },
            {
                "Name": "Old",
                "Path": "\\Demo\\",
                "State": "Disabled",
                "Command": "C:\\Program Files\\Demo\\old.exe",
                "Arguments": "",
                "User": "SYSTEM",
            },
        ]
        items = parse_task_objects(payload)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].location, r"\Demo\Updater")
        self.assertIn("--silent", items[0].command)
        self.assertTrue(items[0].enabled)
        self.assertFalse(items[1].enabled)
        self.assertEqual(items[1].score, 0)
        self.assertIn("задача отключена", items[1].issues)


class ReportTests(unittest.TestCase):
    def _report(self) -> AuditReport:
        report = AuditReport(started_at=1.0, finished_at=3.0)
        report.items = [
            AuditItem("autorun", "bad", command="x", score=80),
            AuditItem("service", "warn", command="y", score=50),
            AuditItem("task", "note", command="z", score=30),
            AuditItem("hosts", "low", command="w", score=5),
        ]
        return report

    def test_counts_and_summary(self) -> None:
        report = self._report()
        counts = report.counts
        self.assertEqual(counts["total"], 4)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["high"], 1)
        self.assertEqual(counts["medium"], 1)
        self.assertEqual(counts["low"], 1)
        self.assertEqual(report.highest_risk, "critical")
        self.assertAlmostEqual(report.duration_s, 2.0)
        self.assertIn("Элементов: 4", report.summary_text())

    def test_filter(self) -> None:
        report = self._report()
        self.assertEqual(len(report.filtered(min_risk="high")), 2)
        self.assertEqual(len(report.filtered(min_risk="critical")), 1)
        self.assertEqual(len(report.filtered(categories=["task"])), 1)
        self.assertEqual(len(report.filtered(min_risk="low", categories=["hosts"])), 1)

    def test_serialisation(self) -> None:
        payload = self._report().to_dict()
        self.assertEqual(payload["app"]["name"], "Aegis")
        self.assertEqual(payload["highest_risk"], "critical")
        self.assertEqual(payload["counts"]["total"], 4)
        self.assertEqual(payload["by_category"]["autorun"], 1)
        self.assertEqual(payload["items"][0]["category_label"], "Автозапуск")

    def test_write_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "audit.json"
            written = write_audit_report(path, self._report())
            self.assertEqual(written, path)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["items"]), 4)

    def test_unknown_category_is_reported(self) -> None:
        report = audit_system(categories=["does-not-exist"])
        self.assertEqual(report.items, [])
        self.assertTrue(report.errors)
        self.assertIn("неизвестная категория", report.errors[0])


if __name__ == "__main__":
    unittest.main()
