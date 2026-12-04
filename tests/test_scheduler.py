"""Schedule command construction (no real tasks are created)."""

from __future__ import annotations

import unittest

from aegis import scheduler


class SchedulerTests(unittest.TestCase):
    def test_time_validation(self) -> None:
        self.assertEqual(scheduler.validate_time("03:05"), "03:05")
        self.assertEqual(scheduler.validate_time("23:59"), "23:59")
        for bad in ("3:00", "24:00", "03:60", "noon", ""):
            with self.subTest(value=bad):
                with self.assertRaises(scheduler.ScheduleError):
                    scheduler.validate_time(bad)

    def test_task_name_is_prefixed_and_clean(self) -> None:
        self.assertEqual(scheduler.task_name("scan"), "Aegis-scan")
        self.assertEqual(scheduler.task_name("Aegis daily"), "Aegis-daily")
        with self.assertRaises(scheduler.ScheduleError):
            scheduler.task_name("")

    def test_windows_daily_command(self) -> None:
        args = scheduler.build_windows_command(
            "scan", r"C:\Aegis\aegis-cli.exe", "scan --kind quick", schedule="daily", at="03:00"
        )
        self.assertIn("/Create", args)
        self.assertIn("Aegis-scan", args)
        self.assertIn("DAILY", args)
        self.assertIn("03:00", args)
        self.assertIn('"C:\\Aegis\\aegis-cli.exe" scan --kind quick', args)

    def test_windows_hourly_and_logon(self) -> None:
        hourly = scheduler.build_windows_command(
            "scan", "aegis.exe", schedule="hourly", interval=2
        )
        self.assertIn("HOURLY", hourly)
        self.assertIn("2", hourly)
        logon = scheduler.build_windows_command("scan", "aegis.exe", schedule="logon")
        self.assertIn("ONLOGON", logon)

    def test_cron_lines(self) -> None:
        daily = scheduler.build_cron_line(
            "/usr/bin/aegis", "scan --kind quick", schedule="daily", at="03:30", name="scan"
        )
        self.assertTrue(daily.startswith("30 3 * * *"))
        self.assertIn("# aegis:Aegis-scan", daily)
        weekly = scheduler.build_cron_line(
            "aegis", schedule="weekly", at="04:15", name="weekly"
        )
        self.assertTrue(weekly.startswith("15 4 * * 0"))
        hourly = scheduler.build_cron_line("aegis", schedule="hourly", name="hourly")
        self.assertTrue(hourly.startswith("0 * * * *"))
        reboot = scheduler.build_cron_line("aegis", schedule="logon", name="boot")
        self.assertTrue(reboot.startswith("@reboot"))

    def test_bad_schedule_is_rejected(self) -> None:
        with self.assertRaises(scheduler.ScheduleError):
            scheduler.build_windows_command("scan", "aegis.exe", schedule="monthly")
        with self.assertRaises(scheduler.ScheduleError):
            scheduler.build_cron_line("aegis", schedule="monthly")

    def test_scan_executable_from_source(self) -> None:
        executable, arguments = scheduler.scan_executable()
        self.assertTrue(executable)
        self.assertEqual(arguments, "-m aegis scan --kind quick")


if __name__ == "__main__":
    unittest.main()
