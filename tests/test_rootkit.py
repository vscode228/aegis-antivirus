"""User-mode anti-rootkit logic with synthetic process/driver data."""

from __future__ import annotations

import unittest

from aegis import rootkit


class RootkitTests(unittest.TestCase):
    def test_hidden_process_is_reported(self) -> None:
        findings = rootkit.compare_process_lists(
            [(100, "svchost.exe"), (200, "hidden.exe"), (4, "System")],
            [(100, "svchost.exe")],
            elevated=True,
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "ROOTKIT-HIDDEN-PROCESS")
        self.assertIn("pid=200", findings[0]["evidence"])
        self.assertEqual(findings[0]["severity"], "medium")

    def test_missing_admin_lowers_severity(self) -> None:
        findings = rootkit.compare_process_lists(
            [(200, "hidden.exe")], [], elevated=False
        )
        self.assertEqual(findings[0]["severity"], "low")
        self.assertLess(findings[0]["score"], 35)

    def test_common_process_is_not_flagged(self) -> None:
        self.assertEqual(
            rootkit.compare_process_lists(
                [(1, "init"), (4, "System")], [(1, "init")], elevated=True
            ),
            [],
        )

    def test_driver_classification(self) -> None:
        self.assertIsNone(rootkit.evaluate_driver("x.sys", "valid"))
        self.assertIsNone(rootkit.evaluate_driver("x.sys", "expired"))
        unsigned = rootkit.evaluate_driver("x.sys", "no-signature")
        self.assertEqual(unsigned["rule_id"], "ROOTKIT-UNSIGNED-DRIVER")
        broken = rootkit.evaluate_driver("x.sys", "bad-digest")
        self.assertEqual(broken["rule_id"], "ROOTKIT-BAD-DRIVER-SIGNATURE")

    def test_empty_scan_is_clean(self) -> None:
        report = rootkit.scan_rootkit(include_processes=False, include_drivers=False)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
