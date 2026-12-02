"""Configuration tests for the v1.2 protection modules."""

from __future__ import annotations

import unittest

from aegis.config import Settings


class ProtectionSettingsTests(unittest.TestCase):
    def test_defaults_are_off(self) -> None:
        settings = Settings()
        self.assertFalse(settings.realtime_enabled)
        self.assertFalse(settings.behavior_enabled)
        self.assertFalse(settings.canary_enabled)
        self.assertTrue(settings.web_shield_enabled)
        self.assertTrue(settings.selfcheck_enabled)
        self.assertTrue(settings.realtime_native)
        self.assertFalse(settings.guard_quarantine)

    def test_from_dict_parses_protection_fields(self) -> None:
        settings = Settings.from_dict(
            {
                "realtime_enabled": "true",
                "behavior_enabled": 1,
                "canary_enabled": "on",
                "realtime_paths": ["C:\\Temp", "C:\\Temp", ""],
                "canary_paths": ["C:\\Docs"],
                "behavior_interval_s": 0.1,
                "realtime_settle_s": 999,
                "guard_quarantine": "yes",
                "web_check_online": "no",
            }
        )
        self.assertTrue(settings.realtime_enabled)
        self.assertTrue(settings.behavior_enabled)
        self.assertTrue(settings.canary_enabled)
        self.assertEqual(settings.realtime_paths, ["C:\\Temp"])
        self.assertEqual(settings.canary_paths, ["C:\\Docs"])
        self.assertEqual(settings.behavior_interval_s, 1.0)
        self.assertEqual(settings.realtime_settle_s, 30.0)
        self.assertTrue(settings.guard_quarantine)
        self.assertFalse(settings.web_check_online)

    def test_protection_fields_survive_dict_roundtrip(self) -> None:
        original = Settings(
            realtime_enabled=True,
            realtime_native=False,
            behavior_enabled=True,
            canary_enabled=True,
            canary_paths=["C:\\Docs"],
            guard_interval_s=12.0,
            guard_behavior=False,
            guard_canary=False,
        )
        restored = Settings.from_dict(original.to_dict())
        self.assertTrue(restored.realtime_enabled)
        self.assertFalse(restored.realtime_native)
        self.assertTrue(restored.behavior_enabled)
        self.assertTrue(restored.canary_enabled)
        self.assertEqual(restored.canary_paths, ["C:\\Docs"])
        self.assertEqual(restored.guard_interval_s, 12.0)
        self.assertFalse(restored.guard_behavior)
        self.assertFalse(restored.guard_canary)


if __name__ == "__main__":
    unittest.main()
