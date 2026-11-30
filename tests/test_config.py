"""Configuration loading, validation and persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis.config import Config, Settings


class SettingsTests(unittest.TestCase):
    def test_defaults(self) -> None:
        settings = Settings()
        self.assertFalse(settings.auto_quarantine)
        self.assertEqual(settings.malicious_threshold, 70)
        self.assertEqual(settings.suspicious_threshold, 40)
        self.assertIn(r"\node_modules", settings.excluded_dirs)

    def test_from_dict_ignores_garbage(self) -> None:
        settings = Settings.from_dict("not a dict")
        self.assertEqual(settings.max_file_size_mb, 128)

    def test_from_dict_clamps_numbers(self) -> None:
        settings = Settings.from_dict(
            {
                "max_file_size_mb": 0,
                "deep_analysis_mb": 99999,
                "monitor_interval_s": 0.01,
                "malicious_threshold": 500,
                "suspicious_threshold": -5,
                "quarantine_retention_days": 0,
            }
        )
        self.assertEqual(settings.max_file_size_mb, 1)
        self.assertEqual(settings.deep_analysis_mb, 1)
        self.assertEqual(settings.monitor_interval_s, 0.5)
        self.assertEqual(settings.malicious_threshold, 100)
        self.assertEqual(settings.suspicious_threshold, 1)
        self.assertEqual(settings.quarantine_retention_days, 1)

    def test_threshold_order_is_fixed(self) -> None:
        settings = Settings(malicious_threshold=50, suspicious_threshold=80).clamp()
        self.assertLess(settings.suspicious_threshold, settings.malicious_threshold)
        self.assertEqual(settings.suspicious_threshold, 40)

    def test_deep_analysis_not_above_max(self) -> None:
        settings = Settings(max_file_size_mb=10, deep_analysis_mb=50).clamp()
        self.assertEqual(settings.deep_analysis_mb, 10)

    def test_bool_parsing(self) -> None:
        self.assertTrue(Settings.from_dict({"auto_quarantine": "yes"}).auto_quarantine)
        self.assertTrue(Settings.from_dict({"auto_quarantine": 1}).auto_quarantine)
        self.assertFalse(Settings.from_dict({"auto_quarantine": "off"}).auto_quarantine)

    def test_list_parsing(self) -> None:
        settings = Settings.from_dict(
            {"excluded_dirs": ["  a  ", "a", "", 5, "b"], "monitor_paths": "oops"}
        )
        self.assertEqual(settings.excluded_dirs, ["a", "b"])
        self.assertEqual(settings.monitor_paths, [])


class ConfigTests(unittest.TestCase):
    def test_missing_file_uses_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            config = Config(Path(temp) / "config.json")
            settings = config.load()
            self.assertTrue(settings.first_run)
            self.assertFalse(config.loaded)
            self.assertTrue(settings.monitor_paths)

    def test_save_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            config = Config(path)
            config.load()
            config.update(auto_quarantine=True, max_file_size_mb=64)
            self.assertTrue(path.is_file())
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(payload["auto_quarantine"])
            other = Config(path)
            settings = other.load()
            self.assertTrue(settings.auto_quarantine)
            self.assertEqual(settings.max_file_size_mb, 64)
            self.assertTrue(other.loaded)

    def test_update_validates(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            config = Config(Path(temp) / "config.json")
            config.load()
            settings = config.update(malicious_threshold=60, suspicious_threshold=90)
            self.assertEqual(settings.suspicious_threshold, 50)
            settings = config.update(monitor_interval_s=0.01)
            self.assertEqual(settings.monitor_interval_s, 0.5)

    def test_corrupt_file_is_quarantined(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.json"
            path.write_text("{broken", encoding="utf-8")
            config = Config(path)
            settings = config.load()
            self.assertEqual(settings.malicious_threshold, 70)
            self.assertTrue(path.with_suffix(".broken.json").is_file())
            self.assertFalse(path.exists())

    def test_reset(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            config = Config(Path(temp) / "config.json")
            config.load()
            config.update(auto_quarantine=True, max_file_size_mb=5)
            settings = config.reset()
            self.assertFalse(settings.auto_quarantine)
            self.assertEqual(settings.max_file_size_mb, 128)
            self.assertTrue(config.loaded)

    def test_as_dict(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            config = Config(Path(temp) / "config.json")
            config.load()
            data = config.as_dict()
            self.assertEqual(data["malicious_threshold"], 70)
            self.assertIsInstance(data["excluded_dirs"], list)


if __name__ == "__main__":
    unittest.main()
