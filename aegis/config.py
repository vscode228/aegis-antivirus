"""User settings for Aegis, stored as JSON.

The settings object is intentionally small and defensive: anything read from
disk is validated and clamped so a corrupt or hand-edited config can never
crash the scanner or the GUI.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .paths import CONFIG_PATH

DEFAULT_EXCLUDED_DIRS = [
    r"\Windows\WinSxS",
    r"\Windows\Installer",
    r"\Windows\servicing",
    r"\Windows\assembly",
    r"\$Recycle.Bin",
    r"\System Volume Information",
    r"\node_modules",
    r"\.git",
    r"\__pycache__",
    r"\.venv",
    r"\venv",
    r"\AppData\Local\Packages",
    r"\AppData\Local\Microsoft\Edge",
    r"\AppData\Local\Google\Chrome",
    r"\AppData\Local\Mozilla",
]

DEFAULT_EXCLUDED_EXTENSIONS = [".tmp", ".etl", ".cache", ".lock"]


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "да"}
    return default


def _as_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _as_float(value: Any, default: float, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:  # NaN
        return default
    return max(low, min(high, number))


def _as_list(value: Any, default: list[str]) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return list(default)
    out: list[str] = []
    for item in value:
        if isinstance(item, str):
            text = item.strip()
            if text and text not in out:
                out.append(text)
    return out


@dataclass
class Settings:
    """Everything the user can tune from the settings page or the CLI."""

    auto_quarantine: bool = False
    monitor_enabled: bool = False
    monitor_interval_s: float = 2.0
    monitor_paths: list[str] = field(default_factory=list)
    max_file_size_mb: int = 128
    deep_analysis_mb: int = 32
    scan_archives: bool = True
    max_archive_entries: int = 5000
    max_archive_mb: int = 512
    excluded_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_DIRS))
    excluded_extensions: list[str] = field(
        default_factory=lambda: list(DEFAULT_EXCLUDED_EXTENSIONS)
    )
    follow_symlinks: bool = False
    quarantine_retention_days: int = 30
    malicious_threshold: int = 70
    suspicious_threshold: int = 40
    keep_reports: bool = True
    confirm_quit: bool = True
    first_run: bool = True
    # -- v1.2 protection modules --------------------------------------
    realtime_enabled: bool = False
    realtime_paths: list[str] = field(default_factory=list)
    realtime_native: bool = True
    realtime_settle_s: float = 1.0
    behavior_enabled: bool = False
    behavior_interval_s: float = 3.0
    canary_enabled: bool = False
    canary_paths: list[str] = field(default_factory=list)
    web_shield_enabled: bool = True
    web_check_online: bool = False
    selfcheck_enabled: bool = True
    guard_interval_s: float = 5.0
    guard_quarantine: bool = False
    guard_behavior: bool = True
    guard_canary: bool = True
    guard_network: bool = False
    network_interval_s: float = 30.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Any) -> "Settings":
        if not isinstance(data, dict):
            return cls()
        base = cls()
        return cls(
            auto_quarantine=_as_bool(data.get("auto_quarantine"), base.auto_quarantine),
            monitor_enabled=_as_bool(data.get("monitor_enabled"), base.monitor_enabled),
            monitor_interval_s=_as_float(
                data.get("monitor_interval_s"), base.monitor_interval_s, 0.5, 60.0
            ),
            monitor_paths=_as_list(data.get("monitor_paths"), base.monitor_paths),
            max_file_size_mb=_as_int(
                data.get("max_file_size_mb"), base.max_file_size_mb, 1, 4096
            ),
            deep_analysis_mb=_as_int(
                data.get("deep_analysis_mb"), base.deep_analysis_mb, 1, 1024
            ),
            scan_archives=_as_bool(data.get("scan_archives"), base.scan_archives),
            max_archive_entries=_as_int(
                data.get("max_archive_entries"), base.max_archive_entries, 1, 100000
            ),
            max_archive_mb=_as_int(
                data.get("max_archive_mb"), base.max_archive_mb, 1, 4096
            ),
            excluded_dirs=_as_list(data.get("excluded_dirs"), base.excluded_dirs),
            excluded_extensions=_as_list(
                data.get("excluded_extensions"), base.excluded_extensions
            ),
            follow_symlinks=_as_bool(data.get("follow_symlinks"), base.follow_symlinks),
            quarantine_retention_days=_as_int(
                data.get("quarantine_retention_days"),
                base.quarantine_retention_days,
                1,
                3650,
            ),
            malicious_threshold=_as_int(
                data.get("malicious_threshold"), base.malicious_threshold, 1, 100
            ),
            suspicious_threshold=_as_int(
                data.get("suspicious_threshold"), base.suspicious_threshold, 1, 100
            ),
            keep_reports=_as_bool(data.get("keep_reports"), base.keep_reports),
            confirm_quit=_as_bool(data.get("confirm_quit"), base.confirm_quit),
            first_run=_as_bool(data.get("first_run"), base.first_run),
            realtime_enabled=_as_bool(
                data.get("realtime_enabled"), base.realtime_enabled
            ),
            realtime_paths=_as_list(
                data.get("realtime_paths"), base.realtime_paths
            ),
            realtime_native=_as_bool(
                data.get("realtime_native"), base.realtime_native
            ),
            realtime_settle_s=_as_float(
                data.get("realtime_settle_s"), base.realtime_settle_s, 0.2, 30.0
            ),
            behavior_enabled=_as_bool(
                data.get("behavior_enabled"), base.behavior_enabled
            ),
            behavior_interval_s=_as_float(
                data.get("behavior_interval_s"),
                base.behavior_interval_s,
                1.0,
                120.0,
            ),
            canary_enabled=_as_bool(
                data.get("canary_enabled"), base.canary_enabled
            ),
            canary_paths=_as_list(data.get("canary_paths"), base.canary_paths),
            web_shield_enabled=_as_bool(
                data.get("web_shield_enabled"), base.web_shield_enabled
            ),
            web_check_online=_as_bool(
                data.get("web_check_online"), base.web_check_online
            ),
            selfcheck_enabled=_as_bool(
                data.get("selfcheck_enabled"), base.selfcheck_enabled
            ),
            guard_interval_s=_as_float(
                data.get("guard_interval_s"), base.guard_interval_s, 1.0, 300.0
            ),
            guard_quarantine=_as_bool(
                data.get("guard_quarantine"), base.guard_quarantine
            ),
            guard_behavior=_as_bool(
                data.get("guard_behavior"), base.guard_behavior
            ),
            guard_canary=_as_bool(data.get("guard_canary"), base.guard_canary),
            guard_network=_as_bool(
                data.get("guard_network"), base.guard_network
            ),
            network_interval_s=_as_float(
                data.get("network_interval_s"),
                base.network_interval_s,
                5.0,
                3600.0,
            ),
        ).clamp()

    def clamp(self) -> "Settings":
        """Keep the two thresholds in a sane order."""
        if self.suspicious_threshold >= self.malicious_threshold:
            self.suspicious_threshold = max(1, self.malicious_threshold - 10)
        if self.deep_analysis_mb > self.max_file_size_mb:
            self.deep_analysis_mb = self.max_file_size_mb
        return self


class Config:
    """Thread-safe JSON config with atomic saves."""

    def __init__(self, path: Path | str = CONFIG_PATH):
        self.path = Path(path)
        self._lock = threading.RLock()
        self.settings = Settings()
        self.loaded = False

    def load(self) -> Settings:
        with self._lock:
            self.settings = Settings()
            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    self.settings = Settings.from_dict(raw).clamp()
                    self.loaded = True
                except (OSError, ValueError, UnicodeDecodeError):
                    # Keep the broken file for debugging, fall back to defaults.
                    try:
                        self.path.replace(self.path.with_suffix(".broken.json"))
                    except OSError:
                        pass
                    self.settings = Settings()
            self._fill_defaults()
            return self.settings

    def _fill_defaults(self) -> None:
        if not self.settings.monitor_paths:
            home = Path.home()
            self.settings.monitor_paths = [
                str(home / "Downloads"),
                str(home / "Desktop"),
            ]
        if not self.settings.realtime_paths:
            self.settings.realtime_paths = list(self.settings.monitor_paths)

    def save(self) -> None:
        with self._lock:
            self.settings.clamp()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            payload = json.dumps(
                self.settings.to_dict(), ensure_ascii=False, indent=2, sort_keys=True
            )
            tmp.write_text(payload + "\n", encoding="utf-8")
            tmp.replace(self.path)
            self.loaded = True

    def update(self, **changes: Any) -> Settings:
        with self._lock:
            merged = self.settings.to_dict()
            merged.update(changes)
            self.settings = Settings.from_dict(merged).clamp()
            self._fill_defaults()
            self.save()
            return self.settings

    def reset(self) -> Settings:
        with self._lock:
            self.settings = Settings()
            self._fill_defaults()
            self.save()
            return self.settings

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return self.settings.to_dict()
