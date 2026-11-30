"""Filesystem locations used by Aegis (works both from source and PyInstaller)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "Aegis"

BASE_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / APP_DIR_NAME
DB_PATH = BASE_DIR / "aegis.db"
CONFIG_PATH = BASE_DIR / "config.json"
QUARANTINE_DIR = BASE_DIR / "quarantine"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
USER_SIGNATURES_DIR = BASE_DIR / "signatures"


def resource_path(relative: str) -> Path:
    """Resolve a bundled resource both in source runs and in a PyInstaller exe."""
    bundle = getattr(sys, "_MEIPASS", None)
    root = Path(bundle) if bundle else Path(__file__).resolve().parent.parent
    return root / relative


def _signatures_dir() -> Path:
    """Locate bundled signatures in source, PyInstaller and installed layouts."""
    candidates = [resource_path("signatures")]
    if not getattr(sys, "_MEIPASS", None):
        candidates.append(Path(sys.prefix) / "share" / "aegis" / "signatures")
        candidates.append(Path(__file__).resolve().parent / "signatures")
    for candidate in candidates:
        if (candidate / "core.json").is_file():
            return candidate
    return candidates[0]


SIGNATURES_DIR = _signatures_dir()


def ensure_dirs() -> None:
    for path in (
        BASE_DIR,
        QUARANTINE_DIR,
        REPORTS_DIR,
        LOGS_DIR,
        USER_SIGNATURES_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)


def default_report_path(scan_id: int, suffix: str = "html") -> Path:
    return REPORTS_DIR / f"scan-{scan_id}.{suffix}"
