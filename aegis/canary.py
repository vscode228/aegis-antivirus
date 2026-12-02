"""Ransomware canary files.

Mainstream antiviruses place harmless decoy documents in user folders. If a
ransomware encrypts or deletes them, Aegis notices immediately and can warn the
user before the whole profile is lost.

Canaries are ordinary files with random names. The manifest stores their hash
and size; verification is read-only and cheap. Nothing is ever decrypted or
uploaded.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .paths import BASE_DIR, ensure_dirs

MANIFEST_VERSION = 1
CANARY_PREFIX = "aegis_canary_"
DEFAULT_EXTENSIONS = (".docx", ".xlsx", ".pdf", ".txt")


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_canary_paths() -> list[str]:
    home = Path.home()
    candidates = [
        home / "Documents",
        home / "Desktop",
        home / "Downloads",
        home / "Pictures",
    ]
    out: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate.is_dir():
            continue
        path = os.path.abspath(str(candidate))
        key = os.path.normcase(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


@dataclass
class CanaryFile:
    path: str
    sha256: str
    size: int
    created_at: float = field(default_factory=time.time)
    token: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "created_at": self.created_at,
            "token": self.token,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CanaryFile":
        return cls(
            path=str(data.get("path", "")),
            sha256=str(data.get("sha256", "")),
            size=int(data.get("size", 0)),
            created_at=float(data.get("created_at", 0.0)),
            token=str(data.get("token", "")),
        )


@dataclass
class CanaryAlert:
    path: str
    kind: str
    severity: str = "critical"
    detail: str = ""
    ts: float = field(default_factory=time.time)

    @property
    def title(self) -> str:
        return {
            "missing": "Canary-файл удалён",
            "modified": "Canary-файл изменён",
            "error": "Ошибка проверки canary",
        }.get(self.kind, "Аномалия canary")

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "ts": self.ts,
        }


class CanaryManager:
    """Install, verify and remove ransomware decoy files."""

    def __init__(
        self,
        manifest_path: Path | str | None = None,
        *,
        paths: Iterable[str] | None = None,
        lock: threading.RLock | None = None,
    ):
        ensure_dirs()
        self.manifest_path = Path(manifest_path or (BASE_DIR / "canary.json"))
        self.paths = [os.path.abspath(path) for path in (paths or []) if path]
        self._lock = lock or threading.RLock()
        self.files: list[CanaryFile] = []
        self.last_check = 0.0
        self.last_alerts: list[CanaryAlert] = []

    # -- manifest ------------------------------------------------------
    def load(self) -> bool:
        with self._lock:
            try:
                payload = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, UnicodeDecodeError):
                self.files = []
                return False
            items = payload.get("files") if isinstance(payload, dict) else None
            if not isinstance(items, list):
                self.files = []
                return False
            self.files = [
                CanaryFile.from_dict(item)
                for item in items
                if isinstance(item, dict) and item.get("path")
            ]
            return True

    def save(self) -> None:
        with self._lock:
            self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": MANIFEST_VERSION,
                "updated_at": time.time(),
                "files": [item.to_dict() for item in self.files],
            }
            tmp = self.manifest_path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            tmp.replace(self.manifest_path)

    # -- lifecycle -----------------------------------------------------
    def install(
        self, paths: Iterable[str] | None = None, *, force: bool = False
    ) -> list[CanaryFile]:
        """Create one canary per directory; keep existing valid ones."""
        with self._lock:
            if not self.files:
                self.load()
            targets = [
                os.path.abspath(path) for path in (paths or self.paths) if path
            ]
            if not targets:
                targets = default_canary_paths()
            if not force:
                verified = {item.path for item in self.files if self._verify_file(item) is None}
            else:
                verified = set()
            existing_dirs = {os.path.dirname(item.path) for item in self.files}
            created: list[CanaryFile] = []
            for directory in targets:
                if not os.path.isdir(directory):
                    continue
                if not force and directory in existing_dirs:
                    continue
                token = secrets.token_hex(8)
                extension = DEFAULT_EXTENSIONS[len(self.files) % len(DEFAULT_EXTENSIONS)]
                name = f"{CANARY_PREFIX}{token}{extension}"
                path = os.path.join(directory, name)
                body = self._body(token, extension)
                try:
                    with open(path, "xb") as handle:
                        handle.write(body)
                except (OSError, FileExistsError):
                    continue
                item = CanaryFile(
                    path=os.path.abspath(path),
                    sha256=hashlib.sha256(body).hexdigest(),
                    size=len(body),
                    token=token,
                )
                self.files.append(item)
                created.append(item)
            if created:
                self.save()
            return created

    @staticmethod
    def _body(token: str, extension: str) -> bytes:
        if extension == ".pdf":
            return (
                b"%PDF-1.4\n% Aegis canary file. Do not edit.\n"
                + token.encode("ascii")
                + b"\n%%EOF\n"
            )
        text = (
            "Aegis canary file. Do not edit or delete.\n"
            f"token: {token}\n"
            "This harmless decoy detects ransomware activity.\n"
        )
        return text.encode("utf-8")

    def _verify_file(self, item: CanaryFile) -> CanaryAlert | None:
        try:
            st = os.stat(item.path)
        except FileNotFoundError:
            return CanaryAlert(
                path=item.path,
                kind="missing",
                detail="Файл-приманка исчез — возможна активность ransomware.",
            )
        except OSError as exc:
            return CanaryAlert(path=item.path, kind="error", detail=str(exc)[:200])
        if int(st.st_size) != item.size:
            return CanaryAlert(
                path=item.path,
                kind="modified",
                detail=f"Размер изменился: {item.size} -> {st.st_size}.",
            )
        try:
            digest = _hash_file(item.path)
        except OSError as exc:
            return CanaryAlert(path=item.path, kind="error", detail=str(exc)[:200])
        if digest != item.sha256:
            return CanaryAlert(
                path=item.path,
                kind="modified",
                detail="Хеш не совпадает — файл перезаписан.",
            )
        return None

    def verify(self) -> list[CanaryAlert]:
        with self._lock:
            if not self.files:
                self.load()
            alerts: list[CanaryAlert] = []
            for item in self.files:
                alert = self._verify_file(item)
                if alert is not None:
                    alerts.append(alert)
            self.last_check = time.time()
            self.last_alerts = alerts
            return alerts

    def remove(self, *, delete_files: bool = True) -> int:
        with self._lock:
            removed = 0
            if delete_files:
                for item in self.files:
                    try:
                        os.unlink(item.path)
                        removed += 1
                    except OSError:
                        continue
            self.files = []
            try:
                self.manifest_path.unlink()
            except OSError:
                pass
            return removed

    def status(self) -> dict[str, Any]:
        with self._lock:
            if not self.files:
                self.load()
            present = 0
            missing = 0
            for item in self.files:
                if os.path.exists(item.path):
                    present += 1
                else:
                    missing += 1
            return {
                "installed": len(self.files),
                "present": present,
                "missing": missing,
                "paths": sorted({os.path.dirname(item.path) for item in self.files}),
                "manifest": str(self.manifest_path),
                "last_check": self.last_check,
                "alerts": [alert.to_dict() for alert in self.last_alerts],
            }
