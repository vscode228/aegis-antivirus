"""Optional YARA rule support.

``yara-python`` is an optional dependency.  Aegis keeps working without it and
simply reports that the engine is unavailable.  Rules are read from the
bundled ``signatures/yara`` directory and from the user directory
``%LOCALAPPDATA%/Aegis/signatures/yara``.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Iterable

from . import paths


class YaraEngine:
    def __init__(self, rule_dirs: Iterable[str | Path] | None = None):
        self.rule_dirs = [
            Path(item)
            for item in (
                rule_dirs
                if rule_dirs is not None
                else (
                    paths.SIGNATURES_DIR / "yara",
                    paths.USER_SIGNATURES_DIR / "yara",
                )
            )
        ]
        self._lock = threading.RLock()
        self._rules: Any = None
        self._errors: list[str] = []
        self._files: list[str] = []
        self.available = False
        try:
            import yara  # type: ignore

            self._module = yara
            self.available = True
        except Exception:
            self._module = None
        self.reload()

    def rule_files(self) -> list[Path]:
        found: list[Path] = []
        for directory in self.rule_dirs:
            if not directory.is_dir():
                continue
            for path in sorted(directory.rglob("*")):
                if path.suffix.lower() in {".yar", ".yara"} and path.is_file():
                    found.append(path)
        return found

    def reload(self) -> dict[str, Any]:
        with self._lock:
            self._errors = []
            self._files = []
            self._rules = None
            if not self.available:
                return self.status()
            files = self.rule_files()
            if not files:
                return self.status()
            mapping = {str(path): str(path) for path in files}
            try:
                self._rules = self._module.compile(filepaths=mapping)
                self._files = [str(path) for path in files]
            except Exception as exc:
                self._errors.append(str(exc))
            return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "rules": len(self._files),
            "files": list(self._files),
            "errors": list(self._errors),
        }

    def match(self, data: bytes, *, timeout: int = 5) -> list[dict[str, Any]]:
        if not data or not self.available or self._rules is None:
            return []
        try:
            matches = self._rules.match(data=data, timeout=timeout)
        except Exception as exc:
            with self._lock:
                self._errors = [str(exc)]
            return []
        results: list[dict[str, Any]] = []
        for match in matches:
            meta = dict(getattr(match, "meta", {}) or {})
            score = meta.get("score", 60)
            try:
                score = max(1, min(100, int(score)))
            except (TypeError, ValueError):
                score = 60
            severity = str(meta.get("severity") or "high").lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "high"
            tags = ",".join(getattr(match, "tags", []) or [])
            strings = getattr(match, "strings", []) or []
            evidence = ""
            if strings:
                first = strings[0]
                try:
                    evidence = first[2].decode("utf-8", "replace")[:160]
                except Exception:
                    evidence = str(first)[:160]
            results.append(
                {
                    "rule": str(getattr(match, "rule", "yara_rule")),
                    "namespace": str(getattr(match, "namespace", "")),
                    "severity": severity,
                    "score": score,
                    "description": str(meta.get("description") or tags or "YARA match"),
                    "evidence": evidence,
                    "technique": str(meta.get("technique") or ""),
                }
            )
        return results
