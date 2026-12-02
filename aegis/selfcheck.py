"""Self-check and tamper detection.

An antivirus must be able to answer one uncomfortable question: "is my own
installation still intact?". Aegis stores a signed-by-hash manifest of its code
and signature files, then verifies it on demand. The check also covers the
database, the signature store, the canary manifest and the config file.

The manifest is plain JSON with SHA-256 hashes. It is not a security boundary
against a local administrator (nothing in user space is), but it reliably
detects silent modification, truncation and missing files.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .paths import BASE_DIR, CONFIG_PATH, SIGNATURES_DIR, ensure_dirs

MANIFEST_VERSION = 1
MANIFEST_PATH = BASE_DIR / "selfcheck.json"
INCLUDE_SUFFIXES = {
    ".py", ".json", ".txt", ".md", ".toml", ".cfg", ".ini", ".ico", ".png",
    ".jpg", ".jpeg", ".svg", ".exe",
}
SKIP_PARTS = {
    "__pycache__", ".git", ".hg", ".svn", "build", "dist", "node_modules",
    "reports", "quarantine", "logs", ".venv", "venv", "__pypackages__",
}
SKIP_SUFFIXES = {".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".tmp", ".log", ".etl"}


@dataclass
class SelfCheckItem:
    name: str
    status: str
    detail: str = ""
    severity: str = "info"
    rule_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "severity": self.severity,
            "rule_id": self.rule_id,
        }


@dataclass
class SelfCheckReport:
    items: list[SelfCheckItem] = field(default_factory=list)
    generated_at: float = field(default_factory=time.time)
    manifest_path: str = ""
    watch_paths: list[str] = field(default_factory=list)

    @property
    def failures(self) -> list[SelfCheckItem]:
        return [item for item in self.items if item.status == "fail"]

    @property
    def warnings(self) -> list[SelfCheckItem]:
        return [item for item in self.items if item.status == "warn"]

    @property
    def ok(self) -> bool:
        return not self.failures

    @property
    def status(self) -> str:
        if self.failures:
            return "fail"
        if self.warnings:
            return "warn"
        return "ok"

    def add(self, item: SelfCheckItem) -> None:
        self.items.append(item)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "generated_at": self.generated_at,
            "manifest_path": self.manifest_path,
            "watch_paths": self.watch_paths,
            "failures": len(self.failures),
            "warnings": len(self.warnings),
            "items": [item.to_dict() for item in self.items],
        }

    def summary_text(self) -> str:
        checked = len(self.items)
        failed = len(self.failures)
        warned = len(self.warnings)
        if failed:
            return f"Самопроверка: {failed} провалов, {warned} предупреждений из {checked}."
        if warned:
            return f"Самопроверка: OK, {warned} предупреждений из {checked}."
        return f"Самопроверка: все {checked} проверок пройдены."


def default_watch_paths() -> list[str]:
    package = Path(__file__).resolve().parent
    candidates = [package, SIGNATURES_DIR]
    for name in ("run_gui.py", "run_cli.py", "pyproject.toml"):
        candidate = package.parent / name
        if candidate.is_file():
            candidates.append(candidate)
    out: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            path = os.path.abspath(str(candidate))
        except OSError:
            continue
        if not os.path.exists(path):
            continue
        key = os.path.normcase(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _skip(path: Path, root: Path) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        relative = path
    if any(part.lower() in SKIP_PARTS for part in relative.parts):
        return True
    if path.suffix.lower() in SKIP_SUFFIXES:
        return True
    return False


def _iter_files(paths: Iterable[str]) -> Iterable[Path]:
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            if path.suffix.lower() in INCLUDE_SUFFIXES:
                yield path
            continue
        if not path.is_dir():
            continue
        for item in sorted(path.rglob("*")):
            if not item.is_file():
                continue
            if _skip(item, path):
                continue
            if item.suffix.lower() not in INCLUDE_SUFFIXES:
                continue
            yield item


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(paths: Iterable[str] | None = None) -> dict[str, Any]:
    watch = [os.path.abspath(path) for path in (paths or default_watch_paths())]
    files: dict[str, dict[str, Any]] = {}
    for item in _iter_files(watch):
        try:
            stat = item.stat()
            digest = _hash_file(item)
        except OSError:
            continue
        key = os.path.abspath(str(item))
        files[key] = {"sha256": digest, "size": int(stat.st_size)}
    return {
        "version": MANIFEST_VERSION,
        "created_at": time.time(),
        "watch_paths": watch,
        "files": files,
    }


def write_manifest(
    manifest: dict[str, Any], path: Path | str | None = None
) -> Path:
    target = Path(path or MANIFEST_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    tmp.replace(target)
    return target


def load_manifest(path: Path | str | None = None) -> dict[str, Any] | None:
    target = Path(path or MANIFEST_PATH)
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
        return None
    return payload


def init_manifest(
    paths: Iterable[str] | None = None, path: Path | str | None = None
) -> tuple[Path, dict[str, Any]]:
    manifest = build_manifest(paths)
    target = write_manifest(manifest, path)
    return target, manifest


def _verify_manifest(
    manifest: dict[str, Any], report: SelfCheckReport
) -> None:
    files = manifest.get("files") or {}
    if not isinstance(files, dict):
        report.add(
            SelfCheckItem(
                "Целостность файлов",
                "fail",
                "Манифест повреждён.",
                "high",
                "SELF-MANIFEST-BROKEN",
            )
        )
        return
    missing: list[str] = []
    changed: list[str] = []
    for raw, expected in files.items():
        path = Path(str(raw))
        if not isinstance(expected, dict):
            continue
        if not path.is_file():
            missing.append(str(path))
            continue
        try:
            stat = path.stat()
            if int(stat.st_size) != int(expected.get("size", -1)):
                changed.append(str(path))
                continue
            if _hash_file(path) != expected.get("sha256"):
                changed.append(str(path))
        except OSError:
            missing.append(str(path))
    if changed:
        report.add(
            SelfCheckItem(
                "Целостность файлов",
                "fail",
                "Изменены: " + "; ".join(os.path.basename(item) for item in changed[:6]),
                "critical",
                "SELF-FILE-CHANGED",
            )
        )
    if missing:
        report.add(
            SelfCheckItem(
                "Целостность файлов",
                "fail",
                "Отсутствуют: " + "; ".join(os.path.basename(item) for item in missing[:6]),
                "high",
                "SELF-FILE-MISSING",
            )
        )
    if not changed and not missing:
        report.add(
            SelfCheckItem(
                "Целостность файлов",
                "ok",
                f"{len(files)} файлов совпадают с эталоном.",
                "info",
                "SELF-FILES-OK",
            )
        )

    watch = manifest.get("watch_paths") or report.watch_paths or default_watch_paths()
    known = {os.path.normcase(os.path.abspath(str(item))) for item in files}
    extra: list[str] = []
    for item in _iter_files(watch):
        key = os.path.normcase(os.path.abspath(str(item)))
        if key not in known:
            extra.append(str(item))
    if extra:
        report.add(
            SelfCheckItem(
                "Новые файлы",
                "warn",
                "В каталогах программы появились файлы: "
                + "; ".join(os.path.basename(item) for item in extra[:6]),
                "medium",
                "SELF-EXTRA-FILES",
            )
        )


def self_check(
    *,
    storage: Any = None,
    signatures: Any = None,
    manifest_path: Path | str | None = None,
    watch_paths: Iterable[str] | None = None,
    check_canary: bool = True,
) -> SelfCheckReport:
    ensure_dirs()
    watch = [os.path.abspath(path) for path in (watch_paths or default_watch_paths())]
    report = SelfCheckReport(
        manifest_path=str(Path(manifest_path or MANIFEST_PATH)),
        watch_paths=watch,
    )
    manifest = load_manifest(manifest_path)
    if manifest is None:
        report.add(
            SelfCheckItem(
                "Эталон файлов",
                "warn",
                "Манифест не создан. Запусти selfcheck --init после обновления.",
                "medium",
                "SELF-NO-MANIFEST",
            )
        )
    else:
        _verify_manifest(manifest, report)

    if storage is not None:
        try:
            integrity = storage.integrity_check()
        except Exception as exc:
            integrity = f"ошибка: {exc}"
        ok = integrity == "ok"
        report.add(
            SelfCheckItem(
                "База данных",
                "ok" if ok else "fail",
                str(integrity)[:200],
                "info" if ok else "high",
                "SELF-DB",
            )
        )

    if signatures is not None:
        try:
            stats = signatures.stats()
        except Exception as exc:
            stats = {"rules": 0, "errors": [str(exc)]}
        rules = int(stats.get("rules") or 0)
        errors = list(stats.get("errors") or [])
        if rules <= 0:
            report.add(
                SelfCheckItem(
                    "Сигнатуры",
                    "fail",
                    "Не загружено ни одного правила.",
                    "high",
                    "SELF-SIGNATURES-EMPTY",
                )
            )
        elif errors:
            report.add(
                SelfCheckItem(
                    "Сигнатуры",
                    "warn",
                    f"{rules} правил, ошибки: {'; '.join(errors[:3])}",
                    "medium",
                    "SELF-SIGNATURES-WARN",
                )
            )
        else:
            report.add(
                SelfCheckItem(
                    "Сигнатуры",
                    "ok",
                    f"{rules} правил, версия {stats.get('version', '?')}.",
                    "info",
                    "SELF-SIGNATURES-OK",
                )
            )

    if check_canary:
        try:
            from .canary import CanaryManager

            status = CanaryManager().status()
        except Exception as exc:
            status = {"installed": 0, "missing": 0, "error": str(exc)}
        installed = int(status.get("installed") or 0)
        missing = int(status.get("missing") or 0)
        if missing:
            report.add(
                SelfCheckItem(
                    "Canary-файлы",
                    "fail",
                    f"{missing} приманок исчезло.",
                    "critical",
                    "SELF-CANARY-MISSING",
                )
            )
        elif installed:
            report.add(
                SelfCheckItem(
                    "Canary-файлы",
                    "ok",
                    f"{installed} приманок на месте.",
                    "info",
                    "SELF-CANARY-OK",
                )
            )
        else:
            report.add(
                SelfCheckItem(
                    "Canary-файлы",
                    "warn",
                    "Приманки не установлены.",
                    "low",
                    "SELF-CANARY-EMPTY",
                )
            )

    try:
        if CONFIG_PATH.is_file():
            json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        report.add(
            SelfCheckItem(
                "Конфигурация",
                "ok",
                str(CONFIG_PATH),
                "info",
                "SELF-CONFIG",
            )
        )
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        report.add(
            SelfCheckItem(
                "Конфигурация",
                "warn",
                f"Файл настроек не читается: {exc}",
                "low",
                "SELF-CONFIG-WARN",
            )
        )

    report.add(
        SelfCheckItem(
            "Python",
            "ok",
            sys.version.split()[0],
            "info",
            "SELF-PYTHON",
        )
    )
    return report
