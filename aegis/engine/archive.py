"""Archive inspection: ZIP contents, path traversal, bombs and nested files.

Only ZIP can be read with the standard library. RAR/7z/CAB/ISO are detected
and reported as "not inspected" instead of silently passing as clean.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..models import Finding

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".docx", ".xlsx", ".pptx", ".odt", ".epub", ".apk",
    ".rar", ".7z", ".cab", ".iso", ".gz", ".tar", ".bz2", ".xz",
}
RISKY_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".lnk", ".msi", ".msp", ".jar", ".py", ".reg", ".docm", ".xlsm", ".pptm",
}
NESTED_LIMIT_BYTES = 8 * 1024 * 1024
NESTED_MAX_FILES = 20

_DRIVE = re.compile(r"^[A-Za-z]:")


@dataclass
class ArchiveReport:
    kind: str = ""
    entries: int = 0
    total_uncompressed: int = 0
    max_ratio: float = 0.0
    encrypted: bool = False
    nested: list[tuple[str, bytes]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str = ""

    @property
    def is_archive(self) -> bool:
        return bool(self.kind)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "entries": self.entries,
            "total_uncompressed": self.total_uncompressed,
            "max_ratio": round(self.max_ratio, 2),
            "encrypted": self.encrypted,
            "nested": [name for name, _ in self.nested],
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }


def detect_archive(data: bytes) -> str:
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:4] == b"MSCF":
        return "cab"
    if data[:2] == b"BZ":
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    return ""


def _finding(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str,
    evidence: str,
    technique: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        name=name,
        severity=severity,
        score=score,
        description=description,
        evidence=evidence[:200],
        technique=technique,
    )


def _safe_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return False
    if _DRIVE.match(name):
        return False
    parts = re.split(r"[\\/]", name)
    return ".." not in parts


def inspect_archive(
    data: bytes,
    *,
    label: str = "",
    max_entries: int = 500,
    max_uncompressed_mb: int = 64,
    extract_nested: bool = True,
) -> ArchiveReport:
    """Inspect archive bytes. Returns an empty report for non-archives."""
    report = ArchiveReport()
    kind = detect_archive(data)
    if not kind:
        return report
    report.kind = kind

    if kind != "zip":
        report.findings.append(
            _finding(
                "ARCH-UNSUPPORTED",
                "Архив не проверен",
                "low",
                5,
                "Формат архива не поддерживается встроенным анализатором.",
                f"{label or 'archive'}: {kind}",
                "T1560.001",
            )
        )
        return report

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            report.entries = len(infos)
            if len(infos) > max_entries:
                report.findings.append(
                    _finding(
                        "ARCH-TOO-MANY",
                        "Слишком много файлов в архиве",
                        "medium",
                        15,
                        "Архив содержит больше файлов, чем разрешено анализировать.",
                        f"{len(infos)} > {max_entries}",
                        "T1499",
                    )
                )

            total = 0
            max_ratio = 0.0
            nested_count = 0
            for info in infos[:max_entries]:
                if info.is_dir():
                    continue
                total += info.file_size
                if not _safe_name(info.filename):
                    report.findings.append(
                        _finding(
                            "ARCH-TRAVERSAL",
                            "Небезопасный путь внутри архива",
                            "high",
                            35,
                            "Имя файла может выйти за пределы папки распаковки.",
                            info.filename,
                            "T1036",
                        )
                    )
                if info.flag_bits & 0x1:
                    report.encrypted = True
                if info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    max_ratio = max(max_ratio, ratio)
                suffix = Path(info.filename).suffix.lower()
                if suffix in RISKY_EXTENSIONS:
                    report.findings.append(
                        _finding(
                            "ARCH-EXECUTABLE",
                            "Исполняемый файл внутри архива",
                            "low",
                            8,
                            "Содержимое архива стоит проверить отдельно.",
                            info.filename,
                            "T1204.002",
                        )
                    )
                    if (
                        extract_nested
                        and nested_count < NESTED_MAX_FILES
                        and info.file_size <= NESTED_LIMIT_BYTES
                        and not (info.flag_bits & 0x1)
                    ):
                        try:
                            payload = archive.read(info)
                        except (RuntimeError, OSError, zipfile.BadZipFile):
                            payload = b""
                        if payload:
                            report.nested.append((info.filename, payload))
                            nested_count += 1
            report.total_uncompressed = total
            report.max_ratio = max_ratio

            if report.encrypted:
                report.findings.append(
                    _finding(
                        "ARCH-ENCRYPTED",
                        "Зашифрованный архив",
                        "medium",
                        18,
                        "Содержимое нельзя проверить без пароля.",
                        label or "encrypted zip",
                        "T1560.001",
                    )
                )
            bomb = total > max_uncompressed_mb * 1024 * 1024 or (
                max_ratio > 100 and total > 10 * 1024 * 1024
            )
            if bomb:
                report.findings.append(
                    _finding(
                        "ARCH-BOMB",
                        "Возможная zip-бомба",
                        "high",
                        30,
                        "Архив распаковывается в несоразмерно большой объём данных.",
                        f"{total} байт, ratio {max_ratio:.1f}",
                        "T1499",
                    )
                )
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError) as exc:
        report.error = str(exc)
        report.findings.append(
            _finding(
                "ARCH-BROKEN",
                "Повреждённый архив",
                "low",
                5,
                "ZIP не удалось прочитать.",
                str(exc)[:160],
                "",
            )
        )
    return report
