"""Archive inspection: ZIP, TAR, gzip, bzip2 and xz contents.

The analyser never extracts to disk. It walks entries in memory, reports path
traversal, decompression bombs, encrypted members and risky executables, and
hands small nested payloads back to the scanner for a second pass.

Formats without a stdlib reader (RAR, 7z, CAB, ISO) are reported as
"not inspected" instead of silently passing as clean.
"""

from __future__ import annotations

import bz2
import io
import lzma
import os
import re
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..models import Finding

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".docx", ".xlsx", ".pptx", ".odt", ".epub", ".apk",
    ".rar", ".7z", ".cab", ".iso", ".gz", ".tgz", ".tar", ".bz2", ".tbz2",
    ".xz", ".txz",
}
# Binary payloads that can execute directly.  Source files such as ``.py`` and
# ``.js`` are intentionally absent: an ordinary source archive must not look
# like a malware drop just because it contains code.
BINARY_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".lnk", ".msi", ".msp", ".jar",
}
ACTIVE_SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
}
RISKY_EXTENSIONS = BINARY_EXTENSIONS | ACTIVE_SCRIPT_EXTENSIONS
NESTED_LIMIT_BYTES = 8 * 1024 * 1024
NESTED_MAX_FILES = 20
SUPPORTED_KINDS = {"zip", "tar", "gzip", "bzip2", "xz"}

# A normal installer or game archive can easily hold hundreds of megabytes at
# a modest compression ratio.  Only extreme ratios belong in the bomb class;
# a plain size overrun is reported as an informational analysis limit.
BOMB_MIN_TOTAL = 8 * 1024 * 1024
BOMB_RATIO = 500.0
MB = 1024 * 1024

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


def _risky(name: str) -> bool:
    return Path(name).suffix.lower() in RISKY_EXTENSIONS


def _entry_kind(name: str) -> str:
    suffix = Path(name).suffix.lower()
    if suffix in BINARY_EXTENSIONS:
        return "binary"
    if suffix in ACTIVE_SCRIPT_EXTENSIONS:
        return "script"
    return ""


def _unsupported_finding(label: str, kind: str) -> Finding:
    return _finding(
        "ARCH-UNSUPPORTED",
        "Архив не проверен",
        "low",
        5,
        "Формат архива не поддерживается встроенным анализатором.",
        f"{label or 'archive'}: {kind}",
        "T1560.001",
    )


def _add_entry_findings(report: ArchiveReport, name: str) -> None:
    """Per-entry checks that must stay individual (currently traversal)."""
    if not _safe_name(name):
        report.findings.append(
            _finding(
                "ARCH-TRAVERSAL",
                "Небезопасный путь внутри архива",
                "high",
                35,
                "Имя файла может выйти за пределы папки распаковки.",
                name,
                "T1036",
            )
        )


def _add_aggregate_findings(
    report: ArchiveReport, binaries: list[str], scripts: list[str]
) -> None:
    """Report executable/script contents once per archive.

    A distribution may contain dozens of executables; repeating the same
    low-severity finding for every entry floods the UI and inflates the score
    through the accumulation bonus.
    """
    if binaries:
        sample = ", ".join(binaries[:6])
        if len(binaries) > 6:
            sample += f" и ещё {len(binaries) - 6}"
        report.findings.append(
            _finding(
                "ARCH-EXECUTABLE",
                "Исполняемые файлы внутри архива",
                "low",
                8,
                f"В архиве {len(binaries)} исполняемых файлов; каждый проверяется отдельно.",
                sample,
                "T1204.002",
            )
        )
    if scripts:
        sample = ", ".join(scripts[:6])
        if len(scripts) > 6:
            sample += f" и ещё {len(scripts) - 6}"
        report.findings.append(
            _finding(
                "ARCH-SCRIPT",
                "Скрипты внутри архива",
                "info",
                0,
                f"В архиве {len(scripts)} скриптов — обычное содержимое проектов и установщиков.",
                sample,
                "T1059",
            )
        )


def _inspect_zip(
    data: bytes,
    report: ArchiveReport,
    *,
    label: str,
    max_entries: int,
    max_uncompressed_mb: int,
    extract_nested: bool,
) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            report.entries = len(infos)
            if len(infos) > max_entries:
                report.findings.append(
                    _finding(
                        "ARCH-TOO-MANY",
                        "Архив проверен не полностью",
                        "low",
                        5,
                        "Файлов больше лимита анализа; оставшаяся часть не проверялась.",
                        f"{len(infos)} > {max_entries}",
                        "T1499",
                    )
                )
            total = 0
            max_ratio = 0.0
            nested_count = 0
            binaries: list[str] = []
            scripts: list[str] = []
            for info in infos[:max_entries]:
                if info.is_dir():
                    continue
                total += info.file_size
                ratio = 0.0
                if info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    max_ratio = max(max_ratio, ratio)
                _add_entry_findings(report, info.filename)
                kind = _entry_kind(info.filename)
                if kind == "binary":
                    binaries.append(info.filename)
                elif kind == "script":
                    scripts.append(info.filename)
                if info.flag_bits & 0x1:
                    report.encrypted = True
                if (
                    extract_nested
                    and _risky(info.filename)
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
            _add_aggregate_findings(report, binaries, scripts)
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
            if max_ratio >= BOMB_RATIO and total >= BOMB_MIN_TOTAL:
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
            elif total > max_uncompressed_mb * MB:
                report.findings.append(
                    _finding(
                        "ARCH-LARGE",
                        "Большой распакованный объём",
                        "info",
                        0,
                        "Архив больше лимита полной проверки; это обычное дело для игр и установщиков.",
                        f"{total} байт > {max_uncompressed_mb} МБ",
                        "",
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


def _inspect_tar(
    data: bytes,
    report: ArchiveReport,
    *,
    label: str,
    max_entries: int,
    max_uncompressed_mb: int,
    extract_nested: bool,
) -> None:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            members = archive.getmembers()
            report.entries = len(members)
            if len(members) > max_entries:
                report.findings.append(
                    _finding(
                        "ARCH-TOO-MANY",
                        "Архив проверен не полностью",
                        "low",
                        5,
                        "Файлов больше лимита анализа; оставшаяся часть не проверялась.",
                        f"{len(members)} > {max_entries}",
                        "T1499",
                    )
                )
            total = 0
            nested_count = 0
            binaries: list[str] = []
            scripts: list[str] = []
            for member in members[:max_entries]:
                if not member.isfile():
                    continue
                total += int(member.size or 0)
                _add_entry_findings(report, member.name)
                kind = _entry_kind(member.name)
                if kind == "binary":
                    binaries.append(member.name)
                elif kind == "script":
                    scripts.append(member.name)
                if (
                    extract_nested
                    and _risky(member.name)
                    and nested_count < NESTED_MAX_FILES
                    and 0 < member.size <= NESTED_LIMIT_BYTES
                ):
                    try:
                        handle = archive.extractfile(member)
                        payload = handle.read(NESTED_LIMIT_BYTES) if handle else b""
                    except (KeyError, OSError, tarfile.TarError):
                        payload = b""
                    if payload:
                        report.nested.append((member.name, payload))
                        nested_count += 1
            report.total_uncompressed = total
            _add_aggregate_findings(report, binaries, scripts)
            if total > max_uncompressed_mb * MB:
                report.findings.append(
                    _finding(
                        "ARCH-LARGE",
                        "Большой распакованный объём",
                        "info",
                        0,
                        "TAR больше лимита полной проверки; проверена только часть.",
                        f"{total} байт > {max_uncompressed_mb} МБ",
                        "",
                    )
                )
    except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
        report.error = str(exc)
        report.findings.append(
            _finding(
                "ARCH-BROKEN",
                "Повреждённый TAR",
                "low",
                5,
                "TAR не удалось прочитать.",
                str(exc)[:160],
                "",
            )
        )


def _decompress_limited(
    data: bytes, kind: str, limit: int
) -> tuple[bytes, bool, str]:
    """Decompress at most ``limit`` bytes; returns (payload, truncated, error)."""
    try:
        if kind == "gzip":
            worker = zlib.decompressobj(16 + zlib.MAX_WBITS)
            payload = worker.decompress(data, limit + 1)
        elif kind == "bzip2":
            worker = bz2.BZ2Decompressor()
            payload = worker.decompress(data, max_length=limit + 1)
        elif kind == "xz":
            worker = lzma.LZMADecompressor()
            payload = worker.decompress(data, max_length=limit + 1)
        else:
            return b"", False, f"unsupported kind: {kind}"
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        return b"", False, str(exc)
    truncated = len(payload) > limit
    return payload[:limit], truncated, ""


def _looks_like_tar(data: bytes) -> bool:
    if len(data) > 262 and data[257:262] == b"ustar":
        return True
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:"):
            return True
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return False


def _inspect_stream(
    payload: bytes,
    report: ArchiveReport,
    *,
    label: str,
    kind: str,
    truncated: bool,
    max_uncompressed_mb: int,
    compressed_size: int = 0,
    max_entries: int = 5000,
) -> None:
    report.entries = 1
    report.total_uncompressed = len(payload)
    if payload and compressed_size > 0:
        report.max_ratio = len(payload) / compressed_size
    if report.max_ratio >= BOMB_RATIO and len(payload) >= BOMB_MIN_TOTAL:
        report.findings.append(
            _finding(
                "ARCH-BOMB",
                "Поток распаковывается слишком сильно",
                "high",
                28,
                "Сжатый поток распаковывается в несоразмерно большой объём.",
                f"{len(payload)} байт, ratio {report.max_ratio:.1f} ({kind})",
                "T1499",
            )
        )
    elif len(payload) > max_uncompressed_mb * MB and not truncated:
        report.findings.append(
            _finding(
                "ARCH-LARGE",
                "Большой распакованный объём",
                "info",
                0,
                "Поток больше лимита полной проверки; проверена только часть.",
                f"{len(payload)} байт ({kind})",
                "",
            )
        )
    anchor = label.replace("\\", "/").rsplit("/", 1)[-1]
    if anchor.lower().endswith((".gz", ".bz2", ".xz")):
        anchor = anchor.rsplit(".", 1)[0]
    if payload and _looks_like_tar(payload):
        _inspect_tar(
            payload,
            report,
            label=label,
            max_entries=max_entries,
            max_uncompressed_mb=max_uncompressed_mb,
            extract_nested=True,
        )
        report.kind = "tar"
        return
    if payload:
        binary = [anchor] if _entry_kind(anchor) == "binary" else []
        scripts = [anchor] if _entry_kind(anchor) == "script" else []
        _add_aggregate_findings(report, binary, scripts)
        if _risky(anchor):
            report.nested.append((anchor, payload[:NESTED_LIMIT_BYTES]))


def _temp_archive(data: bytes) -> str:
    fd, path = tempfile.mkstemp(prefix="aegis-archive-", suffix=".tmp")
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return path


def _apply_external_summary(
    report: ArchiveReport,
    *,
    binaries: list[str],
    scripts: list[str],
    total: int,
    max_ratio: float,
    label: str,
    max_uncompressed_mb: int,
) -> None:
    report.total_uncompressed = total
    report.max_ratio = max_ratio
    _add_aggregate_findings(report, binaries, scripts)
    if report.encrypted:
        report.findings.append(
            _finding(
                "ARCH-ENCRYPTED",
                "Зашифрованный архив",
                "medium",
                18,
                "Содержимое нельзя проверить без пароля.",
                label or "encrypted archive",
                "T1560.001",
            )
        )
    if max_ratio >= BOMB_RATIO and total >= BOMB_MIN_TOTAL:
        report.findings.append(
            _finding(
                "ARCH-BOMB",
                "Возможная архивная бомба",
                "high",
                30,
                "Архив распаковывается в несоразмерно большой объём данных.",
                f"{total} байт, ratio {max_ratio:.1f}",
                "T1499",
            )
        )
    elif total > max_uncompressed_mb * MB:
        report.findings.append(
            _finding(
                "ARCH-LARGE",
                "Большой распакованный объём",
                "info",
                0,
                "Полная распаковка превышает лимит, проверена только часть.",
                f"{total} байт",
                "",
            )
        )


def _inspect_7z_external(
    data: bytes,
    report: ArchiveReport,
    *,
    label: str,
    max_entries: int,
    max_uncompressed_mb: int,
    extract_nested: bool,
) -> bool:
    """Inspect 7z through the optional ``py7zr`` package.

    Returns ``False`` when the package is missing so the caller can fall back
    to the "not inspected" finding.
    """
    try:
        import py7zr  # type: ignore
    except Exception:
        return False
    path = _temp_archive(data)
    binaries: list[str] = []
    scripts: list[str] = []
    total = 0
    max_ratio = 0.0
    nested_count = 0
    try:
        with py7zr.SevenZipFile(path, mode="r") as archive:
            names = [name for name in archive.getnames() if not name.endswith("/")]
            report.entries = len(names)
            if len(names) > max_entries:
                report.findings.append(
                    _finding(
                        "ARCH-TOO-MANY",
                        "Архив проверен не полностью",
                        "low",
                        5,
                        "Файлов больше лимита анализа; оставшаяся часть не проверялась.",
                        f"{len(names)} > {max_entries}",
                        "T1499",
                    )
                )
            try:
                report.encrypted = bool(archive.needs_password())
            except Exception:
                report.encrypted = False
            for name in names[:max_entries]:
                _add_entry_findings(report, name)
                kind = _entry_kind(name)
                if kind == "binary":
                    binaries.append(name)
                elif kind == "script":
                    scripts.append(name)
            targets = [
                name
                for name in names[:max_entries]
                if _risky(name)
            ][:NESTED_MAX_FILES]
            if extract_nested and targets and not report.encrypted:
                try:
                    extracted = archive.read(targets=targets)
                except Exception:
                    extracted = {}
                for name, buffer in (extracted or {}).items():
                    if nested_count >= NESTED_MAX_FILES:
                        break
                    try:
                        payload = buffer.read(NESTED_LIMIT_BYTES)
                    except Exception:
                        continue
                    if payload:
                        report.nested.append((name, payload))
                        nested_count += 1
    except Exception as exc:  # optional dependency can fail on odd archives
        report.error = str(exc)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    _apply_external_summary(
        report,
        binaries=binaries,
        scripts=scripts,
        total=total,
        max_ratio=max_ratio,
        label=label,
        max_uncompressed_mb=max_uncompressed_mb,
    )
    return True


def _inspect_rar_external(
    data: bytes,
    report: ArchiveReport,
    *,
    label: str,
    max_entries: int,
    max_uncompressed_mb: int,
    extract_nested: bool,
) -> bool:
    """Inspect RAR through the optional ``rarfile`` package."""
    try:
        import rarfile  # type: ignore
    except Exception:
        return False
    path = _temp_archive(data)
    binaries: list[str] = []
    scripts: list[str] = []
    total = 0
    max_ratio = 0.0
    nested_count = 0
    try:
        with rarfile.RarFile(path) as archive:
            infos = [info for info in archive.infolist() if not info.isdir()]
            report.entries = len(infos)
            if len(infos) > max_entries:
                report.findings.append(
                    _finding(
                        "ARCH-TOO-MANY",
                        "Архив проверен не полностью",
                        "low",
                        5,
                        "Файлов больше лимита анализа; оставшаяся часть не проверялась.",
                        f"{len(infos)} > {max_entries}",
                        "T1499",
                    )
                )
            for info in infos[:max_entries]:
                total += int(getattr(info, "file_size", 0) or 0)
                compress_size = int(getattr(info, "compress_size", 0) or 0)
                if compress_size > 0:
                    max_ratio = max(
                        max_ratio, int(getattr(info, "file_size", 0) or 0) / compress_size
                    )
                _add_entry_findings(report, info.filename)
                kind = _entry_kind(info.filename)
                if kind == "binary":
                    binaries.append(info.filename)
                elif kind == "script":
                    scripts.append(info.filename)
                try:
                    if info.needs_password():
                        report.encrypted = True
                except Exception:
                    pass
                if (
                    extract_nested
                    and _risky(info.filename)
                    and nested_count < NESTED_MAX_FILES
                    and int(getattr(info, "file_size", 0) or 0) <= NESTED_LIMIT_BYTES
                    and not report.encrypted
                ):
                    try:
                        payload = archive.read(info)[:NESTED_LIMIT_BYTES]
                    except Exception:
                        payload = b""
                    if payload:
                        report.nested.append((info.filename, payload))
                        nested_count += 1
    except Exception as exc:  # rarfile needs a working unrar/bsdtar backend
        report.error = str(exc)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    _apply_external_summary(
        report,
        binaries=binaries,
        scripts=scripts,
        total=total,
        max_ratio=max_ratio,
        label=label,
        max_uncompressed_mb=max_uncompressed_mb,
    )
    return True


def inspect_archive(
    data: bytes,
    *,
    label: str = "",
    max_entries: int = 5000,
    max_uncompressed_mb: int = 512,
    extract_nested: bool = True,
) -> ArchiveReport:
    """Inspect archive bytes. Returns an empty report for non-archives."""
    report = ArchiveReport()
    kind = detect_archive(data)
    if not kind:
        return report
    report.kind = kind

    if kind == "zip":
        _inspect_zip(
            data,
            report,
            label=label,
            max_entries=max_entries,
            max_uncompressed_mb=max_uncompressed_mb,
            extract_nested=extract_nested,
        )
    elif kind == "tar":
        _inspect_tar(
            data,
            report,
            label=label,
            max_entries=max_entries,
            max_uncompressed_mb=max_uncompressed_mb,
            extract_nested=extract_nested,
        )
    elif kind in {"gzip", "bzip2", "xz"}:
        limit = max(1, int(max_uncompressed_mb)) * 1024 * 1024
        payload, truncated, error = _decompress_limited(data, kind, limit)
        if error:
            report.error = error
            report.findings.append(
                _finding(
                    "ARCH-BROKEN",
                    "Повреждённый сжатый поток",
                    "low",
                    5,
                    "Поток не удалось распаковать.",
                    error[:160],
                    "",
                )
            )
        else:
            _inspect_stream(
                payload,
                report,
                label=label,
                kind=kind,
                truncated=truncated,
                max_uncompressed_mb=max_uncompressed_mb,
                compressed_size=len(data),
                max_entries=max_entries,
            )
            if truncated:
                report.findings.append(
                    _finding(
                        "ARCH-TRUNCATED",
                        "Распаковка остановлена по лимиту",
                        "low",
                        5,
                        "Проверена только часть потока; это обычное ограничение анализа.",
                        label or kind,
                        "",
                    )
                )
    elif kind == "7z":
        if not _inspect_7z_external(
            data,
            report,
            label=label,
            max_entries=max_entries,
            max_uncompressed_mb=max_uncompressed_mb,
            extract_nested=extract_nested,
        ):
            report.findings.append(_unsupported_finding(label, kind))
    elif kind == "rar":
        if not _inspect_rar_external(
            data,
            report,
            label=label,
            max_entries=max_entries,
            max_uncompressed_mb=max_uncompressed_mb,
            extract_nested=extract_nested,
        ):
            report.findings.append(_unsupported_finding(label, kind))
    else:
        report.findings.append(_unsupported_finding(label, kind))
    return report
