"""Best-effort, user-mode anti-rootkit checks.

A real anti-rootkit needs a kernel driver.  This module still catches the
cheap cases without one:

* processes visible to the native toolhelp snapshot but absent from the WMI
  process list (a common user-mode hiding trick);
* kernel drivers that Windows reports as unsigned or with a broken signature.

Everything here is on-demand only and never runs automatically during a scan.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Iterable

from .engine.authenticode import is_bad_status, is_available, verify_authenticode

SKIP_PIDS = {0, 4}


def _finding(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str,
    evidence: str,
    technique: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "name": name,
        "severity": severity,
        "score": score,
        "description": description,
        "evidence": evidence[:200],
        "technique": technique,
    }


def compare_process_lists(
    native: Iterable[tuple[int, str]],
    cim: Iterable[tuple[int, str]],
    *,
    elevated: bool = True,
) -> list[dict[str, Any]]:
    """Return processes that one API sees and the other does not.

    Both lists are ``(pid, name)`` pairs.  Only native-but-not-CIM is treated
    as suspicious: CIM-only entries are usually a snapshot race.
    """
    native_map = {int(pid): str(name) for pid, name in native if int(pid) > 0}
    cim_pids = {int(pid) for pid, _ in cim if int(pid) > 0}
    findings: list[dict[str, Any]] = []
    for pid, name in sorted(native_map.items()):
        if pid in SKIP_PIDS or not name or pid in cim_pids:
            continue
        if elevated:
            severity, score = "medium", 35
            description = (
                "Процесс виден нативному снимку, но отсутствует в списке WMI. "
                "Так ведут себя некоторые руткиты и скрытые агенты."
            )
        else:
            severity, score = "low", 10
            description = (
                "Процесс отсутствует в списке WMI. Без прав администратора "
                "часть системных процессов может быть не видна — проверьте "
                "повторно от имени администратора."
            )
        findings.append(
            _finding(
                "ROOTKIT-HIDDEN-PROCESS",
                "Возможный скрытый процесс",
                severity,
                score,
                description,
                f"pid={pid} name={name}",
                "T1014",
            )
        )
    return findings


def evaluate_driver(path: str, status: str) -> dict[str, Any] | None:
    """Classify one driver signature status."""
    if status == "valid" or status == "unavailable":
        return None
    if is_bad_status(status):
        return _finding(
            "ROOTKIT-BAD-DRIVER-SIGNATURE",
            "Драйвер с недействительной подписью",
            "high",
            45,
            f"Подпись драйвера не проходит проверку Windows: {status}.",
            path,
            "T1014",
        )
    if status == "no-signature":
        return _finding(
            "ROOTKIT-UNSIGNED-DRIVER",
            "Неподписанный драйвер ядра",
            "high",
            40,
            "Драйвер ядра без действительной подписи — на x64 Windows это "
            "аномально и требует проверки.",
            path,
            "T1014",
        )
    return None


def scan_drivers(
    directory: str | os.PathLike[str] | None = None,
    *,
    limit: int = 300,
) -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    root = Path(directory) if directory else (
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers"
    )
    if not root.is_dir():
        return []
    findings: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.sys"))[: max(1, int(limit))]:
        try:
            info = verify_authenticode(str(path))
        except OSError:
            continue
        finding = evaluate_driver(str(path), str(info.get("status") or ""))
        if finding:
            findings.append(finding)
    return findings


def scan_rootkit(
    *,
    include_processes: bool = True,
    include_drivers: bool = True,
    driver_limit: int = 300,
) -> dict[str, Any]:
    """Run the user-mode rootkit checks and return a report."""
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    elevated = False
    if os.name != "nt":
        return {
            "available": False,
            "elevated": False,
            "findings": [],
            "errors": ["anti-rootkit доступен только на Windows"],
            "score": 0,
            "verdict": "clean",
        }

    try:
        from .processes import is_admin, list_processes

        elevated = is_admin()
        if include_processes:
            native = [(proc.pid, proc.name) for proc in list_processes()]
            from .behavior import collect_process_records

            cim = [(record.pid, record.name) for record in collect_process_records()]
            findings.extend(
                compare_process_lists(native, cim, elevated=elevated)
            )
    except Exception as exc:  # pragma: no cover - platform specific
        errors.append(f"process check: {exc}")

    if include_drivers:
        try:
            findings.extend(scan_drivers(limit=driver_limit))
        except Exception as exc:  # pragma: no cover - platform specific
            errors.append(f"driver check: {exc}")

    score = max((int(item.get("score", 0)) for item in findings), default=0)
    verdict = "clean"
    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    return {
        "available": True,
        "elevated": elevated,
        "findings": findings,
        "errors": errors,
        "score": score,
        "verdict": verdict,
    }
