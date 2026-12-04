"""Cross-platform scheduling for quick scans.

Windows uses ``schtasks`` (Task Scheduler) and POSIX uses the user crontab.
The module only *builds* commands in tests; installation happens when the
user explicitly runs ``aegis schedule add``.
"""

from __future__ import annotations

import csv
import io
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

TASK_PREFIX = "Aegis"
SCHEDULES = ("daily", "hourly", "logon", "weekly")
_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class ScheduleError(RuntimeError):
    """A schedule could not be built or installed."""


def validate_time(value: str) -> str:
    text = str(value or "").strip()
    if not _TIME_RE.match(text):
        raise ScheduleError(f"время должно быть в формате HH:MM, получено {value!r}")
    return text


def task_name(name: str) -> str:
    clean = _NAME_RE.sub("-", str(name or "").strip()).strip("-")
    if not clean:
        raise ScheduleError("пустое имя задачи")
    if not clean.lower().startswith(TASK_PREFIX.lower()):
        clean = f"{TASK_PREFIX}-{clean}"
    return clean[:120]


def _quote_windows(value: str) -> str:
    return f'"{value}"'


def build_windows_command(
    name: str,
    executable: str,
    arguments: str = "",
    *,
    schedule: str = "daily",
    at: str = "03:00",
    interval: int = 1,
) -> list[str]:
    """Build the ``schtasks /Create`` argument vector."""
    schedule = str(schedule or "").lower()
    if schedule not in SCHEDULES:
        raise ScheduleError(f"неизвестное расписание: {schedule}")
    if not executable:
        raise ScheduleError("не указан исполняемый файл")
    command = _quote_windows(executable)
    if arguments.strip():
        command += " " + arguments.strip()
    args = [
        "schtasks",
        "/Create",
        "/TN",
        task_name(name),
        "/TR",
        command,
        "/F",
    ]
    if schedule == "daily":
        args += ["/SC", "DAILY", "/ST", validate_time(at)]
    elif schedule == "weekly":
        args += ["/SC", "WEEKLY", "/D", "SUN", "/ST", validate_time(at)]
    elif schedule == "hourly":
        args += ["/SC", "HOURLY", "/MO", str(max(1, int(interval)))]
    else:  # logon
        args += ["/SC", "ONLOGON"]
    return args


def build_cron_line(
    executable: str,
    arguments: str = "",
    *,
    schedule: str = "daily",
    at: str = "03:00",
    name: str = "scan",
) -> str:
    """Build one crontab line with an Aegis marker comment."""
    schedule = str(schedule or "").lower()
    if not executable:
        raise ScheduleError("не указан исполняемый файл")
    command = executable
    if arguments.strip():
        command += " " + arguments.strip()
    marker = f"# aegis:{task_name(name)}"
    if schedule == "hourly":
        expression = "0 * * * *"
    elif schedule == "logon":
        expression = "@reboot"
    elif schedule == "weekly":
        hour, minute = validate_time(at).split(":")
        expression = f"{int(minute)} {int(hour)} * * 0"
    elif schedule == "daily":
        hour, minute = validate_time(at).split(":")
        expression = f"{int(minute)} {int(hour)} * * *"
    else:
        raise ScheduleError(f"неизвестное расписание: {schedule}")
    return f"{expression} {command} {marker}"


def is_available() -> bool:
    return os.name == "nt" or bool(_which("crontab"))


def scan_executable(preferred: str = "") -> tuple[str, str]:
    """Return ``(executable, arguments)`` for a scheduled quick scan.

    In a frozen GUI build ``sys.executable`` is ``Aegis.exe``, which opens the
    window instead of scanning.  Prefer a sibling ``aegis-cli.exe`` so the
    scheduled task runs headless.  When running from source, use the current
    interpreter with ``-m aegis``.
    """
    exe = preferred or sys.executable
    if not getattr(sys, "frozen", False):
        return exe, "-m aegis scan --kind quick"
    name = "aegis-cli.exe" if os.name == "nt" else "aegis-cli"
    sibling = Path(exe).with_name(name)
    if sibling.is_file():
        return str(sibling), "scan --kind quick"
    if Path(exe).name.lower() == name.lower():
        return exe, "scan --kind quick"
    raise ScheduleError(
        "для планирования скана положите aegis-cli.exe рядом с Aegis.exe"
    )


def _which(program: str) -> str:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(directory, program)
        if os.path.isfile(candidate):
            return candidate
    return ""


def _run(args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScheduleError(str(exc)) from exc


def install(
    name: str,
    executable: str,
    arguments: str = "",
    *,
    schedule: str = "daily",
    at: str = "03:00",
    interval: int = 1,
) -> dict[str, Any]:
    """Create or replace a scheduled scan."""
    if os.name == "nt":
        args = build_windows_command(
            name,
            executable,
            arguments,
            schedule=schedule,
            at=at,
            interval=interval,
        )
        result = _run(args)
        if result.returncode != 0:
            raise ScheduleError((result.stderr or result.stdout or "schtasks failed").strip())
        return {"backend": "schtasks", "name": task_name(name), "command": args}

    line = build_cron_line(
        executable, arguments, schedule=schedule, at=at, name=name
    )
    current = _run(["crontab", "-l"])
    existing = current.stdout if current.returncode == 0 else ""
    marker = f"# aegis:{task_name(name)}"
    kept = [row for row in existing.splitlines() if marker not in row]
    kept.append(line)
    result = _run(["crontab", "-"], input_text="\n".join(kept) + "\n")
    if result.returncode != 0:
        raise ScheduleError((result.stderr or "crontab failed").strip())
    return {"backend": "cron", "name": task_name(name), "line": line}


def remove(name: str) -> dict[str, Any]:
    if os.name == "nt":
        args = ["schtasks", "/Delete", "/TN", task_name(name), "/F"]
        result = _run(args)
        if result.returncode != 0:
            raise ScheduleError((result.stderr or result.stdout or "schtasks failed").strip())
        return {"backend": "schtasks", "name": task_name(name), "removed": True}

    marker = f"# aegis:{task_name(name)}"
    current = _run(["crontab", "-l"])
    existing = current.stdout if current.returncode == 0 else ""
    kept = [row for row in existing.splitlines() if marker not in row]
    if len(kept) == len(existing.splitlines()):
        return {"backend": "cron", "name": task_name(name), "removed": False}
    result = _run(["crontab", "-"], input_text="\n".join(kept) + "\n")
    if result.returncode != 0:
        raise ScheduleError((result.stderr or "crontab failed").strip())
    return {"backend": "cron", "name": task_name(name), "removed": True}


def list_tasks() -> list[dict[str, Any]]:
    if os.name == "nt":
        result = _run(["schtasks", "/Query", "/FO", "CSV", "/NH"])
        if result.returncode != 0:
            raise ScheduleError((result.stderr or "schtasks failed").strip())
        tasks: list[dict[str, Any]] = []
        for row in csv.reader(io.StringIO(result.stdout)):
            if len(row) < 3:
                continue
            name = row[0].strip().lstrip("\\")
            if not name.lower().startswith(TASK_PREFIX.lower()):
                continue
            tasks.append(
                {"name": name, "next_run": row[1].strip(), "status": row[2].strip()}
            )
        return tasks

    result = _run(["crontab", "-l"])
    if result.returncode != 0:
        return []
    tasks = []
    for row in result.stdout.splitlines():
        if "# aegis:" not in row:
            continue
        tasks.append(
            {
                "name": row.split("# aegis:", 1)[1].strip(),
                "line": row.split("# aegis:", 1)[0].strip(),
            }
        )
    return tasks
