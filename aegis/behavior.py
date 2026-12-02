"""Process and command-line behaviour monitoring.

Aegis already knows how to scan executables on disk. This module watches what
is *running*: it collects process records, scores their command lines with the
shared :mod:`aegis.engine.commandline` engine and reports new processes whose
behaviour looks like malware (encoded PowerShell, LOLBins, ransomware prep).

Collection uses PowerShell CIM on Windows and ``/proc`` on POSIX. Everything is
stdlib and defensive: a failed collector never raises, it only yields no
records.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .engine.commandline import CommandHit, score_command_line

IS_WINDOWS = os.name == "nt"
MAX_ALERTS = 200
MAX_COMMAND_LENGTH = 8192

# Office and browser processes spawning shells is a classic phishing pattern.
SHELL_CHILDREN = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}
OFFICE_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "mspub.exe",
    "visio.exe",
    "acrord32.exe",
    "acrobat.exe",
    "foxitreader.exe",
}
BROWSER_PARENTS = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "iexplore.exe",
    "vivaldi.exe",
}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}

_SUSPICIOUS_NAME = re.compile(
    r"(?i)(?:^|[_\-.])(?:update|setup|install|invoice|receipt|document|scan|"
    r"photo|video|chrom|firefox|telegram|whatsapp|pdf|zip|rar)(?:[_\-.]|$)"
)


@dataclass(frozen=True)
class ProcessRecord:
    """One running process as reported by the collector."""

    pid: int
    ppid: int
    name: str
    command: str = ""
    path: str = ""
    created: str = ""
    user: str = ""

    @property
    def identity(self) -> str:
        created = self.created or self.path or ""
        return f"{self.pid}|{created}|{self.name.lower()}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "command": self.command[:MAX_COMMAND_LENGTH],
            "path": self.path,
            "created": self.created,
            "user": self.user,
        }


@dataclass
class BehaviorEvent:
    """A scored process record."""

    record: ProcessRecord
    score: int = 0
    verdict: str = "clean"
    hits: list[CommandHit] = field(default_factory=list)
    parent_name: str = ""
    ts: float = field(default_factory=time.time)

    @property
    def pid(self) -> int:
        return self.record.pid

    @property
    def name(self) -> str:
        return self.record.name

    @property
    def command(self) -> str:
        return self.record.command

    @property
    def suspicious(self) -> bool:
        return self.verdict in ("suspicious", "malicious")

    def top_hit(self) -> CommandHit | None:
        if not self.hits:
            return None
        return max(self.hits, key=lambda hit: hit.score)

    def to_dict(self) -> dict[str, Any]:
        top = self.top_hit()
        return {
            "pid": self.pid,
            "ppid": self.record.ppid,
            "name": self.name,
            "path": self.record.path,
            "command": self.command[:MAX_COMMAND_LENGTH],
            "parent_name": self.parent_name,
            "score": self.score,
            "verdict": self.verdict,
            "title": top.name if top else "Подозрительный процесс",
            "hits": [hit.to_dict() for hit in self.hits],
            "ts": self.ts,
        }


def _decode_console(raw: bytes) -> str:
    if not raw:
        return ""
    if b"\x00" in raw[:80]:
        try:
            return raw.decode("utf-16-le", errors="replace")
        except UnicodeDecodeError:
            pass
    return raw.decode("utf-8", errors="replace")


def _powershell_records() -> list[ProcessRecord]:
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,"
        "CommandLine,CreationDate | ConvertTo-Json -Compress"
    )
    attempt: list[list[str]] = []
    for executable in ("powershell.exe", "pwsh.exe", "powershell"):
        attempt.append(
            [
                executable,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ]
        )
    raw = b""
    for command in attempt:
        try:
            finished = subprocess.run(
                command,
                capture_output=True,
                timeout=25,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if finished.returncode == 0 and finished.stdout.strip():
            raw = finished.stdout
            break
    if not raw:
        return []
    text = _decode_console(raw).strip().lstrip("\ufeff")
    if not text:
        return []
    import json

    try:
        payload = json.loads(text)
    except ValueError:
        return []
    if isinstance(payload, dict):
        payload = [payload]
    if not isinstance(payload, list):
        return []
    records: list[ProcessRecord] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("ProcessId") or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 0:
            continue
        records.append(
            ProcessRecord(
                pid=pid,
                ppid=int(item.get("ParentProcessId") or 0),
                name=str(item.get("Name") or ""),
                command=str(item.get("CommandLine") or "")[:MAX_COMMAND_LENGTH],
                path=str(item.get("ExecutablePath") or ""),
                created=str(item.get("CreationDate") or ""),
                user=str(item.get("User") or ""),
            )
        )
    return records


def _proc_records() -> list[ProcessRecord]:
    records: list[ProcessRecord] = []
    proc = "/proc"
    if not os.path.isdir(proc):
        return records
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        pid = int(entry)
        base = os.path.join(proc, entry)
        try:
            with open(os.path.join(base, "cmdline"), "rb") as handle:
                raw = handle.read(MAX_COMMAND_LENGTH)
        except OSError:
            continue
        command = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        name = ""
        try:
            with open(os.path.join(base, "comm"), "r", encoding="utf-8") as handle:
                name = handle.read().strip()
        except OSError:
            pass
        if not name and command:
            name = os.path.basename(command.split(" ", 1)[0])
        ppid = 0
        created = ""
        try:
            with open(os.path.join(base, "stat"), "r", encoding="utf-8") as handle:
                fields = handle.read().split()
            if len(fields) > 3:
                ppid = int(fields[3])
            if len(fields) > 21:
                created = fields[21]
        except (OSError, ValueError):
            pass
        path = ""
        try:
            path = os.readlink(os.path.join(base, "exe"))
        except OSError:
            pass
        records.append(
            ProcessRecord(
                pid=pid,
                ppid=ppid,
                name=name,
                command=command,
                path=path,
                created=created,
            )
        )
    return records


def collect_process_records() -> list[ProcessRecord]:
    """Collect process records, returning ``[]`` instead of raising."""
    if IS_WINDOWS:
        return _powershell_records()
    return _proc_records()


def _parent_name(record: ProcessRecord, by_pid: dict[int, ProcessRecord]) -> str:
    parent = by_pid.get(record.ppid)
    return parent.name if parent else ""


def evaluate_process_record(
    record: ProcessRecord,
    *,
    parent_name: str = "",
    malicious_threshold: int = 70,
    suspicious_threshold: int = 40,
) -> BehaviorEvent:
    """Score one process record and its parent context."""
    verdict = score_command_line(
        record.command,
        malicious_threshold=malicious_threshold,
        suspicious_threshold=suspicious_threshold,
    )
    hits = list(verdict.hits)
    score = verdict.score
    name = record.name.lower()
    parent = parent_name.lower()

    if parent in OFFICE_PARENTS and name in SHELL_CHILDREN:
        hits.append(
            CommandHit(
                rule_id="BEH-OFFICE-SHELL",
                name="Office запускает интерпретатор",
                severity="high",
                score=45,
                description="Документ Office породил командный интерпретатор.",
                evidence=f"{parent_name} -> {record.name}",
                technique="T1204.002",
            )
        )
        score = min(100, score + 45)
    elif parent in BROWSER_PARENTS and name in SHELL_CHILDREN:
        hits.append(
            CommandHit(
                rule_id="BEH-BROWSER-SHELL",
                name="Браузер запускает интерпретатор",
                severity="high",
                score=40,
                description="Браузер породил командный интерпретатор — типично для drive-by.",
                evidence=f"{parent_name} -> {record.name}",
                technique="T1204.002",
            )
        )
        score = min(100, score + 40)
    elif parent in SCRIPT_HOSTS and name in SHELL_CHILDREN:
        hits.append(
            CommandHit(
                rule_id="BEH-SCRIPT-SHELL",
                name="Скрипт запускает интерпретатор",
                severity="medium",
                score=30,
                description="Скриптовый хост породил дочерний процесс.",
                evidence=f"{parent_name} -> {record.name}",
                technique="T1059",
            )
        )
        score = min(100, score + 30)

    if record.path and not record.path.lower().endswith((".exe", ".com", ".scr")):
        if name.endswith(".exe"):
            hits.append(
                CommandHit(
                    rule_id="BEH-PATH-MISMATCH",
                    name="Несовпадение пути и имени",
                    severity="low",
                    score=10,
                    description="Имя процесса не совпадает с расширением файла.",
                    evidence=record.path[:180],
                    technique="T1036",
                )
            )
            score = min(100, score + 10)

    if not record.command and name in SHELL_CHILDREN:
        hits.append(
            CommandHit(
                rule_id="BEH-NO-COMMANDLINE",
                name="Интерпретатор без командной строки",
                severity="low",
                score=10,
                description="Командная строка недоступна — процесс мог скрыть её.",
                evidence=record.name,
                technique="T1564",
            )
        )
        score = min(100, score + 10)

    if score and _SUSPICIOUS_NAME.search(record.name):
        # A suspicious-looking name only matters together with other signals.
        score = min(100, score + 8)

    if score >= malicious_threshold or any(hit.severity == "critical" for hit in hits):
        final = "malicious"
    elif score >= suspicious_threshold or any(hit.severity == "high" for hit in hits):
        final = "suspicious"
    else:
        final = "clean"
    hits.sort(key=lambda hit: (-hit.score, hit.rule_id))
    return BehaviorEvent(
        record=record,
        score=score if final != "clean" else min(score, 39),
        verdict=final,
        hits=hits,
        parent_name=parent_name,
    )


class BehaviorMonitor:
    """Poll running processes and emit scored events for new ones."""

    def __init__(
        self,
        *,
        interval: float = 3.0,
        on_event: Callable[[BehaviorEvent], None] | None = None,
        storage: Any = None,
        collector: Callable[[], list[ProcessRecord]] | None = None,
        malicious_threshold: int = 70,
        suspicious_threshold: int = 40,
        max_alerts: int = MAX_ALERTS,
    ):
        self.interval = max(1.0, float(interval))
        self.on_event = on_event
        self.storage = storage
        self.collector = collector or collect_process_records
        self.malicious_threshold = int(malicious_threshold)
        self.suspicious_threshold = int(suspicious_threshold)
        self.max_alerts = max(1, int(max_alerts))
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: set[str] = set()
        self._primed = False
        self.alerts: list[BehaviorEvent] = []
        self.events_seen = 0
        self.last_error = ""
        self.started_at = 0.0

    def _remember(self, event: BehaviorEvent) -> None:
        self.alerts.insert(0, event)
        del self.alerts[self.max_alerts :]
        self.events_seen += 1
        if self.storage is not None:
            try:
                level = "error" if event.verdict == "malicious" else "warning"
                self.storage.log_event(
                    f"Процесс {event.name} (PID {event.pid}): "
                    f"{event.top_hit().name if event.top_hit() else event.verdict}",
                    level=level,
                    category="behavior",
                )
            except Exception:
                pass
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception as exc:
                self.last_error = str(exc)

    def scan_current(self) -> list[BehaviorEvent]:
        """Evaluate every running process without treating them as new."""
        try:
            records = self.collector()
        except Exception as exc:
            self.last_error = str(exc)
            return []
        by_pid = {record.pid: record for record in records}
        found: list[BehaviorEvent] = []
        with self._lock:
            for record in records:
                self._seen.add(record.identity)
            self._primed = True
        for record in records:
            event = evaluate_process_record(
                record,
                parent_name=_parent_name(record, by_pid),
                malicious_threshold=self.malicious_threshold,
                suspicious_threshold=self.suspicious_threshold,
            )
            if event.suspicious:
                found.append(event)
                self._remember(event)
        return found

    def poll_once(self) -> list[BehaviorEvent]:
        """Collect processes and emit events only for identities not seen before."""
        try:
            records = self.collector()
        except Exception as exc:
            self.last_error = str(exc)
            return []
        by_pid = {record.pid: record for record in records}
        current = {record.identity for record in records}
        new_events: list[BehaviorEvent] = []
        with self._lock:
            baseline = not self._primed
            fresh = [record for record in records if record.identity not in self._seen]
            self._seen = current
            self._primed = True
        if baseline:
            return []
        for record in fresh:
            event = evaluate_process_record(
                record,
                parent_name=_parent_name(record, by_pid),
                malicious_threshold=self.malicious_threshold,
                suspicious_threshold=self.suspicious_threshold,
            )
            if event.suspicious:
                new_events.append(event)
                self._remember(event)
        return new_events

    # -- lifecycle -----------------------------------------------------
    def _run(self) -> None:
        self.started_at = time.time()
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception as exc:
                self.last_error = str(exc)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self._seen = set()
            self._primed = False
            self.last_error = ""
            self._thread = threading.Thread(
                target=self._run, name="aegis-behavior", daemon=True
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "interval": self.interval,
                "events": self.events_seen,
                "tracked": len(self._seen),
                "alerts": [event.to_dict() for event in self.alerts[:20]],
                "last_error": self.last_error,
                "started_at": self.started_at,
            }


def summarize_behavior(events: Iterable[BehaviorEvent]) -> dict[str, int]:
    counts = {"malicious": 0, "suspicious": 0, "clean": 0}
    for event in events:
        counts[event.verdict] = counts.get(event.verdict, 0) + 1
    return counts
