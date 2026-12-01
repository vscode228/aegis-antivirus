"""System posture audit: autoruns, services, scheduled tasks, hosts and defences.

The audit is read-only. It inspects common Windows persistence locations and
security settings, scores suspicious entries and returns a structured report
that the CLI and GUI can render. Nothing is modified or deleted.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .paths import REPORTS_DIR, ensure_dirs

try:  # pragma: no cover - exercised on Windows only
    import winreg
except ImportError:  # pragma: no cover
    winreg = None

IS_WINDOWS = os.name == "nt"

RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

CATEGORY_LABELS = {
    "autorun": "Автозапуск",
    "service": "Служба",
    "task": "Планировщик",
    "hosts": "Hosts",
    "proxy": "Прокси",
    "defender": "Defender",
    "firewall": "Брандмауэр",
    "uac": "UAC",
}

TECHNIQUES = {
    "autorun": "T1547.001",
    "service": "T1543.003",
    "task": "T1053.005",
    "hosts": "T1557",
    "proxy": "T1090",
    "defender": "T1562.001",
    "firewall": "T1562.004",
    "uac": "T1548.002",
}

# Directories where an autostart entry is unexpected. Installers and updaters
# legitimately use some of them, so this alone is only a medium signal.
USER_WRITABLE = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\perflogs\\",
    "\\$recycle.bin\\",
)

DOUBLE_EXTENSION = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|bmp|mp[34]|avi|mkv|mov|"
    r"zip|rar|7z|iso|html?|csv)\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|"
    r"wsf|hta|lnk|msi|ps1)$",
    re.IGNORECASE,
)

SECURITY_DOMAINS = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "microsoftonline.com",
    "office.com",
    "live.com",
    "defender",
    "google.com",
    "cloudflare.com",
    "github.com",
)


@dataclass
class AuditItem:
    category: str
    name: str
    command: str = ""
    location: str = ""
    score: int = 0
    risk: str = "low"
    issues: list[str] = field(default_factory=list)
    technique: str = ""
    exists: bool | None = None
    enabled: bool = True

    def __post_init__(self) -> None:
        self.score = max(0, min(100, int(self.score)))
        self.risk = risk_for(self.score)
        if not self.technique:
            self.technique = TECHNIQUES.get(self.category, "")

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "category_label": self.category_label,
            "name": self.name,
            "command": self.command,
            "location": self.location,
            "score": self.score,
            "risk": self.risk,
            "issues": list(self.issues),
            "technique": self.technique,
            "exists": self.exists,
            "enabled": self.enabled,
        }


@dataclass
class AuditReport:
    started_at: float
    finished_at: float = 0.0
    items: list[AuditItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def duration_s(self) -> float:
        if not self.finished_at:
            return 0.0
        return max(0.0, self.finished_at - self.started_at)

    @property
    def counts(self) -> dict[str, int]:
        counts = {
            "total": len(self.items),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "errors": len(self.errors),
        }
        for item in self.items:
            counts[item.risk] = counts.get(item.risk, 0) + 1
        return counts

    @property
    def highest_risk(self) -> str:
        best = "low"
        for item in self.items:
            if RISK_ORDER.get(item.risk, 0) > RISK_ORDER[best]:
                best = item.risk
        return best

    def filtered(
        self,
        *,
        min_risk: str = "low",
        categories: Iterable[str] | None = None,
    ) -> list[AuditItem]:
        floor = RISK_ORDER.get(min_risk, 0)
        allowed = set(categories) if categories else None
        return [
            item
            for item in self.items
            if RISK_ORDER.get(item.risk, 0) >= floor
            and (allowed is None or item.category in allowed)
        ]

    def to_dict(self) -> dict[str, Any]:
        counts = self.counts
        by_category: dict[str, int] = {}
        for item in self.items:
            by_category[item.category] = by_category.get(item.category, 0) + 1
        return {
            "app": {"name": "Aegis", "version": __version__},
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 2),
            "highest_risk": self.highest_risk,
            "counts": counts,
            "by_category": by_category,
            "errors": list(self.errors),
            "items": [item.to_dict() for item in self.items],
        }

    def summary_text(self) -> str:
        counts = self.counts
        return (
            f"Элементов: {counts['total']} · критичных: {counts['critical']} · "
            f"высоких: {counts['high']} · средних: {counts['medium']}"
        )


def risk_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _norm(value: str) -> str:
    return (value or "").replace("/", "\\").lower()


def expanded(value: str) -> str:
    try:
        return os.path.expandvars(value or "")
    except Exception:
        return value or ""


def command_target(command: str) -> str:
    """Return the executable path from a command line, without arguments."""
    text = expanded(command).strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        candidate = text[1:end] if end > 0 else text[1:]
        return candidate.strip()
    match = re.match(
        r"(?i)^(.+?\.(?:exe|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|dll|sys|scr))(?:\s|,|$)",
        text,
    )
    if match:
        return match.group(1).strip()
    return text.split(" ", 1)[0].strip()


def _is_absolute(path: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:[\\/]", path or "")) or (path or "").startswith("\\\\")


def _add_issue(item: AuditItem, points: int, text: str) -> None:
    item.score = min(100, item.score + points)
    item.risk = risk_for(item.score)
    item.issues.append(text)


def evaluate_entry(
    category: str,
    name: str,
    command: str = "",
    location: str = "",
    *,
    exists: bool | None = None,
    enabled: bool = True,
) -> AuditItem:
    """Score one autostart/service/task entry using command-line heuristics."""
    item = AuditItem(
        category=category,
        name=name or command or "(без имени)",
        command=command,
        location=location,
        exists=exists,
        enabled=enabled,
    )
    if not enabled:
        return item

    command_text = expanded(command)
    lower = _norm(command_text)
    target = command_target(command_text)
    name_lower = (name or "").lower()

    if any(part in lower for part in USER_WRITABLE):
        _add_issue(item, 30, "расположен в пользовательской или временной папке")
    if re.search(r"(?i)(?:powershell|pwsh)(?:\.exe)?[^\n]{0,80}-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", command_text):
        _add_issue(item, 45, "PowerShell с закодированной командой")
    if re.search(r"(?i)(?:powershell|pwsh)(?:\.exe)?[^\n]{0,80}(?:-w(?:indowstyle)?\s+hidden|hidden)", command_text):
        _add_issue(item, 20, "скрытое окно PowerShell")
    if re.search(r"(?i)\b(?:mshta|wscript|cscript)\b", command_text) and re.search(
        r"(?i)(?:https?://|\\temp\\)", command_text
    ):
        _add_issue(item, 35, "запуск скрипта из сети или временной папки")
    if re.search(r"(?i)\b(?:rundll32|regsvr32)\b", command_text) and re.search(
        r"(?i)(?:https?://|javascript:|\\temp\\|\\appdata\\)", command_text
    ):
        _add_issue(item, 30, "запуск кода через системную утилиту")
    if re.search(r"(?i)\bcmd(?:\.exe)?\b[^\n]{0,40}/c\b", command_text) and "http" in lower:
        _add_issue(item, 25, "cmd загружает данные из сети")
    if re.search(r"(?i)https?://", command_text):
        _add_issue(item, 15, "команда обращается к сети")
    if re.search(r"[A-Za-z0-9+/]{240,}={0,2}", command_text):
        _add_issue(item, 15, "длинный блок Base64 в командной строке")
    if DOUBLE_EXTENSION.search(name_lower):
        _add_issue(item, 20, "двойное расширение файла")
    if category == "service":
        stripped = command_text.strip()
        if (
            stripped
            and not stripped.startswith('"')
            and " " in stripped
            and target
            and not target.lower().endswith(".exe")
        ):
            _add_issue(item, 15, "незакавыченный путь службы с пробелами")
    if exists is False and _is_absolute(target):
        _add_issue(item, 10, "файл автозапуска не найден")
    return item


# ---------------------------------------------------------------------------
# Registry helpers
# ---------------------------------------------------------------------------


def _read_values(root: Any, path: str, view: int = 0) -> dict[str, Any]:
    """Read all values from a registry key; return an empty dict on failure."""
    if winreg is None:
        return {}
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as key:
            values: dict[str, Any] = {}
            index = 0
            while True:
                try:
                    name, value, _kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                values[name] = value
                index += 1
            return values
    except OSError:
        return {}


def _subkeys(root: Any, path: str, view: int = 0) -> list[str]:
    if winreg is None:
        return []
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ | view) as key:
            names: list[str] = []
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
            return names
    except OSError:
        return []


def _value_exists(command: str) -> bool | None:
    target = command_target(command)
    if not target or not _is_absolute(target):
        return None
    try:
        return os.path.exists(target)
    except OSError:
        return None


def _run_value_items(root: Any, path: str, source: str) -> list[AuditItem]:
    items: list[AuditItem] = []
    for name, value in _read_values(root, path).items():
        command = str(value or "").strip()
        if not command:
            continue
        items.append(
            evaluate_entry(
                "autorun",
                name,
                command,
                source,
                exists=_value_exists(command),
            )
        )
    return items


def collect_autoruns() -> list[AuditItem]:
    """Run/RunOnce keys, Startup folders, AppInit and Winlogon modifications."""
    items: list[AuditItem] = []
    if winreg is None:
        return items

    hkcu, hklm = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
    paths = [
        (hkcu, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (hkcu, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
        (
            hkcu,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKCU\\WOW6432Node\\...\\Run",
        ),
        (hklm, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
        (hklm, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
        (
            hklm,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM\\WOW6432Node\\...\\Run",
        ),
        (
            hklm,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM\\WOW6432Node\\...\\RunOnce",
        ),
        (
            hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "HKCU\\...\\Policies\\Explorer\\Run",
        ),
        (
            hklm,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            "HKLM\\...\\Policies\\Explorer\\Run",
        ),
    ]
    for root, path, source in paths:
        items.extend(_run_value_items(root, path, source))

    # Startup folders.
    folders = [
        os.path.join(
            os.environ.get("APPDATA", ""),
            "Microsoft",
            "Windows",
            "Start Menu",
            "Programs",
            "Startup",
        ),
        os.path.join(
            os.environ.get("PROGRAMDATA", r"C:\ProgramData"),
            "Microsoft",
            "Windows",
            "Start Menu",
            "Programs",
            "Startup",
        ),
    ]
    for folder in folders:
        try:
            entries = sorted(Path(folder).iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.name.lower() == "desktop.ini" or not entry.is_file():
                continue
            items.append(
                evaluate_entry(
                    "autorun",
                    entry.name,
                    str(entry),
                    folder,
                    exists=True,
                )
            )

    # AppInit_DLLs: DLLs injected into every user process.
    appinit_key = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
    for view, label in ((0, "64"), (0x0200, "32")):
        values = _read_values(hklm, appinit_key, view)
        dlls = str(values.get("AppInit_DLLs") or "").strip()
        load = int(values.get("LoadAppInit_DLLs") or 0)
        if dlls and load:
            item = evaluate_entry(
                "autorun",
                "AppInit_DLLs",
                dlls,
                f"HKLM\\...\\Windows ({label}-bit)",
                exists=_value_exists(dlls),
            )
            _add_issue(item, 40, "DLL внедряется во все пользовательские процессы")
            items.append(item)

    # Winlogon Shell/Userinit deviations.
    winlogon = _read_values(hklm, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
    default_userinit = r"c:\windows\system32\userinit.exe"
    userinit = str(winlogon.get("Userinit") or "").strip()
    if userinit and not _norm(userinit).startswith(default_userinit):
        item = evaluate_entry(
            "autorun",
            "Winlogon Userinit",
            userinit,
            "HKLM\\...\\Winlogon",
            exists=_value_exists(userinit),
        )
        _add_issue(item, 40, "нестандартная программа входа в систему")
        items.append(item)
    shell = str(winlogon.get("Shell") or "").strip()
    if shell and _norm(shell) != "explorer.exe":
        item = evaluate_entry(
            "autorun",
            "Winlogon Shell",
            shell,
            "HKLM\\...\\Winlogon",
            exists=_value_exists(shell),
        )
        _add_issue(item, 40, "нестандартная оболочка Windows")
        items.append(item)

    return items


def collect_services() -> list[AuditItem]:
    """Auto-start user-mode services and their image paths."""
    items: list[AuditItem] = []
    if winreg is None:
        return items
    root_path = r"SYSTEM\CurrentControlSet\Services"
    for name in _subkeys(winreg.HKEY_LOCAL_MACHINE, root_path):
        key_path = f"{root_path}\\{name}"
        values = _read_values(winreg.HKEY_LOCAL_MACHINE, key_path)
        if not values:
            continue
        try:
            start = int(values.get("Start", 4))
            service_type = int(values.get("Type", 0))
        except (TypeError, ValueError):
            continue
        # Only auto-start user-mode services (drivers use type 0x1/0x2/0x4/0x8).
        if start not in (0, 1, 2) or not (service_type & 0x30):
            continue
        image = str(values.get("ImagePath") or "").strip()
        if not image:
            continue
        display = str(values.get("DisplayName") or name)
        if display.startswith("@") or ".dll,-" in display.lower():
            display = name
        item = evaluate_entry(
            "service",
            f"{display} ({name})",
            image,
            f"HKLM\\{key_path}",
            exists=_value_exists(image),
        )
        if start == 0:
            _add_issue(item, 10, "драйвер/служба загружается загрузчиком")
        items.append(item)
    return items


# ---------------------------------------------------------------------------
# Scheduled tasks
# ---------------------------------------------------------------------------


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(node: ET.Element, name: str) -> ET.Element | None:
    for child in node.iter():
        if _local(child.tag) == name:
            return child
    return None


def _text(node: ET.Element, name: str, default: str = "") -> str:
    child = _find(node, name)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def _decode_xml(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", "replace")
    return raw.decode("utf-8", "replace")


def parse_task_xml(text: str, location: str = "", name: str = "") -> list[AuditItem]:
    """Parse one Task Scheduler XML document into audit items."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    actions = _find(root, "Actions")
    if actions is None:
        return []
    enabled_text = _text(root, "Enabled", "true").lower()
    enabled = enabled_text not in ("false", "0")
    user = _text(root, "UserId")
    task_name = name or _text(root, "URI") or (Path(location).stem if location else "task")
    items: list[AuditItem] = []
    for action in list(actions):
        if _local(action.tag) != "Exec":
            continue
        command = _text(action, "Command")
        arguments = _text(action, "Arguments")
        full = f"{command} {arguments}".strip()
        if not full:
            continue
        item = evaluate_entry(
            "task",
            task_name,
            full,
            location,
            exists=_value_exists(command),
            enabled=enabled,
        )
        if not enabled:
            item.issues.append("задача отключена")
        if user:
            item.issues.append(f"пользователь: {user}")
        items.append(item)
    return items


def parse_task_objects(data: Any) -> list[AuditItem]:
    """Convert ``Get-ScheduledTask | ConvertTo-Json`` output into audit items."""
    if isinstance(data, dict):
        records = [data]
    elif isinstance(data, list):
        records = [item for item in data if isinstance(item, dict)]
    else:
        return []
    items: list[AuditItem] = []
    for record in records:
        command = str(record.get("Command") or "").strip()
        if not command:
            continue
        arguments = str(record.get("Arguments") or "").strip()
        full = f"{command} {arguments}".strip()
        name = str(record.get("Name") or command)
        folder = str(record.get("Path") or "\\")
        enabled = str(record.get("State") or "").lower() != "disabled"
        location = folder + name
        item = evaluate_entry(
            "task",
            name,
            full,
            location,
            exists=_value_exists(command),
            enabled=enabled,
        )
        user = str(record.get("User") or "").strip()
        if user:
            item.issues.append(f"пользователь: {user}")
        if not enabled:
            item.issues.append("задача отключена")
        items.append(item)
    return items


def _powershell_tasks() -> list[AuditItem]:
    """Fallback for non-elevated runs where the Tasks folder is unreadable."""
    if not IS_WINDOWS:
        return []
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$OutputEncoding=[Text.Encoding]::UTF8;"
        "$ErrorActionPreference='SilentlyContinue';"
        "Get-ScheduledTask | ForEach-Object {"
        "$a=$_.Actions | Where-Object { $_.Execute } | Select-Object -First 1;"
        "if ($a) { [pscustomobject]@{Name=$_.TaskName;Path=$_.TaskPath;"
        "State=[string]$_.State;Command=$a.Execute;Arguments=$a.Arguments;"
        "User=$_.Principal.UserId} } } | ConvertTo-Json -Compress -Depth 3"
    )
    flags = 0x08000000 if IS_WINDOWS else 0
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            timeout=30,
            creationflags=flags,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    text = completed.stdout.decode("utf-8", "replace").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    return parse_task_objects(payload)


def collect_tasks() -> list[AuditItem]:
    """Read Task Scheduler data from XML files, with a PowerShell fallback."""
    items: list[AuditItem] = []
    root_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"
    try:
        files = [path for path in root_dir.rglob("*") if path.is_file()]
    except OSError:
        files = []
    for path in files:
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        head = raw[:8192].lower()
        if not (
            b"<task" in head
            or b"<\x00t\x00a\x00s\x00k" in head
        ):
            continue
        try:
            relative = path.relative_to(root_dir)
        except ValueError:
            relative = Path(path.name)
        location = "\\" + str(relative).replace("/", "\\")
        task_name = location.rsplit("\\", 1)[-1] or location
        items.extend(
            parse_task_xml(_decode_xml(raw), location=location, name=task_name)
        )
    if not items:
        items = _powershell_tasks()
    return items


# ---------------------------------------------------------------------------
# Hosts, proxy and Windows security posture
# ---------------------------------------------------------------------------


def parse_hosts(text: str, location: str = "") -> list[AuditItem]:
    """Return non-default hosts mappings, scored by risk."""
    items: list[AuditItem] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        address, hosts = parts[0], parts[1:]
        host_lower = [host.lower() for host in hosts]
        localhost = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
        if address in ("127.0.0.1", "::1") and all(host in localhost for host in host_lower):
            continue
        score = 0
        issues: list[str] = []
        if address == "0.0.0.0":
            score += 10
            issues.append("домен заблокирован через hosts")
        elif address not in ("127.0.0.1", "::1"):
            score += 25
            issues.append("домен перенаправлен на внешний адрес")
        critical = [
            host for host in host_lower if any(domain in host for domain in SECURITY_DOMAINS)
        ]
        if critical:
            score += 40
            issues.append("изменён доступ к системному или security-домену")
        name = hosts[0] + (f" (+{len(hosts) - 1})" if len(hosts) > 1 else "")
        items.append(
            AuditItem(
                category="hosts",
                name=name,
                command=address,
                location=location,
                score=score,
                issues=issues,
            )
        )
    return items


def collect_hosts() -> list[AuditItem]:
    candidates = []
    if IS_WINDOWS:
        candidates.append(
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32"
            / "drivers"
            / "etc"
            / "hosts"
        )
    else:  # pragma: no cover - Windows is the supported platform
        candidates.append(Path("/etc/hosts"))
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        return parse_hosts(text, str(path))
    return []


def collect_proxy() -> list[AuditItem]:
    items: list[AuditItem] = []
    if winreg is None:
        return items
    key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    values = _read_values(winreg.HKEY_CURRENT_USER, key)
    if not values:
        return items
    enabled = int(values.get("ProxyEnable") or 0)
    server = str(values.get("ProxyServer") or "").strip()
    pac = str(values.get("AutoConfigURL") or "").strip()
    if enabled and server:
        item = AuditItem(
            category="proxy",
            name="Системный прокси включён",
            command=server,
            location=f"HKCU\\{key}",
        )
        _add_issue(item, 15, "трафик проходит через прокси-сервер")
        if server.lower().startswith("http://"):
            _add_issue(item, 5, "прокси использует незашифрованный HTTP")
        items.append(item)
    if pac:
        item = AuditItem(
            category="proxy",
            name="Автонастройка прокси (PAC)",
            command=pac,
            location=f"HKCU\\{key}",
        )
        _add_issue(item, 20 if pac.lower().startswith("http://") else 10, "скрипт PAC управляет прокси")
        items.append(item)
    return items


def _security_item(
    category: str,
    name: str,
    location: str,
    score: int,
    issue: str,
) -> AuditItem:
    item = AuditItem(category=category, name=name, location=location)
    _add_issue(item, score, issue)
    return item


def collect_defender() -> list[AuditItem]:
    items: list[AuditItem] = []
    if winreg is None:
        return items
    hklm = winreg.HKEY_LOCAL_MACHINE
    checks = [
        (
            r"SOFTWARE\Policies\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            70,
            "Defender отключён групповой политикой",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender",
            "DisableAntiSpyware",
            60,
            "Defender отключён в реестре",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
            60,
            "защита в реальном времени отключена",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableBehaviorMonitoring",
            45,
            "поведенческий мониторинг отключён",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableIOAVProtection",
            45,
            "проверка файлов при открытии отключена",
        ),
        (
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableScriptScanning",
            40,
            "проверка скриптов отключена",
        ),
    ]
    for path, value_name, score, issue in checks:
        values = _read_values(hklm, path)
        if value_name not in values:
            continue
        try:
            if int(values.get(value_name) or 0) != 1:
                continue
        except (TypeError, ValueError):
            continue
        items.append(
            _security_item(
                "defender",
                f"Defender: {issue}",
                f"HKLM\\{path}\\{value_name}",
                score,
                issue,
            )
        )
    return items


def collect_firewall() -> list[AuditItem]:
    items: list[AuditItem] = []
    if winreg is None:
        return items
    base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    profiles = {
        "DomainProfile": "доменный профиль",
        "StandardProfile": "частный профиль",
        "PublicProfile": "публичный профиль",
    }
    for profile, label in profiles.items():
        path = f"{base}\\{profile}"
        values = _read_values(winreg.HKEY_LOCAL_MACHINE, path)
        if "EnableFirewall" not in values:
            continue
        try:
            if int(values.get("EnableFirewall") or 1) != 0:
                continue
        except (TypeError, ValueError):
            continue
        items.append(
            _security_item(
                "firewall",
                f"Брандмауэр отключён: {label}",
                f"HKLM\\{path}\\EnableFirewall",
                50 if profile == "PublicProfile" else 45,
                "сетевая защита Windows отключена",
            )
        )
    return items


def collect_uac() -> list[AuditItem]:
    items: list[AuditItem] = []
    if winreg is None:
        return items
    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    values = _read_values(winreg.HKEY_LOCAL_MACHINE, path)
    try:
        if int(values.get("EnableLUA") or 1) == 0:
            items.append(
                _security_item(
                    "uac",
                    "Контроль учётных записей (UAC) отключён",
                    f"HKLM\\{path}\\EnableLUA",
                    50,
                    "программы повышают права без запроса",
                )
            )
    except (TypeError, ValueError):
        pass
    try:
        if int(values.get("ConsentPromptBehaviorAdmin") or 5) == 0:
            items.append(
                _security_item(
                    "uac",
                    "UAC не запрашивает подтверждение у администратора",
                    f"HKLM\\{path}\\ConsentPromptBehaviorAdmin",
                    30,
                    "действия администратора выполняются молча",
                )
            )
    except (TypeError, ValueError):
        pass
    return items


COLLECTORS: dict[str, Any] = {
    "autorun": collect_autoruns,
    "service": collect_services,
    "task": collect_tasks,
    "hosts": collect_hosts,
    "proxy": collect_proxy,
    "defender": collect_defender,
    "firewall": collect_firewall,
    "uac": collect_uac,
}


def audit_system(categories: Iterable[str] | None = None) -> AuditReport:
    """Run selected collectors and return a sorted report."""
    selected = set(categories) if categories else set(COLLECTORS)
    unknown = selected - set(COLLECTORS)
    report = AuditReport(started_at=time.time())
    for name in selected:
        collector = COLLECTORS.get(name)
        if collector is None:
            continue
        try:
            report.items.extend(collector())
        except Exception as exc:  # defensive: one bad key must not stop the audit
            report.errors.append(f"{CATEGORY_LABELS.get(name, name)}: {exc}")
    for name in sorted(unknown):
        report.errors.append(f"неизвестная категория: {name}")
    report.items.sort(key=lambda item: (-item.score, item.category, item.name.lower()))
    report.finished_at = time.time()
    return report


def default_audit_path() -> Path:
    ensure_dirs()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return REPORTS_DIR / f"audit-{stamp}.json"


def write_audit_report(path: str | os.PathLike[str], report: AuditReport) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
