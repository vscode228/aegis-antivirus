"""Command-line behaviour scoring.

This module is shared by the process monitor, the real-time guard and (in the
future) any other component that needs to judge a command line. It is pure:
no OS calls, no side effects, so it can be unit tested on any platform.

Scores are deliberately additive and capped: one strong technique (shadow copy
deletion, encoded PowerShell download cradle) is enough to reach the
malicious band, while a handful of weak hints never does on its own.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

# Attributes we care about, both English and Russian spellings.
_SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".top", ".xyz", ".click", ".country", ".gq", ".tk",
    ".ml", ".cf", ".work", ".support", ".rest", ".cam", ".sbs", ".icu",
}

_SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}


@dataclass(frozen=True)
class CommandHit:
    rule_id: str
    name: str
    severity: str
    score: int
    description: str = ""
    evidence: str = ""
    technique: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "evidence": self.evidence[:200],
            "technique": self.technique,
        }


@dataclass
class CommandVerdict:
    command: str
    score: int = 0
    verdict: str = "clean"
    decoded: str = ""
    hits: list[CommandHit] = field(default_factory=list)

    @property
    def malicious(self) -> bool:
        return self.verdict == "malicious"

    @property
    def suspicious(self) -> bool:
        return self.verdict == "suspicious"

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "score": self.score,
            "verdict": self.verdict,
            "decoded": self.decoded,
            "hits": [hit.to_dict() for hit in self.hits],
        }


def _hit(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str,
    evidence: str,
    technique: str,
) -> CommandHit:
    return CommandHit(
        rule_id=rule_id,
        name=name,
        severity=severity,
        score=score,
        description=description,
        evidence=evidence,
        technique=technique,
    )


# rule id, name, severity, score, regex, description, technique
_PATTERNS: list[tuple[str, str, str, int, str, str, str]] = [
    (
        "CMD-ENC-POWERSHELL",
        "PowerShell с закодированной командой",
        "medium",
        30,
        r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,160}(?:-enc(?:odedcommand)?|/enc)\s+[A-Za-z0-9+/=]{16,}",
        "Команда передана в PowerShell в Base64 — типичная маскировка.",
        "T1059.001",
    ),
    (
        "CMD-HIDDEN-WINDOW",
        "Скрытое окно интерпретатора",
        "low",
        12,
        r"(?i)\b(?:powershell|pwsh|cmd)(?:\.exe)?\b[^\n]{0,120}(?:-w(?:indowstyle)?\s+hidden|/windowstyle\s+hidden)",
        "Скрытое окно уменьшает заметность запущенного кода.",
        "T1564.003",
    ),
    (
        "CMD-DOWNLOAD-CRADLE",
        "Загрузка и запуск кода из сети",
        "high",
        45,
        r"(?i)(?:invoke-expression|\biex\b|downloadstring|downloaddata|downloadfile|invoke-webrequest|start-bitstransfer|new-object\s+net\.webclient|webclient)[^\n]{0,200}(?:https?://|ftp://)",
        "Команда скачивает и выполняет удалённый код.",
        "T1059.001",
    ),
    (
        "CMD-CERTUTIL-DOWNLOAD",
        "Загрузка через certutil",
        "high",
        40,
        r"(?i)\bcertutil(?:\.exe)?\b[^\n]{0,120}(?:-urlcache|-split|-f\b)[^\n]{0,120}https?://",
        "certutil используют для скачивания полезной нагрузки в обход прокси.",
        "T1105",
    ),
    (
        "CMD-BITSADMIN",
        "Загрузка через BITS",
        "high",
        35,
        r"(?i)(?:\bbitsadmin(?:\.exe)?\b[^\n]{0,120}/transfer|start-bitstransfer[^\n]{0,160}https?://)",
        "BITS оставляет меньше следов и работает в фоне.",
        "T1197",
    ),
    (
        "CMD-MSHTA-REMOTE",
        "mshta с удалённым или javascript-кодом",
        "high",
        40,
        r"(?i)\bmshta(?:\.exe)?\b[^\n]{0,120}(?:https?://|javascript:|vbscript:)",
        "mshta выполняет HTA/скрипт в обход обычных ограничений.",
        "T1218.005",
    ),
    (
        "CMD-REGSVR32-SCROBJ",
        "regsvr32 с удалённым scriptlet",
        "critical",
        60,
        r"(?i)\bregsvr32(?:\.exe)?\b[^\n]{0,160}(?:/i:https?://|scrobj\.dll)",
        "Squiblydoo: regsvr32 загружает и исполняет удалённый scriptlet.",
        "T1218.010",
    ),
    (
        "CMD-RUNDLL32-REMOTE",
        "rundll32 с javascript/url",
        "high",
        40,
        r"(?i)\brundll32(?:\.exe)?\b[^\n]{0,160}(?:javascript:|https?://|\\temp\\)",
        "rundll32 запускает код из необычного источника.",
        "T1218.011",
    ),
    (
        "CMD-WMIC-PROCESS",
        "Создание процесса через WMIC",
        "medium",
        30,
        r"(?i)\bwmic(?:\.exe)?\b[^\n]{0,120}process\s+call\s+create",
        "WMIC запускает процесс в обход обычного мониторинга.",
        "T1047",
    ),
    (
        "CMD-SCHTASKS",
        "Создание задачи планировщика",
        "medium",
        25,
        r"(?i)(?:\bschtasks(?:\.exe)?\b[^\n]{0,160}/create|register-scheduledtask)",
        "Задача планировщика закрепляет код в системе.",
        "T1053.005",
    ),
    (
        "CMD-RUN-KEY",
        "Запись в автозапуск через reg",
        "medium",
        25,
        r"(?i)\breg(?:\.exe)?\b[^\n]{0,120}\badd\b[^\n]{0,200}(?:\\run\b|\\runonce\b|\\winlogon\b)",
        "Команда добавляет запись в автозапуск.",
        "T1547.001",
    ),
    (
        "CMD-SHADOW-COPY",
        "Удаление теневых копий",
        "critical",
        65,
        r"(?i)(?:vssadmin(?:\.exe)?[^\n]{0,120}delete[^\n]{0,60}shadows|wbadmin(?:\.exe)?[^\n]{0,120}delete[^\n]{0,60}(?:catalog|backup)|bcdedit(?:\.exe)?[^\n]{0,120}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures))",
        "Уничтожение резервных копий — подготовка к ransomware.",
        "T1490",
    ),
    (
        "CMD-DEFENDER-OFF",
        "Отключение защиты Defender",
        "critical",
        70,
        r"(?i)(?:set-mppreference[^\n]{0,160}-disable(?:realtimemonitoring|behavior|ioav|scriptscanning)|reg(?:\.exe)?\b[^\n]{0,200}disableantispyware[^\n]{0,40}1|netsh[^\n]{0,80}(?:firewall|advfirewall)[^\n]{0,60}(?:off|disable))",
        "Команда отключает встроенную защиту Windows.",
        "T1562.001",
    ),
    (
        "CMD-AMSI-BYPASS",
        "Обход AMSI",
        "critical",
        65,
        r"(?i)(?:amsiinitfailed|amsiutils|amsiscanbuffer|amsi\.dll[^\n]{0,80}(?:patch|unhook|bypass))",
        "Попытка отключить антивирусный интерфейс AMSI.",
        "T1562.001",
    ),
    (
        "CMD-CLEAR-LOGS",
        "Очистка журналов",
        "high",
        40,
        r"(?i)(?:wevtutil(?:\.exe)?\b[^\n]{0,80}\bcl\b|clear-eventlog|remove-eventlog)",
        "Очистка журналов заметает следы атаки.",
        "T1070.001",
    ),
    (
        "CMD-ACCOUNT-CREATE",
        "Создание учётной записи",
        "medium",
        30,
        r"(?i)\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b",
        "Создание локального пользователя может быть попыткой закрепления.",
        "T1136.001",
    ),
    (
        "CMD-ADMIN-GROUP",
        "Добавление в администраторы",
        "high",
        35,
        r"(?i)\bnet(?:\.exe)?\s+localgroup\s+administrators\b[^\n]{0,80}/add",
        "Пользователь добавляется в локальные администраторы.",
        "T1098",
    ),
    (
        "CMD-HIDE-FILE",
        "Скрытие файла через attrib",
        "low",
        10,
        r"(?i)\battrib(?:\.exe)?\b[^\n]{0,40}\+h",
        "Атрибут «скрытый» прячет файл от пользователя.",
        "T1564.001",
    ),
    (
        "CMD-DOWNLOAD-TOOL",
        "Скачивание утилитой",
        "medium",
        25,
        r"(?i)\b(?:curl|wget)(?:\.exe)?\b[^\n]{0,160}(?:-o|-outfile|>)[^\n]{0,80}https?://",
        "Утилита скачивания сохраняет файл из сети.",
        "T1105",
    ),
]

_COMPILED = [
    (rule_id, name, severity, score, re.compile(pattern, re.IGNORECASE | re.DOTALL), description, technique)
    for rule_id, name, severity, score, pattern, description, technique in _PATTERNS
]

_ENCODED_RE = re.compile(
    r"(?i)(?:-enc(?:odedcommand)?|/enc)\s+([A-Za-z0-9+/=]{16,})"
)
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{320,}={0,2}")
_OBFUSCATION = re.compile(r"(?i)(?:\[char\]|frombase64string|-join\s*['\"]?|`[a-z])")


def decode_powershell_encoded(text: str) -> str:
    """Decode the first ``-EncodedCommand`` payload, if present."""
    if not text:
        return ""
    match = _ENCODED_RE.search(text)
    if not match:
        return ""
    payload = match.group(1).strip().rstrip("'\"")
    padding = (-len(payload)) % 4
    try:
        raw = base64.b64decode(payload + "=" * padding, validate=False)
    except (binascii.Error, ValueError):
        return ""
    for encoding in ("utf-16-le", "utf-8", "cp1251"):
        try:
            decoded = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        decoded = decoded.replace("\x00", "").strip()
        if sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded) >= max(4, len(decoded) * 0.8):
            return decoded[:4000]
    return ""


def _combine(scores: Iterable[int]) -> int:
    values = sorted((score for score in scores if score > 0), reverse=True)
    if not values:
        return 0
    head = values[0]
    strong = [score for score in values[1:] if score >= 15]
    weak = [score for score in values[1:] if score < 15]
    bonus = sum(strong) * 0.35 + min(10.0, sum(weak) * 0.2)
    return min(100, int(round(head + min(30.0, bonus))))


def score_command_line(
    command: str, *, decode: bool = True, malicious_threshold: int = 70,
    suspicious_threshold: int = 40,
) -> CommandVerdict:
    """Score one command line and return the matching behaviour hits."""
    text = (command or "").strip()
    if not text:
        return CommandVerdict(command=command or "")

    decoded = decode_powershell_encoded(text) if decode else ""
    haystack = text if not decoded else text + "\n" + decoded

    hits: dict[str, CommandHit] = {}
    for rule_id, name, severity, score, pattern, description, technique in _COMPILED:
        match = pattern.search(haystack)
        if not match:
            continue
        hits.setdefault(
            rule_id,
            _hit(
                rule_id,
                name,
                severity,
                score,
                description,
                match.group(0)[:190],
                technique,
            ),
        )

    if decoded:
        hits.setdefault(
            "CMD-DECODED",
            _hit(
                "CMD-DECODED",
                "Раскодированная PowerShell-команда",
                "medium",
                20,
                "Закодированная команда раскрыта для анализа.",
                decoded[:190],
                "T1140",
            ),
        )

    blob = _BASE64_BLOB.search(text)
    if blob:
        hits.setdefault(
            "CMD-LONG-BASE64",
            _hit(
                "CMD-LONG-BASE64",
                "Длинный Base64-блок",
                "low",
                12,
                "Большой Base64-блок часто скрывает полезную нагрузку.",
                f"{len(blob.group(0))} символов",
                "T1027",
            ),
        )

    if _OBFUSCATION.search(text):
        hits.setdefault(
            "CMD-OBFUSCATION",
            _hit(
                "CMD-OBFUSCATION",
                "Обфускация командной строки",
                "low",
                12,
                "Строка собрана из фрагментов или закодирована.",
                _OBFUSCATION.search(text).group(0)[:120],
                "T1027",
            ),
        )

    ordered = sorted(hits.values(), key=lambda item: (-item.score, item.rule_id))
    score = _combine(hit.score for hit in ordered)
    if any(hit.severity == "critical" for hit in ordered) or score >= malicious_threshold:
        verdict = "malicious"
    elif score >= suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return CommandVerdict(
        command=text,
        score=score,
        verdict=verdict,
        decoded=decoded,
        hits=ordered,
    )
