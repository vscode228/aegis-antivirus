"""Behavioural heuristics for PE files and suspicious file names.

These checks complement JSON rules: rules match strings, heuristics look at
the binary structure (sections, imports, overlay, signature) and at the name
and location of the file. Every hit carries an ATT&CK technique where one
maps cleanly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .pe import imported_dlls, imported_functions

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".wsh", ".hta", ".lnk", ".msi", ".msp", ".jar", ".py", ".pyw", ".reg",
}
DOCUMENT_EXTENSIONS = {
    ".txt", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".csv", ".mp3", ".mp4", ".avi",
    ".mkv", ".mov", ".wav", ".zip", ".rar", ".7z", ".iso",
}
DOUBLE_EXTENSION = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|bmp|mp[34]|avi|mkv|mov|"
    r"zip|rar|7z|iso|html?|csv)\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|"
    r"wsf|hta|lnk|msi|ps1)$",
    re.IGNORECASE,
)

INJECTION_APIS = {"virtualallocex", "writeprocessmemory", "createremotethread"}
KEYLOG_APIS = {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate"}
CRYPTO_APIS = {"cryptencrypt", "cryptgenkey", "cryptacquirecontexta", "cryptacquirecontextw"}
NETWORK_APIS = {
    "internetopenurla", "internetopenurlw", "urldownloadtofilea", "urldownloadtofilew",
    "winhttpopen", "wsasocketa", "wsasocketw", "wsastartup", "socket", "connect",
    "send", "recv", "httpsendrequesta", "httpsendrequestw",
}
EXEC_APIS = {"winexec", "shellexecutea", "shellexecutew", "createprocessa", "createprocessw"}
PERSISTENCE_APIS = {"createservicea", "createservicew", "changeserviceconfiga", "changeserviceconfigw"}
CREDENTIAL_APIS = {"minidumpwritedump", "credreada", "credreadw", "lsaenumeratelogonsessions"}
PRIVILEGE_APIS = {"adjusttokenprivileges", "openprocesstoken", "duplicatetokenex"}
ANTIDEBUG_APIS = {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"}
SCREEN_APIS = {"bitblt", "getdc", "getwindowdc"}
INPUT_APIS = {"sendinput", "keybd_event", "mouse_event"}

SYSTEM_PROCESS_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe",
}
SYSTEM32 = r"\windows\system32"
SYSWOW64 = r"\windows\syswow64"
# Large desktop applications (Electron, game runtimes, protected installers)
# routinely contain a W+X section and no classic import table.  These signals
# stay meaningful but should not approach the suspicious threshold on their
# own for a multipurpose binary.
LARGE_FILE_BYTES = 32 * 1024 * 1024

RLO = "\u202e"

# Broad API surface checks are useful for unknown binaries but fire constantly
# on signed Windows components (compatibility shims, browser engines, ...).
GENERIC_PE_HITS = {
    "HEUR-INJECTION",
    "HEUR-KEYLOG",
    "HEUR-CRYPTO",
    "HEUR-NETWORK",
    "HEUR-DROPPER",
    "HEUR-SERVICE",
    "HEUR-PRIVILEGE",
    "HEUR-ANTIDEBUG",
    "HEUR-SCREEN",
    "HEUR-MULTI-NET",
    "HEUR-UNSIGNED",
    "HEUR-NO-TIMESTAMP",
    "HEUR-ENTROPY",
    "HEUR-OVERLAY",
    "HEUR-TLS",
    "HEUR-VIRTUAL-SECTION",
    "HEUR-TINY-PE",
}

TRUSTED_DIRS = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\winsxs\\",
    "\\program files\\",
    "\\program files (x86)\\",
)


def _trusted_signed(path: str, pe: dict[str, Any] | None) -> bool:
    if not pe or not pe.get("valid") or not pe.get("signed"):
        return False
    normalized = path.lower().replace("/", "\\")
    return any(part in normalized for part in TRUSTED_DIRS)


@dataclass(frozen=True)
class HeuristicHit:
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
            "evidence": self.evidence,
            "technique": self.technique,
        }


def _hit(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str = "",
    evidence: str = "",
    technique: str = "",
) -> HeuristicHit:
    return HeuristicHit(
        rule_id=rule_id,
        name=name,
        severity=severity,
        score=score,
        description=description,
        evidence=evidence[:200],
        technique=technique,
    )


def evaluate_file(
    path: str,
    *,
    size: int = 0,
    pe: dict[str, Any] | None = None,
    attributes: int = 0,
    signed_valid: bool = False,
) -> list[HeuristicHit]:
    """Run all structural and name-based heuristics for one file.

    ``signed_valid`` is set by the scanner when Windows confirms an embedded
    or catalog signature.  A valid signature does not make a file harmless,
    but it does mean broad API/structural heuristics are too weak to raise a
    verdict on their own; hash, YARA and IOC matches still fire normally.
    """
    hits: list[HeuristicHit] = []
    name = Path(path).name
    lower_name = name.lower()
    lower_path = path.lower()
    suffix = Path(lower_name).suffix

    # -- name and location --------------------------------------------
    if RLO in name:
        hits.append(
            _hit(
                "HEUR-RLO",
                "Right-to-left override в имени файла",
                "high",
                35,
                "Имя файла использует U+202E, чтобы скрыть настоящее расширение.",
                name,
                "T1036.002",
            )
        )
    if DOUBLE_EXTENSION.search(lower_name):
        hits.append(
            _hit(
                "HEUR-DOUBLE-EXT",
                "Двойное расширение файла",
                "medium",
                18,
                "Файл маскируется под документ, но запускает исполняемый код.",
                name,
                "T1036.007",
            )
        )
    if pe and pe.get("valid") and suffix in DOCUMENT_EXTENSIONS:
        hits.append(
            _hit(
                "HEUR-FAKE-DOC",
                "PE-файл под видом документа",
                "high",
                32,
                "Внутри файла с расширением документа находится исполняемый PE.",
                f"{name} ({suffix})",
                "T1036.007",
            )
        )
    if attributes and attributes & 0x2 and suffix in EXECUTABLE_EXTENSIONS:
        hits.append(
            _hit(
                "HEUR-HIDDEN",
                "Скрытый исполняемый файл",
                "info",
                0,
                "У файла установлен атрибут «скрытый».",
                name,
                "T1564.001",
            )
        )
    if any(part in lower_path for part in ("\\temp\\", "\\tmp\\", "\\downloads\\")) and suffix in EXECUTABLE_EXTENSIONS:
        hits.append(
            _hit(
                "HEUR-USER-WRITABLE",
                "Запуск из пользовательской папки",
                "info",
                0,
                "Файл лежит во временной папке или в загрузках — обычное место для установщиков.",
                path,
                "T1036",
            )
        )

    if not pe or not pe.get("valid"):
        return hits

    # -- PE structure --------------------------------------------------
    packer = str(pe.get("packer") or "")
    is_upx = packer.lower() == "upx"
    if packer:
        hits.append(
            _hit(
                "HEUR-PACKER",
                "Упаковщик или протектор",
                "low" if is_upx else "medium",
                10 if is_upx else 18,
                "Секции соответствуют известному упаковщику; код скрыт.",
                packer,
                "T1027.002",
            )
        )
    wx_sections = pe.get("wx_sections") or []
    if wx_sections:
        large = size >= LARGE_FILE_BYTES
        if is_upx:
            severity, score = "low", 8
        elif large:
            severity, score = "medium", 16
        else:
            severity, score = "high", 26
        hits.append(
            _hit(
                "HEUR-WX",
                "Секция одновременно записываемая и исполняемая",
                severity,
                score,
                "W+X-секция типична для самомодифицирующегося кода, но встречается и в больших легитимных приложениях.",
                ", ".join(wx_sections[:6]),
                "T1027",
            )
        )
    max_entropy = float(pe.get("max_section_entropy") or 0.0)
    if max_entropy >= 7.7:
        hits.append(
            _hit(
                "HEUR-ENTROPY",
                "Очень высокая энтропия секции",
                "low" if is_upx else "medium",
                5 if is_upx else 12,
                "Секция выглядит сжатой или зашифрованной.",
                f"{max_entropy:.2f} бит/байт",
                "T1027.002",
            )
        )
    elif max_entropy >= 7.4:
        hits.append(
            _hit(
                "HEUR-ENTROPY",
                "Повышенная энтропия секции",
                "low",
                6,
                "Секция может содержать сжатые или зашифрованные данные.",
                f"{max_entropy:.2f} бит/байт",
                "T1027.002",
            )
        )
    overlay = int(pe.get("overlay_size") or 0)
    if overlay > 1024 * 1024 and size and overlay / max(size, 1) > 0.2:
        hits.append(
            _hit(
                "HEUR-OVERLAY",
                "Большой оверлей после секций",
                "medium",
                10,
                "Данные после последней секции часто используются для скрытой нагрузки.",
                f"{overlay} байт",
                "T1027.009",
            )
        )
    if int(pe.get("import_count") or 0) == 0 and not pe.get("is_dotnet"):
        large = size >= LARGE_FILE_BYTES
        hits.append(
            _hit(
                "HEUR-NO-IMPORTS",
                "PE без таблицы импорта",
                "low" if large else "medium",
                10 if large else 18,
                "Отсутствие импортов типично для упакованных и шелл-кодов, но бывает и у больших приложений.",
                "imports=0",
                "T1027",
            )
        )
    if pe.get("warnings") and "entry point outside all sections" in pe["warnings"]:
        hits.append(
            _hit(
                "HEUR-ENTRY",
                "Точка входа вне секций",
                "high",
                26,
                "Точка входа указывает за пределы всех секций.",
                f"RVA 0x{int(pe.get('entry_point') or 0):X}",
                "T1027",
            )
        )
    if pe.get("has_tls"):
        hits.append(
            _hit(
                "HEUR-TLS",
                "TLS-callback в PE",
                "info",
                0,
                "TLS-callback может выполнять код до точки входа.",
                "TLS directory",
                "T1622",
            )
        )
    if pe.get("is_driver") and any(
        part in lower_path for part in ("\\temp\\", "\\downloads\\", "\\desktop\\")
    ):
        hits.append(
            _hit(
                "HEUR-DRIVER-USERDIR",
                "Драйвер в пользовательской папке",
                "medium",
                15,
                "Системный драйвер вне System32 — нетипичное расположение.",
                path,
                "T1543.003",
            )
        )
    if size and size < 4096 and suffix in EXECUTABLE_EXTENSIONS:
        hits.append(
            _hit(
                "HEUR-TINY-PE",
                "Подозрительно маленький PE",
                "info",
                0,
                "Очень маленький исполняемый файл часто является загрузчиком.",
                f"{size} байт",
                "T1027",
            )
        )
    virtual_only = [
        s["name"]
        for s in (pe.get("sections") or [])
        if s.get("raw_size", 0) == 0 and s.get("virtual_size", 0) > 0
    ]
    if virtual_only:
        hits.append(
            _hit(
                "HEUR-VIRTUAL-SECTION",
                "Секция без данных в файле",
                "info",
                0,
                "Секция создаётся только в памяти — признак распаковки.",
                ", ".join(virtual_only[:6]),
                "T1027",
            )
        )

    # -- imports -------------------------------------------------------
    functions = imported_functions(pe)
    dlls = imported_dlls(pe)

    if len(INJECTION_APIS & functions) >= 2:
        hits.append(
            _hit(
                "HEUR-INJECTION",
                "API внедрения в процессы",
                "high",
                32,
                "Набор импортов используется для инъекций в чужие процессы.",
                ", ".join(sorted(INJECTION_APIS & functions)),
                "T1055",
            )
        )
    if len(KEYLOG_APIS & functions) >= 1 and len(INPUT_APIS & functions) >= 1:
        hits.append(
            _hit(
                "HEUR-KEYLOG",
                "Перехват ввода",
                "high",
                26,
                "Хуки и опрос клавиатуры характерны для кейлоггеров.",
                ", ".join(sorted((KEYLOG_APIS | INPUT_APIS) & functions)),
                "T1056.001",
            )
        )
    if len(CRYPTO_APIS & functions) >= 2:
        hits.append(
            _hit(
                "HEUR-CRYPTO",
                "Криптографические API",
                "medium",
                6,
                "Шифрование файлов или ключей — возможный ransomware.",
                ", ".join(sorted(CRYPTO_APIS & functions)),
                "T1486",
            )
        )
    if len(NETWORK_APIS & functions) >= 3:
        hits.append(
            _hit(
                "HEUR-NETWORK",
                "Сетевые API",
                "info",
                0,
                "Файл умеет скачивать данные или общаться по сети.",
                ", ".join(sorted(NETWORK_APIS & functions)[:8]),
                "T1105",
            )
        )
    if EXEC_APIS & functions and NETWORK_APIS & functions:
        hits.append(
            _hit(
                "HEUR-DROPPER",
                "Загрузчик: сеть + запуск процесса",
                "low",
                8,
                "Комбинация сетевых и процессных API встречается и в обычных загрузчиках/установщиках.",
                ", ".join(sorted((EXEC_APIS | NETWORK_APIS) & functions)[:8]),
                "T1105",
            )
        )
    if PERSISTENCE_APIS & functions:
        hits.append(
            _hit(
                "HEUR-SERVICE",
                "Создание службы",
                "medium",
                12,
                "Файл может закрепляться в системе через службу.",
                ", ".join(sorted(PERSISTENCE_APIS & functions)),
                "T1543.003",
            )
        )
    if CREDENTIAL_APIS & functions:
        hits.append(
            _hit(
                "HEUR-CREDENTIALS",
                "Доступ к учётным данным",
                "high",
                22,
                "Импорты связаны с дампами памяти и хранилищем паролей.",
                ", ".join(sorted(CREDENTIAL_APIS & functions)),
                "T1003",
            )
        )
    if len(PRIVILEGE_APIS & functions) >= 2:
        hits.append(
            _hit(
                "HEUR-PRIVILEGE",
                "Работа с токенами и привилегиями",
                "medium",
                10,
                "Повышение прав через токены процессов.",
                ", ".join(sorted(PRIVILEGE_APIS & functions)),
                "T1134",
            )
        )
    if len(ANTIDEBUG_APIS & functions) >= 2:
        hits.append(
            _hit(
                "HEUR-ANTIDEBUG",
                "Проверки отладчика",
                "low",
                6,
                "Анти-отладочные проверки усложняют анализ.",
                ", ".join(sorted(ANTIDEBUG_APIS & functions)),
                "T1622",
            )
        )
    if SCREEN_APIS & functions:
        hits.append(
            _hit(
                "HEUR-SCREEN",
                "Захват экрана",
                "info",
                0,
                "Импорты позволяют снимать содержимое экрана.",
                ", ".join(sorted(SCREEN_APIS & functions)),
                "T1113",
            )
        )
    if "ws2_32.dll" in dlls and "wininet.dll" in dlls and "urlmon.dll" in dlls:
        hits.append(
            _hit(
                "HEUR-MULTI-NET",
                "Несколько сетевых библиотек",
                "info",
                0,
                "Файл использует разные сетевые API одновременно.",
                "ws2_32 + wininet + urlmon",
                "T1105",
            )
        )
    if not pe.get("signed") and suffix in {".exe", ".dll", ".sys", ".scr"}:
        hits.append(
            _hit(
                "HEUR-UNSIGNED",
                "Исполняемый файл без цифровой подписи",
                "info",
                0,
                "Подпись Authenticode отсутствует — это нормально для самосборных программ.",
                "unsigned",
                "T1553.001",
            )
        )
    if int(pe.get("timestamp") or 0) == 0:
        hits.append(
            _hit(
                "HEUR-NO-TIMESTAMP",
                "PE без метки времени",
                "info",
                0,
                "Нулевая метка компиляции встречается у крафченных бинарников.",
                "timestamp=0",
                "T1027",
            )
        )
    # Signed components in system/Program Files directories are trusted
    # context: broad API-surface checks stay in the report as informational
    # detail but never raise the verdict on their own.  A signature that
    # Windows itself validated (embedded or catalog) gets the same treatment
    # even outside those directories.
    if _trusted_signed(path, pe) or signed_valid:
        hits = [
            replace(hit, score=0, severity="info")
            if hit.rule_id in GENERIC_PE_HITS
            else hit
            for hit in hits
        ]
    return hits


def evaluate_process(name: str, path: str) -> list[HeuristicHit]:
    """Lightweight checks for a running process image."""
    hits: list[HeuristicHit] = []
    lower_name = name.lower()
    lower_path = path.lower().replace("/", "\\")
    if lower_name in SYSTEM_PROCESS_NAMES:
        if SYSTEM32 not in lower_path and SYSWOW64 not in lower_path:
            hits.append(
                _hit(
                    "HEUR-MASQUERADE",
                    "Маскировка под системный процесс",
                    "high",
                    40,
                    f"{name} запущен вне System32 — вероятная подмена.",
                    path,
                    "T1036.005",
                )
            )
    if lower_name.endswith((".exe", ".dll")) and any(
        part in lower_path for part in ("\\temp\\", "\\downloads\\", "\\appdata\\local\\temp\\")
    ):
        hits.append(
            _hit(
                "HEUR-PROC-TEMP",
                "Процесс из временной папки",
                "medium",
                18,
                "Исполняемый файл запущен из пользовательской временной папки.",
                path,
                "T1036",
            )
        )
    return hits
