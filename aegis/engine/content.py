"""Content inspection for documents, PDFs and e-mail.

Static scanners often stop at the extension. Real malware hides in PDF
JavaScript, Office macros, remote templates, OLE objects and HTML attachments.
This module looks inside those containers with the standard library and emits
ordinary :class:`Finding` objects, so the existing scoring pipeline can use
them without special cases.
"""

from __future__ import annotations

import email
import email.policy
import io
import re
import zipfile
from pathlib import Path
from typing import Any, Iterable

from .archive import RISKY_EXTENSIONS
from ..models import Finding

MAX_INSPECT_BYTES = 8 * 1024 * 1024
PDF_MAGIC = b"%PDF"
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

_PDF_JS = re.compile(rb"/JavaScript|/JS(?![A-Za-z])")
_PDF_OPEN = re.compile(rb"/OpenAction")
_PDF_LAUNCH = re.compile(rb"/Launch")
_PDF_EMBED = re.compile(rb"/EmbeddedFile")
_PDF_AA = re.compile(rb"/AA(?![A-Za-z])")
_PDF_URI = re.compile(rb"/URI")
_PDF_ENCRYPT = re.compile(rb"/Encrypt")
_PDF_XFA = re.compile(rb"/XFA")
_PDF_RICH = re.compile(rb"/RichMedia")
_PDF_OBFUSCATED = re.compile(
    rb"(?i)(?:eval\s*\(|unescape\s*\(|fromcharcode|app\.launchurl|"
    rb"exportdataobject|submitform|this\.getfield)"
)
_OLE_MARKERS = (
    b"VBA",
    b"Macro",
    b"AutoOpen",
    b"Auto_Open",
    b"Document_Open",
    b"Workbook_Open",
    b"WScript.Shell",
    b"CreateObject",
    b"Shell.Application",
)
_HTML_SCRIPT_DANGER = re.compile(
    r"(?i)(?:activexobject|wscript\.shell|shell\.application|powershell|mshta|"
    r"cmd\.exe|eval\s*\(|atob\s*\(|unescape\s*\(|fromcharcode)"
)
_HTML_REFRESH = re.compile(
    r"(?is)<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]+content\s*=\s*"
    r"[\"']?\s*\d+\s*;\s*url=([^\"'>\s]+)"
)
_DATA_URI = re.compile(r"(?i)data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,")
_URL = re.compile(r"https?://[^\s\"'<>()]{6,200}", re.I)


def _finding(
    rule_id: str,
    name: str,
    severity: str,
    score: int,
    description: str,
    evidence: str,
    technique: str = "",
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


def _suffix(label: str) -> str:
    name = label.replace("\\", "/").rsplit("/", 1)[-1]
    if "!" in name:
        name = name.rsplit("!", 1)[-1]
    return Path(name).suffix.lower()


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    unique: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        unique.setdefault(
            (finding.rule_id, finding.name, finding.evidence), finding
        )
    return sorted(unique.values(), key=lambda item: (-item.score, item.rule_id))


def inspect_content(data: bytes, label: str = "") -> list[Finding]:
    """Inspect supported container types; unknown data yields no findings."""
    if not data or len(data) > MAX_INSPECT_BYTES:
        return []
    suffix = _suffix(label)
    findings: list[Finding] = []
    head = data[:8]

    if data.startswith(PDF_MAGIC) or suffix == ".pdf":
        findings.extend(_inspect_pdf(data))
    elif suffix in {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotm", ".xltm", ".potm"}:
        if data.startswith(ZIP_MAGIC):
            findings.extend(_inspect_ooxml(data))
        else:
            findings.extend(_inspect_ole(data, suffix))
    elif suffix in {".doc", ".xls", ".ppt", ".msg", ".vsd"}:
        findings.extend(_inspect_ole(data, suffix))
    elif suffix == ".eml" or data[:5].lower() == b"from:":
        findings.extend(_inspect_email(data))
    elif suffix in {".html", ".htm", ".hta", ".shtml", ".xhtml"} or data[:6].lower().lstrip().startswith(
        (b"<html", b"<!doctype")
    ):
        findings.extend(_inspect_html(data, suffix))
    return _dedupe(findings)


def _inspect_pdf(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    if _PDF_JS.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-JS",
                "JavaScript внутри PDF",
                "high",
                38,
                "PDF содержит исполняемый JavaScript — частый вектор атаки.",
                "PDF JavaScript",
                "T1204.002",
            )
        )
    if _PDF_LAUNCH.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-LAUNCH",
                "PDF запускает внешнюю программу",
                "critical",
                58,
                "Действие /Launch может запустить исполняемый файл.",
                "PDF /Launch",
                "T1204.002",
            )
        )
    if _PDF_OPEN.search(data) and _PDF_JS.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-AUTOOPEN",
                "Автозапуск JavaScript при открытии",
                "high",
                35,
                "Скрипт срабатывает без действий пользователя.",
                "PDF /OpenAction + /JS",
                "T1204.002",
            )
        )
    if _PDF_EMBED.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-EMBED",
                "Вложенный файл в PDF",
                "medium",
                25,
                "PDF переносит дополнительный файл, который стоит проверить.",
                "PDF /EmbeddedFile",
                "T1027.009",
            )
        )
    if _PDF_AA.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-ACTION",
                "Дополнительные действия PDF",
                "medium",
                20,
                "Словарь /AA выполняет действия по событиям страницы.",
                "PDF /AA",
                "T1204.002",
            )
        )
    if _PDF_XFA.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-XFA",
                "XFA-форма в PDF",
                "low",
                12,
                "XFA поддерживает сценарии и часто используется в фишинге.",
                "PDF /XFA",
                "T1204.002",
            )
        )
    if _PDF_RICH.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-RICHMEDIA",
                "RichMedia в PDF",
                "medium",
                20,
                "Встроенные мультимедиа-объекты могут содержать код.",
                "PDF /RichMedia",
                "T1204.002",
            )
        )
    if _PDF_OBFUSCATED.search(data):
        findings.append(
            _finding(
                "CONTENT-PDF-OBFUSCATION",
                "Обфусцированный PDF-скрипт",
                "high",
                35,
                "Скрипт использует eval/unescape или обращается к внешним данным.",
                _PDF_OBFUSCATED.search(data).group(0).decode("latin-1", "replace"),
                "T1027",
            )
        )
    if data.count(b"%%EOF") > 1:
        findings.append(
            _finding(
                "CONTENT-PDF-INCREMENTAL",
                "Инкрементальные обновления PDF",
                "low",
                8,
                "Несколько %%EOF — документ дописывался после создания.",
                f"{data.count(b'%%EOF')} секций",
                "T1027",
            )
        )
    if _PDF_ENCRYPT.search(data) and not findings:
        findings.append(
            _finding(
                "CONTENT-PDF-ENCRYPTED",
                "Зашифрованный PDF",
                "low",
                8,
                "Содержимое нельзя полностью проверить без пароля.",
                "PDF /Encrypt",
                "T1027",
            )
        )
    return findings


def _inspect_ooxml(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            lowered = [name.lower() for name in names]
            if any(name.endswith("vbaproject.bin") for name in lowered):
                findings.append(
                    _finding(
                        "CONTENT-OFFICE-VBA",
                        "Макрос VBA в документе Office",
                        "high",
                        48,
                        "Документ содержит проект VBA и может выполнить код.",
                        "vbaProject.bin",
                        "T1204.002",
                    )
                )
            if any("vbadata.xml" in name for name in lowered):
                findings.append(
                    _finding(
                        "CONTENT-OFFICE-VBAMODULE",
                        "Модуль VBA в документе Office",
                        "medium",
                        25,
                        "В документе есть описание макросов.",
                        "vbaData.xml",
                        "T1204.002",
                    )
                )
            if any("activex" in name for name in lowered):
                findings.append(
                    _finding(
                        "CONTENT-OFFICE-ACTIVEX",
                        "Элемент ActiveX в документе",
                        "high",
                        42,
                        "ActiveX-объекты выполняют нативный код.",
                        next(name for name in names if "activex" in name.lower()),
                        "T1204.002",
                    )
                )
            if any("/embeddings/" in name or "oleobject" in name for name in lowered):
                findings.append(
                    _finding(
                        "CONTENT-OFFICE-OLE",
                        "Внедрённый OLE-объект",
                        "medium",
                        28,
                        "В документ встроен объект, который может содержать программу.",
                        next(
                            name
                            for name in names
                            if "/embeddings/" in name.lower() or "oleobject" in name.lower()
                        ),
                        "T1027.009",
                    )
                )
            for name in names:
                if not (name.endswith(".rels") or name.endswith(".xml")):
                    continue
                try:
                    if archive.getinfo(name).file_size > 2 * 1024 * 1024:
                        continue
                    text = archive.read(name).decode("utf-8", errors="replace")
                except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                lowered_text = text.lower()
                if 'targetmode="external"' in lowered_text and "http" in lowered_text:
                    findings.append(
                        _finding(
                            "CONTENT-OFFICE-EXTERNAL",
                            "Внешняя ссылка из документа Office",
                            "high",
                            38,
                            "Документ обращается к внешнему ресурсу.",
                            name,
                            "T1221",
                        )
                    )
                if "attachedtemplate" in lowered_text and "http" in lowered_text:
                    findings.append(
                        _finding(
                            "CONTENT-OFFICE-TEMPLATE",
                            "Удалённый шаблон Office",
                            "critical",
                            58,
                            "Remote template injection: шаблон подгружается из сети.",
                            name,
                            "T1221",
                        )
                    )
                if "ddeauto" in lowered_text or "dde " in lowered_text:
                    findings.append(
                        _finding(
                            "CONTENT-OFFICE-DDE",
                            "DDE-команда в документе",
                            "critical",
                            58,
                            "DDE позволяет запускать команды без макросов.",
                            name,
                            "T1559.002",
                        )
                    )
                if "altchunk" in lowered_text:
                    findings.append(
                        _finding(
                            "CONTENT-OFFICE-ALTCHUNK",
                            "AltChunk в документе",
                            "medium",
                            22,
                            "AltChunk подмешивает содержимое из другого файла.",
                            name,
                            "T1027",
                        )
                    )
                if "includepicture" in lowered_text and "http" in lowered_text:
                    findings.append(
                        _finding(
                            "CONTENT-OFFICE-INCLUDEPICTURE",
                            "Внешнее изображение через поле",
                            "medium",
                            22,
                            "Поле INCLUDEPICTURE может раскрыть IP пользователя.",
                            name,
                            "T1566",
                        )
                    )
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        return findings
    return findings


def _inspect_ole(data: bytes, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    markers = [marker for marker in _OLE_MARKERS if marker in data]
    if not markers and suffix in {".doc", ".xls", ".ppt"}:
        try:
            text16 = data.decode("utf-16-le", errors="ignore")
        except UnicodeDecodeError:
            text16 = ""
        markers = [marker for marker in _OLE_MARKERS if marker in text16.encode("utf-8")]
    if markers:
        findings.append(
            _finding(
                "CONTENT-OLE-MACRO",
                "Макрос или автозапуск в OLE-документе",
                "high",
                45,
                "Старый формат Office содержит макросы или автозапуск.",
                ", ".join(marker.decode("latin-1", "replace") for marker in markers[:4]),
                "T1204.002",
            )
        )
    if b"Shell.Application" in data or b"WScript.Shell" in data:
        findings.append(
            _finding(
                "CONTENT-OLE-SHELL",
                "OLE-документ вызывает оболочку Windows",
                "critical",
                55,
                "Документ ссылается на запуск команд через COM.",
                "Shell.Application / WScript.Shell",
                "T1059",
            )
        )
    return findings


def _inspect_email(data: bytes) -> list[Finding]:
    findings: list[Finding] = []
    try:
        message = email.message_from_bytes(data, policy=email.policy.default)
    except Exception:
        return findings
    subject = str(message.get("Subject") or "")
    if re.search(
        r"(?i)(?:invoice|receipt|payment|password|verify|account|счёт|оплат|парол|провер)",
        subject,
    ):
        findings.append(
            _finding(
                "CONTENT-EMAIL-LURE",
                "Фишинговая тема письма",
                "low",
                10,
                "Тема использует типичную приманку.",
                subject[:160],
                "T1566.001",
            )
        )
    bodies: list[str] = []
    attachments = 0
    for part in message.walk():
        filename = part.get_filename()
        if filename:
            attachments += 1
            suffix = Path(filename).suffix.lower()
            if suffix in RISKY_EXTENSIONS:
                findings.append(
                    _finding(
                        "CONTENT-EMAIL-ATTACHMENT",
                        "Опасное вложение в письме",
                        "high",
                        40,
                        "Письмо переносит исполняемый файл или скрипт.",
                        filename[:160],
                        "T1566.001",
                    )
                )
        if part.get_content_maintype() == "text":
            try:
                bodies.append(part.get_content())
            except (KeyError, ValueError):
                pass
    text = "\n".join(bodies)[:200000]
    lowered = text.lower()
    if "<script" in lowered and _HTML_SCRIPT_DANGER.search(lowered):
        findings.append(
            _finding(
                "CONTENT-EMAIL-ACTIVE",
                "Активный HTML в письме",
                "high",
                38,
                "Письмо содержит скрипт, запускающий код или оболочку.",
                _HTML_SCRIPT_DANGER.search(lowered).group(0),
                "T1204.002",
            )
        )
    if _DATA_URI.search(text):
        findings.append(
            _finding(
                "CONTENT-EMAIL-DATA-URI",
                "Встроенный data: URI в письме",
                "medium",
                22,
                "Полезная нагрузка закодирована прямо в письме.",
                "data:...;base64",
                "T1027",
            )
        )
    urls = _URL.findall(text)[:8]
    if urls:
        try:
            from ..web import evaluate_url
        except ImportError:
            evaluate_url = None
        if evaluate_url is not None:
            for url in urls:
                verdict = evaluate_url(url)
                if verdict.verdict in ("suspicious", "malicious"):
                    top = verdict.hits[0] if verdict.hits else None
                    findings.append(
                        _finding(
                            "CONTENT-EMAIL-BAD-URL",
                            "Подозрительная ссылка в письме",
                            top.severity if top else "medium",
                            top.score if top else 20,
                            top.description if top else "Ссылка похожа на фишинг.",
                            url[:180],
                            "T1566.002",
                        )
                    )
                    break
    if attachments and not findings:
        findings.append(
            _finding(
                "CONTENT-EMAIL-ATTACH",
                "Письмо с вложением",
                "info",
                0,
                "Вложение стоит открыть только после проверки отправителя.",
                f"{attachments} вложений",
                "",
            )
        )
    return findings


def _inspect_html(data: bytes, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    text = data.decode("utf-8", errors="replace")[:512000]
    lowered = text.lower()
    if "<script" in lowered and _HTML_SCRIPT_DANGER.search(lowered):
        findings.append(
            _finding(
                "CONTENT-HTML-SCRIPT",
                "Скрипт запускает код или оболочку",
                "high",
                42,
                "HTML-файл содержит активный код, характерный для dropper.",
                _HTML_SCRIPT_DANGER.search(lowered).group(0),
                "T1204.002",
            )
        )
    if _DATA_URI.search(text):
        findings.append(
            _finding(
                "CONTENT-HTML-DATA-URI",
                "Встроенная base64-нагрузка",
                "medium",
                25,
                "Страница содержит data: URI с закодированными данными.",
                "data:...;base64",
                "T1027",
            )
        )
    refresh = _HTML_REFRESH.search(text)
    if refresh:
        findings.append(
            _finding(
                "CONTENT-HTML-REFRESH",
                "Автопереход на другой адрес",
                "medium",
                18,
                "Meta refresh перенаправляет пользователя.",
                refresh.group(1)[:160],
                "T1204.001",
            )
        )
    if re.search(r"(?i)<iframe[^>]+(?:display\s*:\s*none|width\s*=\s*[\"']?0)", lowered):
        findings.append(
            _finding(
                "CONTENT-HTML-HIDDEN-IFRAME",
                "Скрытый iframe",
                "medium",
                22,
                "Невидимый фрейм подгружает стороннее содержимое.",
                "hidden iframe",
                "T1027",
            )
        )
    if suffix == ".hta":
        findings.append(
            _finding(
                "CONTENT-HTA",
                "HTML Application (HTA)",
                "high",
                38,
                "HTA запускается как программа и обходит ограничения браузера.",
                "*.hta",
                "T1218.005",
            )
        )
    return findings


def inspect_file(path: str, *, limit: int = MAX_INSPECT_BYTES) -> list[Finding]:
    """Convenience wrapper for callers that only have a path."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(max(1, min(limit, MAX_INSPECT_BYTES)))
    except OSError:
        return []
    return inspect_content(data, path)
