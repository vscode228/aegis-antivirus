"""HTML and JSON scan reports."""

from __future__ import annotations

import html
import json
import os
import time
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .models import FileScan, ScanSummary
from .paths import REPORTS_DIR, default_report_path

VERDICT_LABELS = {
    "malicious": "Угроза",
    "suspicious": "Подозрительный",
    "clean": "Чисто",
    "error": "Ошибка",
}
VERDICT_CLASS = {
    "malicious": "bad",
    "suspicious": "warn",
    "clean": "ok",
    "error": "muted",
}
SEVERITY_CLASS = {
    "critical": "bad",
    "high": "bad",
    "medium": "warn",
    "low": "cyan",
    "info": "muted",
}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def fmt_size(size: int | float) -> str:
    value = float(size or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if value < 1024 or unit == "ТБ":
            return f"{value:.0f} {unit}" if unit == "Б" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} ТБ"


def fmt_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds or 0))
    if seconds < 60:
        return f"{seconds:.1f} с"
    minutes, rest = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes} мин {rest} с" if rest else f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"


def fmt_time(timestamp: float) -> str:
    if not timestamp:
        return "—"
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(timestamp))


def _status_text(summary: ScanSummary) -> tuple[str, str]:
    if summary.status == "cancelled":
        return "Сканирование отменено", "warn"
    if summary.status == "error":
        return "Ошибка сканирования", "bad"
    if summary.detections:
        return "Обнаружены угрозы", "bad"
    if summary.suspicious:
        return "Есть подозрительные файлы", "warn"
    return "Угроз не найдено", "ok"


def _shield_svg() -> str:
    return """<svg class="logo" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs><linearGradient id="g" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
<stop stop-color="#34d399"/><stop offset="1" stop-color="#0ea5e9"/></linearGradient></defs>
<path d="M32 4 56 13v17c0 14-10 25-24 30C18 55 8 44 8 30V13L32 4Z" fill="url(#g)" fill-opacity=".18" stroke="url(#g)" stroke-width="2.5"/>
<path d="m21 32 7 7 15-15" stroke="url(#g)" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""


def _finding_rows(findings: Iterable[Any]) -> str:
    rows = []
    for finding in findings:
        severity = getattr(finding, "severity", "info")
        rows.append(
            f"""<div class="finding">
  <div class="finding-head">
    <span class="chip {SEVERITY_CLASS.get(severity, 'muted')}">{_esc(severity)}</span>
    <span class="finding-name">{_esc(finding.name)}</span>
    <span class="finding-score">+{int(finding.score)}</span>
  </div>
  <div class="finding-desc">{_esc(finding.description)}</div>
  <div class="finding-meta"><code>{_esc(finding.rule_id)}</code>{(' · ' + _esc(finding.technique)) if finding.technique else ''}{(' · ' + _esc(finding.evidence)) if finding.evidence else ''}</div>
</div>"""
        )
    return "\n".join(rows)


def _pe_block(result: FileScan) -> str:
    pe = result.pe
    if not pe or not pe.get("valid"):
        return ""
    sections = pe.get("sections") or []
    wx = pe.get("wx_sections") or []
    rows = [
        ("Архитектура", pe.get("machine", "—")),
        ("Подсистема", pe.get("subsystem", "—")),
        ("Секций", str(len(sections))),
        ("Импортов", f"{pe.get('import_count', 0)} из {pe.get('dll_count', 0)} DLL"),
        ("Макс. энтропия", f"{float(pe.get('max_section_entropy') or 0):.2f}"),
        ("Оверлей", fmt_size(pe.get("overlay_size") or 0)),
        ("Подпись", "есть" if pe.get("signed") else "нет"),
        ("Упаковщик", pe.get("packer") or "—"),
        ("W+X секции", ", ".join(wx) if wx else "—"),
        (".NET", "да" if pe.get("is_dotnet") else "нет"),
    ]
    body = "".join(
        f"<div><dt>{_esc(key)}</dt><dd>{_esc(value)}</dd></div>" for key, value in rows
    )
    return f'<dl class="pe">{body}</dl>'


def _ioc_block(result: FileScan) -> str:
    iocs = result.iocs or {}
    parts = []
    labels = {
        "urls": "URL",
        "ips": "IP",
        "domains": "Домены",
        "emails": "E-mail",
        "registry": "Реестр",
        "paths": "Пути",
        "wallets": "Кошельки",
        "base64": "Base64",
    }
    for key, label in labels.items():
        values = iocs.get(key) or []
        if not values:
            continue
        items = "".join(f"<li><code>{_esc(value)}</code></li>" for value in values[:8])
        parts.append(f'<div class="ioc"><h4>{_esc(label)}</h4><ul>{items}</ul></div>')
    if not parts:
        return ""
    return f'<div class="iocs"><h4>Индикаторы</h4><div class="ioc-grid">{"".join(parts)}</div></div>'


def _archive_block(result: FileScan) -> str:
    archive = result.archive
    if not archive:
        return ""
    nested = archive.get("nested") or []
    return (
        '<div class="archive"><h4>Архив</h4>'
        f"<p>Тип: <b>{_esc(archive.get('kind', '—'))}</b> · "
        f"файлов: {int(archive.get('entries') or 0)} · "
        f"распаковано: {fmt_size(archive.get('total_uncompressed') or 0)}"
        + (f" · вложенные: {_esc(', '.join(nested[:6]))}" if nested else "")
        + "</p></div>"
    )


def render_html(summary: ScanSummary) -> str:
    status_text, status_class = _status_text(summary)
    clean = max(0, summary.files - summary.detections - summary.suspicious - summary.errors)
    detections = [
        r
        for r in summary.results
        if r.verdict in ("malicious", "suspicious")
    ]
    detections.sort(key=lambda r: (-r.score, r.path.lower()))
    errors = [r for r in summary.results if r.verdict == "error"]
    total = max(1, summary.files)

    def bar(value: int, cls: str) -> str:
        width = max(0.0, min(100.0, value / total * 100))
        return f'<div class="bar {cls}" style="width:{width:.2f}%"></div>'

    rows = []
    for result in detections[:300]:
        top = result.top_finding()
        threat = result.signature or (top.name if top else "—")
        technique = top.technique if top else ""
        rows.append(
            f"""<tr>
  <td><div class="fname">{_esc(result.name)}</div><div class="path">{_esc(result.path)}</div></td>
  <td><span class="badge {VERDICT_CLASS.get(result.verdict, 'muted')}">{_esc(VERDICT_LABELS.get(result.verdict, result.verdict))}</span></td>
  <td class="num">{result.score}</td>
  <td>{_esc(threat)}</td>
  <td class="tech">{_esc(technique)}</td>
  <td class="num">{fmt_size(result.size)}</td>
</tr>"""
        )

    details = []
    for result in detections[:60]:
        details.append(
            f"""<details class="detection">
  <summary><span class="badge {VERDICT_CLASS.get(result.verdict, 'muted')}">{_esc(VERDICT_LABELS.get(result.verdict, result.verdict))}</span>
  <b>{_esc(result.name)}</b> <span class="path-inline">{_esc(result.path)}</span>
  <span class="score">оценка {result.score}</span></summary>
  <div class="hash">SHA-256: <code>{_esc(result.sha256 or '—')}</code></div>
  {_finding_rows(result.findings)}
  {_pe_block(result)}
  {_ioc_block(result)}
  {_archive_block(result)}
</details>"""
        )

    error_rows = "".join(
        f"<li><code>{_esc(item.path)}</code> — {_esc(item.error or 'неизвестная ошибка')}</li>"
        for item in errors[:50]
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis · отчёт сканирования #{summary.scan_id}</title>
<style>
:root{{--bg:#070b10;--surface:#0f1721;--surface2:#13202c;--line:#1e2d3d;--text:#e8eef6;--muted:#8a9bae;--green:#22c55e;--cyan:#22d3ee;--red:#f87171;--amber:#fbbf24}}
*{{box-sizing:border-box}}
body{{margin:0;background:radial-gradient(1100px 600px at 15% -10%,#0c2b23 0,transparent 60%),var(--bg);color:var(--text);font:15px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif}}
.wrap{{max-width:1120px;margin:0 auto;padding:40px 24px 70px}}
header{{display:flex;align-items:center;gap:18px;margin-bottom:26px}}
.logo{{width:58px;height:58px;flex:none}}
h1{{font-size:26px;margin:0;letter-spacing:-.02em}}
.sub{{color:var(--muted);font-size:13px;margin-top:4px}}
.badge{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:.02em}}
.badge.ok{{background:#0d2b1b;color:#86efac;border:1px solid #166534}}
.badge.warn{{background:#2b210d;color:#fde68a;border:1px solid #92400e}}
.badge.bad{{background:#2b1111;color:#fecaca;border:1px solid #991b1b}}
.badge.muted{{background:#151f2b;color:var(--muted);border:1px solid var(--line)}}
h2{{font-size:17px;margin:34px 0 14px;letter-spacing:-.01em}}
h4{{margin:14px 0 6px;font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:14px;margin:22px 0 8px}}
.card{{background:linear-gradient(180deg,var(--surface),#0b131c);border:1px solid var(--line);border-radius:14px;padding:18px}}
.card .label{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.07em}}
.card .value{{font-size:30px;font-weight:700;margin-top:8px;font-variant-numeric:tabular-nums}}
.card .hint{{color:var(--muted);font-size:12px;margin-top:2px}}
.card.red .value{{color:var(--red)}} .card.amber .value{{color:var(--amber)}} .card.green .value{{color:var(--green)}}
.verdict-bar{{display:flex;height:12px;border-radius:999px;overflow:hidden;background:#0c141d;border:1px solid var(--line);margin:8px 0 10px}}
.bar{{height:100%}} .bar.clean{{background:linear-gradient(90deg,#16a34a,#22c55e)}} .bar.suspicious{{background:linear-gradient(90deg,#d97706,#fbbf24)}} .bar.malicious{{background:linear-gradient(90deg,#b91c1c,#f87171)}} .bar.error{{background:#334155}}
.legend{{display:flex;gap:18px;flex-wrap:wrap;color:var(--muted);font-size:12px}}
.legend i{{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:6px}}
table{{width:100%;border-collapse:collapse;font-size:14px;background:var(--surface);border:1px solid var(--line);border-radius:14px;overflow:hidden}}
th{{text-align:left;padding:11px 12px;background:#0b131c;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em;border-bottom:1px solid var(--line)}}
td{{padding:11px 12px;border-top:1px solid var(--line);vertical-align:top}}
tr:hover td{{background:#0c1621}}
.fname{{font-weight:600}} .path{{color:var(--muted);font:12px/1.4 Consolas,monospace;word-break:break-all;margin-top:2px}}
.num{{font-variant-numeric:tabular-nums;white-space:nowrap}} .tech{{color:var(--cyan);font:12px Consolas,monospace}}
.detection{{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:4px 16px;margin:10px 0}}
.detection summary{{cursor:pointer;padding:12px 0;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}}
.detection summary::-webkit-details-marker{{display:none}}
.detection summary:before{{content:"▸";color:var(--muted);transition:transform .15s}}
.detection[open] summary:before{{transform:rotate(90deg)}}
.path-inline{{color:var(--muted);font:12px Consolas,monospace;word-break:break-all}}
.score{{margin-left:auto;color:var(--muted);font-size:12px}}
.hash{{color:var(--muted);font:12px Consolas,monospace;padding:6px 0 10px;word-break:break-all}}
.finding{{border-top:1px solid var(--line);padding:10px 0}}
.finding-head{{display:flex;gap:9px;align-items:center;flex-wrap:wrap}}
.finding-name{{font-weight:600}} .finding-score{{color:var(--muted);font-size:12px;margin-left:auto}}
.finding-desc{{color:#c3d0de;font-size:13px;margin-top:4px}}
.finding-meta{{color:var(--muted);font:12px Consolas,monospace;margin-top:4px;word-break:break-all}}
.chip{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}}
.chip.bad{{background:#2b1111;color:#fca5a5}} .chip.warn{{background:#2b210d;color:#fcd34d}} .chip.cyan{{background:#0b2730;color:#67e8f9}} .chip.muted{{background:#151f2b;color:var(--muted)}}
.pe{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin:12px 0;padding:12px;background:#0b131c;border:1px solid var(--line);border-radius:10px}}
.pe dt{{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}} .pe dd{{margin:2px 0 0;font-size:13px}}
.ioc-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}}
.ioc ul{{margin:0;padding-left:18px}} .ioc li{{margin:3px 0}} .ioc code{{color:var(--cyan);font-size:12px;word-break:break-all}}
.archive p{{margin:4px 0;color:#c3d0de}}
.errors{{color:var(--muted);font-size:13px}} .errors li{{margin:4px 0;word-break:break-all}}
footer{{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}}
code{{font-family:Consolas,monospace}}
@media(max-width:640px){{.wrap{{padding:24px 14px 50px}} h1{{font-size:21px}} .card .value{{font-size:24px}}}}
</style>
</head>
<body>
<div class="wrap">
<header>
{_shield_svg()}
<div>
  <h1>Aegis · отчёт о сканировании</h1>
  <div class="sub">Скан #{summary.scan_id} · {_esc(summary.kind)} · {_esc(fmt_time(summary.started_at))}</div>
</div>
<div style="margin-left:auto"><span class="badge {status_class}">{_esc(status_text)}</span></div>
</header>

<div class="grid">
  <div class="card"><div class="label">Проверено файлов</div><div class="value">{summary.files}</div><div class="hint">{fmt_size(sum(result.size for result in summary.results))}</div></div>
  <div class="card red"><div class="label">Угрозы</div><div class="value">{summary.detections}</div><div class="hint">блокировано: {sum(1 for r in summary.results if r.quarantined)}</div></div>
  <div class="card amber"><div class="label">Подозрительные</div><div class="value">{summary.suspicious}</div><div class="hint">требуют внимания</div></div>
  <div class="card"><div class="label">Ошибки</div><div class="value">{summary.errors}</div><div class="hint">пропущено: {summary.skipped}</div></div>
  <div class="card green"><div class="label">Длительность</div><div class="value">{fmt_duration(summary.duration_s)}</div><div class="hint">{_esc(summary.target)[:80]}</div></div>
</div>

<div class="verdict-bar">
  {bar(clean, 'clean')}{bar(summary.suspicious, 'suspicious')}{bar(summary.detections, 'malicious')}{bar(summary.errors, 'error')}
</div>
<div class="legend">
  <span><i style="background:#22c55e"></i>Чисто: {clean}</span>
  <span><i style="background:#fbbf24"></i>Подозрительные: {summary.suspicious}</span>
  <span><i style="background:#f87171"></i>Угрозы: {summary.detections}</span>
  <span><i style="background:#334155"></i>Ошибки: {summary.errors}</span>
</div>

<h2>Находки</h2>
{('<table><thead><tr><th>Файл</th><th>Вердикт</th><th>Оценка</th><th>Угроза</th><th>ATT&CK</th><th>Размер</th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table>') if rows else '<div class="card"><div class="hint">Угроз и подозрительных файлов не найдено.</div></div>'}

{('<h2>Подробности</h2>' + ''.join(details)) if details else ''}

{('<h2>Ошибки чтения</h2><ul class="errors">' + error_rows + '</ul>') if error_rows else ''}

<footer>
  <span>Aegis {_esc(__version__)} · Endpoint Guard</span>
  <span>Сформировано {_esc(fmt_time(time.time()))}</span>
</footer>
</div>
</body>
</html>
"""
    return html_doc


def write_report(
    path: Path | str, summary: ScanSummary, *, set_on_summary: bool = True
) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(summary), encoding="utf-8")
    if set_on_summary:
        summary.report_path = str(target)
    return target


def write_json_report(path: Path | str, summary: ScanSummary) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = summary.to_dict(include_results=True)
    payload["app"] = {"name": "Aegis", "version": __version__}
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return target


def save_reports(
    summary: ScanSummary, reports_dir: Path | str = REPORTS_DIR
) -> tuple[Path, Path]:
    base = Path(reports_dir)
    html_path = write_report(default_report_path(summary.scan_id), summary)
    json_path = write_json_report(base / f"scan-{summary.scan_id}.json", summary)
    return html_path, json_path


def load_summary(storage: Any, scan_id: int) -> ScanSummary | None:
    scan = storage.get_scan(scan_id)
    if not scan:
        return None
    results = [
        FileScan.from_dict(item) for item in storage.get_results(scan_id)
    ]
    summary = ScanSummary(
        scan_id=scan_id,
        target=scan.get("target", ""),
        kind=scan.get("kind", "custom"),
        started_at=float(scan.get("started_at") or 0.0),
        finished_at=float(scan.get("finished_at") or 0.0),
        files=int(scan.get("files") or 0),
        detections=int(scan.get("detections") or 0),
        suspicious=int(scan.get("suspicious") or 0),
        errors=int(scan.get("errors") or 0),
        skipped=int(scan.get("skipped") or 0),
        status=scan.get("status", "done"),
        report_path=scan.get("report_path", ""),
    )
    summary.results = results
    return summary


def open_report(path: Path | str) -> bool:
    target = Path(path)
    if not target.is_file():
        return False
    try:
        if os.name == "nt":
            os.startfile(str(target))  # type: ignore[attr-defined]
            return True
        import webbrowser

        return bool(webbrowser.open(target.resolve().as_uri()))
    except (OSError, AttributeError):
        return False
