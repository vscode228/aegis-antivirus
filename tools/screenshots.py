"""Seed a demo database and capture GUI screenshots for the README.

Run from the project root:  python tools/screenshots.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from PIL import ImageGrab  # noqa: E402

from aegis.db import Storage  # noqa: E402
from aegis.gui.app import AegisApp  # noqa: E402
from aegis.models import FileScan, Finding  # noqa: E402
from aegis.monitor import FileEvent  # noqa: E402
from aegis.quarantine import Quarantine  # noqa: E402

OUT = ROOT / "docs" / "screenshots"


def _finding(rule_id: str, name: str, severity: str, score: int, technique: str = "") -> dict:
    return Finding(
        rule_id=rule_id,
        name=name,
        severity=severity,
        score=score,
        description="",
        evidence="",
        technique=technique,
    ).to_dict()


def seed(db_path: Path, quarantine_dir: Path) -> Storage:
    storage = Storage(db_path)
    now = time.time()

    scan_id = storage.add_scan(r"C:\Users\demo\Downloads", "quick")
    storage.finish_scan(
        scan_id,
        files=1842,
        detections=3,
        suspicious=7,
        errors=2,
        skipped=14,
        status="done",
    )
    storage._exec("UPDATE scans SET started_at=? WHERE id=?", (now - 720, scan_id))

    threats = [
        (
            r"C:\Users\demo\Downloads\invoice_2026.pdf.exe",
            "Trojan:Win32/FakeInvoice",
            "malicious",
            96,
            _finding("AEG-PE-003", "Двойное расширение и PE-файл", "critical", 45, "T1036.007"),
        ),
        (
            r"C:\Users\demo\Downloads\svchost_update.exe",
            "Backdoor:Win32/Agent",
            "malicious",
            91,
            _finding("AEG-PE-006", "Подозрительное имя системного процесса", "high", 40, "T1036.005"),
        ),
        (
            r"C:\Users\demo\Downloads\crack_photoshop.exe",
            "HackTool:Win32/Keygen",
            "malicious",
            88,
            _finding("AEG-PE-009", "Упакованный исполняемый файл", "high", 38, "T1027.002"),
        ),
        (
            r"C:\Users\demo\Downloads\update.ps1",
            "PowerShell с закодированной командой",
            "suspicious",
            68,
            _finding("AEG-CMD-001", "PowerShell с закодированной командой", "high", 45, "T1059.001"),
        ),
        (
            r"C:\Users\demo\Downloads\run.bat",
            "Скрипт с удалённой загрузкой",
            "suspicious",
            61,
            _finding("AEG-CMD-004", "Загрузка из сети через certutil", "high", 40, "T1105"),
        ),
        (
            r"C:\Users\demo\Downloads\helper.js",
            "Обфусцированный JavaScript",
            "suspicious",
            52,
            _finding("AEG-SCR-003", "Обфусцированный JavaScript", "medium", 32, "T1027"),
        ),
        (
            r"C:\Users\demo\Downloads\chrome_update.exe",
            "Подозрительная подпись PE",
            "suspicious",
            47,
            _finding("AEG-PE-012", "PE без цифровой подписи", "medium", 22, "T1553.002"),
        ),
        (
            r"C:\Users\demo\Downloads\setup.tmp",
            "Высокая энтропия данных",
            "suspicious",
            43,
            _finding("AEG-ENT-001", "Высокая энтропия содержимого", "medium", 28, "T1027"),
        ),
    ]
    for index, (path, signature, verdict, score, finding) in enumerate(threats):
        storage.add_result(
            scan_id,
            {
                "path": path,
                "name": os.path.basename(path),
                "size": 240_000 + index * 91_337,
                "mtime": now - index * 1800,
                "sha256": "a" * 63 + format(index, "x"),
                "sha1": "b" * 39 + format(index, "x"),
                "md5": "c" * 31 + format(index, "x"),
                "verdict": verdict,
                "score": score,
                "findings": [finding],
                "signature": signature,
                "pe": {"valid": True, "machine": "x86-64", "signed": False},
            },
        )
    for index in range(6):
        storage.add_result(
            scan_id,
            {
                "path": rf"C:\Users\demo\Downloads\document_{index}.pdf",
                "name": f"document_{index}.pdf",
                "size": 80_000 + index * 12_000,
                "mtime": now - 3600 - index,
                "verdict": "clean",
                "score": 0,
            },
        )

    old_scan = storage.add_scan(r"C:\Users\demo\Desktop", "folder")
    storage.finish_scan(
        old_scan,
        files=320,
        detections=0,
        suspicious=1,
        errors=0,
        skipped=3,
        status="done",
    )
    storage._exec("UPDATE scans SET started_at=? WHERE id=?", (now - 86_400, old_scan))

    full_scan = storage.add_scan("C:\\", "full")
    storage.finish_scan(
        full_scan,
        files=98_234,
        detections=0,
        suspicious=0,
        errors=5,
        skipped=210,
        status="done",
    )
    storage._exec("UPDATE scans SET started_at=? WHERE id=?", (now - 3 * 86_400, full_scan))

    quarantine = Quarantine(storage, quarantine_dir)
    for index, (path, signature, verdict, score, finding) in enumerate(threats[:3]):
        sample = quarantine_dir.parent / f"sample_{index}.exe"
        sample.write_bytes(b"MZ" + os.urandom(2048) + signature.encode())
        quarantine.quarantine_file(
            sample,
            threat_name=signature,
            severity="high",
            findings=[finding],
            note="demo",
        )

    events = [
        ("Мониторинг запущен: 2 папок", "info", "monitor"),
        ("Найдена угроза: invoice_2026.pdf.exe", "error", "scan"),
        ("Файл перемещён в карантин: Trojan:Win32/FakeInvoice", "warning", "quarantine"),
        ("Быстрая проверка завершена: 1842 файлов", "success", "scan"),
        ("Сигнатуры перезагружены: 40 правил", "info", "signatures"),
        ("Подозрительный файл: update.ps1", "warning", "scan"),
    ]
    for message, level, category in events:
        storage.log_event(message, level, category)

    return storage


def capture(app: AegisApp, name: str) -> None:
    app.update_idletasks()
    app.update()
    x = app.winfo_rootx()
    y = app.winfo_rooty()
    w = app.winfo_width()
    h = app.winfo_height()
    image = ImageGrab.grab(bbox=(x, y, x + w, y + h), all_screens=True)
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}.png"
    image.save(path)
    print(f"saved {path} {image.size}")


def main() -> None:
    temp = Path(tempfile.mkdtemp(prefix="aegis-shots-"))
    db_path = temp / "demo.db"
    storage = seed(db_path, temp / "quarantine")
    storage.close()

    app = AegisApp(db_path=db_path)
    app.attributes("-topmost", True)
    app.lift()

    # Fill the scan results table with demo rows.
    scan_page = app.pages["scan"]
    for path, signature, verdict, score, finding in [
        (r"C:\Users\demo\Downloads\invoice_2026.pdf.exe", "Trojan:Win32/FakeInvoice", "malicious", 96, _finding("AEG-PE-003", "Двойное расширение и PE-файл", "critical", 45, "T1036.007")),
        (r"C:\Users\demo\Downloads\svchost_update.exe", "Backdoor:Win32/Agent", "malicious", 91, _finding("AEG-PE-006", "Подозрительное имя системного процесса", "high", 40, "T1036.005")),
        (r"C:\Users\demo\Downloads\update.ps1", "PowerShell с закодированной командой", "suspicious", 68, _finding("AEG-CMD-001", "PowerShell с закодированной командой", "high", 45, "T1059.001")),
        (r"C:\Users\demo\Downloads\run.bat", "Скрипт с удалённой загрузкой", "suspicious", 61, _finding("AEG-CMD-004", "Загрузка из сети через certutil", "high", 40, "T1105")),
    ]:
        scan_page.table.add(
            [
                "Угроза" if verdict == "malicious" else "Подозрительный",
                score,
                path,
                signature,
                finding["technique"],
            ],
            tags=(verdict,),
        )
    scan_page.counter_label.configure(text="Файлов: 1842 · угроз: 3 · подозрительных: 7")
    scan_page.current_label.configure(text=r"C:\Users\demo\Downloads\invoice_2026.pdf.exe")
    scan_page.summary_label.configure(
        text="Скан #1 завершён · файлов: 1842 · угроз: 3 · подозрительных: 7 · ошибок: 2 · 00:01:24"
    )

    monitor_page = app.pages["monitor"]
    for index, (path, signature, verdict, score, finding) in enumerate(
        [
            (r"C:\Users\demo\Downloads\update.ps1", "PowerShell с закодированной командой", "suspicious", 68, _finding("AEG-CMD-001", "PowerShell с закодированной командой", "high", 45, "T1059.001")),
            (r"C:\Users\demo\Downloads\report.pdf", "", "clean", 0, None),
            (r"C:\Users\demo\Downloads\invoice_2026.pdf.exe", "Trojan:Win32/FakeInvoice", "malicious", 96, _finding("AEG-PE-003", "Двойное расширение и PE-файл", "critical", 45, "T1036.007")),
        ]
    ):
        result = FileScan(
            path=path,
            size=240_000,
            verdict=verdict,
            score=score,
            signature=signature,
            findings=[Finding(**finding)] if finding else [],
        )
        event = FileEvent(path=path, kind="created", size=240_000, mtime=time.time())
        monitor_page.on_monitor_result((event, result))

    app.set_status("Готово", "muted")

    pages = [
        ("dashboard", "dashboard"),
        ("scan", "scan"),
        ("processes", "processes"),
        ("monitor", "monitor"),
        ("quarantine", "quarantine"),
        ("history", "history"),
        ("settings", "settings"),
        ("about", "about"),
    ]
    state = {"index": 0}

    def step() -> None:
        if state["index"] >= len(pages):
            app.destroy()
            return
        page_name, shot_name = pages[state["index"]]
        app.show_page(page_name)
        if page_name == "history":
            history = app.pages["history"]
            children = history.table.tree.get_children()
            if children:
                history.table.tree.selection_set(children[0])
                history._on_select()
        if page_name == "processes":
            app.after(1800, lambda: finish(shot_name))
        else:
            app.after(600, lambda: finish(shot_name))

    def finish(shot_name: str) -> None:
        capture(app, shot_name)
        state["index"] += 1
        app.after(250, step)

    app.after(900, step)
    app.mainloop()
    shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    main()
