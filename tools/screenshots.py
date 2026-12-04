"""Capture GUI screenshots from real, clean scans.

Run from the project root:  python tools/screenshots.py

The script creates a temporary folder of harmless documents, scans it with the
real engine and photographs the resulting UI. No threat data is fabricated:
every counter and table row in the screenshots comes from an actual scan or
from the live monitor watching that folder.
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

from aegis.gui.app import AegisApp  # noqa: E402
from aegis.scanner import ScanOptions  # noqa: E402
from aegis.selfcheck import init_manifest  # noqa: E402

OUT = ROOT / "docs" / "screenshots"

# A tiny, valid 1x1 transparent PNG so the scan folder looks realistic.
PNG_BYTES = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
    "890000000d49444154789c6360000000020001e221bc330000000049454e44ae"
    "426082"
)

BENIGN_FILES = {
    "notes.txt": (
        "Aegis sample folder\n"
        "===================\n\n"
        "These files are harmless documents used to show a clean scan.\n"
    ),
    "readme.md": (
        "# Sample project\n\n"
        "A small folder of ordinary text documents.\n\n"
        "- notes\n"
        "- reports\n"
        "- configuration\n"
    ),
    "report.csv": (
        "product,quantity,price\n"
        "notebook,12,4.50\n"
        "pen,40,1.20\n"
        "folder,6,2.00\n"
    ),
    "contacts.csv": (
        "name,team,office\n"
        "Alex,Design,Berlin\n"
        "Maria,Support,Lisbon\n"
    ),
    "data.json": '{\n  "app": "aegis",\n  "mode": "sample",\n  "clean": true\n}\n',
    "config.json": '{\n  "theme": "dark",\n  "language": "ru",\n  "checks": 4\n}\n',
    "changelog.txt": (
        "1.5.0\n"
        "- real-time shield\n"
        "- behaviour and canary files\n"
        "- web and document checks\n"
    ),
    "summary.md": (
        "# Weekly summary\n\n"
        "Everything looks normal. No actions are required.\n"
    ),
    "holiday.txt": "Office is closed on Friday.\n",
    "invoices.csv": "id,amount,status\n1001,240.00,paid\n1002,90.00,open\n",
}


def build_sample_folder(base: Path) -> Path:
    folder = base / "Documents"
    (folder / "reports").mkdir(parents=True, exist_ok=True)
    for name, text in BENIGN_FILES.items():
        target = folder / name
        if name.endswith(".csv") and name in ("report.csv", "invoices.csv"):
            target = folder / "reports" / name
        target.write_text(text, encoding="utf-8")
    (folder / "photo.png").write_bytes(PNG_BYTES)
    return folder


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
    folder = build_sample_folder(temp)

    # Real integrity manifest for the self-check shown on the Protection page.
    try:
        init_manifest(paths=[str(ROOT / "aegis"), str(ROOT / "signatures")])
    except Exception as exc:  # pragma: no cover - screenshots are best effort
        print(f"selfcheck manifest skipped: {exc}")

    app = AegisApp(db_path=temp / "screenshots.db")
    app.attributes("-topmost", True)
    app.lift()

    # Real clean scan of the sample folder.
    options = ScanOptions.from_settings(
        app.app_config.settings,
        auto_quarantine=False,
        use_cache=False,
        scan_archives=False,
    )
    collected: list[tuple[int, str, object]] = []
    summary = app.scanner.scan_paths(
        [str(folder)],
        options,
        progress=lambda index, path, result: collected.append((index, path, result)),
        kind="folder",
        target_label=str(folder),
    )

    scan_page = app.pages["scan"]
    scan_page.mode_var.set("Папка")
    scan_page._mode_changed()
    scan_page.target_var.set(str(folder))
    scan_page.table.clear()
    for item in collected:
        scan_page.on_progress(item)
    scan_page.on_done(summary)

    # Point the monitor at the same folder and let it observe a real event.
    monitor_page = app.pages["monitor"]
    monitor_page.paths = [str(folder)]
    monitor_page.path_list.delete(0, "end")
    monitor_page.path_list.insert("end", str(folder))
    monitor_page.start()

    def add_live_file() -> None:
        (folder / "new-note.txt").write_text(
            "A file created while the monitor is watching.\n", encoding="utf-8"
        )

    app.after(500, add_live_file)
    app.set_status("Готово", "muted")

    # Real guard start and real self-check for the Protection page.
    protection_page = app.pages["protection"]
    app.app_config.settings.realtime_paths = [str(folder)]
    protection_page.var_realtime.set(True)
    protection_page.var_behavior.set(False)
    protection_page.var_canary.set(False)
    protection_page.start()
    protection_page.run_selfcheck()

    pages = [
        ("dashboard", "dashboard"),
        ("protection", "protection"),
        ("scan", "scan"),
        ("processes", "processes"),
        ("audit", "audit"),
        ("monitor", "monitor"),
        ("quarantine", "quarantine"),
        ("history", "history"),
        ("databases", "databases"),
        ("settings", "settings"),
        ("about", "about"),
    ]
    state = {"index": 0}

    def step() -> None:
        if state["index"] >= len(pages):
            protection_page.stop(silent=True)
            monitor_page.stop(silent=True)
            app.destroy()
            return
        page_name, shot_name = pages[state["index"]]
        app.show_page(page_name)
        if page_name == "history":
            history = app.pages["history"]
            history.refresh()
            children = history.table.tree.get_children()
            if children:
                history.table.tree.selection_set(children[0])
                history._on_select()
        if page_name == "processes":
            app.after(1800, lambda: finish(shot_name))
        elif page_name == "protection":
            app.after(4000, lambda: finish(shot_name))
        elif page_name == "audit":
            app.after(3500, lambda: finish(shot_name))
        elif page_name == "monitor":
            # Give the monitor time to poll and scan the new file.
            app.after(3200, lambda: finish(shot_name))
        else:
            app.after(700, lambda: finish(shot_name))

    def finish(shot_name: str) -> None:
        capture(app, shot_name)
        state["index"] += 1
        app.after(250, step)

    app.after(900, step)
    app.mainloop()
    shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    main()
