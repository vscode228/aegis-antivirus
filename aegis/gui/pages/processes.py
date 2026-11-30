"""Processes page: live inventory and scanning of running executables."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ...processes import list_processes, scan_processes
from ...report import fmt_size
from ...scanner import ScanOptions
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, DataTable, SectionHeader, muted_label


class ProcessesPage(BasePage):
    name = "processes"

    def build(self) -> None:
        self._loading = False
        self._scanning = False
        self._loaded = False

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)
        actions = tk.Frame(wrap, bg=COLORS["bg"])
        self.refresh_btn = ttk.Button(
            actions, text="Обновить", style="Ghost.TButton", command=self.refresh
        )
        self.refresh_btn.pack(side="left", padx=(0, 8))
        self.scan_btn = ttk.Button(
            actions, text="Сканировать образы", style="Accent.TButton", command=self.scan
        )
        self.scan_btn.pack(side="left")
        SectionHeader(
            wrap,
            "Процессы",
            "Запущенные программы, их расположение и проверка exe-образов",
            action=actions,
        ).pack(fill="x")

        card = Card(wrap)
        card.pack(fill="both", expand=True, pady=(18, 0))
        top = tk.Frame(card.body, bg=COLORS["surface"])
        top.pack(fill="x", pady=(0, 8))
        self.count_label = muted_label(
            top, "Загружаю список...", bg=COLORS["surface"]
        )
        self.count_label.pack(side="left")
        self.summary_label = tk.Label(
            top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.summary_label.pack(side="right")

        self.table = DataTable(
            card.body,
            [
                ("pid", "PID", 75),
                ("name", "Имя", 190),
                ("cpu", "CPU%", 70),
                ("memory", "Память", 95),
                ("verdict", "Вердикт", 105),
                ("score", "Оценка", 70),
                ("flags", "Флаги", 260),
            ],
            height=14,
        )
        self.table.pack(fill="both", expand=True)

    # -- loading -------------------------------------------------------
    def refresh(self) -> None:
        if self._loading:
            return
        self._loading = True
        self.refresh_btn.configure(state="disabled")
        self.count_label.configure(text="Опрашиваю процессы...")
        threading.Thread(target=self._load, daemon=True, name="aegis-procs").start()

    def _load(self) -> None:
        try:
            processes = list_processes(with_cpu=True)
            self.app.post("proc_list", processes)
        except Exception as exc:
            self.app.post("proc_error", str(exc))

    def on_list(self, processes: Any) -> None:
        self._loading = False
        self._loaded = True
        self.refresh_btn.configure(state="normal")
        self.table.clear()
        for proc in processes:
            self.table.add(
                [
                    proc.pid,
                    proc.name,
                    f"{proc.cpu_pct:.1f}",
                    fmt_size(proc.working_set),
                    "—",
                    "—",
                    ", ".join(proc.flags) or "—",
                ],
                tags=("suspicious",) if proc.flags else (),
                iid=str(proc.pid),
            )
        self.count_label.configure(text=f"Процессов: {len(processes)}")
        if not processes:
            self.summary_label.configure(text="Список процессов недоступен.")

    def on_error(self, message: str) -> None:
        self._loading = False
        self._scanning = False
        self.refresh_btn.configure(state="normal")
        self.scan_btn.configure(state="normal")
        self.summary_label.configure(text=message)
        messagebox.showerror("Aegis", message)

    # -- scanning ------------------------------------------------------
    def scan(self) -> None:
        if self._scanning:
            return
        if not self._loaded:
            self.refresh()
        self._scanning = True
        self.scan_btn.configure(state="disabled")
        self.summary_label.configure(text="Сканирую образы процессов...")
        settings = self.app.app_config.settings
        options = ScanOptions.from_settings(settings, use_cache=False)
        threading.Thread(
            target=self._scan_worker, args=(options,), daemon=True, name="aegis-procscan"
        ).start()

    def _scan_worker(self, options: ScanOptions) -> None:
        try:
            results = scan_processes(
                self.app.scanner,
                options,
                progress=lambda index, path, result: self.app.post(
                    "proc_scan_progress", (index, path, result)
                ),
            )
            self.app.post("proc_scan_done", results)
        except Exception as exc:
            self.app.post("proc_error", str(exc))

    def on_scan_progress(self, data: Any) -> None:
        index, path, result = data
        pid = (result.process or {}).get("pid")
        if pid is None:
            return
        iid = str(pid)
        verdict = {
            "malicious": "Угроза",
            "suspicious": "Подозрительный",
            "clean": "Чисто",
            "error": "Ошибка",
        }.get(result.verdict, result.verdict)
        values = [
            pid,
            (result.process or {}).get("name", ""),
            f"{(result.process or {}).get('cpu_pct', 0):.1f}",
            fmt_size(result.size),
            verdict,
            result.score,
            ", ".join((result.process or {}).get("flags") or []) or "—",
        ]
        if self.table.tree.exists(iid):
            self.table.tree.item(iid, values=values, tags=(result.verdict,))
        else:
            self.table.add(values, tags=(result.verdict,), iid=iid)
        self.summary_label.configure(text=f"Проверено образов: {index}")

    def on_scan_done(self, results: Any) -> None:
        self._scanning = False
        self.scan_btn.configure(state="normal")
        found = [r for r in results if r.verdict in ("malicious", "suspicious")]
        self.summary_label.configure(
            text=f"Образов: {len(results)} · обнаружений: {len(found)}"
        )
        self.app.set_status(
            f"Процессы: проверено {len(results)}, обнаружений {len(found)}",
            "bad" if found else "ok",
        )

    def on_show(self) -> None:
        if not self._loaded and not self._loading:
            self.after(120, self.refresh)
