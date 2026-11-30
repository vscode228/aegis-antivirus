"""History page: past scans with per-scan results and report access."""

from __future__ import annotations

import os
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ...paths import REPORTS_DIR
from ...report import fmt_duration, fmt_time, load_summary, open_report, write_report
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, DataTable, SectionHeader, muted_label


def _short(text: str, limit: int = 80) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class HistoryPage(BasePage):
    name = "history"

    def build(self) -> None:
        self._scans: dict[str, dict[str, Any]] = {}

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        ttk.Button(
            actions, text="Обновить", style="Ghost.TButton", command=self.refresh
        ).pack(side="left", padx=(0, 8))
        self.report_btn = ttk.Button(
            actions,
            text="Открыть отчёт",
            style="Ghost.TButton",
            command=self.open_report,
            state="disabled",
        )
        self.report_btn.pack(side="left", padx=(0, 8))
        self.delete_btn = ttk.Button(
            actions,
            text="Удалить скан",
            style="Danger.TButton",
            command=self.delete_scan,
            state="disabled",
        )
        self.delete_btn.pack(side="left")
        SectionHeader(
            wrap,
            "История",
            "Все проверки, их результаты и готовые HTML-отчёты",
            action=actions,
        ).pack(fill="x")

        scans_card = Card(wrap)
        scans_card.pack(fill="x", pady=(18, 0))
        top = tk.Frame(scans_card.body, bg=COLORS["surface"])
        top.pack(fill="x", pady=(0, 8))
        self.count_label = muted_label(top, "Загружаю...", bg=COLORS["surface"])
        self.count_label.pack(side="left")
        self.total_label = tk.Label(
            top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.total_label.pack(side="right")

        self.table = DataTable(
            scans_card.body,
            [
                ("id", "ID", 50),
                ("date", "Начало", 145),
                ("kind", "Тип", 70),
                ("files", "Файлов", 70),
                ("det", "Угроз", 60),
                ("susp", "Подозр.", 70),
                ("status", "Статус", 80),
                ("duration", "Длительность", 100),
                ("target", "Цель", 245),
            ],
            height=5,
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.table.bind_double(lambda _event: self.open_report())

        detail_card = Card(wrap)
        detail_card.pack(fill="both", expand=True, pady=(14, 0))
        detail_top = tk.Frame(detail_card.body, bg=COLORS["surface"])
        detail_top.pack(fill="x", pady=(0, 8))
        tk.Label(
            detail_top,
            text="Результаты выбранного скана",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.detail_label = tk.Label(
            detail_top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.detail_label.pack(side="right")

        self.detail = DataTable(
            detail_card.body,
            [
                ("verdict", "Вердикт", 135),
                ("score", "Оценка", 65),
                ("name", "Файл", 300),
                ("threat", "Угроза", 230),
                ("technique", "ATT&CK", 85),
            ],
            height=8,
        )
        self.detail.pack(fill="both", expand=True)

    # -- data ----------------------------------------------------------
    def refresh(self) -> None:
        try:
            scans = self.app.storage.list_scans(limit=200)
        except Exception as exc:
            self.count_label.configure(text=f"Ошибка чтения истории: {exc}")
            return
        self._scans = {str(scan["id"]): scan for scan in scans}
        self.table.clear()
        total_files = 0
        total_det = 0
        for scan in scans:
            scan_id = str(scan["id"])
            started = float(scan.get("started_at") or 0)
            finished = float(scan.get("finished_at") or started)
            files = int(scan.get("files") or 0)
            detections = int(scan.get("detections") or 0)
            total_files += files
            total_det += detections
            verdict_tag = (
                "malicious"
                if detections
                else ("suspicious" if int(scan.get("suspicious") or 0) else "clean")
            )
            status_text = {
                "done": "готово",
                "running": "идёт",
                "cancelled": "отменено",
                "error": "ошибка",
            }.get(scan.get("status", ""), scan.get("status", ""))
            self.table.add(
                [
                    scan["id"],
                    fmt_time(started),
                    scan.get("kind", ""),
                    files,
                    detections,
                    int(scan.get("suspicious") or 0),
                    status_text,
                    fmt_duration(max(0.0, finished - started)),
                    _short(scan.get("target", ""), 70),
                ],
                tags=(verdict_tag,),
                iid=scan_id,
            )
        self.count_label.configure(text=f"Сканов: {len(scans)}")
        self.total_label.configure(
            text=f"Файлов: {total_files} · угроз: {total_det}"
        )
        self.detail.clear()
        self.detail_label.configure(text="")
        self.report_btn.configure(state="disabled")
        self.delete_btn.configure(state="disabled")

    def _on_select(self, _event: Any = None) -> None:
        iid = self.table.selected_iid()
        if not iid or iid not in self._scans:
            return
        scan = self._scans[iid]
        try:
            results = self.app.storage.get_results(int(iid))
        except Exception:
            results = []
        self.detail.clear()
        self.detail_label.configure(text=f"Записей: {len(results)}")
        for item in results:
            findings = item.get("findings") or []
            threat = item.get("signature") or (
                findings[0].get("name") if findings else ""
            )
            technique = findings[0].get("technique", "") if findings else ""
            verdict = item.get("verdict", "")
            self.detail.add(
                [
                    {
                        "malicious": "Угроза",
                        "suspicious": "Подозрительный",
                        "clean": "Чисто",
                        "error": "Ошибка",
                    }.get(verdict, verdict),
                    item.get("score", 0),
                    _short(item.get("name") or item.get("path", ""), 70),
                    _short(threat or "—", 55),
                    technique,
                ],
                tags=(verdict,),
            )
        report_path = str(scan.get("report_path") or "")
        self.report_btn.configure(state="normal")
        self.delete_btn.configure(state="normal")
        if report_path and not os.path.isfile(report_path):
            self.detail_label.configure(
                text=f"Записей: {len(results)} · отчёт будет пересобран"
            )

    # -- actions -------------------------------------------------------
    def open_report(self) -> None:
        iid = self.table.selected_iid()
        if not iid or iid not in self._scans:
            return
        scan = self._scans[iid]
        path = str(scan.get("report_path") or "")
        if not path or not os.path.isfile(path):
            summary = load_summary(self.app.storage, int(iid))
            if summary is None:
                messagebox.showerror("Aegis", "Не удалось загрузить скан.")
                return
            path = str(write_report(REPORTS_DIR / f"scan-{iid}.html", summary))
            self.app.storage.set_report_path(int(iid), path)
            scan["report_path"] = path
        if not open_report(path):
            messagebox.showerror("Aegis", f"Не удалось открыть отчёт:\n{path}")

    def delete_scan(self) -> None:
        iid = self.table.selected_iid()
        if not iid or iid not in self._scans:
            return
        scan = self._scans[iid]
        if not messagebox.askyesno(
            "Удалить скан",
            f"Удалить скан #{iid} из истории?\n\n{scan.get('target', '')}",
        ):
            return
        try:
            self.app.storage.delete_scan(int(iid))
        except Exception as exc:
            messagebox.showerror("Aegis", f"Не удалось удалить: {exc}")
            return
        self.app.storage.log_event(f"Удалён скан #{iid}", "info", "history")
        self.refresh()
        self.app.refresh_all()

    def on_show(self) -> None:
        self.refresh()
