"""System audit page: autoruns, services, tasks, hosts and defences."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ...system_audit import (
    AuditItem,
    AuditReport,
    audit_system,
    command_target,
    default_audit_path,
    write_audit_report,
)
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, DataTable, Pill, SectionHeader, muted_label

FILTERS = {
    "Все": "low",
    "Критичные": "critical",
    "Высокие": "high",
    "Средние": "medium",
}

RISK_TONE = {
    "critical": "bad",
    "high": "warn",
    "medium": "violet",
    "low": "muted",
}


class AuditPage(BasePage):
    name = "audit"

    def build(self) -> None:
        self.report: AuditReport | None = None
        self._items: list[AuditItem] = []
        self._running = False
        self._loaded = False

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        self.export_btn = ttk.Button(
            actions, text="Экспорт JSON", style="Ghost.TButton", command=self.export
        )
        self.export_btn.pack(side="left", padx=(0, 8))
        self.refresh_btn = ttk.Button(
            actions, text="Проверить систему", style="Accent.TButton", command=self.refresh
        )
        self.refresh_btn.pack(side="left")
        SectionHeader(
            wrap,
            "Аудит системы",
            "Автозапуск, службы, задачи, hosts, прокси и настройки защиты",
            action=actions,
        ).pack(fill="x")

        stats = tk.Frame(wrap, bg=COLORS["bg"])
        stats.pack(fill="x", pady=(14, 0))
        self.pill_total = Pill(stats, "Всего: 0", "info")
        self.pill_total.pack(side="left", padx=(0, 6))
        self.pill_critical = Pill(stats, "Критично: 0", "bad")
        self.pill_critical.pack(side="left", padx=6)
        self.pill_high = Pill(stats, "Высоко: 0", "warn")
        self.pill_high.pack(side="left", padx=6)
        self.pill_medium = Pill(stats, "Средне: 0", "violet")
        self.pill_medium.pack(side="left", padx=6)
        self.summary_label = muted_label(stats, "Аудит ещё не запускался", bg=COLORS["bg"])
        self.summary_label.pack(side="right")

        filter_row = tk.Frame(wrap, bg=COLORS["bg"])
        filter_row.pack(fill="x", pady=(10, 0))
        muted_label(filter_row, "Фильтр риска", bg=COLORS["bg"]).pack(side="left")
        self.filter = ttk.Combobox(
            filter_row,
            values=list(FILTERS),
            state="readonly",
            width=14,
            font=FONTS["small"],
        )
        self.filter.current(0)
        self.filter.pack(side="left", padx=(8, 0))
        self.filter.bind("<<ComboboxSelected>>", lambda _e: self._render())

        card = Card(wrap)
        card.pack(fill="both", expand=True, pady=(12, 0))
        self.table = DataTable(
            card.body,
            [
                ("risk", "Риск", 90),
                ("category", "Категория", 120),
                ("name", "Элемент", 230),
                ("command", "Команда / путь", 330),
                ("location", "Источник", 240),
            ],
            height=11,
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<<TreeviewSelect>>", self._on_select)

        detail = Card(wrap, padding=14)
        detail.pack(fill="x", pady=(12, 0))
        head = tk.Frame(detail.body, bg=COLORS["surface"])
        head.pack(fill="x", pady=(0, 6))
        tk.Label(
            head,
            text="Детали",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.open_btn = ttk.Button(
            head,
            text="Открыть расположение",
            style="Ghost.TButton",
            command=self.open_location,
        )
        self.open_btn.pack(side="right")
        self.copy_btn = ttk.Button(
            head, text="Копировать", style="Ghost.TButton", command=self.copy_command
        )
        self.copy_btn.pack(side="right", padx=(0, 8))

        body = tk.Frame(detail.body, bg=COLORS["surface"])
        body.pack(fill="both", expand=True)
        self.details = tk.Text(
            body,
            height=5,
            bg=COLORS["surface2"],
            fg=COLORS["text"],
            bd=0,
            highlightthickness=0,
            font=FONTS["mono_small"],
            wrap="word",
            padx=10,
            pady=8,
        )
        scroll = ttk.Scrollbar(
            body,
            orient="vertical",
            command=self.details.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        self.details.configure(yscrollcommand=scroll.set)
        self.details.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.details.insert(
            "end", "Выберите элемент, чтобы увидеть команду, источник и причины риска."
        )
        self.details.configure(state="disabled")

    # -- data ----------------------------------------------------------
    def on_show(self) -> None:
        if not self._loaded and not self._running:
            self.after(120, self.refresh)

    def refresh(self) -> None:
        if self._running:
            return
        self._running = True
        self.refresh_btn.configure(state="disabled")
        self.summary_label.configure(text="Читаю автозапуск, службы и задачи...")
        threading.Thread(target=self._worker, daemon=True, name="aegis-audit").start()

    def _worker(self) -> None:
        try:
            self.app.post("audit_done", audit_system())
        except Exception as exc:
            self.app.post("audit_error", str(exc))

    def on_done(self, report: AuditReport) -> None:
        self._running = False
        self._loaded = True
        self.refresh_btn.configure(state="normal")
        self.report = report
        counts = report.counts
        self.pill_total.set(f"Всего: {counts['total']}", "info")
        self.pill_critical.set(f"Критично: {counts['critical']}", "bad")
        self.pill_high.set(f"Высоко: {counts['high']}", "warn")
        self.pill_medium.set(f"Средне: {counts['medium']}", "violet")
        self.summary_label.configure(text=report.summary_text())
        self._render()
        try:
            self.app.storage.log_event(
                f"Аудит системы: {counts['total']} элементов, "
                f"критичных {counts['critical']}, высоких {counts['high']}",
                "warning" if counts["critical"] or counts["high"] else "info",
                "audit",
            )
        except Exception:
            pass
        tone = "bad" if counts["critical"] else ("warn" if counts["high"] else "ok")
        self.app.set_status(f"Аудит завершён · {report.summary_text()}", tone)

    def on_error(self, message: str) -> None:
        self._running = False
        self.refresh_btn.configure(state="normal")
        self.summary_label.configure(text=message)
        messagebox.showerror("Aegis", message)

    # -- rendering -----------------------------------------------------
    def _render(self) -> None:
        self.table.clear()
        self._items = []
        if self.report is None:
            return
        floor = FILTERS.get(self.filter.get(), "low")
        self._items = self.report.filtered(min_risk=floor)
        if not self._items:
            self.table.add(
                ["—", "—", "Подозрительных элементов нет", "", ""],
                tags=("muted",),
            )
            return
        for index, item in enumerate(self._items):
            tag = {
                "critical": "malicious",
                "high": "suspicious",
                "medium": "medium",
                "low": "muted",
            }.get(item.risk, "muted")
            self.table.add(
                [
                    item.risk.upper(),
                    item.category_label,
                    item.name,
                    item.command,
                    item.location,
                ],
                tags=(tag,),
                iid=str(index),
            )

    def _selected(self) -> AuditItem | None:
        iid = self.table.selected_iid()
        if iid is None or not iid.isdigit():
            return None
        index = int(iid)
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def _on_select(self, _event: Any = None) -> None:
        item = self._selected()
        if item is None:
            return
        lines = [
            f"{item.category_label} · риск: {item.risk} ({item.score}/100)"
            + ("" if item.enabled else " · отключено"),
            f"Имя: {item.name}",
            f"Команда: {item.command or '—'}",
            f"Источник: {item.location or '—'}",
            f"Файл существует: {'да' if item.exists else ('нет' if item.exists is False else 'неизвестно')}",
        ]
        if item.technique:
            lines.append(f"ATT&CK: {item.technique}")
        if item.issues:
            lines.append("Причины:")
            lines.extend(f"  · {issue}" for issue in item.issues)
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("end", "\n".join(lines))
        self.details.configure(state="disabled")

    # -- actions -------------------------------------------------------
    def export(self) -> None:
        if self.report is None:
            messagebox.showinfo("Aegis", "Сначала запустите аудит.")
            return
        try:
            path = write_audit_report(default_audit_path(), self.report)
        except OSError as exc:
            messagebox.showerror("Aegis", f"Не удалось сохранить отчёт: {exc}")
            return
        self.app.set_status(f"Отчёт аудита сохранён: {path}", "ok")
        messagebox.showinfo("Aegis", f"Отчёт сохранён:\n{path}")

    def copy_command(self) -> None:
        item = self._selected()
        if item is None:
            return
        self.clipboard_clear()
        self.clipboard_append(item.command or item.location or item.name)
        self.app.set_status("Команда скопирована в буфер обмена", "info")

    def open_location(self) -> None:
        item = self._selected()
        if item is None:
            return
        target = command_target(item.command) or item.location
        if not target:
            return
        try:
            if os.path.isfile(target):
                if sys.platform == "win32":
                    subprocess.Popen(["explorer", f"/select,{target}"])
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", "-R", target])
                else:
                    subprocess.Popen(["xdg-open", os.path.dirname(target) or "."])
            elif os.path.isdir(target):
                if sys.platform == "win32":
                    os.startfile(target)  # type: ignore[attr-defined]
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", target])
                else:
                    subprocess.Popen(["xdg-open", target])
            else:
                messagebox.showinfo("Aegis", f"Путь не найден:\n{target}")
        except OSError as exc:
            messagebox.showerror("Aegis", str(exc))
