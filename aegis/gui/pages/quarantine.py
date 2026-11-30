"""Quarantine page: isolated files, restore, delete and integrity checks."""

from __future__ import annotations

import os
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ...report import fmt_size, fmt_time
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, DataTable, SectionHeader, muted_label


def _short(text: str, limit: int = 90) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class QuarantinePage(BasePage):
    name = "quarantine"

    def build(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        ttk.Button(
            actions, text="Обновить", style="Ghost.TButton", command=self.refresh
        ).pack(side="left", padx=(0, 8))
        self.restore_btn = ttk.Button(
            actions,
            text="Вернуть",
            style="Ghost.TButton",
            command=self.restore,
            state="disabled",
        )
        self.restore_btn.pack(side="left", padx=(0, 8))
        self.delete_btn = ttk.Button(
            actions,
            text="Удалить",
            style="Danger.TButton",
            command=self.delete,
            state="disabled",
        )
        self.delete_btn.pack(side="left")
        SectionHeader(
            wrap,
            "Карантин",
            "Изолированные файлы. Восстановление и удаление требуют подтверждения.",
            action=actions,
        ).pack(fill="x")

        card = Card(wrap)
        card.pack(fill="both", expand=True, pady=(18, 0))
        top = tk.Frame(card.body, bg=COLORS["surface"])
        top.pack(fill="x", pady=(0, 8))
        self.count_label = muted_label(top, "Загружаю...", bg=COLORS["surface"])
        self.count_label.pack(side="left")
        self.size_label = tk.Label(
            top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.size_label.pack(side="right")

        self.table = DataTable(
            card.body,
            [
                ("id", "ID", 50),
                ("date", "Дата", 140),
                ("threat", "Угроза", 210),
                ("size", "Размер", 80),
                ("status", "Статус", 85),
                ("original", "Оригинальный путь", 330),
            ],
            height=13,
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<<TreeviewSelect>>", self._on_select)

        bottom = tk.Frame(card.body, bg=COLORS["surface"])
        bottom.pack(fill="x", pady=(10, 0))
        self.info_label = muted_label(
            bottom,
            "Файлы хранятся в зашифрованном виде (XOR) и не могут запуститься случайно.",
            bg=COLORS["surface"],
        )
        self.info_label.pack(side="left", fill="x", expand=True)
        ttk.Button(
            bottom,
            text="Очистить старые",
            style="Ghost.TButton",
            command=self.purge,
        ).pack(side="right")
        self.verify_btn = ttk.Button(
            bottom,
            text="Проверить",
            style="Ghost.TButton",
            command=self.verify,
            state="disabled",
        )
        self.verify_btn.pack(side="right", padx=(0, 8))
        self.details_label = tk.Label(
            bottom,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.details_label.pack(side="right", padx=(0, 12))

    # -- data ----------------------------------------------------------
    def refresh(self) -> None:
        try:
            items = self.app.storage.list_quarantine(active_only=False, limit=500)
        except Exception as exc:
            self.count_label.configure(text=f"Ошибка чтения карантина: {exc}")
            return
        self._items = {str(item["id"]): item for item in items}
        self.table.clear()
        active = 0
        total_bytes = 0
        for item in items:
            status = item.get("status", "active")
            status_text = {
                "active": "активен",
                "restored": "восстановлен",
                "deleted": "удалён",
            }.get(status, status)
            if status == "active":
                active += 1
                total_bytes += int(item.get("size") or 0)
            self.table.add(
                [
                    item["id"],
                    fmt_time(float(item.get("created_at") or 0)),
                    _short(item.get("threat_name", ""), 50),
                    fmt_size(int(item.get("size") or 0)),
                    status_text,
                    _short(item.get("original_path", ""), 90),
                ],
                tags=("suspicious",) if status == "active" else ("muted",),
                iid=str(item["id"]),
            )
        self.count_label.configure(
            text=f"Всего записей: {len(items)} · активных: {active}"
        )
        self.size_label.configure(text=f"Занято: {fmt_size(total_bytes)}")
        self._set_buttons(False)
        self.details_label.configure(text="")

    def _set_buttons(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for button in (self.restore_btn, self.verify_btn, self.delete_btn):
            button.configure(state=state)

    def _selected(self) -> dict[str, Any] | None:
        iid = self.table.selected_iid()
        if not iid:
            return None
        return self._items.get(iid)

    def _on_select(self, _event: Any = None) -> None:
        item = self._selected()
        if not item:
            self._set_buttons(False)
            return
        self._set_buttons(item.get("status") == "active")
        self.details_label.configure(
            text=f"SHA-256: {item.get('sha256', '')[:16]}…"
        )
        self.info_label.configure(text=_short(item.get("original_path", ""), 110))

    # -- actions -------------------------------------------------------
    def restore(self) -> None:
        item = self._selected()
        if not item or item.get("status") != "active":
            return
        if not messagebox.askyesno(
            "Восстановить файл",
            "Файл будет возвращён на диск в исходное место.\n\n"
            f"{item.get('original_path')}\n\n"
            "Он может быть опасен. Продолжить?",
        ):
            return
        try:
            path = self.app.quarantine.restore(int(item["id"]), overwrite=False)
        except Exception as exc:
            messagebox.showerror("Aegis", f"Не удалось восстановить:\n{exc}")
            return
        self.app.storage.log_event(
            f"Файл восстановлен из карантина: {path}", "warning", "quarantine"
        )
        messagebox.showinfo("Aegis", f"Восстановлено:\n{path}")
        self.refresh()
        self.app.refresh_all()

    def verify(self) -> None:
        item = self._selected()
        if not item:
            return
        try:
            ok = self.app.quarantine.verify(int(item["id"]))
        except Exception as exc:
            messagebox.showerror("Aegis", f"Ошибка проверки:\n{exc}")
            return
        if ok:
            messagebox.showinfo("Aegis", "Хеш совпадает: элемент не повреждён.")
        else:
            messagebox.showwarning(
                "Aegis", "Хеш не совпадает: элемент повреждён или отсутствует."
            )

    def delete(self) -> None:
        item = self._selected()
        if not item:
            return
        if not messagebox.askyesno(
            "Удалить навсегда",
            f"Удалить элемент #{item['id']} без возможности восстановления?\n\n"
            f"{item.get('original_path', '')}",
        ):
            return
        try:
            removed = self.app.quarantine.delete(int(item["id"]), secure=True)
        except Exception as exc:
            messagebox.showerror("Aegis", f"Не удалось удалить:\n{exc}")
            return
        if removed:
            self.app.storage.log_event(
                f"Элемент карантина #{item['id']} удалён", "info", "quarantine"
            )
        self.refresh()
        self.app.refresh_all()

    def purge(self) -> None:
        days = int(self.app.app_config.settings.quarantine_retention_days)
        if not messagebox.askyesno(
            "Очистить карантин",
            f"Удалить элементы старше {days} дней?\n\nДействие необратимо.",
        ):
            return
        try:
            count = self.app.quarantine.purge_expired(days)
        except Exception as exc:
            messagebox.showerror("Aegis", f"Ошибка очистки:\n{exc}")
            return
        self.app.storage.log_event(
            f"Карантин очищен: удалено {count}", "info", "quarantine"
        )
        messagebox.showinfo("Aegis", f"Удалено элементов: {count}")
        self.refresh()
        self.app.refresh_all()

    def on_show(self) -> None:
        self.refresh()
