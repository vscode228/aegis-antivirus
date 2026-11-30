"""Settings page: scanner limits, behavior, exclusions and maintenance."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ...paths import BASE_DIR
from ...report import fmt_size
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, CheckRow, SectionHeader, muted_label


class SettingsPage(BasePage):
    name = "settings"

    def build(self) -> None:
        self.vars: dict[str, tk.Variable] = {}

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        ttk.Button(
            actions, text="Сохранить", style="Accent.TButton", command=self.save
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            actions, text="Сбросить", style="Ghost.TButton", command=self.reset
        ).pack(side="left")
        SectionHeader(
            wrap,
            "Настройки",
            "Лимиты сканера, поведение, исключения и обслуживание базы",
            action=actions,
        ).pack(fill="x")

        canvas = tk.Canvas(
            wrap,
            bg=COLORS["bg"],
            highlightthickness=0,
            bd=0,
        )
        scroll = ttk.Scrollbar(
            wrap,
            orient="vertical",
            command=canvas.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y", pady=(14, 0))
        canvas.pack(side="left", fill="both", expand=True, pady=(14, 0))

        inner = tk.Frame(canvas, bg=COLORS["bg"])
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind(
            "<Configure>",
            lambda _e: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        canvas.bind(
            "<Configure>",
            lambda event: canvas.itemconfigure(window, width=event.width),
        )
        canvas.bind_all(
            "<MouseWheel>",
            lambda event: canvas.yview_scroll(int(-event.delta / 120), "units"),
        )

        columns = tk.Frame(inner, bg=COLORS["bg"])
        columns.pack(fill="both", expand=True)
        columns.grid_columnconfigure(0, weight=1, uniform="col")
        columns.grid_columnconfigure(1, weight=1, uniform="col")

        scan_card = Card(columns)
        scan_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self._card_title(scan_card, "Сканирование", "Размеры, глубина анализа, пороги")

        self._entry(scan_card, "max_file_size_mb", "Макс. размер файла, МБ", 1)
        self._entry(scan_card, "deep_analysis_mb", "Глубина анализа, МБ", 1)
        self._check(scan_card, "scan_archives", "Проверять ZIP-архивы")
        self._entry(scan_card, "max_archive_entries", "Макс. файлов в архиве", 1)
        self._entry(scan_card, "max_archive_mb", "Макс. размер архива, МБ", 1)
        self._check(scan_card, "follow_symlinks", "Переходить по симлинкам")
        self._entry(scan_card, "malicious_threshold", "Порог «угроза»", 1)
        self._entry(scan_card, "suspicious_threshold", "Порог «подозрительный»", 1)

        behavior_card = Card(columns)
        behavior_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        self._card_title(behavior_card, "Поведение", "Карантин, мониторинг, интерфейс")

        self._check(behavior_card, "auto_quarantine", "Автоматически в карантин")
        self._entry(behavior_card, "monitor_interval_s", "Интервал мониторинга, с", 0.5)
        self._entry(
            behavior_card, "quarantine_retention_days", "Хранить карантин, дней", 1
        )
        self._check(behavior_card, "keep_reports", "Сохранять HTML-отчёты")
        self._check(behavior_card, "confirm_quit", "Спрашивать при выходе")

        maintenance = tk.Frame(behavior_card.body, bg=COLORS["surface"])
        maintenance.pack(fill="x", pady=(12, 0))
        ttk.Button(
            maintenance,
            text="Папка данных",
            style="Ghost.TButton",
            command=self.open_data_dir,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            maintenance,
            text="Очистить кэш",
            style="Ghost.TButton",
            command=self.clear_cache,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            maintenance,
            text="Сжать базу",
            style="Ghost.TButton",
            command=self.vacuum,
        ).pack(side="left")

        self.db_label = muted_label(
            behavior_card.body,
            "",
            bg=COLORS["surface"],
            wraplength=420,
        )
        self.db_label.pack(fill="x", pady=(10, 0))

        exclusion_card = Card(inner)
        exclusion_card.pack(fill="both", expand=True, pady=(14, 0))
        self._card_title(
            exclusion_card,
            "Исключения",
            "Папки и расширения, которые сканер пропускает",
        )
        body = tk.Frame(exclusion_card.body, bg=COLORS["surface"])
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)

        left = tk.Frame(body, bg=COLORS["surface"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        muted_label(left, "Папки (по одному фрагменту в строке)", bg=COLORS["surface"]).pack(
            fill="x"
        )
        self.excluded_dirs = tk.Text(
            left,
            height=7,
            bg=COLORS["surface2"],
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            bd=0,
            highlightthickness=1,
            highlightbackground=COLORS["line"],
            highlightcolor=COLORS["cyan"],
            font=FONTS["mono_small"],
            wrap="none",
        )
        self.excluded_dirs.pack(fill="both", expand=True, pady=(6, 0))

        right = tk.Frame(body, bg=COLORS["surface"])
        right.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        muted_label(right, "Расширения через запятую", bg=COLORS["surface"]).pack(fill="x")
        self.excluded_extensions = ttk.Entry(right)
        self.excluded_extensions.pack(fill="x", pady=(6, 0))
        muted_label(
            right,
            "Кэш ускоряет повторные проверки: неизменённые файлы не анализируются заново.",
            bg=COLORS["surface"],
            wraplength=470,
        ).pack(fill="x", pady=(10, 0))

        self.status_label = tk.Label(
            wrap,
            text="",
            bg=COLORS["bg"],
            fg=COLORS["accent"],
            font=FONTS["small"],
            anchor="w",
        )
        self.status_label.pack(fill="x", pady=(8, 0))

        self._load_form()

    # -- form helpers --------------------------------------------------
    def _card_title(self, card: Card, title: str, subtitle: str) -> None:
        tk.Label(
            card.body,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x")
        muted_label(card.body, subtitle, bg=COLORS["surface"]).pack(
            fill="x", pady=(2, 8)
        )

    def _entry(self, card: Card, key: str, label: str, minimum: float) -> None:
        row = tk.Frame(card.body, bg=COLORS["surface"])
        row.pack(fill="x", pady=3)
        tk.Label(
            row,
            text=label,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["small"],
            anchor="w",
        ).pack(side="left", fill="x", expand=True)
        var = tk.StringVar()
        self.vars[key] = var
        ttk.Entry(row, textvariable=var, width=12).pack(side="right")

    def _check(self, card: Card, key: str, label: str) -> None:
        var = tk.BooleanVar()
        self.vars[key] = var
        CheckRow(card.body, label, var).pack(anchor="w", pady=3)

    def _load_form(self) -> None:
        settings = self.app.app_config.settings
        for key, var in self.vars.items():
            value = getattr(settings, key)
            if isinstance(var, tk.BooleanVar):
                var.set(bool(value))
            else:
                var.set(str(value))
        self.excluded_dirs.delete("1.0", "end")
        self.excluded_dirs.insert("1.0", "\n".join(settings.excluded_dirs))
        self.excluded_extensions.delete(0, "end")
        self.excluded_extensions.insert(0, ", ".join(settings.excluded_extensions))
        try:
            size = os.path.getsize(BASE_DIR / "aegis.db")
        except OSError:
            size = 0
        self.db_label.configure(
            text=f"База: {BASE_DIR / 'aegis.db'} · {fmt_size(size)}\n"
            f"Конфиг: {BASE_DIR / 'config.json'}"
        )

    # -- actions -------------------------------------------------------
    def save(self) -> None:
        data: dict[str, Any] = {}
        try:
            for key, var in self.vars.items():
                if isinstance(var, tk.BooleanVar):
                    data[key] = bool(var.get())
                elif key == "monitor_interval_s":
                    data[key] = float(str(var.get()).replace(",", "."))
                else:
                    data[key] = int(str(var.get()).strip())
            data["excluded_dirs"] = [
                line.strip()
                for line in self.excluded_dirs.get("1.0", "end").splitlines()
                if line.strip()
            ]
            data["excluded_extensions"] = [
                part.strip().lower()
                for part in self.excluded_extensions.get().split(",")
                if part.strip()
            ]
            settings = self.app.app_config.update(**data)
        except (TypeError, ValueError) as exc:
            messagebox.showerror("Aegis", f"Проверь значения: {exc}")
            return
        except OSError as exc:
            messagebox.showerror("Aegis", f"Не удалось сохранить настройки:\n{exc}")
            return
        self._load_form()
        scan_page = self.app.pages.get("scan")
        if scan_page is not None:
            scan_page.auto_quarantine_var.set(settings.auto_quarantine)
            scan_page.archives_var.set(settings.scan_archives)
        self.app.storage.log_event("Настройки сохранены", "info", "settings")
        self.status_label.configure(text="Настройки сохранены.", fg=COLORS["accent"])
        self.app.set_status("Настройки сохранены", "ok")
        self.after(2500, lambda: self.status_label.configure(text=""))

    def reset(self) -> None:
        if not messagebox.askyesno(
            "Сбросить настройки", "Вернуть все настройки к значениям по умолчанию?"
        ):
            return
        try:
            self.app.app_config.reset()
        except OSError as exc:
            messagebox.showerror("Aegis", f"Не удалось сбросить:\n{exc}")
            return
        self._load_form()
        self.status_label.configure(text="Настройки сброшены.", fg=COLORS["amber"])
        self.app.storage.log_event("Настройки сброшены", "warning", "settings")

    def open_data_dir(self) -> None:
        try:
            BASE_DIR.mkdir(parents=True, exist_ok=True)
            os.startfile(str(BASE_DIR))
        except OSError as exc:
            messagebox.showerror("Aegis", f"Не удалось открыть папку:\n{exc}")

    def clear_cache(self) -> None:
        if not messagebox.askyesno(
            "Очистить кэш",
            "Удалить кэш проверенных файлов? Следующие сканы будут медленнее.",
        ):
            return
        try:
            count = self.app.storage.clear_cache()
        except Exception as exc:
            messagebox.showerror("Aegis", f"Ошибка: {exc}")
            return
        self.status_label.configure(
            text=f"Кэш очищен: {count} записей.", fg=COLORS["accent"]
        )
        self.app.storage.log_event(f"Кэш очищен: {count}", "info", "settings")

    def vacuum(self) -> None:
        try:
            self.app.storage.vacuum()
        except Exception as exc:
            messagebox.showerror("Aegis", f"Ошибка: {exc}")
            return
        self._load_form()
        self.status_label.configure(text="База сжата.", fg=COLORS["accent"])

    def on_show(self) -> None:
        self._load_form()
