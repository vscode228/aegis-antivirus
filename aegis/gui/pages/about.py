"""About page: product information, capabilities and diagnostics."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from ... import APP_NAME, TAGLINE, __version__
from ...paths import BASE_DIR, REPORTS_DIR
from ...report import fmt_size
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, SectionHeader, draw_shield, muted_label

FEATURES = [
    ("Сигнатуры", "SHA-256 / SHA-1 / MD5 и JSON-правила со строками, regex и hex."),
    ("Разбор PE", "Секции, импорты, оверлей, упаковщики, W+X и подпись."),
    ("Эвристики", "Подозрительные строки, IOC, PowerShell, LOLBins, автозапуск."),
    ("Архивы", "Проверка ZIP и вложенных файлов без распаковки на диск."),
    ("Карантин", "Изоляция с XOR-обфускацией, проверкой хеша и восстановлением."),
    ("Мониторинг", "Опрос папок и автоматическая проверка новых файлов."),
    ("Процессы", "Процессы и их исполняемые образы."),
    ("Отчёты", "HTML и JSON по каждому скану."),
]


class AboutPage(BasePage):
    name = "about"

    def build(self) -> None:
        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        ttk.Button(
            actions,
            text="Перезагрузить сигнатуры",
            style="Ghost.TButton",
            command=self.reload_signatures,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            actions,
            text="Папка данных",
            style="Ghost.TButton",
            command=self.open_data_dir,
        ).pack(side="left")
        SectionHeader(
            wrap,
            "О программе",
            "Aegis — статический сканер и лёгкий EDR для Windows",
            action=actions,
        ).pack(fill="x")

        hero = Card(wrap)
        hero.pack(fill="x", pady=(18, 0))
        row = tk.Frame(hero.body, bg=COLORS["surface"])
        row.pack(fill="x")
        shield = tk.Canvas(
            row, width=96, height=96, bg=COLORS["surface"], highlightthickness=0
        )
        shield.pack(side="left", padx=(0, 20))
        draw_shield(shield, 96)

        text = tk.Frame(row, bg=COLORS["surface"])
        text.pack(side="left", fill="both", expand=True)
        tk.Label(
            text,
            text=APP_NAME,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 22, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            text,
            text=f"{TAGLINE} · версия {__version__}",
            bg=COLORS["surface"],
            fg=COLORS["accent"],
            font=FONTS["body_bold"],
            anchor="w",
        ).pack(anchor="w", pady=(2, 0))
        tk.Label(
            text,
            text=(
                "Полноценный учебно-боевой антивирусный сканер на Python: "
                "сигнатуры, эвристики, PE-анализ, карантин, мониторинг папок, "
                "сканирование процессов и отчёты. Без драйвера и облака — "
                "честный инструмент, а не замена коммерческому AV."
            ),
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
            justify="left",
            wraplength=820,
        ).pack(anchor="w", pady=(8, 0))

        disclaimer = tk.Label(
            wrap,
            text=(
                "Aegis не перехватывает события ядра, не имеет облачных баз, "
                "песочницы и автообновлений. Возможны ложные срабатывания и пропуски."
            ),
            bg=COLORS["bg"],
            fg=COLORS["dim"],
            font=FONTS["tiny"],
            anchor="w",
            justify="left",
            wraplength=930,
        )
        disclaimer.pack(side="bottom", fill="x", pady=(10, 0))

        columns = tk.Frame(wrap, bg=COLORS["bg"])
        columns.pack(fill="both", expand=True, pady=(14, 0))
        columns.grid_columnconfigure(0, weight=3)
        columns.grid_columnconfigure(1, weight=2)
        columns.grid_rowconfigure(0, weight=1)

        features_card = Card(columns, padding=14)
        features_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        tk.Label(
            features_card.body,
            text="Что умеет",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", pady=(0, 8))
        grid = tk.Frame(features_card.body, bg=COLORS["surface"])
        grid.pack(fill="both", expand=True)
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)
        for index, (title, description) in enumerate(FEATURES):
            cell = tk.Frame(grid, bg=COLORS["surface"])
            cell.grid(
                row=index // 2,
                column=index % 2,
                sticky="nw",
                padx=(0, 14),
                pady=(0, 4),
            )
            tk.Label(
                cell,
                text=title,
                bg=COLORS["surface"],
                fg=COLORS["cyan"],
                font=FONTS["small_bold"],
                anchor="w",
            ).pack(fill="x")
            tk.Label(
                cell,
                text=description,
                bg=COLORS["surface"],
                fg=COLORS["muted"],
                font=FONTS["tiny"],
                anchor="w",
                justify="left",
                wraplength=220,
            ).pack(fill="x")

        info_card = Card(columns, padding=14)
        info_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        tk.Label(
            info_card.body,
            text="Состояние",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", pady=(0, 8))
        self.signature_label = muted_label(
            info_card.body, "Сигнатуры: ...", bg=COLORS["surface"]
        )
        self.signature_label.pack(fill="x", pady=2)
        self.rules_label = muted_label(
            info_card.body, "Правила: ...", bg=COLORS["surface"]
        )
        self.rules_label.pack(fill="x", pady=2)
        self.history_label = muted_label(
            info_card.body, "История: ...", bg=COLORS["surface"]
        )
        self.history_label.pack(fill="x", pady=2)
        self.quarantine_label = muted_label(
            info_card.body, "Карантин: ...", bg=COLORS["surface"]
        )
        self.quarantine_label.pack(fill="x", pady=2)
        self.paths_label = muted_label(
            info_card.body,
            "",
            bg=COLORS["surface"],
            font=FONTS["mono_small"],
            wraplength=320,
        )
        self.paths_label.pack(fill="x", pady=(10, 0))

    def refresh(self) -> None:
        try:
            stats = self.app.signatures.stats()
            self.signature_label.configure(
                text=f"Сигнатуры: версия {stats['version']} · файлов {len(stats['files'])}"
            )
            self.rules_label.configure(
                text=f"Правила: {stats['rules']} · хеши: {stats['hashes']}"
                + (f" · ошибок: {len(stats['errors'])}" if stats["errors"] else "")
            )
        except Exception as exc:
            self.signature_label.configure(text=f"Сигнатуры: ошибка {exc}")
        try:
            db_stats = self.app.storage.stats()
            self.history_label.configure(
                text=f"История: сканов {db_stats['scans']} · файлов {db_stats['files']}"
            )
            self.quarantine_label.configure(
                text=f"Карантин: {db_stats['quarantine']} активных"
            )
        except Exception:
            pass
        try:
            db_size = os.path.getsize(BASE_DIR / "aegis.db")
        except OSError:
            db_size = 0
        self.paths_label.configure(
            text=f"База: {BASE_DIR / 'aegis.db'} ({fmt_size(db_size)})\n"
            f"Отчёты: {REPORTS_DIR}"
        )

    def reload_signatures(self) -> None:
        try:
            self.app.signatures.reload()
        except Exception as exc:
            messagebox.showerror("Aegis", f"Не удалось перезагрузить сигнатуры:\n{exc}")
            return
        self.refresh()
        stats = self.app.signatures.stats()
        messagebox.showinfo(
            "Aegis",
            f"Сигнатуры перезагружены.\nПравил: {stats['rules']}, хешей: {stats['hashes']}.",
        )
        self.app.storage.log_event("Сигнатуры перезагружены", "info", "signatures")

    def open_data_dir(self) -> None:
        try:
            BASE_DIR.mkdir(parents=True, exist_ok=True)
            os.startfile(str(BASE_DIR))
        except OSError as exc:
            messagebox.showerror("Aegis", f"Не удалось открыть папку:\n{exc}")

    def on_show(self) -> None:
        self.refresh()
