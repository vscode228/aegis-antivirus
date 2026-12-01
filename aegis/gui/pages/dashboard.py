"""Dashboard page: protection status, statistics and recent activity."""

from __future__ import annotations

import os
import time
import tkinter as tk
from tkinter import ttk
from typing import Any

from ...report import fmt_duration, fmt_time
from ..theme import COLORS, FONTS
from ..widgets import (
    BasePage,
    Card,
    DataTable,
    SectionHeader,
    StatTile,
    draw_shield,
    muted_label,
)


def _short(text: str, limit: int = 64) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class DashboardPage(BasePage):
    name = "dashboard"

    def build(self) -> None:
        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        refresh = ttk.Button(
            wrap, text="Обновить", style="Ghost.TButton", command=self.refresh
        )
        SectionHeader(
            wrap,
            "Обзор",
            "Состояние защиты, статистика и последние находки",
            action=refresh,
        ).pack(fill="x")

        hero = Card(wrap)
        hero.pack(fill="x", pady=(18, 0))
        row = tk.Frame(hero.body, bg=COLORS["surface"])
        row.pack(fill="x")
        self.shield = tk.Canvas(
            row,
            width=88,
            height=88,
            bg=COLORS["surface"],
            highlightthickness=0,
        )
        self.shield.pack(side="left", padx=(0, 18))
        draw_shield(self.shield, 88)

        text = tk.Frame(row, bg=COLORS["surface"])
        text.pack(side="left", fill="both", expand=True)
        self.hero_title = tk.Label(
            text,
            text="Защита готова",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 18, "bold"),
            anchor="w",
        )
        self.hero_title.pack(anchor="w")
        self.hero_sub = tk.Label(
            text,
            text="Запустите быструю проверку, чтобы оценить систему.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
            justify="left",
            wraplength=560,
        )
        self.hero_sub.pack(anchor="w", pady=(5, 0))

        buttons = tk.Frame(hero.body, bg=COLORS["surface"])
        buttons.pack(anchor="w", pady=(12, 0))
        ttk.Button(
            buttons,
            text="Быстрая",
            style="Accent.TButton",
            command=lambda: self.app.start_scan("quick"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            buttons,
            text="Полная",
            style="Ghost.TButton",
            command=lambda: self.app.start_scan("full"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            buttons,
            text="Процессы",
            style="Ghost.TButton",
            command=lambda: self.app.show_page("processes"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            buttons,
            text="Аудит",
            style="Ghost.TButton",
            command=lambda: self.app.show_page("audit"),
        ).pack(side="left")

        stats = tk.Frame(wrap, bg=COLORS["bg"])
        stats.pack(fill="x", pady=(14, 0))
        for index in range(4):
            stats.grid_columnconfigure(index, weight=1, uniform="stat")
        self.tile_files = StatTile(stats, "Проверено файлов", "0", "сканов: 0")
        self.tile_files.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.tile_threats = StatTile(
            stats, "Найдено угроз", "0", "за всё время", accent=COLORS["red"]
        )
        self.tile_threats.grid(row=0, column=1, sticky="nsew", padx=5)
        self.tile_quarantine = StatTile(
            stats, "В карантине", "0", "изолировано", accent=COLORS["amber"]
        )
        self.tile_quarantine.grid(row=0, column=2, sticky="nsew", padx=5)
        self.tile_last = StatTile(
            stats, "Последняя проверка", "—", "ещё не запускалась", accent=COLORS["cyan"]
        )
        self.tile_last.grid(row=0, column=3, sticky="nsew", padx=(10, 0))

        bottom = tk.Frame(wrap, bg=COLORS["bg"])
        bottom.pack(fill="both", expand=True, pady=(14, 0))
        bottom.grid_columnconfigure(0, weight=3, uniform="bottom")
        bottom.grid_columnconfigure(1, weight=2, uniform="bottom")
        bottom.grid_rowconfigure(0, weight=1)

        threats_card = Card(bottom)
        threats_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        top = tk.Frame(threats_card.body, bg=COLORS["surface"])
        top.pack(fill="x", pady=(0, 8))
        tk.Label(
            top,
            text="Последние находки",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.threats_count = tk.Label(
            top,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.threats_count.pack(side="right")
        self.threats = DataTable(
            threats_card.body,
            [
                ("verdict", "Вердикт", 95),
                ("threat", "Угроза", 205),
                ("file", "Файл", 195),
            ],
            height=8,
        )
        self.threats.pack(fill="both", expand=False)

        activity_card = Card(bottom)
        activity_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        tk.Label(
            activity_card.body,
            text="Активность",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", pady=(0, 8))
        self.activity = tk.Text(
            activity_card.body,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            bd=0,
            highlightthickness=0,
            font=FONTS["small"],
            wrap="word",
            height=8,
            cursor="arrow",
        )
        activity_scroll = ttk.Scrollbar(
            activity_card.body,
            orient="vertical",
            command=self.activity.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        self.activity.configure(yscrollcommand=activity_scroll.set)
        self.activity.pack(side="left", fill="both", expand=True)
        activity_scroll.pack(side="right", fill="y")
        self.activity.tag_configure("time", foreground=COLORS["muted"], font=FONTS["mono_small"])
        self.activity.tag_configure("warn", foreground=COLORS["amber"])
        self.activity.tag_configure("error", foreground=COLORS["red"])
        self.activity.tag_configure("ok", foreground=COLORS["accent"])
        self.activity.configure(state="disabled")

    # -- data ----------------------------------------------------------
    def refresh(self) -> None:
        try:
            stats = self.app.storage.stats()
        except Exception:
            return
        self.tile_files.set(stats["files"], f"сканов: {stats['scans']}")
        self.tile_threats.set(stats["detections"], f"подозрительных: {stats['suspicious']}")
        self.tile_quarantine.set(stats["quarantine"], "активных элементов")
        last = stats.get("last_scan")
        if last:
            started = float(last.get("started_at") or 0)
            self.tile_last.set(
                time.strftime("%H:%M", time.localtime(started)),
                f"{time.strftime('%d.%m.%Y', time.localtime(started))} · "
                f"{last.get('files', 0)} файлов",
            )
        else:
            self.tile_last.set("—", "ещё не запускалась")

        monitor_running = False
        monitor_page = self.app.pages.get("monitor")
        if monitor_page is not None:
            monitor_running = getattr(monitor_page, "running", False)

        if last and int(last.get("detections") or 0) > 0:
            color, fill = COLORS["red"], COLORS["red_dim"]
            title = "Найдены угрозы"
        elif last and int(last.get("suspicious") or 0) > 0:
            color, fill = COLORS["amber"], COLORS["amber_dim"]
            title = "Подозрительные файлы"
        elif monitor_running:
            color, fill = COLORS["accent"], COLORS["accent_dim"]
            title = "Мониторинг включён"
        else:
            color, fill = COLORS["accent"], COLORS["accent_dim"]
            title = "Защита готова"
        draw_shield(self.shield, 88, color=color, fill=fill)
        self.hero_title.configure(text=title, fg=color if color != COLORS["accent"] else COLORS["text"])
        if last:
            duration = (last.get("finished_at") or started) - started
            self.hero_sub.configure(
                text=(
                    f"Последний скан #{last.get('id')} · {fmt_time(started)} · "
                    f"{last.get('files', 0)} файлов · {fmt_duration(duration)}"
                )
            )
        else:
            self.hero_sub.configure(
                text="Запустите быструю проверку, чтобы оценить систему."
            )

        self.threats.clear()
        threats = self.app.storage.recent_threats(12)
        if not threats:
            self.threats.add(["—", "Находок нет", ""], tags=("muted",))
            self.threats_count.configure(text="0")
        else:
            self.threats_count.configure(text=f"{len(threats)}")
            for item in threats:
                findings = item.get("findings") or []
                name = item.get("signature") or (
                    findings[0].get("name") if findings else "Обнаружение"
                )
                verdict = item.get("verdict", "")
                self.threats.add(
                    [
                        "Угроза" if verdict == "malicious" else "Подозрительный",
                        _short(name, 42),
                        _short(os.path.basename(item.get("path", "")), 45),
                    ],
                    tags=(verdict,),
                )

        self.activity.configure(state="normal")
        self.activity.delete("1.0", "end")
        events = self.app.storage.list_events(20)
        if not events:
            self.activity.insert("end", "Событий пока нет.\n", "time")
        for event in events:
            stamp = time.strftime("%H:%M", time.localtime(float(event.get("ts") or 0)))
            self.activity.insert("end", f"{stamp}  ", "time")
            level = event.get("level", "info")
            tag = {"error": "error", "warning": "warn", "warn": "warn", "success": "ok"}.get(level, "")
            self.activity.insert("end", f"{event.get('message', '')}\n", tag)
        self.activity.configure(state="disabled")

    def on_show(self) -> None:
        self.refresh()
