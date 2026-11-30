"""Monitor page: watch user folders and scan files as they appear."""

from __future__ import annotations

import os
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from ...monitor import DirectoryMonitor, FileEvent
from ...report import fmt_size
from ...scanner import ScanOptions
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, DataTable, Pill, SectionHeader, muted_label


def _short(text: str, limit: int = 90) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class MonitorPage(BasePage):
    name = "monitor"

    def build(self) -> None:
        self.monitor: DirectoryMonitor | None = None
        self._scan_options: ScanOptions | None = None
        self._events = 0
        self._threats = 0
        self.paths: list[str] = list(self.app.app_config.settings.monitor_paths)

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        self.start_btn = ttk.Button(
            actions, text="Включить", style="Accent.TButton", command=self.start
        )
        self.start_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(
            actions,
            text="Остановить",
            style="Danger.TButton",
            command=self.stop,
            state="disabled",
        )
        self.stop_btn.pack(side="left")
        SectionHeader(
            wrap,
            "Мониторинг",
            "Слежение за папками: новые и изменённые файлы проверяются автоматически",
            action=actions,
        ).pack(fill="x")

        top = tk.Frame(wrap, bg=COLORS["bg"])
        top.pack(fill="x", pady=(18, 0))
        top.grid_columnconfigure(0, weight=2)
        top.grid_columnconfigure(1, weight=3)

        paths_card = Card(top)
        paths_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        head = tk.Frame(paths_card.body, bg=COLORS["surface"])
        head.pack(fill="x", pady=(0, 8))
        tk.Label(
            head,
            text="Папки под наблюдением",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.status_pill = Pill(head, "выключен", "muted")
        self.status_pill.pack(side="right")

        list_wrap = tk.Frame(paths_card.body, bg=COLORS["surface"])
        list_wrap.pack(fill="both", expand=True)
        self.path_list = tk.Listbox(
            list_wrap,
            bg=COLORS["surface2"],
            fg=COLORS["text"],
            selectbackground=COLORS["selection"],
            selectforeground=COLORS["text"],
            highlightthickness=0,
            bd=0,
            font=FONTS["small"],
            activestyle="none",
            height=7,
        )
        self.path_list.pack(side="left", fill="both", expand=True)
        path_scroll = ttk.Scrollbar(
            list_wrap,
            orient="vertical",
            command=self.path_list.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        self.path_list.configure(yscrollcommand=path_scroll.set)
        path_scroll.pack(side="right", fill="y")

        buttons = tk.Frame(paths_card.body, bg=COLORS["surface"])
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(
            buttons, text="Добавить", style="Ghost.TButton", command=self.add_path
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            buttons, text="Убрать", style="Ghost.TButton", command=self.remove_path
        ).pack(side="left")

        stats_card = Card(top)
        stats_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        tk.Label(
            stats_card.body,
            text="Статистика",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", pady=(0, 8))
        self.events_label = tk.Label(
            stats_card.body,
            text="Событий: 0",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["body_bold"],
            anchor="w",
        )
        self.events_label.pack(fill="x")
        self.threats_label = tk.Label(
            stats_card.body,
            text="Обнаружений: 0",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
        )
        self.threats_label.pack(fill="x", pady=(3, 0))
        self.interval_label = muted_label(
            stats_card.body,
            f"Интервал опроса: {self.app.app_config.settings.monitor_interval_s:.1f} с",
            bg=COLORS["surface"],
        )
        self.interval_label.pack(fill="x", pady=(8, 0))
        self.last_label = muted_label(
            stats_card.body, "Последнее событие: —", bg=COLORS["surface"]
        )
        self.last_label.pack(fill="x", pady=(3, 0))
        self.note_label = muted_label(
            stats_card.body,
            "Сканирование выполняется в фоне. Угрозы можно отправлять в карантин "
            "автоматически (настройки).",
            bg=COLORS["surface"],
            wraplength=420,
            justify="left",
        )
        self.note_label.pack(fill="x", pady=(10, 0))

        events_card = Card(wrap)
        events_card.pack(fill="both", expand=True, pady=(14, 0))
        top_row = tk.Frame(events_card.body, bg=COLORS["surface"])
        top_row.pack(fill="x", pady=(0, 8))
        tk.Label(
            top_row,
            text="События",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        ttk.Button(
            top_row,
            text="Очистить список",
            style="Link.TButton",
            command=self.clear_events,
        ).pack(side="right")

        self.table = DataTable(
            events_card.body,
            [
                ("time", "Время", 90),
                ("kind", "Событие", 95),
                ("file", "Файл", 380),
                ("verdict", "Вердикт", 110),
                ("threat", "Угроза", 220),
            ],
            height=11,
        )
        self.table.pack(fill="both", expand=True)

        self._refresh_paths()

    # -- paths ---------------------------------------------------------
    def _refresh_paths(self) -> None:
        self.path_list.delete(0, "end")
        for path in self.paths:
            self.path_list.insert("end", path)
        if not self.paths:
            self.path_list.insert("end", "(нет папок — добавьте хотя бы одну)")

    def _save_paths(self) -> None:
        try:
            self.app.app_config.update(monitor_paths=list(self.paths))
        except Exception as exc:
            messagebox.showerror("Aegis", f"Не удалось сохранить настройки:\n{exc}")

    def add_path(self) -> None:
        path = filedialog.askdirectory(title="Выбери папку для наблюдения")
        if not path:
            return
        path = os.path.normpath(os.path.abspath(path))
        if any(os.path.normcase(item) == os.path.normcase(path) for item in self.paths):
            return
        self.paths.append(path)
        self._save_paths()
        self._refresh_paths()
        if self.running:
            self.stop(silent=True)
            self.start()

    def remove_path(self) -> None:
        selection = self.path_list.curselection()
        if not selection or not self.paths:
            return
        index = selection[0]
        if index >= len(self.paths):
            return
        self.paths.pop(index)
        self._save_paths()
        self._refresh_paths()
        if self.running:
            self.stop(silent=True)
            if self.paths:
                self.start()

    # -- lifecycle -----------------------------------------------------
    @property
    def running(self) -> bool:
        return bool(self.monitor and self.monitor.running)

    def start(self) -> None:
        if self.running:
            return
        paths = [p for p in self.paths if os.path.isdir(p)]
        if not paths:
            messagebox.showwarning(
                "Aegis", "Добавь хотя бы одну существующую папку для наблюдения."
            )
            return
        settings = self.app.app_config.settings
        self._scan_options = ScanOptions.from_settings(
            settings, use_cache=False, auto_quarantine=settings.auto_quarantine
        )
        self.monitor = DirectoryMonitor(
            paths,
            interval=settings.monitor_interval_s,
            on_event=self._on_event,
            excludes=settings.excluded_dirs,
        )
        self.monitor.start()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_pill.set("включён", "ok")
        self.app.storage.log_event(
            f"Мониторинг запущен: {len(paths)} папок", "info", "monitor"
        )
        self.app.set_status(
            f"Мониторинг включён · {len(paths)} папок", "ok"
        )

    def stop(self, silent: bool = False) -> None:
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor = None
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_pill.set("выключен", "muted")
        if not silent:
            self.app.storage.log_event("Мониторинг остановлен", "info", "monitor")
            self.app.set_status("Мониторинг выключен", "info")

    # -- worker callbacks (monitor thread) -----------------------------
    def _on_event(self, event: FileEvent) -> None:
        try:
            if self._scan_options is None:
                return
            result = self.app.scanner.scan_file(event.path, self._scan_options)
            self.app.post("monitor_result", (event, result))
        except Exception as exc:  # pragma: no cover - defensive
            self.app.post("monitor_error", str(exc))

    # -- UI callbacks --------------------------------------------------
    def on_monitor_result(self, payload: Any) -> None:
        event, result = payload
        self._events += 1
        if result.verdict in ("malicious", "suspicious"):
            self._threats += 1
        top = result.top_finding()
        threat = result.signature or (top.name if top else "")
        if result.quarantined:
            threat = (threat + f" · карантин #{result.quarantine_id}").strip(" ·")
        verdict = {
            "malicious": "Угроза",
            "suspicious": "Подозрительный",
            "clean": "Чисто",
            "error": "Ошибка",
        }.get(result.verdict, result.verdict)
        kind = "создан" if event.kind == "created" else "изменён"
        self.table.add(
            [
                time.strftime("%H:%M:%S", time.localtime(event.ts)),
                kind,
                _short(event.path, 100),
                verdict,
                _short(threat or result.error or "—", 55),
            ],
            tags=(result.verdict,),
        )
        children = self.table.tree.get_children()
        if len(children) > 800:
            self.table.tree.delete(*children[:200])
            children = self.table.tree.get_children()
        if children:
            self.table.tree.see(children[-1])
        self.events_label.configure(text=f"Событий: {self._events}")
        self.threats_label.configure(
            text=f"Обнаружений: {self._threats}",
            fg=COLORS["red"] if self._threats else COLORS["muted"],
        )
        self.last_label.configure(
            text=f"Последнее событие: {time.strftime('%H:%M:%S')} · "
            f"{_short(event.path, 42)}"
        )
        if result.verdict in ("malicious", "suspicious"):
            self.app.set_status(
                f"Мониторинг: {verdict.lower()} — {_short(event.path, 60)}",
                "bad" if result.verdict == "malicious" else "warn",
            )

    def on_monitor_error(self, message: str) -> None:
        self.last_label.configure(text=f"Ошибка: {_short(message, 70)}")

    def clear_events(self) -> None:
        self.table.clear()
        self._events = 0
        self._threats = 0
        self.events_label.configure(text="Событий: 0")
        self.threats_label.configure(text="Обнаружений: 0", fg=COLORS["muted"])

    def on_show(self) -> None:
        if self.running:
            self.status_pill.set("включён", "ok")
        self.interval_label.configure(
            text=f"Интервал опроса: {self.app.app_config.settings.monitor_interval_s:.1f} с"
        )
