"""Protection page: runtime shield, integrity check and URL reputation."""

from __future__ import annotations

import os
import threading
import time
import tkinter as tk
from tkinter import ttk
from typing import Any

from ... import rootkit, scheduler
from ... import network as network_shield
from ...canary import CanaryManager, default_canary_paths
from ...guard import Guard
from ...report import fmt_time
from ...scanner import default_quick_targets
from ...scheduler import ScheduleError
from ...selfcheck import self_check
from ...web import check_url
from ..theme import COLORS, FONTS
from ..widgets import (
    BasePage,
    Card,
    CheckRow,
    DataTable,
    Pill,
    SectionHeader,
    StatTile,
    muted_label,
)


def _short(text: str, limit: int = 80) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class ProtectionPage(BasePage):
    name = "protection"

    def build(self) -> None:
        self.guard: Guard | None = None
        self._selfcheck_running = False
        self._url_running = False
        self._rootkit_running = False
        self._schedule_running = False
        self._network_running = False
        settings = self.app.app_config.settings
        self.var_realtime = tk.BooleanVar(value=bool(settings.realtime_enabled))
        self.var_behavior = tk.BooleanVar(value=bool(settings.behavior_enabled))
        self.var_canary = tk.BooleanVar(value=bool(settings.canary_enabled))
        self.var_online = tk.BooleanVar(value=bool(settings.web_check_online))

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=22)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        self.start_btn = ttk.Button(
            actions, text="Включить щит", style="Accent.TButton", command=self.start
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
            "Защита",
            "Реальное время, поведение процессов, canary-файлы и проверка ссылок",
            action=actions,
        ).pack(fill="x")

        stats = tk.Frame(wrap, bg=COLORS["bg"])
        stats.pack(fill="x", pady=(14, 0))
        for index in range(4):
            stats.grid_columnconfigure(index, weight=1, uniform="prot")
        self.tile_shield = StatTile(stats, "Щит", "выкл", "реальное время", accent=COLORS["muted"])
        self.tile_shield.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.tile_files = StatTile(stats, "События файлов", "0", "проверено при появлении")
        self.tile_files.grid(row=0, column=1, sticky="nsew", padx=4)
        self.tile_procs = StatTile(
            stats, "Алерты процессов", "0", "поведение", accent=COLORS["amber"]
        )
        self.tile_procs.grid(row=0, column=2, sticky="nsew", padx=4)
        self.tile_canary = StatTile(
            stats, "Canary", "0", "приманок", accent=COLORS["cyan"]
        )
        self.tile_canary.grid(row=0, column=3, sticky="nsew", padx=(8, 0))

        middle = tk.Frame(wrap, bg=COLORS["bg"])
        middle.pack(fill="both", expand=True, pady=(12, 0))
        middle.grid_columnconfigure(0, weight=2, uniform="mid")
        middle.grid_columnconfigure(1, weight=3, uniform="mid")
        middle.grid_rowconfigure(0, weight=1)

        settings_card = Card(middle)
        settings_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        head = tk.Frame(settings_card.body, bg=COLORS["surface"])
        head.pack(fill="x", pady=(0, 6))
        tk.Label(
            head,
            text="Компоненты",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.status_pill = Pill(head, "выключен", "muted")
        self.status_pill.pack(side="right")
        muted_label(
            settings_card.body,
            "Настройки применяются при следующем запуске щита.",
            bg=COLORS["surface"],
            font=FONTS["tiny"],
        ).pack(fill="x", pady=(0, 8))
        CheckRow(
            settings_card.body,
            "Файлы в реальном времени",
            self.var_realtime,
        ).pack(anchor="w", pady=3)
        CheckRow(
            settings_card.body,
            "Монитор процессов и командных строк",
            self.var_behavior,
        ).pack(anchor="w", pady=3)
        CheckRow(
            settings_card.body,
            "Canary-файлы против ransomware",
            self.var_canary,
        ).pack(anchor="w", pady=3)
        CheckRow(
            settings_card.body,
            "Загружать страницу при проверке URL",
            self.var_online,
        ).pack(anchor="w", pady=3)

        buttons = tk.Frame(settings_card.body, bg=COLORS["surface"])
        buttons.pack(fill="x", pady=(10, 0))
        ttk.Button(
            buttons, text="Сохранить", style="Ghost.TButton", command=self.save_settings
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            buttons, text="Установить canary", style="Ghost.TButton", command=self.install_canary
        ).pack(side="left")

        self.paths_label = muted_label(
            settings_card.body,
            "",
            bg=COLORS["surface"],
            font=FONTS["tiny"],
            wraplength=320,
        )
        self.paths_label.pack(fill="x", pady=(10, 0))

        journal_card = Card(middle)
        journal_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        head = tk.Frame(journal_card.body, bg=COLORS["surface"])
        head.pack(fill="x", pady=(0, 6))
        tk.Label(
            head,
            text="Журнал щита",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        ttk.Button(
            head, text="Очистить", style="Ghost.TButton", command=self.clear_journal
        ).pack(side="right")
        self.network_btn = ttk.Button(
            head, text="Сеть", style="Ghost.TButton", command=self.run_network
        )
        self.network_btn.pack(side="right", padx=(0, 6))
        self.journal = tk.Text(
            journal_card.body,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            bd=0,
            highlightthickness=0,
            font=FONTS["small"],
            wrap="word",
            height=9,
            cursor="arrow",
        )
        scroll = ttk.Scrollbar(
            journal_card.body,
            orient="vertical",
            command=self.journal.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        self.journal.configure(yscrollcommand=scroll.set)
        self.journal.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.journal.tag_configure("time", foreground=COLORS["muted"], font=FONTS["mono_small"])
        self.journal.tag_configure("bad", foreground=COLORS["red"])
        self.journal.tag_configure("warn", foreground=COLORS["amber"])
        self.journal.tag_configure("ok", foreground=COLORS["accent"])
        self.journal.configure(state="disabled")

        bottom = tk.Frame(wrap, bg=COLORS["bg"])
        bottom.pack(fill="x", pady=(12, 0))
        bottom.grid_columnconfigure(0, weight=3, uniform="bottom")
        bottom.grid_columnconfigure(1, weight=2, uniform="bottom")

        check_card = Card(bottom)
        check_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        head = tk.Frame(check_card.body, bg=COLORS["surface"])
        head.pack(fill="x", pady=(0, 6))
        tk.Label(
            head,
            text="Целостность",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.selfcheck_btn = ttk.Button(
            head, text="Проверить", style="Ghost.TButton", command=self.run_selfcheck
        )
        self.selfcheck_btn.pack(side="right")
        self.schedule_btn = ttk.Button(
            head, text="Автоскан", style="Ghost.TButton", command=self.install_schedule
        )
        self.schedule_btn.pack(side="right", padx=(0, 6))
        self.rootkit_btn = ttk.Button(
            head, text="Rootkit", style="Ghost.TButton", command=self.run_rootkit
        )
        self.rootkit_btn.pack(side="right", padx=(0, 6))
        self.selfcheck_table = DataTable(
            check_card.body,
            [("status", "Статус", 70), ("name", "Проверка", 150), ("detail", "Детали", 300)],
            height=5,
        )
        self.selfcheck_table.pack(fill="both", expand=True)
        self.selfcheck_table.add(["—", "Проверка не запускалась", ""], tags=("muted",))

        web_card = Card(bottom)
        web_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        tk.Label(
            web_card.body,
            text="Ссылки и сеть",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", pady=(0, 6))
        row = tk.Frame(web_card.body, bg=COLORS["surface"])
        row.pack(fill="x")
        self.url_entry = tk.Entry(
            row,
            bg=COLORS["surface2"],
            fg=COLORS["text"],
            insertbackground=COLORS["text"],
            bd=0,
            font=FONTS["small"],
        )
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 6))
        self.url_entry.insert(0, "https://")
        self.url_btn = ttk.Button(
            row, text="Проверить", style="Ghost.TButton", command=self.run_web
        )
        self.url_btn.pack(side="right")
        self.web_result = tk.Label(
            web_card.body,
            text="Вставь ссылку из письма или сообщения.",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
            justify="left",
            wraplength=330,
        )
        self.web_result.pack(fill="x", pady=(8, 0))

    # -- settings ------------------------------------------------------
    def save_settings(self) -> None:
        try:
            self.app.app_config.update(
                realtime_enabled=bool(self.var_realtime.get()),
                behavior_enabled=bool(self.var_behavior.get()),
                canary_enabled=bool(self.var_canary.get()),
                web_check_online=bool(self.var_online.get()),
            )
            self.app.set_status("Настройки защиты сохранены", "ok")
        except OSError as exc:
            self.app.set_status(f"Не удалось сохранить настройки: {exc}", "bad")

    def _append(self, text: str, tag: str = "") -> None:
        stamp = time.strftime("%H:%M:%S")
        self.journal.configure(state="normal")
        self.journal.insert("end", f"{stamp}  ", "time")
        self.journal.insert("end", text + "\n", tag)
        self.journal.see("end")
        self.journal.configure(state="disabled")

    def clear_journal(self) -> None:
        self.journal.configure(state="normal")
        self.journal.delete("1.0", "end")
        self.journal.configure(state="disabled")

    # -- guard ---------------------------------------------------------
    @property
    def running(self) -> bool:
        return bool(self.guard and self.guard.running)

    def _guard_paths(self) -> list[str]:
        settings = self.app.app_config.settings
        paths = settings.realtime_paths or settings.monitor_paths or default_quick_targets()
        return [os.path.abspath(path) for path in paths if path]

    def start(self) -> None:
        if self.guard is not None and self.guard.running:
            return
        paths = self._guard_paths()
        if not paths:
            self.app.set_status("Нет папок для защиты", "bad")
            return
        try:
            self.guard = Guard(
                self.app.storage,
                self.app.scanner,
                self.app.app_config.settings,
                paths=paths,
                on_alert=lambda alert: self.app.post("guard_alert", alert),
                behavior=bool(self.var_behavior.get()),
                canary=bool(self.var_canary.get()),
            )
            self.guard.start()
        except Exception as exc:
            self.app.set_status(f"Щит не запустился: {exc}", "bad")
            return
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_pill.set("включён", "ok")
        self.tile_shield.set("вкл", "защита активна", accent=COLORS["accent"])
        self._append("Щит включён: " + ", ".join(paths), "ok")
        self.app.set_status("Щит реального времени включён", "ok")
        self.refresh()

    def stop(self, silent: bool = False) -> None:
        if self.guard is None:
            return
        self.guard.stop()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_pill.set("выключен", "muted")
        self.tile_shield.set("выкл", "реальное время", accent=COLORS["muted"])
        self._append("Щит остановлен", "warn")
        if not silent:
            self.app.set_status("Щит остановлен", "muted")
        self.refresh()

    # -- callbacks -----------------------------------------------------
    def on_alert(self, payload: Any) -> None:
        alert = payload.to_dict() if hasattr(payload, "to_dict") else dict(payload or {})
        severity = str(alert.get("severity", "high"))
        tag = "bad" if severity in ("critical", "high") else "warn"
        kind = {"file": "файл", "process": "процесс", "canary": "canary"}.get(
            alert.get("kind", ""), alert.get("kind", "")
        )
        self._append(
            f"[{kind}] {alert.get('title', 'Событие')} — "
            f"{alert.get('detail') or alert.get('path', '')}",
            tag,
        )
        self.app.set_status(str(alert.get("title", "Обнаружение")), "bad")
        self.refresh()

    def on_selfcheck(self, payload: Any) -> None:
        self._selfcheck_running = False
        try:
            self.selfcheck_btn.configure(state="normal")
        except tk.TclError:
            return
        data = payload or {}
        items = data.get("items") or []
        self.selfcheck_table.clear()
        if not items:
            self.selfcheck_table.add(["—", "Нет данных", ""], tags=("muted",))
            return
        for item in items:
            status = item.get("status", "ok")
            label = {"ok": "OK", "warn": "WARN", "fail": "FAIL"}.get(status, status)
            self.selfcheck_table.add(
                [label, item.get("name", ""), _short(item.get("detail", ""), 90)],
                tags=(("malicious" if status == "fail" else "suspicious" if status == "warn" else "clean"),),
            )
        self._append(
            f"Самопроверка: {data.get('status', '?')}, "
            f"провалов {data.get('failures', 0)}, предупреждений {data.get('warnings', 0)}",
            "bad" if not data.get("ok", True) else "ok",
        )
        self.app.set_status("Самопроверка завершена", "ok" if data.get("ok", True) else "bad")

    def on_web_done(self, payload: Any) -> None:
        self._url_running = False
        try:
            self.url_btn.configure(state="normal")
        except tk.TclError:
            return
        data = payload or {}
        verdict = data.get("verdict", "clean")
        tone = {
            "clean": COLORS["accent"],
            "suspicious": COLORS["amber"],
            "malicious": COLORS["red"],
        }.get(verdict, COLORS["muted"])
        label = {
            "clean": "чисто",
            "suspicious": "подозрительно",
            "malicious": "опасно",
            "error": "ошибка",
        }.get(verdict, verdict)
        top = (data.get("hits") or [{}])[0]
        detail = top.get("name", "")
        self.web_result.configure(
            text=f"{label} · оценка {data.get('score', 0)} · {data.get('host', '')}"
            + (f"\n{detail}" if detail else "")
            + (f"\n{data.get('error')}" if data.get("error") else ""),
            fg=tone,
        )
        self._append(f"URL {data.get('host', '')}: {label}", "bad" if verdict == "malicious" else "warn" if verdict == "suspicious" else "ok")

    # -- actions -------------------------------------------------------
    def run_rootkit(self) -> None:
        if self._rootkit_running:
            return
        self._rootkit_running = True
        self.rootkit_btn.configure(state="disabled")
        self.app.set_status("Anti-rootkit: проверка...", "info")

        def worker() -> None:
            try:
                report = rootkit.scan_rootkit(driver_limit=120)
                self.app.post("rootkit_done", report)
            except Exception as exc:
                self.app.post("rootkit_done", {"error": str(exc)})

        threading.Thread(target=worker, name="aegis-rootkit", daemon=True).start()

    def on_rootkit_done(self, payload: Any) -> None:
        self._rootkit_running = False
        try:
            self.rootkit_btn.configure(state="normal")
        except tk.TclError:
            return
        data = payload or {}
        if data.get("error"):
            self.app.set_status(f"Anti-rootkit: {data['error']}", "bad")
            return
        verdict = str(data.get("verdict", "clean"))
        findings = data.get("findings") or []
        label = {"clean": "чисто", "suspicious": "подозрительно", "malicious": "опасно"}.get(verdict, verdict)
        suffix = "" if data.get("elevated") else " · без админа"
        self._append(f"Anti-rootkit: {label}, находок {len(findings)}{suffix}", "ok" if verdict == "clean" else "bad")
        self.app.set_status(f"Anti-rootkit: {label}", "ok" if verdict == "clean" else "bad")

    def install_schedule(self) -> None:
        if self._schedule_running:
            return
        self._schedule_running = True
        self.schedule_btn.configure(state="disabled")
        self.app.set_status("Планировщик: создаю задачу...", "info")
        try:
            executable, arguments = scheduler.scan_executable()
        except ScheduleError as exc:
            self._schedule_running = False
            self.schedule_btn.configure(state="normal")
            self.app.set_status(f"Планировщик: {exc}", "bad")
            return

        def worker() -> None:
            try:
                result = scheduler.install(
                    "daily",
                    executable,
                    arguments,
                    schedule="daily",
                    at="03:00",
                )
                self.app.post("schedule_done", {"ok": True, **result})
            except ScheduleError as exc:
                self.app.post("schedule_done", {"ok": False, "error": str(exc)})
            except Exception as exc:
                self.app.post("schedule_done", {"ok": False, "error": str(exc)})

        threading.Thread(target=worker, name="aegis-schedule", daemon=True).start()

    def on_schedule_done(self, payload: Any) -> None:
        self._schedule_running = False
        try:
            self.schedule_btn.configure(state="normal")
        except tk.TclError:
            return
        data = payload or {}
        if not data.get("ok"):
            self.app.set_status(f"Планировщик: {data.get('error', 'ошибка')}", "bad")
            return
        name = data.get("name", "Aegis-daily")
        self._append(f"Планировщик: задача {name} создана", "ok")
        self.app.set_status("Ежедневный скан запланирован", "ok")

    def run_network(self) -> None:
        if self._network_running:
            return
        self._network_running = True
        self.network_btn.configure(state="disabled")
        self.app.set_status("Сетевой щит: проверка...", "info")

        def worker() -> None:
            try:
                report = network_shield.scan_network(self.app.storage)
                self.app.post("network_done", report)
            except Exception as exc:
                self.app.post("network_done", {"error": str(exc)})

        threading.Thread(target=worker, name="aegis-network", daemon=True).start()

    def on_network_done(self, payload: Any) -> None:
        self._network_running = False
        try:
            self.network_btn.configure(state="normal")
        except tk.TclError:
            return
        data = payload or {}
        if data.get("error"):
            self.app.set_status(f"Сетевой щит: {data['error']}", "bad")
            return
        verdict = str(data.get("verdict", "clean"))
        findings = data.get("findings") or []
        label = {"clean": "чисто", "suspicious": "подозрительно", "malicious": "опасно"}.get(verdict, verdict)
        self._append(
            f"Сетевой щит: {label}, соединений {data.get('connections', 0)}, находок {len(findings)}",
            "ok" if verdict == "clean" else "bad",
        )
        self.app.set_status(f"Сетевой щит: {label}", "ok" if verdict == "clean" else "bad")

    def install_canary(self) -> None:
        try:
            manager = self.guard.canary if self.guard is not None else CanaryManager()
            created = manager.install(paths=self._guard_paths() or default_canary_paths())
            status = manager.status()
            self.tile_canary.set(status.get("installed", 0), "приманок")
            self._append(
                f"Canary: создано {len(created)}, всего {status.get('installed', 0)}",
                "ok",
            )
            self.app.set_status("Canary-файлы установлены", "ok")
        except Exception as exc:
            self.app.set_status(f"Canary: {exc}", "bad")

    def run_selfcheck(self) -> None:
        if self._selfcheck_running:
            return
        self._selfcheck_running = True
        self.selfcheck_btn.configure(state="disabled")
        self.selfcheck_table.clear()
        self.selfcheck_table.add(["…", "Проверяю файлы и базу", ""], tags=("muted",))
        self.app.set_status("Самопроверка...", "info")

        def worker() -> None:
            try:
                report = self_check(storage=self.app.storage, signatures=self.app.signatures)
                self.app.post("selfcheck_done", report.to_dict())
            except Exception as exc:
                self.app.post(
                    "selfcheck_done",
                    {
                        "items": [
                            {
                                "status": "fail",
                                "name": "Самопроверка",
                                "detail": str(exc)[:200],
                            }
                        ],
                        "status": "fail",
                        "ok": False,
                        "failures": 1,
                        "warnings": 0,
                    },
                )

        threading.Thread(target=worker, name="aegis-selfcheck", daemon=True).start()

    def run_web(self) -> None:
        if self._url_running:
            return
        url = self.url_entry.get().strip()
        if not url or url == "https://":
            self.app.set_status("Введи ссылку для проверки", "muted")
            return
        self._url_running = True
        self.url_btn.configure(state="disabled")
        self.web_result.configure(text="Проверяю...", fg=COLORS["muted"])
        online = bool(self.var_online.get())

        def worker() -> None:
            verdict = check_url(url, online=online)
            self.app.post("web_done", verdict.to_dict())

        threading.Thread(target=worker, name="aegis-website", daemon=True).start()

    # -- refresh -------------------------------------------------------
    def refresh(self) -> None:
        if self.guard is None:
            status = CanaryManager().status()
            self.tile_canary.set(status.get("installed", 0), "приманок")
            self.paths_label.configure(
                text="Папки: " + ", ".join(os.path.basename(path) for path in self._guard_paths())
            )
            return
        stats = self.guard.stats()
        self.tile_files.set(
            stats.get("files_scanned", 0),
            f"событий: {stats.get('watcher', {}).get('events', 0)}",
        )
        behavior_alerts = len(
            [
                alert
                for alert in stats.get("alerts", [])
                if alert.get("kind") == "process"
            ]
        )
        self.tile_procs.set(behavior_alerts, "в журнале")
        canary = stats.get("canary_stats", {})
        self.tile_canary.set(
            canary.get("installed", 0),
            f"на месте: {canary.get('present', 0)}",
        )
        self.paths_label.configure(
            text="Папки: " + ", ".join(os.path.basename(path) for path in stats.get("paths", []))
        )

    def on_show(self) -> None:
        if self.guard is not None and self.guard.running:
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            self.status_pill.set("включён", "ok")
            self.tile_shield.set("вкл", "защита активна", accent=COLORS["accent"])
        else:
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            self.status_pill.set("выключен", "muted")
            self.tile_shield.set("выкл", "реальное время", accent=COLORS["muted"])
        self.refresh()
