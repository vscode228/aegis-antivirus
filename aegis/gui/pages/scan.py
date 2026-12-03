"""Scan page: choose a target, run a scan and watch live results."""

from __future__ import annotations

import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from ...report import fmt_duration, open_report, save_reports
from ...scanner import (
    ScanOptions,
    default_full_targets,
    default_quick_targets,
)
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, CheckRow, DataTable, SectionHeader, muted_label

MODES = ["Папка", "Файл", "Быстрая проверка", "Полная проверка"]
MODE_KIND = {
    "Папка": "folder",
    "Файл": "file",
    "Быстрая проверка": "quick",
    "Полная проверка": "full",
}
KIND_MODE = {value: key for key, value in MODE_KIND.items()}


def _short(text: str, limit: int = 90) -> str:
    text = str(text or "")
    return text if len(text) <= limit else "..." + text[-(limit - 3) :]


class ScanPage(BasePage):
    name = "scan"

    def build(self) -> None:
        self.running = False
        self.worker: threading.Thread | None = None
        self.cancel: threading.Event | None = None
        self.last_report = ""
        self.files_seen = 0
        self.threats_seen = 0
        self.suspicious_seen = 0
        self.results_by_iid: dict[str, Any] = {}

        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)
        SectionHeader(
            wrap,
            "Сканирование",
            "Файлы, папки, быстрая и полная проверка. Угрозы можно сразу отправлять в карантин.",
        ).pack(fill="x")

        target_card = Card(wrap)
        target_card.pack(fill="x", pady=(18, 0))
        body = target_card.body
        body.grid_columnconfigure(1, weight=1)

        muted_label(body, "Цель", bg=COLORS["surface"]).grid(
            row=0, column=0, sticky="w", padx=(0, 12)
        )
        self.target_var = tk.StringVar()
        self.target_entry = ttk.Entry(body, textvariable=self.target_var)
        self.target_entry.grid(row=0, column=1, sticky="ew")
        ttk.Button(
            body, text="Обзор...", style="Ghost.TButton", command=self.browse
        ).grid(row=0, column=2, padx=(8, 0))
        self.start_btn = ttk.Button(
            body, text="Начать проверку", style="Accent.TButton", command=self.start
        )
        self.start_btn.grid(row=0, column=3, padx=(16, 0), sticky="ew")
        self.stop_btn = ttk.Button(
            body,
            text="Остановить",
            style="Danger.TButton",
            command=self.stop,
            state="disabled",
        )
        self.stop_btn.grid(row=1, column=3, padx=(16, 0), pady=(8, 0), sticky="ew")

        muted_label(body, "Режим", bg=COLORS["surface"]).grid(
            row=1, column=0, sticky="w", padx=(0, 12), pady=(8, 0)
        )
        self.mode_var = tk.StringVar(value="Папка")
        self.mode_combo = ttk.Combobox(
            body,
            textvariable=self.mode_var,
            values=MODES,
            state="readonly",
            width=20,
        )
        self.mode_combo.grid(row=1, column=1, sticky="w", pady=(8, 0))
        self.mode_combo.bind("<<ComboboxSelected>>", lambda _e: self._mode_changed())

        options = tk.Frame(body, bg=COLORS["surface"])
        options.grid(row=1, column=2, columnspan=2, sticky="w", padx=(16, 0), pady=(8, 0))
        settings = self.app.app_config.settings
        self.auto_quarantine_var = tk.BooleanVar(value=settings.auto_quarantine)
        self.cache_var = tk.BooleanVar(value=True)
        self.archives_var = tk.BooleanVar(value=settings.scan_archives)
        CheckRow(
            options, "Карантин", self.auto_quarantine_var
        ).pack(side="left", padx=(0, 14))
        CheckRow(options, "Кэш", self.cache_var).pack(side="left", padx=(0, 14))
        CheckRow(options, "Архивы", self.archives_var).pack(side="left")

        progress_card = Card(wrap)
        progress_card.pack(fill="x", pady=(14, 0))
        self.progress = ttk.Progressbar(
            progress_card.body,
            mode="determinate",
            maximum=100,
            value=0,
            style="Aegis.Horizontal.TProgressbar",
        )
        self.progress.pack(fill="x")
        row = tk.Frame(progress_card.body, bg=COLORS["surface"])
        row.pack(fill="x", pady=(10, 0))
        self.current_label = muted_label(
            row, "Готов к проверке", bg=COLORS["surface"]
        )
        self.current_label.pack(side="left", fill="x", expand=True)
        self.counter_label = tk.Label(
            row,
            text="Файлов: 0 · угроз: 0 · подозрительных: 0",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
        )
        self.counter_label.pack(side="right")

        results_card = Card(wrap)
        results_card.pack(fill="both", expand=True, pady=(14, 0))
        top = tk.Frame(results_card.body, bg=COLORS["surface"])
        top.pack(fill="x", pady=(0, 8))
        tk.Label(
            top,
            text="Результаты",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
        ).pack(side="left")
        self.open_btn = ttk.Button(
            top,
            text="Открыть отчёт",
            style="Ghost.TButton",
            command=self.open_last_report,
            state="disabled",
        )
        self.open_btn.pack(side="right")
        self.trust_btn = ttk.Button(
            top,
            text="Доверять файл",
            style="Ghost.TButton",
            command=self.trust_selected,
            state="disabled",
        )
        self.trust_btn.pack(side="right", padx=(0, 8))

        self.table = DataTable(
            results_card.body,
            [
                ("verdict", "Вердикт", 125),
                ("score", "Оценка", 65),
                ("file", "Файл", 395),
                ("threat", "Угроза", 225),
                ("technique", "ATT&CK", 85),
            ],
            height=10,
        )
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.summary_label = muted_label(
            results_card.body, "Пока ничего не проверено.", bg=COLORS["surface"]
        )
        self.summary_label.pack(fill="x", pady=(8, 0))

    # -- helpers -------------------------------------------------------
    def _mode_changed(self) -> None:
        mode = self.mode_var.get()
        if mode in ("Быстрая проверка", "Полная проверка"):
            self.target_var.set("")
            self.target_entry.configure(state="disabled")
        else:
            self.target_entry.configure(state="normal")

    def browse(self) -> None:
        mode = self.mode_var.get()
        if mode == "Файл":
            path = filedialog.askopenfilename(title="Выбери файл для проверки")
        else:
            path = filedialog.askdirectory(title="Выбери папку для проверки")
        if path:
            if mode not in ("Файл", "Папка"):
                self.mode_var.set("Папка")
            self.target_var.set(os.path.normpath(path))

    def start_preset(self, kind: str) -> None:
        self.mode_var.set(KIND_MODE.get(kind, "Папка"))
        self._mode_changed()
        if kind in ("file", "folder"):
            self.target_entry.focus_set()
            return
        self.start()

    def _targets(self, kind: str) -> list[str] | None:
        if kind == "quick":
            targets = default_quick_targets()
            if not targets:
                messagebox.showwarning("Aegis", "Не найдено папок для быстрой проверки.")
                return None
            self.target_var.set(f"Быстрая проверка · {len(targets)} папок")
            return targets
        if kind == "full":
            targets = default_full_targets()
            if not targets:
                messagebox.showwarning("Aegis", "Не найдено дисков для полной проверки.")
                return None
            self.target_var.set("Полная проверка · " + ", ".join(targets))
            return targets
        raw = self.target_var.get().strip().strip('"')
        if not raw:
            messagebox.showwarning("Aegis", "Укажи файл или папку.")
            return None
        path = os.path.abspath(raw)
        if not os.path.exists(path):
            messagebox.showerror("Aegis", f"Путь не найден:\n{path}")
            return None
        if kind == "file" and not os.path.isfile(path):
            messagebox.showerror("Aegis", "Это не файл. Выбери режим «Папка».")
            return None
        if kind == "folder" and not os.path.isdir(path):
            messagebox.showerror("Aegis", "Это не папка. Выбери режим «Файл».")
            return None
        return [path]

    # -- scanning ------------------------------------------------------
    def start(self) -> None:
        if self.running:
            return
        kind = MODE_KIND.get(self.mode_var.get(), "folder")
        targets = self._targets(kind)
        if not targets:
            return
        settings = self.app.app_config.settings
        options = ScanOptions.from_settings(
            settings,
            auto_quarantine=self.auto_quarantine_var.get(),
            use_cache=self.cache_var.get(),
            scan_archives=self.archives_var.get(),
        )
        self.table.clear()
        self.results_by_iid.clear()
        self.trust_btn.configure(state="disabled")
        self.files_seen = self.threats_seen = self.suspicious_seen = 0
        self.counter_label.configure(text="Файлов: 0 · угроз: 0 · подозрительных: 0")
        self.current_label.configure(text="Запускаю...")
        self.summary_label.configure(text="")
        self.last_report = ""
        self.open_btn.configure(state="disabled")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.progress.configure(mode="indeterminate")
        self.progress.start(14)
        self.running = True
        self.cancel = threading.Event()
        self.app.set_status(f"Сканирование: {', '.join(targets)}", "info")
        self.worker = threading.Thread(
            target=self._run,
            args=(targets, kind, options, self.cancel),
            daemon=True,
            name="aegis-scan",
        )
        self.worker.start()

    def _run(
        self,
        targets: list[str],
        kind: str,
        options: ScanOptions,
        cancel: threading.Event,
    ) -> None:
        try:
            summary = self.app.scanner.scan_paths(
                targets,
                options,
                progress=lambda index, path, result: self.app.post(
                    "scan_progress", (index, path, result)
                ),
                cancel=cancel,
                kind=kind,
                target_label="; ".join(targets),
            )
            if summary.status != "cancelled":
                html_path, _json_path = save_reports(summary)
                self.app.storage.set_report_path(summary.scan_id, str(html_path))
                summary.report_path = str(html_path)
            self.app.post("scan_done", summary)
        except Exception as exc:  # pragma: no cover - defensive
            self.app.post("scan_error", str(exc))

    def stop(self) -> None:
        if self.running and self.cancel is not None:
            self.cancel.set()
            self.current_label.configure(text="Останавливаю после текущего файла...")
            self.stop_btn.configure(state="disabled")

    def _on_select(self, _event: Any = None) -> None:
        iid = self.table.selected_iid()
        result = self.results_by_iid.get(iid or "")
        can_trust = bool(
            result
            and result.sha256
            and result.verdict in ("malicious", "suspicious")
        )
        self.trust_btn.configure(state="normal" if can_trust else "disabled")

    def trust_selected(self) -> None:
        """Allowlist the selected finding by SHA-256."""
        iid = self.table.selected_iid()
        result = self.results_by_iid.get(iid or "")
        if result is None:
            return
        if not result.sha256:
            messagebox.showerror(
                "Aegis", "Для этого файла не удалось вычислить SHA-256."
            )
            return
        confirmed = messagebox.askyesno(
            "Aegis",
            "Добавить файл в белый список по SHA-256?\n\n"
            f"{result.path}\n\n{result.sha256}\n\n"
            "Файл перестанет считаться угрозой, пока его содержимое не изменится.",
        )
        if not confirmed:
            return
        try:
            self.app.storage.add_allow(
                result.sha256, note=f"GUI allowlist: {result.path}"
            )
            self.app.storage.log_event(
                f"Файл добавлен в белый список: {result.path}",
                level="success",
                category="allowlist",
            )
        except Exception as exc:  # pragma: no cover - defensive GUI path
            messagebox.showerror("Aegis", f"Не удалось добавить в белый список:\n{exc}")
            return
        self.table.tree.item(
            iid,
            values=(
                "Доверен",
                result.score,
                _short(result.path, 100),
                "Добавлен в белый список",
                "",
            ),
            tags=("clean",),
        )
        self.results_by_iid.pop(iid, None)
        self.trust_btn.configure(state="disabled")
        self.app.set_status(
            f"В белый список добавлен: {os.path.basename(result.path)}", "ok"
        )

    def on_progress(self, data: Any) -> None:
        index, path, result = data
        self.files_seen = index
        if result.verdict == "malicious":
            self.threats_seen += 1
        elif result.verdict == "suspicious":
            self.suspicious_seen += 1
        if result.verdict in ("malicious", "suspicious"):
            top = result.top_finding()
            threat = result.signature or (top.name if top else result.verdict)
            if len(self.table.tree.get_children()) < 1000:
                iid = self.table.add(
                    [
                        "Угроза" if result.verdict == "malicious" else "Подозрительный",
                        result.score,
                        _short(result.path, 100),
                        _short(threat, 60),
                        top.technique if top else "",
                    ],
                    tags=(result.verdict,),
                )
                self.results_by_iid[iid] = result
                children = self.table.tree.get_children()
                if children:
                    self.table.tree.see(children[-1])
        self.current_label.configure(text=_short(path, 110))
        self.counter_label.configure(
            text=(
                f"Файлов: {index} · угроз: {self.threats_seen} · "
                f"подозрительных: {self.suspicious_seen}"
            )
        )

    def on_done(self, summary: Any) -> None:
        self.running = False
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        status = {
            "done": "завершено",
            "cancelled": "отменено",
            "error": "ошибка",
        }.get(summary.status, summary.status)
        self.summary_label.configure(
            text=(
                f"Скан #{summary.scan_id} {status} · файлов: {summary.files} · "
                f"угроз: {summary.detections} · подозрительных: {summary.suspicious} · "
                f"ошибок: {summary.errors} · {fmt_duration(summary.duration_s)}"
            )
        )
        self.current_label.configure(text=f"Скан #{summary.scan_id} · {status}")
        if summary.report_path:
            self.last_report = summary.report_path
            self.open_btn.configure(state="normal")
        self.app.set_status(
            f"Скан #{summary.scan_id} завершён: угроз {summary.detections}, "
            f"подозрительных {summary.suspicious}",
            "bad" if summary.detections else ("warn" if summary.suspicious else "ok"),
        )
        self.app.refresh_all()

    def on_error(self, message: str) -> None:
        self.running = False
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.current_label.configure(text="Ошибка сканирования")
        self.summary_label.configure(text=message)
        messagebox.showerror("Aegis", f"Ошибка сканирования:\n{message}")
        self.app.set_status("Ошибка сканирования", "bad")

    def open_last_report(self) -> None:
        if self.last_report and not open_report(self.last_report):
            messagebox.showerror("Aegis", "Не удалось открыть отчёт.")

    def on_show(self) -> None:
        if self.mode_var.get() in ("Быстрая проверка", "Полная проверка"):
            self.target_entry.configure(state="disabled")
