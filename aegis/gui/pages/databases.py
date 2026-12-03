"""Database page: signature packs, IOC feeds, NSRL and optional YARA."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import filedialog, ttk
from typing import Any, Callable

from ... import feeds, packs
from ...yara_engine import YaraEngine
from ..theme import COLORS, FONTS
from ..widgets import BasePage, Card, SectionHeader, muted_label


class DatabasesPage(BasePage):
    name = "databases"

    def build(self) -> None:
        self.busy = False
        wrap = tk.Frame(self, bg=COLORS["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=24)

        actions = tk.Frame(wrap, bg=COLORS["bg"])
        ttk.Button(
            actions,
            text="Перезагрузить",
            style="Ghost.TButton",
            command=self.reload_signatures,
        ).pack(side="left")
        SectionHeader(
            wrap,
            "Базы и обновления",
            "Подписанные паки, IOC-фиды, известные хорошие файлы и YARA.",
            action=actions,
        ).pack(fill="x")

        cards = tk.Frame(wrap, bg=COLORS["bg"])
        cards.pack(fill="x", pady=(14, 0))
        cards.grid_columnconfigure(0, weight=1, uniform="db")
        cards.grid_columnconfigure(1, weight=1, uniform="db")

        sig_card = Card(cards)
        sig_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self._title(sig_card, "Сигнатуры", "Локальные правила, хэши и подписанные паки")
        self.signatures_label = self._stat(sig_card, "Версия", "—")
        self.rules_label = self._stat(sig_card, "Правил", "0")
        self.hashes_label = self._stat(sig_card, "Хэшей", "0")
        self.yara_label = self._stat(sig_card, "YARA", "—")
        row = tk.Frame(sig_card.body, bg=COLORS["surface"])
        row.pack(fill="x", padx=16, pady=(10, 14))
        ttk.Button(
            row,
            text="Установить пак",
            style="Ghost.TButton",
            command=self.install_pack,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            row,
            text="Статус YARA",
            style="Ghost.TButton",
            command=self.refresh,
        ).pack(side="left")

        feed_card = Card(cards)
        feed_card.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        self._title(feed_card, "Фиды и known-good", "URLhaus, ThreatFox, Feodo и NIST NSRL")
        self.iocs_label = self._stat(feed_card, "IOC", "0")
        self.known_good_label = self._stat(feed_card, "NSRL", "0")
        self.sources_label = tk.Label(
            feed_card.body,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            justify="left",
            anchor="w",
        )
        self.sources_label.pack(fill="x", padx=16, pady=(4, 8))
        row2 = tk.Frame(feed_card.body, bg=COLORS["surface"])
        row2.pack(fill="x", padx=16, pady=(4, 14))
        ttk.Button(
            row2,
            text="Импорт NSRL",
            style="Ghost.TButton",
            command=self.import_nsrl,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            row2,
            text="Импорт IOC",
            style="Ghost.TButton",
            command=self.import_iocs,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            row2,
            text="Обновить фиды",
            style="Accent.TButton",
            command=self.update_feeds,
        ).pack(side="left")

        info = Card(wrap)
        info.pack(fill="x", pady=(14, 0))
        self._title(info, "Как это работает", "Без загрузки malware-сэмплов")
        muted_label(
            info.body,
            "Aegis хранит только хэши, URL, домены и IP. NSRL добавляет чистые файлы "
            "в белый список, IOC-фиды повышают вердикт при совпадении, а YARA "
            "подключается только если установлен пакет yara-python.",
            wraplength=980,
        ).pack(fill="x", padx=16, pady=(4, 14))

        self.status_label = muted_label(wrap, "")
        self.status_label.pack(fill="x", pady=(10, 0))

    def _title(self, card: Card, title: str, subtitle: str) -> None:
        tk.Label(
            card.body,
            text=title,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["h3"],
            anchor="w",
        ).pack(fill="x", padx=16, pady=(14, 0))
        tk.Label(
            card.body,
            text=subtitle,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
        ).pack(fill="x", padx=16, pady=(0, 4))

    def _stat(self, card: Card, name: str, value: str) -> tk.Label:
        row = tk.Frame(card.body, bg=COLORS["surface"])
        row.pack(fill="x", padx=16, pady=1)
        tk.Label(
            row,
            text=name,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
        ).pack(side="left")
        label = tk.Label(
            row,
            text=value,
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=FONTS["body"],
            anchor="e",
        )
        label.pack(side="right")
        return label

    def on_show(self) -> None:
        self.refresh()

    def refresh(self) -> None:
        stats = self.app.signatures.stats()
        self.signatures_label.configure(text=str(stats.get("version", "—"))[:18])
        self.rules_label.configure(text=str(stats.get("rules", 0)))
        self.hashes_label.configure(text=str(stats.get("hashes", 0)))
        yara = YaraEngine().status()
        self.yara_label.configure(
            text=("правил " + str(yara["rules"])) if yara["available"] else "не установлен"
        )
        self.iocs_label.configure(text=str(sum(self.app.storage.ioc_stats().values())))
        self.known_good_label.configure(text=str(self.app.storage.count_allow("nsrl")))
        sources = self.app.storage.list_feed_states()
        if sources:
            lines = [
                f"{item['name']}: {item['status'] or '—'}, {item['count']}"
                for item in sources[:6]
            ]
            self.sources_label.configure(text="\n".join(lines))
        else:
            self.sources_label.configure(text="Фиды ещё не загружены")

    def _run(self, message: str, worker: Callable[[], Any]) -> None:
        if self.busy:
            return
        self.busy = True
        self.status_label.configure(text=message)
        self.app.set_status(message, "info")

        def run() -> None:
            try:
                result = worker()
                self.app.post("db_event", ("ok", message, result))
            except Exception as exc:  # pragma: no cover - GUI error path
                self.app.post("db_event", ("error", message, str(exc)))

        threading.Thread(target=run, daemon=True).start()

    def on_event(self, payload: Any) -> None:
        self.busy = False
        tone, message, detail = payload
        if tone == "ok":
            self.status_label.configure(text=f"{message}: готово ({detail})")
            self.app.set_status(f"{message}: готово", "ok")
        else:
            self.status_label.configure(text=f"{message}: ошибка — {detail}")
            self.app.set_status(f"{message}: ошибка", "bad")
        self.refresh()

    def reload_signatures(self) -> None:
        self.app.signatures.reload()
        self.refresh()
        self.app.set_status("Сигнатуры перезагружены", "ok")

    def install_pack(self) -> None:
        path = filedialog.askopenfilename(
            title="Подписанный пак", filetypes=[("Aegis pack", "*.json"), ("Все файлы", "*.*")]
        )
        if not path:
            return
        self._run(
            "Установка пака",
            lambda: packs.install_pack(
                packs.load_pack_file(path), self.app.storage
            ).get("name", path),
        )

    def import_nsrl(self) -> None:
        path = filedialog.askopenfilename(
            title="NSRL RDS", filetypes=[("CSV/TSV", "*.csv *.txt"), ("Все файлы", "*.*")]
        )
        if not path:
            return
        self._run("Импорт NSRL", lambda: feeds.import_nsrl(self.app.storage, path))

    def import_iocs(self) -> None:
        path = filedialog.askopenfilename(
            title="IOC CSV", filetypes=[("CSV", "*.csv"), ("Все файлы", "*.*")]
        )
        if not path:
            return
        self._run("Импорт IOC", lambda: feeds.import_ioc_file(self.app.storage, path))

    def update_feeds(self) -> None:
        def worker() -> str:
            key = ""
            headers = {"Auth-Key": key} if key else None
            counts = []
            for name in ("urlhaus", "threatfox", "feodo"):
                counts.append(
                    f"{name}={feeds.update_ioc_feed(self.app.storage, name, headers=headers)}"
                )
            return ", ".join(counts)

        self._run("Обновление фидов", worker)
