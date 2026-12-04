"""Main window and navigation for the Aegis desktop application."""

from __future__ import annotations

import os
import queue
import sys
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any

from .. import APP_NAME, TAGLINE, __version__
from ..config import Config
from ..db import Storage
from ..paths import BASE_DIR, DB_PATH, ensure_dirs, resource_path
from ..quarantine import Quarantine
from ..scanner import Scanner
from ..signatures import SignatureStore
from .pages import PAGE_CLASSES
from .theme import COLORS, FONTS, apply_theme
from .widgets import NavButton, draw_shield

NAV = [
    ("dashboard", "◉", "Обзор"),
    ("protection", "◆", "Защита"),
    ("scan", "◎", "Сканирование"),
    ("processes", "▤", "Процессы"),
    ("audit", "▥", "Аудит системы"),
    ("monitor", "◈", "Мониторинг"),
    ("quarantine", "▣", "Карантин"),
    ("history", "◷", "История"),
    ("databases", "▦", "Базы"),
    ("settings", "⚙", "Настройки"),
    ("about", "ⓘ", "О программе"),
]

DISPATCH = {
    "scan_progress": ("scan", "on_progress"),
    "scan_done": ("scan", "on_done"),
    "scan_error": ("scan", "on_error"),
    "proc_list": ("processes", "on_list"),
    "proc_error": ("processes", "on_error"),
    "proc_scan_progress": ("processes", "on_scan_progress"),
    "proc_scan_done": ("processes", "on_scan_done"),
    "audit_done": ("audit", "on_done"),
    "audit_error": ("audit", "on_error"),
    "monitor_result": ("monitor", "on_monitor_result"),
    "monitor_error": ("monitor", "on_monitor_error"),
    "guard_alert": ("protection", "on_alert"),
    "selfcheck_done": ("protection", "on_selfcheck"),
    "web_done": ("protection", "on_web_done"),
    "rootkit_done": ("protection", "on_rootkit_done"),
    "schedule_done": ("protection", "on_schedule_done"),
    "network_done": ("protection", "on_network_done"),
    "db_event": ("databases", "on_event"),
}

TONE = {
    "ok": COLORS["accent"],
    "warn": COLORS["amber"],
    "bad": COLORS["red"],
    "info": COLORS["cyan"],
    "muted": COLORS["muted"],
}


def _enable_dpi() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            import ctypes

            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class AegisApp(tk.Tk):
    def __init__(self, db_path: str | os.PathLike[str] | None = None):
        _enable_dpi()
        super().__init__()
        self.title(f"{APP_NAME} — {TAGLINE}")
        self.configure(bg=COLORS["bg"])
        self.minsize(1080, 700)
        width, height = 1240, 800
        try:
            screen_w = self.winfo_screenwidth()
            screen_h = self.winfo_screenheight()
            x = max(0, (screen_w - width) // 2)
            y = max(0, (screen_h - height) // 2 - 20)
            self.geometry(f"{width}x{height}+{x}+{y}")
        except tk.TclError:
            self.geometry(f"{width}x{height}")

        self._set_icon()
        self.style = apply_theme(self)
        self.option_add("*tearOff", False)

        ensure_dirs()
        self.app_config = Config()
        self.app_config.load()
        self.storage = Storage(db_path or DB_PATH)
        self.signatures = SignatureStore()
        self.quarantine = Quarantine(self.storage)
        self.scanner = Scanner(
            self.storage, self.signatures, quarantine=self.quarantine
        )
        self.queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.pages: dict[str, Any] = {}
        self.nav_buttons: dict[str, NavButton] = {}
        self.current_page = ""

        self._build_layout()
        self._build_pages()
        self.show_page("dashboard")

        if self.app_config.settings.first_run:
            try:
                self.app_config.update(first_run=False)
            except OSError:
                pass
        try:
            self.storage.log_event("Aegis запущен", "info", "app")
        except Exception:
            pass

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self._bind_shortcuts()
        self.after(80, self._poll_queue)
        self.after(1000, self._tick)

    # -- chrome --------------------------------------------------------
    def _set_icon(self) -> None:
        ico = resource_path("assets/aegis.ico")
        png = resource_path("assets/aegis.png")
        try:
            if ico.is_file():
                self.iconbitmap(default=str(ico))
        except tk.TclError:
            pass
        try:
            if png.is_file():
                self._icon_image = tk.PhotoImage(file=str(png))
                self.iconphoto(True, self._icon_image)
        except tk.TclError:
            pass

    def _build_layout(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        sidebar = tk.Frame(self, bg=COLORS["sidebar"], width=236)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        brand = tk.Frame(sidebar, bg=COLORS["sidebar"])
        brand.pack(fill="x", padx=18, pady=(20, 22))
        shield = tk.Canvas(
            brand,
            width=40,
            height=40,
            bg=COLORS["sidebar"],
            highlightthickness=0,
        )
        shield.pack(side="left", padx=(0, 10))
        draw_shield(shield, 40)
        labels = tk.Frame(brand, bg=COLORS["sidebar"])
        labels.pack(side="left", fill="x", expand=True)
        tk.Label(
            labels,
            text=APP_NAME,
            bg=COLORS["sidebar"],
            fg=COLORS["text"],
            font=("Segoe UI", 15, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            labels,
            text=TAGLINE,
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            font=FONTS["tiny"],
            anchor="w",
        ).pack(anchor="w")

        nav = tk.Frame(sidebar, bg=COLORS["sidebar"])
        nav.pack(fill="x", pady=(2, 0))
        for name, icon, label in NAV:
            button = NavButton(
                nav, icon, label, command=lambda n=name: self.show_page(n)
            )
            button.pack(fill="x", padx=8, pady=1)
            self.nav_buttons[name] = button

        footer = tk.Frame(sidebar, bg=COLORS["sidebar"])
        footer.pack(side="bottom", fill="x", padx=18, pady=16)
        tk.Frame(footer, bg=COLORS["line"], height=1).pack(fill="x", pady=(0, 12))
        self.footer_signatures = tk.Label(
            footer,
            text=f"сигнатуры {self.signatures.version}",
            bg=COLORS["sidebar"],
            fg=COLORS["dim"],
            font=FONTS["tiny"],
            anchor="w",
        )
        self.footer_signatures.pack(fill="x")
        tk.Label(
            footer,
            text=f"версия {__version__}",
            bg=COLORS["sidebar"],
            fg=COLORS["dim"],
            font=FONTS["tiny"],
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        main = tk.Frame(self, bg=COLORS["bg"])
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_rowconfigure(0, weight=1)
        main.grid_columnconfigure(0, weight=1)

        self.content = tk.Frame(main, bg=COLORS["bg"])
        self.content.grid(row=0, column=0, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        status = tk.Frame(main, bg=COLORS["sidebar"], height=34)
        status.grid(row=1, column=0, sticky="ew")
        status.grid_propagate(False)
        self.status_dot = tk.Label(
            status,
            text="●",
            bg=COLORS["sidebar"],
            fg=COLORS["accent"],
            font=FONTS["tiny"],
        )
        self.status_dot.pack(side="left", padx=(20, 6))
        self.status_label = tk.Label(
            status,
            text="Готово",
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            font=FONTS["small"],
            anchor="w",
        )
        self.status_label.pack(side="left", fill="x", expand=True)
        self.monitor_label = tk.Label(
            status,
            text="мониторинг: выкл",
            bg=COLORS["sidebar"],
            fg=COLORS["dim"],
            font=FONTS["tiny"],
        )
        self.monitor_label.pack(side="right", padx=(8, 20))

    def _build_pages(self) -> None:
        for page_class in PAGE_CLASSES:
            page = page_class(self.content, self)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[page_class.name] = page

    # -- navigation ----------------------------------------------------
    def show_page(self, name: str) -> None:
        page = self.pages.get(name)
        if page is None:
            return
        self.current_page = name
        page.tkraise()
        for key, button in self.nav_buttons.items():
            button.set_active(key == name)
        try:
            page.on_show()
        except Exception as exc:
            self.set_status(f"Ошибка страницы: {exc}", "bad")

    def start_scan(self, kind: str = "quick") -> None:
        self.show_page("scan")
        page = self.pages.get("scan")
        if page is not None:
            self.after(80, lambda: page.start_preset(kind))

    def refresh_all(self) -> None:
        dashboard = self.pages.get("dashboard")
        if dashboard is not None and self.current_page == "dashboard":
            dashboard.refresh()

    def set_status(self, text: str, tone: str = "info") -> None:
        color = TONE.get(tone, COLORS["muted"])
        self.status_dot.configure(fg=color)
        self.status_label.configure(text=text, fg=COLORS["text"] if tone != "muted" else COLORS["muted"])

    # -- thread bridge -------------------------------------------------
    def post(self, event: str, payload: Any = None) -> None:
        self.queue.put((event, payload))

    def _poll_queue(self) -> None:
        try:
            while True:
                event, payload = self.queue.get_nowait()
                self._dispatch(event, payload)
        except queue.Empty:
            pass
        except Exception as exc:  # pragma: no cover - defensive
            self.set_status(f"Ошибка обработки событий: {exc}", "bad")
        finally:
            try:
                self.after(80, self._poll_queue)
            except tk.TclError:
                pass

    def _dispatch(self, event: str, payload: Any) -> None:
        target = DISPATCH.get(event)
        if not target:
            return
        page_name, method_name = target
        page = self.pages.get(page_name)
        method = getattr(page, method_name, None) if page is not None else None
        if method is None:
            return
        try:
            method(payload)
        except Exception as exc:  # pragma: no cover - defensive
            self.set_status(f"Ошибка интерфейса: {exc}", "bad")

    def _tick(self) -> None:
        monitor = self.pages.get("monitor")
        running = bool(monitor and getattr(monitor, "running", False))
        protection = self.pages.get("protection")
        guard_running = bool(protection and getattr(protection, "running", False))
        if guard_running:
            text = "щит: вкл"
        elif running:
            text = "мониторинг: вкл"
        else:
            text = "мониторинг: выкл"
        self.monitor_label.configure(
            text=text,
            fg=COLORS["accent"] if (running or guard_running) else COLORS["dim"],
        )
        self.footer_signatures.configure(text=f"сигнатуры {self.signatures.version}")
        try:
            self.after(1000, self._tick)
        except tk.TclError:
            pass

    # -- shortcuts and close ------------------------------------------
    def _bind_shortcuts(self) -> None:
        for index, (name, _icon, _label) in enumerate(NAV[:9], start=1):
            self.bind_all(
                f"<Control-Key-{index}>",
                lambda _event, n=name: self.show_page(n),
            )
        if len(NAV) > 9:
            # Ctrl+0 opens the tenth page; Ctrl+10 is not a valid Tk keysym.
            last = NAV[9][0]
            self.bind_all(
                "<Control-Key-0>", lambda _event, n=last: self.show_page(n)
            )
        self.bind_all("<F5>", lambda _event: self._refresh_current())
        self.bind_all("<Control-q>", lambda _event: self.on_close())

    def _refresh_current(self) -> None:
        page = self.pages.get(self.current_page)
        method = getattr(page, "refresh", None) if page is not None else None
        if callable(method):
            method()

    def on_close(self) -> None:
        scan_page = self.pages.get("scan")
        monitor_page = self.pages.get("monitor")
        protection_page = self.pages.get("protection")
        scan_running = bool(scan_page and getattr(scan_page, "running", False))
        monitor_running = bool(monitor_page and getattr(monitor_page, "running", False))
        guard_running = bool(
            protection_page and getattr(protection_page, "running", False)
        )
        if (scan_running or monitor_running or guard_running) and self.app_config.settings.confirm_quit:
            if not messagebox.askyesno(
                APP_NAME,
                "Сканирование, мониторинг или щит ещё работают. Закрыть Aegis?",
            ):
                return
        try:
            if protection_page is not None:
                protection_page.stop(silent=True)
        except Exception:
            pass
        try:
            if monitor_page is not None:
                monitor_page.stop(silent=True)
        except Exception:
            pass
        try:
            if scan_page is not None and scan_running:
                scan_page.stop()
                worker = getattr(scan_page, "worker", None)
                if worker is not None and worker.is_alive():
                    worker.join(1.5)
        except Exception:
            pass
        try:
            self.storage.log_event("Aegis закрыт", "info", "app")
        except Exception:
            pass
        try:
            self.storage.close()
        except Exception:
            pass
        self.destroy()


def run(db_path: str | os.PathLike[str] | None = None) -> int:
    app = AegisApp(db_path=db_path)
    app.mainloop()
    return 0
