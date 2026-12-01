"""Reusable Tk widgets for the Aegis interface."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Iterable, Sequence

from .theme import COLORS, FONTS

TONE_COLORS = {
    "ok": (COLORS["accent_dim"], "#86EFAC"),
    "good": (COLORS["accent_dim"], "#86EFAC"),
    "warn": (COLORS["amber_dim"], "#FCD34D"),
    "bad": (COLORS["red_dim"], "#FCA5A5"),
    "info": (COLORS["cyan_dim"], "#67E8F9"),
    "muted": (COLORS["surface2"], COLORS["muted"]),
    "violet": (COLORS["violet_dim"], "#C4B5FD"),
}


class Card(tk.Frame):
    def __init__(self, parent: tk.Misc, *, padding: int = 18, **kwargs: Any):
        super().__init__(
            parent,
            bg=COLORS["surface"],
            highlightbackground=COLORS["line"],
            highlightthickness=1,
            bd=0,
            **kwargs,
        )
        self.body = tk.Frame(self, bg=COLORS["surface"])
        self.body.pack(fill="both", expand=True, padx=padding, pady=padding)


class StatTile(Card):
    def __init__(
        self,
        parent: tk.Misc,
        label: str,
        value: str = "0",
        hint: str = "",
        *,
        accent: str = COLORS["text"],
    ):
        super().__init__(parent, padding=16)
        self.accent = accent
        tk.Label(
            self.body,
            text=label.upper(),
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["tiny_bold"],
            anchor="w",
        ).pack(fill="x")
        self.value_label = tk.Label(
            self.body,
            text=value,
            bg=COLORS["surface"],
            fg=accent,
            font=FONTS["stat"],
            anchor="w",
        )
        self.value_label.pack(fill="x", pady=(6, 0))
        self.hint_label = tk.Label(
            self.body,
            text=hint,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            font=FONTS["tiny"],
            anchor="w",
        )
        self.hint_label.pack(fill="x")

    def set(self, value: Any, hint: str | None = None, accent: str | None = None) -> None:
        self.value_label.configure(text=str(value))
        if hint is not None:
            self.hint_label.configure(text=hint)
        if accent is not None:
            self.value_label.configure(fg=accent)


class Pill(tk.Label):
    def __init__(self, parent: tk.Misc, text: str = "", tone: str = "muted"):
        super().__init__(
            parent,
            text=text,
            font=FONTS["tiny_bold"],
            padx=10,
            pady=4,
            bd=0,
        )
        self.set(text, tone)

    def set(self, text: str, tone: str = "muted") -> None:
        background, foreground = TONE_COLORS.get(tone, TONE_COLORS["muted"])
        self.configure(text=text, bg=background, fg=foreground)


class CheckRow(tk.Frame):
    """A dark, custom checkbox that matches the rest of the interface."""

    def __init__(
        self,
        parent: tk.Misc,
        text: str,
        variable: tk.BooleanVar,
        *,
        bg: str = COLORS["surface"],
        fg: str = COLORS["text"],
        font: tuple = FONTS["body"],
    ):
        super().__init__(parent, bg=bg, cursor="hand2")
        self.variable = variable
        self.canvas = tk.Canvas(
            self,
            width=18,
            height=18,
            bg=bg,
            highlightthickness=0,
            cursor="hand2",
        )
        self.canvas.pack(side="left", padx=(0, 8))
        self.label = tk.Label(
            self,
            text=text,
            bg=bg,
            fg=fg,
            font=font,
            cursor="hand2",
        )
        self.label.pack(side="left")
        for widget in (self, self.canvas, self.label):
            widget.bind("<Button-1>", self._toggle)
        self._trace = variable.trace_add("write", lambda *_: self._draw())
        self.bind("<Destroy>", self._on_destroy)
        self._draw()

    def _toggle(self, _event: Any = None) -> None:
        self.variable.set(not bool(self.variable.get()))

    def _draw(self) -> None:
        self.canvas.delete("all")
        checked = bool(self.variable.get())
        fill = COLORS["accent_dim"] if checked else COLORS["surface2"]
        outline = COLORS["accent"] if checked else COLORS["line"]
        self.canvas.create_rectangle(
            1, 1, 17, 17, fill=fill, outline=outline, width=2
        )
        if checked:
            self.canvas.create_line(
                4,
                9,
                7,
                12,
                13,
                5,
                fill=COLORS["accent"],
                width=2,
                capstyle="round",
                joinstyle="round",
            )

    def _on_destroy(self, event: Any) -> None:
        if event.widget is self:
            try:
                self.variable.trace_remove("write", self._trace)
            except Exception:
                pass


class NavButton(tk.Frame):
    def __init__(
        self,
        parent: tk.Misc,
        icon: str,
        text: str,
        command: Callable[[], None],
    ):
        super().__init__(parent, bg=COLORS["sidebar"], cursor="hand2")
        self.command = command
        self.active = False
        self.bar = tk.Frame(self, width=3, bg=COLORS["sidebar"])
        self.bar.pack(side="left", fill="y")
        self.label = tk.Label(
            self,
            text=f"  {icon}   {text}",
            bg=COLORS["sidebar"],
            fg=COLORS["muted"],
            font=FONTS["body"],
            anchor="w",
            padx=13,
            pady=10,
            cursor="hand2",
        )
        self.label.pack(side="left", fill="both", expand=True)
        for widget in (self, self.bar, self.label):
            widget.bind("<Button-1>", lambda _e: self.command())
            widget.bind("<Enter>", self._enter)
            widget.bind("<Leave>", self._leave)

    def _paint(self, background: str, foreground: str) -> None:
        self.configure(bg=background)
        self.label.configure(bg=background, fg=foreground)
        if not self.active:
            self.bar.configure(bg=background)

    def _enter(self, _event: Any = None) -> None:
        if not self.active:
            self._paint(COLORS["surface"], COLORS["text"])

    def _leave(self, _event: Any = None) -> None:
        if not self.active:
            self._paint(COLORS["sidebar"], COLORS["muted"])

    def set_active(self, active: bool) -> None:
        self.active = active
        if active:
            self.configure(bg=COLORS["surface2"])
            self.label.configure(bg=COLORS["surface2"], fg=COLORS["text"], font=FONTS["body_bold"])
            self.bar.configure(bg=COLORS["accent"])
        else:
            self.label.configure(font=FONTS["body"])
            self._paint(COLORS["sidebar"], COLORS["muted"])


class DataTable(tk.Frame):
    def __init__(
        self,
        parent: tk.Misc,
        columns: Sequence[tuple[str, str, int]],
        *,
        height: int = 10,
        stretch_last: bool = True,
    ):
        super().__init__(parent, bg=COLORS["surface"])
        self.columns = [column[0] for column in columns]
        self.tree = ttk.Treeview(
            self,
            columns=self.columns,
            show="headings",
            style="Aegis.Treeview",
            height=height,
            selectmode="browse",
        )
        for index, (key, heading, width) in enumerate(columns):
            self.tree.heading(key, text=heading, anchor="w")
            self.tree.column(
                key,
                width=width,
                minwidth=max(50, width // 2),
                anchor="w",
                stretch=stretch_last and index == len(columns) - 1,
            )
        scroll = ttk.Scrollbar(
            self,
            orient="vertical",
            command=self.tree.yview,
            style="Aegis.Vertical.TScrollbar",
        )
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.tag_configure("malicious", background=COLORS["red_dim"], foreground="#FCA5A5")
        self.tree.tag_configure("suspicious", background=COLORS["amber_dim"], foreground="#FCD34D")
        self.tree.tag_configure("medium", background=COLORS["violet_dim"], foreground="#C4B5FD")
        self.tree.tag_configure("clean", background=COLORS["surface"], foreground=COLORS["text"])
        self.tree.tag_configure("error", background=COLORS["surface"], foreground=COLORS["muted"])
        self.tree.tag_configure("muted", background=COLORS["surface"], foreground=COLORS["muted"])

    def clear(self) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)

    def add(self, values: Iterable[Any], tags: Sequence[str] = (), iid: str | None = None) -> str:
        return self.tree.insert(
            "", "end", values=tuple(values), tags=tuple(tags), iid=iid
        )

    def selected(self) -> tuple[str, ...]:
        selection = self.tree.selection()
        if not selection:
            return ()
        return tuple(self.tree.item(selection[0], "values"))

    def selected_iid(self) -> str | None:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def bind_double(self, callback: Callable[[Any], None]) -> None:
        self.tree.bind("<Double-1>", callback)


class SectionHeader(tk.Frame):
    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        subtitle: str = "",
        *,
        action: tk.Widget | None = None,
    ):
        super().__init__(parent, bg=COLORS["bg"])
        left = tk.Frame(self, bg=COLORS["bg"])
        left.pack(side="left", fill="x", expand=True)
        tk.Label(
            left,
            text=title,
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=FONTS["h1"],
            anchor="w",
        ).pack(anchor="w")
        if subtitle:
            tk.Label(
                left,
                text=subtitle,
                bg=COLORS["bg"],
                fg=COLORS["muted"],
                font=FONTS["small"],
                anchor="w",
            ).pack(anchor="w", pady=(3, 0))
        if action is not None:
            action.pack(in_=self, side="right", anchor="e")
            action.lift()


def draw_shield(
    canvas: tk.Canvas,
    size: int,
    *,
    color: str = COLORS["accent"],
    fill: str = COLORS["accent_dim"],
    check: bool = True,
) -> None:
    canvas.delete("all")
    width = height = size
    points = [
        width * 0.5,
        height * 0.05,
        width * 0.9,
        height * 0.19,
        width * 0.9,
        height * 0.50,
        width * 0.5,
        height * 0.95,
        width * 0.1,
        height * 0.50,
        width * 0.1,
        height * 0.19,
    ]
    canvas.create_polygon(
        points,
        fill=fill,
        outline=color,
        width=max(2, size // 30),
        smooth=True,
        splinesteps=24,
    )
    if check:
        canvas.create_line(
            width * 0.30,
            height * 0.51,
            width * 0.44,
            height * 0.66,
            width * 0.72,
            height * 0.35,
            fill=color,
            width=max(3, size // 16),
            capstyle="round",
            joinstyle="round",
        )


class BasePage(tk.Frame):
    name = ""

    def __init__(self, parent: tk.Misc, app: Any):
        super().__init__(parent, bg=COLORS["bg"])
        self.app = app
        self.build()

    def build(self) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def on_show(self) -> None:
        pass


def muted_label(parent: tk.Misc, text: str, **kwargs: Any) -> tk.Label:
    return tk.Label(
        parent,
        text=text,
        bg=kwargs.pop("bg", COLORS["bg"]),
        fg=COLORS["muted"],
        font=kwargs.pop("font", FONTS["small"]),
        anchor=kwargs.pop("anchor", "w"),
        justify=kwargs.pop("justify", "left"),
        **kwargs,
    )
