"""Dark visual theme for the Aegis desktop application."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

COLORS = {
    "bg": "#070B10",
    "sidebar": "#0A1017",
    "surface": "#101923",
    "surface2": "#142130",
    "surface3": "#1A2A3A",
    "line": "#1C2B3A",
    "text": "#E8EEF6",
    "muted": "#8A9BAE",
    "dim": "#5C6B7A",
    "accent": "#22C55E",
    "accent_hover": "#2DD36A",
    "accent_dim": "#123524",
    "cyan": "#22D3EE",
    "cyan_dim": "#0B2730",
    "red": "#F87171",
    "red_dim": "#3B1212",
    "amber": "#FBBF24",
    "amber_dim": "#2B210D",
    "violet": "#A78BFA",
    "violet_dim": "#241A3D",
    "selection": "#17324A",
}

FONTS = {
    "body": ("Segoe UI", 10),
    "body_bold": ("Segoe UI", 10, "bold"),
    "small": ("Segoe UI", 9),
    "small_bold": ("Segoe UI", 9, "bold"),
    "tiny": ("Segoe UI", 8),
    "tiny_bold": ("Segoe UI", 8, "bold"),
    "h1": ("Segoe UI", 21, "bold"),
    "h2": ("Segoe UI", 14, "bold"),
    "h3": ("Segoe UI", 11, "bold"),
    "stat": ("Segoe UI", 25, "bold"),
    "mono": ("Consolas", 9),
    "mono_small": ("Consolas", 8),
}


def apply_theme(root: tk.Misc) -> ttk.Style:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    root.configure(bg=COLORS["bg"])

    style.configure(
        ".",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        font=FONTS["body"],
        bordercolor=COLORS["line"],
        focuscolor=COLORS["bg"],
    )
    style.configure("TFrame", background=COLORS["bg"])
    style.configure("Surface.TFrame", background=COLORS["surface"])
    style.configure("Sidebar.TFrame", background=COLORS["sidebar"])
    style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
    style.configure("Surface.TLabel", background=COLORS["surface"], foreground=COLORS["text"])
    style.configure("Muted.TLabel", background=COLORS["bg"], foreground=COLORS["muted"])
    style.configure("SurfaceMuted.TLabel", background=COLORS["surface"], foreground=COLORS["muted"])
    style.configure("H1.TLabel", background=COLORS["bg"], foreground=COLORS["text"], font=FONTS["h1"])
    style.configure("H2.TLabel", background=COLORS["bg"], foreground=COLORS["text"], font=FONTS["h2"])
    style.configure("H3.TLabel", background=COLORS["surface"], foreground=COLORS["text"], font=FONTS["h3"])
    style.configure("Stat.TLabel", background=COLORS["surface"], foreground=COLORS["text"], font=FONTS["stat"])

    style.configure(
        "Accent.TButton",
        background=COLORS["accent"],
        foreground="#04120A",
        borderwidth=0,
        focusthickness=0,
        padding=(14, 8),
        font=FONTS["body_bold"],
    )
    style.map(
        "Accent.TButton",
        background=[
            ("pressed", "#16A34A"),
            ("active", COLORS["accent_hover"]),
            ("disabled", "#14532D"),
        ],
        foreground=[("disabled", "#4B6B57")],
    )
    style.configure(
        "Ghost.TButton",
        background=COLORS["surface2"],
        foreground=COLORS["text"],
        borderwidth=1,
        bordercolor=COLORS["line"],
        focusthickness=0,
        padding=(12, 8),
        font=FONTS["body"],
    )
    style.map(
        "Ghost.TButton",
        background=[("pressed", "#0E1822"), ("active", COLORS["surface3"])],
        bordercolor=[("active", "#2A4054")],
    )
    style.configure(
        "Danger.TButton",
        background=COLORS["red_dim"],
        foreground="#FCA5A5",
        borderwidth=1,
        bordercolor="#5B1A1A",
        focusthickness=0,
        padding=(12, 8),
        font=FONTS["body"],
    )
    style.map(
        "Danger.TButton",
        background=[("active", "#4A1616"), ("pressed", "#2E0E0E")],
    )
    style.configure(
        "Link.TButton",
        background=COLORS["bg"],
        foreground=COLORS["cyan"],
        borderwidth=0,
        focusthickness=0,
        padding=(4, 2),
        font=FONTS["small"],
    )
    style.map("Link.TButton", foreground=[("active", "#67E8F9")])

    style.configure(
        "TEntry",
        fieldbackground=COLORS["surface2"],
        foreground=COLORS["text"],
        insertcolor=COLORS["text"],
        bordercolor=COLORS["line"],
        lightcolor=COLORS["line"],
        darkcolor=COLORS["line"],
        padding=(8, 7),
    )
    style.map("TEntry", bordercolor=[("focus", COLORS["cyan"])])

    style.configure(
        "TCombobox",
        fieldbackground=COLORS["surface2"],
        background=COLORS["surface2"],
        foreground=COLORS["text"],
        arrowcolor=COLORS["muted"],
        bordercolor=COLORS["line"],
        lightcolor=COLORS["line"],
        darkcolor=COLORS["line"],
        padding=(8, 6),
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", COLORS["surface2"])],
        foreground=[("readonly", COLORS["text"])],
        bordercolor=[("focus", COLORS["cyan"])],
        arrowcolor=[("active", COLORS["text"])],
    )

    style.configure(
        "TCheckbutton",
        background=COLORS["bg"],
        foreground=COLORS["text"],
        focuscolor=COLORS["bg"],
        font=FONTS["body"],
        indicatorbackground=COLORS["surface2"],
        indicatorforeground=COLORS["accent"],
        upperbordercolor=COLORS["line"],
        lowerbordercolor=COLORS["line"],
    )
    style.map(
        "TCheckbutton",
        background=[("active", COLORS["bg"])],
        indicatorbackground=[("selected", COLORS["accent_dim"]), ("active", COLORS["surface3"])],
        indicatorforeground=[("selected", COLORS["accent"])],
        upperbordercolor=[("selected", COLORS["accent"])],
        lowerbordercolor=[("selected", COLORS["accent"])],
    )
    style.configure(
        "Surface.TCheckbutton",
        background=COLORS["surface"],
        foreground=COLORS["text"],
        focuscolor=COLORS["surface"],
        font=FONTS["body"],
        indicatorbackground=COLORS["surface2"],
        indicatorforeground=COLORS["accent"],
        upperbordercolor=COLORS["line"],
        lowerbordercolor=COLORS["line"],
    )
    style.map(
        "Surface.TCheckbutton",
        background=[("active", COLORS["surface"])],
        indicatorbackground=[("selected", COLORS["accent_dim"]), ("active", COLORS["surface3"])],
        indicatorforeground=[("selected", COLORS["accent"])],
        upperbordercolor=[("selected", COLORS["accent"])],
        lowerbordercolor=[("selected", COLORS["accent"])],
    )

    style.configure(
        "Aegis.Treeview",
        background=COLORS["surface"],
        fieldbackground=COLORS["surface"],
        foreground=COLORS["text"],
        borderwidth=0,
        rowheight=27,
        font=FONTS["small"],
    )
    style.configure(
        "Aegis.Treeview.Heading",
        background=COLORS["surface2"],
        foreground=COLORS["muted"],
        relief="flat",
        borderwidth=0,
        font=FONTS["tiny_bold"],
        padding=(8, 8),
    )
    style.map(
        "Aegis.Treeview.Heading",
        background=[("active", COLORS["surface3"])],
        foreground=[("active", COLORS["text"])],
    )
    style.map(
        "Aegis.Treeview",
        background=[("selected", COLORS["selection"])],
        foreground=[("selected", COLORS["text"])],
    )
    style.layout(
        "Aegis.Treeview",
        [("Aegis.Treeview.treearea", {"sticky": "nswe"})],
    )

    style.configure(
        "Aegis.Vertical.TScrollbar",
        background=COLORS["surface2"],
        troughcolor=COLORS["surface"],
        bordercolor=COLORS["surface"],
        lightcolor=COLORS["surface2"],
        darkcolor=COLORS["surface2"],
        arrowcolor=COLORS["muted"],
        arrowsize=11,
        borderwidth=0,
        relief="flat",
        width=11,
    )
    style.map(
        "Aegis.Vertical.TScrollbar",
        background=[("active", COLORS["surface3"])],
        lightcolor=[("active", COLORS["surface3"])],
        darkcolor=[("active", COLORS["surface3"])],
    )
    style.configure(
        "Aegis.Horizontal.TScrollbar",
        background=COLORS["surface2"],
        troughcolor=COLORS["surface"],
        bordercolor=COLORS["surface"],
        lightcolor=COLORS["surface2"],
        darkcolor=COLORS["surface2"],
        arrowcolor=COLORS["muted"],
        arrowsize=11,
        borderwidth=0,
        relief="flat",
    )
    style.configure(
        "Aegis.Horizontal.TProgressbar",
        troughcolor=COLORS["surface2"],
        background=COLORS["accent"],
        bordercolor=COLORS["surface2"],
        lightcolor=COLORS["accent"],
        darkcolor=COLORS["accent"],
        thickness=8,
    )

    root.option_add("*TCombobox*Listbox.background", COLORS["surface2"])
    root.option_add("*TCombobox*Listbox.foreground", COLORS["text"])
    root.option_add("*TCombobox*Listbox.selectBackground", COLORS["selection"])
    root.option_add("*TCombobox*Listbox.selectForeground", COLORS["text"])
    root.option_add("*TCombobox*Listbox.font", FONTS["body"])
    return style
