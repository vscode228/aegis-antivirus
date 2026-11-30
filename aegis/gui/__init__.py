"""Aegis desktop interface."""

__all__ = ["run"]


def run(db_path=None):  # pragma: no cover - lazy import keeps tests headless
    from .app import run as _run

    return _run(db_path)
