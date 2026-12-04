"""Manual response actions: terminate a process and quarantine a file.

These helpers are deliberately small and explicit.  Nothing here runs
automatically; the CLI calls them only after the user asks for an action.
"""

from __future__ import annotations

import ctypes
import os
import signal
from pathlib import Path
from typing import Any


class ResponseError(RuntimeError):
    """A response action could not be completed."""


def kill_process(pid: int) -> dict[str, Any]:
    """Terminate *pid*.  Requires the usual OS permissions."""
    try:
        target = int(pid)
    except (TypeError, ValueError) as exc:
        raise ResponseError(f"invalid pid: {pid!r}") from exc
    if target <= 0:
        raise ResponseError(f"invalid pid: {target}")

    if os.name == "nt":
        process_terminate = 0x0001
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.OpenProcess(process_terminate, False, target)
        if not handle:
            raise ResponseError(
                f"cannot open process {target} (winerror {kernel32.GetLastError()})"
            )
        try:
            if not kernel32.TerminateProcess(handle, 1):
                raise ResponseError(
                    f"cannot terminate process {target} "
                    f"(winerror {kernel32.GetLastError()})"
                )
        finally:
            kernel32.CloseHandle(handle)
        return {"pid": target, "killed": True}

    try:
        os.kill(target, signal.SIGTERM)
    except OSError as exc:
        raise ResponseError(str(exc)) from exc
    return {"pid": target, "killed": True}


def quarantine_path(
    storage: Any,
    path: str | os.PathLike[str],
    *,
    threat_name: str = "Ручной карантин",
    severity: str = "high",
    note: str = "",
    directory: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Move a file into the Aegis quarantine and record it in the database."""
    from .quarantine import Quarantine

    source = Path(path)
    if not source.is_file():
        raise ResponseError(f"file not found: {source}")
    quarantine = Quarantine(storage, directory) if directory else Quarantine(storage)
    try:
        item = quarantine.quarantine_file(
            source,
            threat_name,
            severity=severity,
            note=note or "manual response action",
        )
    except Exception as exc:  # noqa: BLE001 - surface a single error type
        raise ResponseError(str(exc)) from exc
    return {
        "id": item.get("id"),
        "original_path": item.get("original_path", str(source)),
        "sha256": item.get("sha256", ""),
        "threat_name": item.get("threat_name", threat_name),
    }


def restore_quarantine(
    storage: Any,
    item_id: int,
    *target: str,
    directory: str | os.PathLike[str] | None = None,
) -> str:
    """Restore a quarantined item back to disk."""
    from .quarantine import Quarantine

    quarantine = Quarantine(storage, directory) if directory else Quarantine(storage)
    try:
        destination = quarantine.restore(int(item_id), Path(target[0]) if target else None)
    except Exception as exc:  # noqa: BLE001
        raise ResponseError(str(exc)) from exc
    return str(destination)
