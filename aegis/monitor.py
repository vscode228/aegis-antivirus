"""Polling real-time monitor for user-writable folders.

Windows offers ReadDirectoryChangesW, but a polling snapshot is simpler,
portable and easy to test. New or changed files are reported only after their
size and mtime stay stable for one interval, so partially downloaded files are
not scanned mid-write.
"""

from __future__ import annotations

import os
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .paths import BASE_DIR


def _under(path: str, root: str) -> bool:
    try:
        left = os.path.normcase(os.path.abspath(path))
        right = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([left, right]) == right
    except (ValueError, OSError):
        return False


def _is_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


@dataclass
class FileEvent:
    path: str
    kind: str
    size: int
    mtime: float
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "mtime": self.mtime,
            "ts": self.ts,
        }


class DirectoryMonitor:
    def __init__(
        self,
        paths: Iterable[str],
        *,
        interval: float = 2.0,
        on_event: Callable[[FileEvent], None] | None = None,
        excludes: Iterable[str] = (),
        self_paths: Iterable[str] = (),
        max_files: int = 200000,
    ):
        self.paths = [os.path.abspath(p) for p in paths if p]
        self.interval = max(0.5, float(interval))
        self.on_event = on_event
        self.excludes = [item.lower() for item in excludes if item]
        self.self_paths = [os.path.abspath(p) for p in (self_paths or (BASE_DIR,))]
        self.max_files = max(1000, int(max_files))
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._snapshot: dict[str, tuple[int, float]] = {}
        self._pending: dict[str, tuple[int, float, str, float]] = {}
        self._primed = False
        self.events_seen = 0
        self.last_event: FileEvent | None = None
        self.last_error = ""
        self.started_at = 0.0

    # -- scanning ------------------------------------------------------
    def _skip_dir(self, path: str) -> bool:
        lower = path.lower()
        if any(_under(path, root) for root in self.self_paths):
            return True
        if any(fragment in lower for fragment in self.excludes):
            return True
        name = os.path.basename(path.rstrip("\\/")).lower()
        if name in {"$recycle.bin", "system volume information", "node_modules"}:
            return True
        return _is_reparse(path)

    def _skip_file(self, path: str) -> bool:
        if any(_under(path, root) for root in self.self_paths):
            return True
        name = os.path.basename(path).lower()
        return name in {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}

    def snapshot(self) -> dict[str, tuple[int, float]]:
        result: dict[str, tuple[int, float]] = {}
        for root in list(self.paths):
            if not root:
                continue
            if os.path.isfile(root):
                try:
                    st = os.stat(root)
                    result[root] = (st.st_size, st.st_mtime)
                except OSError:
                    pass
                continue
            if not os.path.isdir(root):
                continue
            for dirpath, dirs, files in os.walk(
                root, topdown=True, onerror=lambda _exc: None
            ):
                dirs[:] = [d for d in dirs if not self._skip_dir(os.path.join(dirpath, d))]
                for name in files:
                    path = os.path.join(dirpath, name)
                    if self._skip_file(path):
                        continue
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    result[path] = (int(st.st_size), float(st.st_mtime))
                    if len(result) >= self.max_files:
                        return result
        return result

    def poll_once(self) -> list[FileEvent]:
        current = self.snapshot()
        events: list[FileEvent] = []
        now = time.time()
        with self._lock:
            if not self._primed:
                self._snapshot = current
                self._pending.clear()
                self._primed = True
                return []
            for path in sorted(current):
                state = current[path]
                old = self._snapshot.get(path)
                pending = self._pending.get(path)
                if pending and pending[0] == state[0] and pending[1] == state[1]:
                    events.append(
                        FileEvent(path, pending[2], state[0], state[1], now)
                    )
                    self._pending.pop(path, None)
                elif old != state:
                    kind = "created" if old is None else "modified"
                    self._pending[path] = (state[0], state[1], kind, now)
                else:
                    self._pending.pop(path, None)
            for path in list(self._pending):
                if path not in current:
                    self._pending.pop(path, None)
            self._snapshot = current

        for event in events:
            self.events_seen += 1
            self.last_event = event
            if self.on_event is not None:
                try:
                    self.on_event(event)
                except Exception as exc:  # callbacks must never kill the monitor
                    self.last_error = str(exc)
        return events

    # -- lifecycle -----------------------------------------------------
    def _run(self) -> None:
        self.started_at = time.time()
        self.poll_once()
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception as exc:
                self.last_error = str(exc)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self._snapshot = {}
            self._pending = {}
            self._primed = False
            self.last_error = ""
            self._thread = threading.Thread(
                target=self._run, name="aegis-monitor", daemon=True
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None

    def set_paths(self, paths: Iterable[str]) -> None:
        with self._lock:
            self.paths = [os.path.abspath(p) for p in paths if p]
            self._snapshot = {}
            self._pending = {}
            self._primed = False

    def stats(self) -> dict[str, object]:
        with self._lock:
            return {
                "running": self.running,
                "paths": list(self.paths),
                "interval": self.interval,
                "events": self.events_seen,
                "last_event": self.last_event.to_dict() if self.last_event else None,
                "last_error": self.last_error,
                "watched": len(self._snapshot),
                "started_at": self.started_at,
            }
