"""Real-time file protection.

On Windows Aegis uses ``ReadDirectoryChangesW`` with overlapped I/O for instant
notifications. A periodic snapshot poller runs alongside it as a safety net and
is the only backend on other platforms or when the native API is unavailable.

Both backends feed a single stabilisation queue: a file is reported only after
its size and modification time have stopped changing, so partially written
downloads are never scanned mid-flight.
"""

from __future__ import annotations

import ctypes
import os
import queue
import stat
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .monitor import FileEvent
from .paths import BASE_DIR

IS_WINDOWS = os.name == "nt"
NOTIFY_FILTER = 0x00000001 | 0x00000002 | 0x00000008 | 0x00000010 | 0x00000040
SETTLE_SECONDS = 1.0
WORKER_TICK = 0.35
MAX_PENDING = 5000
MAX_EVENTS_HISTORY = 200

_ACTIONS = {
    1: "created",
    2: "removed",
    3: "modified",
    4: "removed",
    5: "created",
}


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


@dataclass(frozen=True)
class NativeEvent:
    path: str
    action: str
    ts: float = 0.0


def parse_notify_buffer(buffer: bytes, root: str) -> list[NativeEvent]:
    """Parse a ``FILE_NOTIFY_INFORMATION`` buffer into path events.

    The callback buffer is a chain of records: ``DWORD next``, ``DWORD action``,
    ``DWORD name_length`` and ``WCHAR name[]``. ``next == 0`` marks the end.
    """
    events: list[NativeEvent] = []
    offset = 0
    size = len(buffer)
    while offset + 12 <= size:
        try:
            next_offset, action, name_length = struct.unpack_from("<III", buffer, offset)
        except struct.error:
            break
        name_start = offset + 12
        name_end = name_start + name_length
        if name_length <= 0 or name_end > size:
            break
        raw_name = buffer[name_start:name_end]
        try:
            name = raw_name.decode("utf-16-le", errors="replace").rstrip("\x00")
        except UnicodeDecodeError:
            name = ""
        if name and "\x00" not in name:
            path = os.path.abspath(os.path.join(root, name.replace("/", os.sep)))
            events.append(
                NativeEvent(
                    path=path,
                    action=_ACTIONS.get(int(action), "modified"),
                    ts=time.time(),
                )
            )
        if next_offset <= 0:
            break
        offset += next_offset
        if offset <= 0 or offset >= size:
            break
    return events


if IS_WINDOWS:  # pragma: no cover - exercised on Windows CI only
    import ctypes.wintypes as _wt

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", _wt.DWORD),
            ("OffsetHigh", _wt.DWORD),
            ("hEvent", _wt.HANDLE),
        ]

    class NativeWatcher(threading.Thread):
        def __init__(
            self,
            root: str,
            callback: Callable[[NativeEvent], None],
            *,
            buffer_size: int = 64 * 1024,
        ):
            super().__init__(daemon=True, name=f"aegis-native-{os.path.basename(root)}")
            self.root = root
            self.callback = callback
            self.buffer_size = max(4096, int(buffer_size))
            self.error = ""
            self._stop = threading.Event()
            self._handle: int | None = None
            self._overlapped: Any = None

        def stop(self) -> None:
            self._stop.set()
            if IS_WINDOWS and self._handle:
                try:
                    ctypes.windll.kernel32.CancelIoEx(
                        self._handle, ctypes.byref(self._overlapped)
                    )
                except Exception:
                    pass

        def run(self) -> None:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateFileW.restype = _wt.HANDLE
            kernel32.CreateFileW.argtypes = [
                _wt.LPCWSTR,
                _wt.DWORD,
                _wt.DWORD,
                ctypes.c_void_p,
                _wt.DWORD,
                _wt.DWORD,
                _wt.HANDLE,
            ]
            kernel32.CreateEventW.restype = _wt.HANDLE
            kernel32.CreateEventW.argtypes = [
                ctypes.c_void_p,
                _wt.BOOL,
                _wt.BOOL,
                _wt.LPCWSTR,
            ]
            kernel32.ReadDirectoryChangesW.argtypes = [
                _wt.HANDLE,
                ctypes.c_void_p,
                _wt.DWORD,
                _wt.BOOL,
                _wt.DWORD,
                ctypes.POINTER(_wt.DWORD),
                ctypes.POINTER(_OVERLAPPED),
                ctypes.c_void_p,
            ]
            kernel32.ReadDirectoryChangesW.restype = _wt.BOOL
            kernel32.GetOverlappedResult.argtypes = [
                _wt.HANDLE,
                ctypes.POINTER(_OVERLAPPED),
                ctypes.POINTER(_wt.DWORD),
                _wt.BOOL,
            ]
            kernel32.WaitForSingleObject.argtypes = [_wt.HANDLE, _wt.DWORD]
            kernel32.CancelIoEx.argtypes = [
                _wt.HANDLE,
                ctypes.POINTER(_OVERLAPPED),
            ]
            kernel32.CloseHandle.argtypes = [_wt.HANDLE]

            handle = kernel32.CreateFileW(
                self.root,
                0x0001,  # FILE_LIST_DIRECTORY
                0x0007,  # share read/write/delete
                None,
                3,  # OPEN_EXISTING
                0x02000000 | 0x40000000,  # BACKUP_SEMANTICS | OVERLAPPED
                None,
            )
            invalid = ctypes.c_void_p(-1).value
            if not handle or handle == invalid:
                self.error = (
                    f"CreateFileW failed: {ctypes.get_last_error()} ({self.root})"
                )
                return
            event = kernel32.CreateEventW(None, True, False, None)
            if not event:
                kernel32.CloseHandle(handle)
                self.error = "CreateEventW failed"
                return
            self._handle = handle
            overlapped = _OVERLAPPED()
            overlapped.hEvent = event
            self._overlapped = overlapped
            buffer = ctypes.create_string_buffer(self.buffer_size)
            returned = _wt.DWORD()
            try:
                while not self._stop.is_set():
                    ctypes.memset(ctypes.byref(overlapped), 0, ctypes.sizeof(overlapped))
                    overlapped.hEvent = event
                    kernel32.ResetEvent(event)
                    ok = kernel32.ReadDirectoryChangesW(
                        handle,
                        buffer,
                        self.buffer_size,
                        True,
                        NOTIFY_FILTER,
                        ctypes.byref(returned),
                        ctypes.byref(overlapped),
                        None,
                    )
                    if not ok:
                        error = ctypes.get_last_error()
                        if error != 997:  # ERROR_IO_PENDING
                            self.error = f"ReadDirectoryChangesW failed: {error}"
                            break
                    wait = kernel32.WaitForSingleObject(event, 500)
                    if wait != 0:
                        continue
                    transferred = _wt.DWORD()
                    if not kernel32.GetOverlappedResult(
                        handle, ctypes.byref(overlapped), ctypes.byref(transferred), False
                    ):
                        continue
                    raw = buffer.raw[: transferred.value]
                    for item in parse_notify_buffer(raw, self.root):
                        try:
                            self.callback(item)
                        except Exception:
                            continue
            finally:
                try:
                    kernel32.CancelIoEx(handle, ctypes.byref(overlapped))
                except Exception:
                    pass
                kernel32.CloseHandle(event)
                kernel32.CloseHandle(handle)
                self._handle = None
else:  # pragma: no cover - simple stub for POSIX imports
    class NativeWatcher:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any):
            self.error = "native backend is Windows-only"

        def start(self) -> None:
            return None

        def stop(self) -> None:
            return None

        def join(self, timeout: float | None = None) -> None:
            return None

        def is_alive(self) -> bool:
            return False


def native_available() -> bool:
    return IS_WINDOWS


class RealtimeWatcher:
    """Unified native + polling watcher with write stabilisation."""

    def __init__(
        self,
        paths: Iterable[str],
        *,
        interval: float = 2.0,
        settle: float = SETTLE_SECONDS,
        on_event: Callable[[FileEvent], None] | None = None,
        excludes: Iterable[str] = (),
        self_paths: Iterable[str] = (),
        use_native: bool = True,
        max_files: int = 200000,
    ):
        self.paths = [os.path.abspath(path) for path in paths if path]
        self.interval = max(0.5, float(interval))
        self.settle = max(0.2, float(settle))
        self.on_event = on_event
        self.excludes = [item.lower() for item in excludes if item]
        self.self_paths = [os.path.abspath(path) for path in (self_paths or (BASE_DIR,))]
        self.use_native = bool(use_native and IS_WINDOWS)
        self.max_files = max(1000, int(max_files))
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._native_events: queue.Queue[NativeEvent] = queue.Queue()
        self._native: list[NativeWatcher] = []
        self._poll_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None
        self._snapshot: dict[str, tuple[int, float]] = {}
        self._pending: dict[str, tuple[int, float, str, float]] = {}
        self._primed = False
        self.events_seen = 0
        self.last_event: FileEvent | None = None
        self.last_error = ""
        self.started_at = 0.0
        self.native_active = False
        self.recent: list[FileEvent] = []

    # -- filtering -----------------------------------------------------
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
        if name in {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}:
            return True
        return _is_reparse(path)

    # -- snapshot fallback --------------------------------------------
    def snapshot(self) -> dict[str, tuple[int, float]]:
        result: dict[str, tuple[int, float]] = {}
        for root in list(self.paths):
            if not root:
                continue
            if os.path.isfile(root):
                try:
                    st = os.stat(root)
                    result[root] = (int(st.st_size), float(st.st_mtime))
                except OSError:
                    pass
                continue
            if not os.path.isdir(root):
                continue
            for dirpath, dirs, files in os.walk(
                root, topdown=True, onerror=lambda _exc: None
            ):
                dirs[:] = [
                    d for d in dirs if not self._skip_dir(os.path.join(dirpath, d))
                ]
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

    def poll_snapshot(self) -> list[str]:
        """Compare the directory tree with the last snapshot."""
        current = self.snapshot()
        found: list[str] = []
        now = time.time()
        with self._lock:
            if not self._primed:
                self._snapshot = current
                self._pending.clear()
                self._primed = True
                return []
            for path, state in current.items():
                old = self._snapshot.get(path)
                if old is None or old != state:
                    kind = "created" if old is None else "modified"
                    self._queue_pending(path, state[0], state[1], kind, now)
                    found.append(path)
            self._snapshot = current
        return found

    def _queue_pending(
        self, path: str, size: int, mtime: float, kind: str, now: float
    ) -> None:
        if len(self._pending) >= MAX_PENDING:
            return
        existing = self._pending.get(path)
        first = existing[3] if existing else now
        self._pending[path] = (size, mtime, kind, first)

    def handle_native(self, event: NativeEvent) -> None:
        if event.action == "removed":
            return
        if self._skip_file(event.path):
            return
        try:
            st = os.stat(event.path)
        except OSError:
            return
        with self._lock:
            kind = "created" if event.action == "created" else "modified"
            self._queue_pending(
                event.path, int(st.st_size), float(st.st_mtime), kind, time.time()
            )

    def process_pending(self, *, force: bool = False) -> list[FileEvent]:
        now = time.time()
        ready: list[FileEvent] = []
        with self._lock:
            for path, entry in list(self._pending.items()):
                size, mtime, kind, first = entry
                try:
                    st = os.stat(path)
                except OSError:
                    self._pending.pop(path, None)
                    continue
                state = (int(st.st_size), float(st.st_mtime))
                if state != (size, mtime):
                    self._pending[path] = (state[0], state[1], kind, now)
                    continue
                if force or (now - first) >= self.settle:
                    ready.append(FileEvent(path, kind, state[0], state[1], now))
                    self._pending.pop(path, None)
        for event in ready:
            self.events_seen += 1
            self.last_event = event
            self.recent.insert(0, event)
            del self.recent[MAX_EVENTS_HISTORY:]
            if self.on_event is not None:
                try:
                    self.on_event(event)
                except Exception as exc:
                    self.last_error = str(exc)
        return ready

    # -- lifecycle -----------------------------------------------------
    def _poll_loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll_snapshot()
            except Exception as exc:
                self.last_error = str(exc)

    def _worker_loop(self) -> None:
        while not self._stop.wait(WORKER_TICK):
            try:
                while True:
                    item = self._native_events.get_nowait()
                    self.handle_native(item)
            except queue.Empty:
                pass
            except Exception as exc:
                self.last_error = str(exc)
            try:
                self.process_pending()
            except Exception as exc:
                self.last_error = str(exc)

    @property
    def running(self) -> bool:
        return bool(
            (self._worker_thread and self._worker_thread.is_alive())
            or (self._poll_thread and self._poll_thread.is_alive())
        )

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return False
            self._stop.clear()
            self._snapshot = {}
            self._pending.clear()
            self._primed = False
            self.last_error = ""
            self.recent = []
            self.started_at = time.time()
            self._native = []
            self.native_active = False
            if self.use_native:
                for path in self.paths:
                    if not os.path.isdir(path):
                        continue
                    watcher = NativeWatcher(path, self._native_events.put)
                    watcher.start()
                    self._native.append(watcher)
                time.sleep(0.05)
                self.native_active = any(
                    item.is_alive() and not getattr(item, "error", "")
                    for item in self._native
                )
            self._worker_thread = threading.Thread(
                target=self._worker_loop, name="aegis-realtime", daemon=True
            )
            self._worker_thread.start()
            self._poll_thread = threading.Thread(
                target=self._poll_loop, name="aegis-realtime-poll", daemon=True
            )
            self._poll_thread.start()
            return True

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        for watcher in self._native:
            try:
                watcher.stop()
                watcher.join(1.0)
            except Exception:
                pass
        self._native = []
        for thread in (self._worker_thread, self._poll_thread):
            if thread and thread.is_alive():
                thread.join(timeout=timeout)
        self._worker_thread = None
        self._poll_thread = None

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "paths": list(self.paths),
                "interval": self.interval,
                "native": self.native_active,
                "native_available": native_available(),
                "events": self.events_seen,
                "pending": len(self._pending),
                "watched": len(self._snapshot),
                "recent": [event.to_dict() for event in self.recent[:20]],
                "last_error": self.last_error,
                "started_at": self.started_at,
            }
