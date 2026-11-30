"""Process inventory and on-demand scanning of running executables."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .engine.heuristics import evaluate_process
from .models import Finding, FileScan
from .scanner import ScanOptions, combine_score

IS_WINDOWS = os.name == "nt"
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

if IS_WINDOWS:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
else:  # pragma: no cover - imported for tests on non-Windows
    kernel32 = None
    psapi = None


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    name: str
    path: str = ""
    threads: int = 0
    working_set: int = 0
    cpu_pct: float = 0.0
    flags: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return bool(self.flags)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "path": self.path,
            "threads": self.threads,
            "working_set": self.working_set,
            "cpu_pct": round(self.cpu_pct, 2),
            "flags": list(self.flags),
            "suspicious": self.suspicious,
        }


def _open_process(pid: int, access: int) -> int | None:
    if not IS_WINDOWS:
        return None
    handle = kernel32.OpenProcess(access, False, pid)
    return handle or None


def _query_path(pid: int) -> str:
    handle = _open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
    if not handle:
        return ""
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wt.DWORD(len(buffer))
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buffer, ctypes.byref(size)
        ):
            return buffer.value
    finally:
        kernel32.CloseHandle(handle)
    return ""


def _query_memory(pid: int) -> int:
    handle = _open_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
    if not handle:
        return 0
    try:
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        if psapi.GetProcessMemoryInfo(
            handle, ctypes.byref(counters), counters.cb
        ):
            return int(counters.WorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)
    return 0


def _query_times(pid: int) -> int:
    handle = _open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
    if not handle:
        return 0
    try:
        creation = wt.FILETIME()
        exit_time = wt.FILETIME()
        kernel = wt.FILETIME()
        user = wt.FILETIME()
        if kernel32.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            kernel_ticks = (kernel.dwHighDateTime << 32) | kernel.dwLowDateTime
            user_ticks = (user.dwHighDateTime << 32) | user.dwLowDateTime
            return int(kernel_ticks + user_ticks)
    finally:
        kernel32.CloseHandle(handle)
    return 0


def list_processes(*, with_cpu: bool = False, sample_s: float = 0.25) -> list[ProcessInfo]:
    if not IS_WINDOWS:
        return []
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        return []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    processes: list[ProcessInfo] = []
    try:
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            name = entry.szExeFile
            path = _query_path(pid)
            flags = [hit.name for hit in evaluate_process(name, path)]
            processes.append(
                ProcessInfo(
                    pid=pid,
                    ppid=int(entry.th32ParentProcessID),
                    name=name,
                    path=path,
                    threads=int(entry.cntThreads),
                    working_set=_query_memory(pid),
                    flags=flags,
                )
            )
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)

    if with_cpu and processes:
        first = {proc.pid: _query_times(proc.pid) for proc in processes}
        started = time.perf_counter()
        time.sleep(max(0.05, sample_s))
        elapsed = max(0.001, time.perf_counter() - started)
        cores = max(1, os.cpu_count() or 1)
        for proc in processes:
            second = _query_times(proc.pid)
            delta = max(0, second - first.get(proc.pid, 0))
            proc.cpu_pct = (delta / 1e7) / elapsed / cores * 100.0
    return sorted(processes, key=lambda p: (p.name.lower(), p.pid))


def scan_processes(
    scanner: Any,
    options: ScanOptions | None = None,
    *,
    progress: Callable[[int, str, FileScan], None] | None = None,
) -> list[FileScan]:
    options = options or ScanOptions()
    results: list[FileScan] = []
    seen: set[str] = set()
    for proc in list_processes():
        path = proc.path
        if not path or not os.path.isfile(path):
            continue
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        result = scanner.scan_file(path, options)
        result.process = proc.to_dict()
        extra = evaluate_process(proc.name, proc.path)
        for hit in extra:
            result.findings.append(
                Finding(
                    rule_id=hit.rule_id,
                    name=hit.name,
                    severity=hit.severity,
                    score=hit.score,
                    description=hit.description,
                    evidence=hit.evidence,
                    technique=hit.technique,
                )
            )
        if extra:
            result.score = combine_score(result.findings)
            if result.score >= options.malicious_threshold:
                result.verdict = "malicious"
            elif result.score >= options.suspicious_threshold:
                result.verdict = "suspicious"
        results.append(result)
        if progress is not None:
            try:
                progress(len(results), path, result)
            except Exception:
                pass
    return results


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def process_count() -> int:
    return len(list_processes())
