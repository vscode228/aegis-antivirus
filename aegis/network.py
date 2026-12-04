"""User-mode network shield.

Aegis cannot filter packets without a kernel driver, but it can still answer a
useful question: *is this machine connected to an address that a public feed
already marks as command-and-control?*  The module reads the OS connection
table, matches remote IPs against the IOC database (Feodo, ThreatFox, URLhaus)
and reports matches.  Nothing is blocked automatically.

Supported sources:

* Windows ``netstat -ano``;
* Linux ``ss -tunap`` and ``netstat -tunap``.

The parsers are pure functions, so the whole matching path is testable without
touching the real network.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import threading
import time
from typing import Any, Callable, Iterable

NETWORK_TIMEOUT_S = 10
MAX_CONNECTIONS = 2000
_PID_RE = re.compile(r"pid=(\d+)")


class NetworkError(RuntimeError):
    """The connection table could not be read."""


def parse_endpoint(value: str) -> tuple[str, int]:
    """Split ``host:port`` / ``[v6]:port`` / ``*:*`` into ``(host, port)``."""
    text = str(value or "").strip()
    if not text or text in ("*", "*:*", "0.0.0.0:*"):
        return "", 0
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return "", 0
        host = text[1:end]
        rest = text[end + 1 :]
        port_text = rest[1:] if rest.startswith(":") else rest
    else:
        if ":" not in text:
            return text, 0
        host, port_text = text.rsplit(":", 1)
    try:
        port = int(port_text)
    except (TypeError, ValueError):
        port = 0
    return host, port


def _connection(
    proto: str,
    local: str,
    remote: str,
    state: str,
    pid: int,
) -> dict[str, Any]:
    local_host, local_port = parse_endpoint(local)
    remote_host, remote_port = parse_endpoint(remote)
    return {
        "proto": proto,
        "local_host": local_host,
        "local_port": local_port,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "state": state.upper(),
        "pid": int(pid or 0),
    }


def parse_windows_netstat(text: str) -> list[dict[str, Any]]:
    """Parse ``netstat -ano`` output."""
    connections: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in ("TCP", "UDP"):
            continue
        proto = parts[0].lower()
        if proto == "tcp":
            if len(parts) < 5:
                continue
            state, pid = parts[3], parts[4]
        else:
            state, pid = "", parts[3]
        if not pid.isdigit():
            continue
        connections.append(_connection(proto, parts[1], parts[2], state, int(pid)))
    return connections


def parse_ss(text: str) -> list[dict[str, Any]]:
    """Parse ``ss -tunap`` output (Linux)."""
    connections: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[0].lower() not in ("tcp", "udp"):
            continue
        proto, state = parts[0].lower(), parts[1]
        local, remote = parts[4], parts[5]
        pid_match = _PID_RE.search(line)
        pid = int(pid_match.group(1)) if pid_match else 0
        connections.append(_connection(proto, local, remote, state, pid))
    return connections


def parse_netstat(text: str) -> list[dict[str, Any]]:
    """Detect the output format and parse it."""
    sample = "\n".join(
        line for line in str(text or "").splitlines() if line.strip()
    )
    lowered = sample.lower()
    if "users:((" in lowered or re.search(r"(?m)^(tcp|udp)\s+\S+\s+\d+\s+\d+", lowered):
        return parse_ss(sample)
    return parse_windows_netstat(sample)


def is_public_host(host: str) -> bool:
    """True for a routable unicast address, false for loopback/private."""
    try:
        address = ipaddress.ip_address(str(host or "").strip())
    except ValueError:
        return False
    return not (
        address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or address.is_private
        or address.is_reserved
    )


def collect_connections(limit: int = MAX_CONNECTIONS) -> list[dict[str, Any]]:
    """Read the OS connection table.  Never raises for a missing tool."""
    commands: list[list[str]]
    if os.name == "nt":
        commands = [["netstat", "-ano"]]
    else:
        commands = [["ss", "-tunap"], ["netstat", "-tunap"]]
    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=NETWORK_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode != 0 or not result.stdout.strip():
            continue
        return parse_netstat(result.stdout)[: max(1, int(limit))]
    return []


def evaluate_connections(
    connections: Iterable[dict[str, Any]],
    matches: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return findings for connections whose remote IP is a known IOC."""
    by_ip: dict[str, dict[str, Any]] = {}
    for item in matches:
        if str(item.get("kind", "")) != "ip":
            continue
        value = str(item.get("value", "")).strip().lower()
        if value:
            by_ip[value] = item
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()
    for connection in connections:
        host = str(connection.get("remote_host", "")).strip().lower()
        match = by_ip.get(host)
        if match is None:
            continue
        pid = int(connection.get("pid", 0) or 0)
        port = int(connection.get("remote_port", 0) or 0)
        key = (host, port, pid)
        if key in seen:
            continue
        seen.add(key)
        source = str(match.get("source", "feed"))
        note = str(match.get("note") or "").strip()
        findings.append(
            {
                "rule_id": "NET-C2-CONNECTION",
                "name": "Подключение к известному C2",
                "severity": "high",
                "score": 65,
                "description": (
                    f"Удалённый адрес {host} найден в IOC-фиде {source}."
                    + (f" {note}." if note else "")
                ),
                "evidence": f"{host}:{port} pid={pid} {connection.get('state', '')}".strip(),
                "technique": "T1071",
                "remote_ip": host,
                "remote_port": port,
                "pid": pid,
            }
        )
    return findings


def scan_network(
    storage: Any,
    *,
    connections: Iterable[dict[str, Any]] | None = None,
    limit: int = MAX_CONNECTIONS,
) -> dict[str, Any]:
    """Match the current connection table against the IOC database."""
    errors: list[str] = []
    if connections is None:
        try:
            rows = collect_connections(limit=limit)
        except Exception as exc:  # pragma: no cover - defensive
            rows = []
            errors.append(f"connection table: {exc}")
    else:
        rows = list(connections)
    if not rows and not errors:
        errors.append("не удалось прочитать таблицу соединений")
    findings: list[dict[str, Any]] = []
    matcher = getattr(storage, "match_iocs", None) if storage is not None else None
    if callable(matcher):
        remote = sorted(
            {
                str(row.get("remote_host", "")).strip().lower()
                for row in rows
                if str(row.get("remote_host", "")).strip()
            }
        )
        try:
            matches = matcher({"ips": remote}) if remote else []
        except Exception as exc:  # pragma: no cover - defensive
            matches = []
            errors.append(f"ioc lookup: {exc}")
        findings = evaluate_connections(rows, matches)
    elif storage is None:
        errors.append("нет базы IOC")
    score = max((int(item.get("score", 0)) for item in findings), default=0)
    verdict = "clean"
    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    return {
        "available": True,
        "connections": len(rows),
        "public": sum(1 for row in rows if is_public_host(row.get("remote_host", ""))),
        "findings": findings,
        "errors": errors,
        "score": score,
        "verdict": verdict,
    }


class NetworkMonitor:
    """Periodically match the connection table and emit new findings."""

    def __init__(
        self,
        storage: Any,
        *,
        interval: float = 30.0,
        on_finding: Callable[[dict[str, Any]], None] | None = None,
        collector: Callable[[], list[dict[str, Any]]] | None = None,
    ):
        self.storage = storage
        self.interval = max(5.0, float(interval))
        self.on_finding = on_finding
        self.collector = collector or collect_connections
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: set[tuple[str, int, int]] = set()
        self.last_report: dict[str, Any] = {}
        self.last_error = ""
        self.started_at = 0.0

    def poll_once(self) -> list[dict[str, Any]]:
        try:
            rows = self.collector()
        except Exception as exc:
            self.last_error = str(exc)
            return []
        report = scan_network(self.storage, connections=rows)
        self.last_report = report
        fresh: list[dict[str, Any]] = []
        for finding in report.get("findings") or []:
            key = (
                str(finding.get("remote_ip", "")),
                int(finding.get("remote_port", 0) or 0),
                int(finding.get("pid", 0) or 0),
            )
            if key in self._seen:
                continue
            self._seen.add(key)
            fresh.append(finding)
            if self.on_finding is not None:
                try:
                    self.on_finding(finding)
                except Exception as exc:
                    self.last_error = str(exc)
        return fresh

    def _run(self) -> None:
        self.started_at = time.time()
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception as exc:  # pragma: no cover - defensive
                self.last_error = str(exc)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> bool:
        if self.running:
            return False
        self._stop.clear()
        self._seen = set()
        self.last_error = ""
        self._thread = threading.Thread(
            target=self._run, name="aegis-network", daemon=True
        )
        self._thread.start()
        return True

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None

    def stats(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "interval": self.interval,
            "connections": self.last_report.get("connections", 0),
            "findings": len(self.last_report.get("findings") or []),
            "last_error": self.last_error,
            "started_at": self.started_at,
        }
