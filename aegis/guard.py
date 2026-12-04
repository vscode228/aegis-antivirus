"""Unified protection daemon.

The guard combines the three runtime components into one object that the CLI
and the GUI can start and stop:

* real-time file watcher (native Windows notifications + polling fallback),
* process/command-line monitor,
* ransomware canary files.

Each detection is written to the event log and forwarded to an alert callback.
The guard is deliberately boring: no threads of its own, all work is delegated.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .behavior import BehaviorEvent, BehaviorMonitor
from .canary import CanaryAlert, CanaryManager
from .config import Settings
from .network import NetworkMonitor
from .realtime import RealtimeWatcher
from .scanner import ScanOptions, default_quick_targets

MAX_ALERTS = 200


@dataclass
class GuardAlert:
    kind: str
    title: str
    detail: str = ""
    severity: str = "high"
    path: str = ""
    ts: float = field(default_factory=time.time)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "title": self.title,
            "detail": self.detail,
            "severity": self.severity,
            "path": self.path,
            "ts": self.ts,
            "data": self.data,
        }


class Guard:
    """Runtime protection built on the existing scanner and storage."""

    def __init__(
        self,
        storage: Any,
        scanner: Any,
        settings: Settings,
        *,
        paths: Iterable[str] | None = None,
        auto_quarantine: bool | None = None,
        on_alert: Callable[[GuardAlert], None] | None = None,
        use_native: bool | None = None,
        behavior: bool | None = None,
        canary: bool | None = None,
        network: bool | None = None,
    ):
        self.storage = storage
        self.scanner = scanner
        self.settings = settings
        self.on_alert = on_alert
        roots = [os.path.abspath(path) for path in (paths or []) if path]
        if not roots:
            roots = [
                os.path.abspath(path)
                for path in (
                    settings.realtime_paths
                    or settings.monitor_paths
                    or default_quick_targets()
                )
                if path
            ]
        self.paths = roots
        quarantine = (
            settings.guard_quarantine
            if auto_quarantine is None
            else bool(auto_quarantine)
        )
        self.options = ScanOptions.from_settings(
            settings, auto_quarantine=quarantine
        )
        native = settings.realtime_native if use_native is None else use_native
        self.watcher = RealtimeWatcher(
            roots,
            interval=max(1.5, float(settings.guard_interval_s)),
            settle=max(0.2, float(settings.realtime_settle_s)),
            on_event=self._on_file,
            excludes=settings.excluded_dirs,
            use_native=native,
        )
        self.behavior_enabled = (
            settings.guard_behavior if behavior is None else bool(behavior)
        )
        self.behavior = BehaviorMonitor(
            interval=max(1.0, float(settings.behavior_interval_s)),
            on_event=self._on_behavior,
            storage=None,
            malicious_threshold=settings.malicious_threshold,
            suspicious_threshold=settings.suspicious_threshold,
        )
        self.canary_enabled = (
            settings.guard_canary if canary is None else bool(canary)
        )
        self.canary = CanaryManager(
            paths=settings.canary_paths or None,
        )
        self.network_enabled = (
            settings.guard_network if network is None else bool(network)
        )
        self.network = NetworkMonitor(
            storage,
            interval=settings.network_interval_s,
            on_finding=self._on_network,
        )
        self._lock = threading.RLock()
        self.alerts: list[GuardAlert] = []
        self.files_scanned = 0
        self.last_error = ""
        self.started_at = 0.0

    # -- alerts --------------------------------------------------------
    def _remember(self, alert: GuardAlert) -> None:
        with self._lock:
            self.alerts.insert(0, alert)
            del self.alerts[MAX_ALERTS:]
        if self.storage is not None:
            try:
                level = "error" if alert.severity in ("critical", "high") else "warning"
                self.storage.log_event(
                    f"{alert.title}: {alert.detail or alert.path}",
                    level=level,
                    category=alert.kind,
                )
            except Exception:
                pass
        if self.on_alert is not None:
            try:
                self.on_alert(alert)
            except Exception as exc:
                self.last_error = str(exc)

    def _on_file(self, event: Any) -> None:
        try:
            result = self.scanner.scan_file(event.path, self.options)
        except Exception as exc:
            self.last_error = str(exc)
            return
        self.files_scanned += 1
        if result.verdict not in ("malicious", "suspicious"):
            return
        top = result.top_finding()
        title = result.signature or (
            top.name if top else "Подозрительный файл"
        )
        detail = f"оценка {result.score}"
        if result.quarantined:
            detail += f", карантин #{result.quarantine_id}"
        self._remember(
            GuardAlert(
                kind="file",
                title=title,
                detail=detail,
                severity=(top.severity if top else "high"),
                path=result.path,
                data={
                    "score": result.score,
                    "verdict": result.verdict,
                    "quarantined": result.quarantined,
                    "findings": [item.to_dict() for item in result.findings[:8]],
                },
            )
        )

    def _on_behavior(self, event: BehaviorEvent) -> None:
        top = event.top_hit()
        self._remember(
            GuardAlert(
                kind="process",
                title=(top.name if top else "Подозрительный процесс"),
                detail=f"{event.name} (PID {event.pid}), оценка {event.score}",
                severity=(top.severity if top else "high"),
                path=event.record.path,
                data=event.to_dict(),
            )
        )

    def _on_canary(self, alert: CanaryAlert) -> None:
        self._remember(
            GuardAlert(
                kind="canary",
                title=alert.title,
                detail=alert.detail,
                severity=alert.severity,
                path=alert.path,
                data=alert.to_dict(),
            )
        )

    def _on_network(self, finding: dict[str, Any]) -> None:
        self._remember(
            GuardAlert(
                kind="network",
                title=str(finding.get("name", "Сетевое подключение")),
                detail=str(finding.get("evidence", "")),
                severity=str(finding.get("severity", "high")),
                data=finding,
            )
        )

    # -- lifecycle -----------------------------------------------------
    def install_canary(self) -> int:
        if not self.canary_enabled:
            return 0
        try:
            created = self.canary.install()
        except Exception as exc:
            self.last_error = str(exc)
            return 0
        if created and self.storage is not None:
            try:
                self.storage.log_event(
                    f"Установлено canary-файлов: {len(created)}",
                    level="info",
                    category="canary",
                )
            except Exception:
                pass
        return len(created)

    def verify_canary(self) -> list[CanaryAlert]:
        if not self.canary_enabled:
            return []
        try:
            alerts = self.canary.verify()
        except Exception as exc:
            self.last_error = str(exc)
            return []
        for alert in alerts:
            self._on_canary(alert)
        return alerts

    def scan_processes(self) -> list[BehaviorEvent]:
        if not self.behavior_enabled:
            return []
        try:
            return self.behavior.scan_current()
        except Exception as exc:
            self.last_error = str(exc)
            return []

    def run_once(self) -> list[GuardAlert]:
        """One useful check: current processes, canaries and a snapshot pass."""
        self.install_canary()
        self.scan_processes()
        self.verify_canary()
        if self.network_enabled:
            try:
                self.network.poll_once()
            except Exception as exc:
                self.last_error = str(exc)
        try:
            self.watcher.poll_snapshot()
        except Exception as exc:
            self.last_error = str(exc)
        return list(self.alerts)

    def start(self) -> bool:
        with self._lock:
            if self.running:
                return False
            self.started_at = time.time()
            self.last_error = ""
            self.install_canary()
            self.scan_processes()
            if self.behavior_enabled:
                self.behavior.start()
            if self.network_enabled:
                self.network.start()
            self.watcher.start()
            if self.storage is not None:
                try:
                    self.storage.log_event(
                        "Щит Aegis включён: "
                        f"файлы {len(self.paths)}, "
                        f"процессы {'да' if self.behavior_enabled else 'нет'}, "
                        f"canary {'да' if self.canary_enabled else 'нет'}",
                        level="info",
                        category="guard",
                    )
                except Exception:
                    pass
            return True

    def stop(self, timeout: float = 5.0) -> None:
        try:
            if self.behavior_enabled:
                self.behavior.stop(timeout=timeout)
        except Exception:
            pass
        try:
            if self.network_enabled:
                self.network.stop(timeout=timeout)
        except Exception:
            pass
        try:
            self.watcher.stop(timeout=timeout)
        except Exception:
            pass
        if self.storage is not None:
            try:
                self.storage.log_event(
                    "Щит Aegis выключен", level="info", category="guard"
                )
            except Exception:
                pass

    @property
    def running(self) -> bool:
        return bool(
            self.watcher.running
            or self.behavior.running
            or self.network.running
        )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            alerts = [alert.to_dict() for alert in self.alerts[:40]]
        return {
            "running": self.running,
            "paths": list(self.paths),
            "files_scanned": self.files_scanned,
            "behavior": self.behavior_enabled,
            "canary": self.canary_enabled,
            "network": self.network_enabled,
            "watcher": self.watcher.stats(),
            "behavior_stats": self.behavior.stats(),
            "network_stats": self.network.stats(),
            "canary_stats": (
                self.canary.status()
                if self.canary_enabled
                else {"installed": 0, "present": 0, "missing": 0, "paths": []}
            ),
            "alerts": alerts,
            "last_error": self.last_error,
            "started_at": self.started_at,
        }
