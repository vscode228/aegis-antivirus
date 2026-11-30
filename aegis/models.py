"""Typed results shared by the engine, storage, CLI and GUI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERDICT_ORDER = {"clean": 0, "suspicious": 1, "malicious": 2, "error": 3}


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    score: int
    description: str = ""
    evidence: str = ""
    technique: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "evidence": self.evidence,
            "technique": self.technique,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            rule_id=str(data.get("rule_id", "")),
            name=str(data.get("name", "")),
            severity=str(data.get("severity", "low")),
            score=int(data.get("score", 0)),
            description=str(data.get("description", "")),
            evidence=str(data.get("evidence", "")),
            technique=str(data.get("technique", "")),
        )


@dataclass
class FileScan:
    path: str
    size: int = 0
    mtime: float = 0.0
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    verdict: str = "clean"
    score: int = 0
    findings: list[Finding] = field(default_factory=list)
    pe: dict[str, Any] | None = None
    signature: str = ""
    error: str = ""
    cached: bool = False
    duration_ms: int = 0
    skipped: bool = False
    quarantined: bool = False
    quarantine_id: int | None = None
    iocs: dict[str, list[str]] = field(default_factory=dict)
    archive: dict[str, Any] | None = None
    process: dict[str, Any] | None = None

    @property
    def name(self) -> str:
        # Paths in scan results may be Windows-style even on a POSIX host (tests,
        # reports produced elsewhere), so accept both separators.
        return self.path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or self.path

    def top_finding(self) -> Finding | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: (f.score, SEVERITY_ORDER.get(f.severity, 0)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "mtime": self.mtime,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "verdict": self.verdict,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "pe": self.pe,
            "signature": self.signature,
            "error": self.error,
            "cached": self.cached,
            "duration_ms": self.duration_ms,
            "skipped": self.skipped,
            "quarantined": self.quarantined,
            "quarantine_id": self.quarantine_id,
            "iocs": self.iocs,
            "archive": self.archive,
            "process": self.process,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FileScan":
        return cls(
            path=str(data.get("path", "")),
            size=int(data.get("size", 0)),
            mtime=float(data.get("mtime", 0.0)),
            sha256=str(data.get("sha256", "")),
            sha1=str(data.get("sha1", "")),
            md5=str(data.get("md5", "")),
            verdict=str(data.get("verdict", "clean")),
            score=int(data.get("score", 0)),
            findings=[
                Finding.from_dict(item) for item in data.get("findings", [])
            ],
            pe=data.get("pe"),
            signature=str(data.get("signature", "")),
            error=str(data.get("error", "")),
            cached=bool(data.get("cached", False)),
            duration_ms=int(data.get("duration_ms", 0)),
            skipped=bool(data.get("skipped", False)),
            quarantined=bool(data.get("quarantined", False)),
            quarantine_id=data.get("quarantine_id"),
            iocs=data.get("iocs") or {},
            archive=data.get("archive"),
            process=data.get("process"),
        )


@dataclass
class ScanSummary:
    scan_id: int
    target: str
    kind: str
    started_at: float
    finished_at: float = 0.0
    files: int = 0
    detections: int = 0
    suspicious: int = 0
    errors: int = 0
    skipped: int = 0
    status: str = "running"
    report_path: str = ""
    error: str = ""
    results: list[FileScan] = field(default_factory=list)

    @property
    def duration_s(self) -> float:
        end = self.finished_at or self.started_at
        return max(0.0, end - self.started_at)

    def to_dict(self, include_results: bool = False) -> dict[str, Any]:
        data = {
            "scan_id": self.scan_id,
            "target": self.target,
            "kind": self.kind,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 2),
            "files": self.files,
            "detections": self.detections,
            "suspicious": self.suspicious,
            "errors": self.errors,
            "skipped": self.skipped,
            "status": self.status,
            "report_path": self.report_path,
            "error": self.error,
        }
        if include_results:
            data["results"] = [r.to_dict() for r in self.results]
        return data
