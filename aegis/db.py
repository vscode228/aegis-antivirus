"""SQLite persistence: scans, results, quarantine, allowlist, cache, events.

The GUI runs scans in worker threads, so the connection is opened with
``check_same_thread=False`` and every public method is guarded by a re-entrant
lock. Statements are short and synchronous; the database is small enough that
this is simpler and safer than a connection pool.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from .paths import DB_PATH, ensure_dirs

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target      TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'custom',
    started_at  REAL NOT NULL,
    finished_at REAL,
    files       INTEGER NOT NULL DEFAULT 0,
    detections  INTEGER NOT NULL DEFAULT 0,
    suspicious  INTEGER NOT NULL DEFAULT 0,
    errors      INTEGER NOT NULL DEFAULT 0,
    skipped     INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'running',
    report_path TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS results (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    size          INTEGER NOT NULL DEFAULT 0,
    mtime         REAL NOT NULL DEFAULT 0,
    sha256        TEXT NOT NULL DEFAULT '',
    sha1          TEXT NOT NULL DEFAULT '',
    md5           TEXT NOT NULL DEFAULT '',
    verdict       TEXT NOT NULL DEFAULT 'clean',
    score         INTEGER NOT NULL DEFAULT 0,
    findings      TEXT NOT NULL DEFAULT '[]',
    pe            TEXT,
    signature     TEXT NOT NULL DEFAULT '',
    error         TEXT NOT NULL DEFAULT '',
    cached        INTEGER NOT NULL DEFAULT 0,
    duration_ms   INTEGER NOT NULL DEFAULT 0,
    skipped       INTEGER NOT NULL DEFAULT 0,
    quarantined   INTEGER NOT NULL DEFAULT 0,
    quarantine_id INTEGER,
    extra         TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id);
CREATE INDEX IF NOT EXISTS idx_results_verdict ON results(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);

CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path TEXT NOT NULL,
    stored_name   TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size          INTEGER NOT NULL DEFAULT 0,
    threat_name   TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'high',
    findings      TEXT NOT NULL DEFAULT '[]',
    note          TEXT NOT NULL DEFAULT '',
    created_at    REAL NOT NULL,
    restored_at   REAL,
    deleted_at    REAL,
    status        TEXT NOT NULL DEFAULT 'active'
);

CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status, created_at DESC);

CREATE TABLE IF NOT EXISTS allowlist (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256       TEXT NOT NULL UNIQUE,
    path_pattern TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT 'user',
    created_at   REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_allowlist_source ON allowlist(source);

CREATE TABLE IF NOT EXISTS iocs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT '',
    note       TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL DEFAULT 0,
    last_seen  REAL NOT NULL DEFAULT 0,
    UNIQUE(kind, value)
);

CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);

CREATE TABLE IF NOT EXISTS feed_state (
    name       TEXT PRIMARY KEY,
    updated_at REAL NOT NULL DEFAULT 0,
    count      INTEGER NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT '',
    message    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cache (
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    mtime       REAL NOT NULL,
    sig_version TEXT NOT NULL DEFAULT '',
    verdict     TEXT NOT NULL DEFAULT 'clean',
    score       INTEGER NOT NULL DEFAULT 0,
    sha256      TEXT NOT NULL DEFAULT '',
    sha1        TEXT NOT NULL DEFAULT '',
    md5         TEXT NOT NULL DEFAULT '',
    findings    TEXT NOT NULL DEFAULT '[]',
    pe          TEXT,
    signature   TEXT NOT NULL DEFAULT '',
    scanned_at  REAL NOT NULL,
    PRIMARY KEY (path, size, mtime, sig_version)
);

CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    level    TEXT NOT NULL DEFAULT 'info',
    category TEXT NOT NULL DEFAULT 'app',
    message  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
"""


def _loads(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


class Storage:
    """Thin, thread-safe data access layer around a single SQLite file."""

    def __init__(self, path: Path | str = DB_PATH):
        self.path = Path(path)
        ensure_dirs()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path), check_same_thread=False, timeout=30.0
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
            self._ensure_columns()

    def _ensure_columns(self) -> None:
        """Lightweight migration for databases created by older builds."""
        columns = {
            row["name"] for row in self._query("PRAGMA table_info(results)")
        }
        if "extra" not in columns:
            self._exec(
                "ALTER TABLE results ADD COLUMN extra TEXT NOT NULL DEFAULT '{}'"
            )
        allow_columns = {
            row["name"] for row in self._query("PRAGMA table_info(allowlist)")
        }
        if "source" not in allow_columns:
            self._exec(
                "ALTER TABLE allowlist ADD COLUMN source TEXT NOT NULL DEFAULT 'user'"
            )

    # -- lifecycle -----------------------------------------------------
    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _exec(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def _query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    # -- meta ----------------------------------------------------------
    def get_meta(self, key: str, default: str = "") -> str:
        rows = self._query("SELECT value FROM meta WHERE key=?", (key,))
        return rows[0]["value"] if rows else default

    def set_meta(self, key: str, value: str) -> None:
        self._exec(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    # -- scans ---------------------------------------------------------
    def add_scan(self, target: str, kind: str = "custom") -> int:
        cur = self._exec(
            "INSERT INTO scans(target, kind, started_at, status) VALUES(?, ?, ?, 'running')",
            (target, kind, time.time()),
        )
        return int(cur.lastrowid)

    def finish_scan(
        self,
        scan_id: int,
        *,
        files: int,
        detections: int,
        suspicious: int,
        errors: int = 0,
        skipped: int = 0,
        status: str = "done",
        report_path: str = "",
    ) -> None:
        self._exec(
            "UPDATE scans SET finished_at=?, files=?, detections=?, suspicious=?, "
            "errors=?, skipped=?, status=?, report_path=? WHERE id=?",
            (
                time.time(),
                files,
                detections,
                suspicious,
                errors,
                skipped,
                status,
                report_path,
                scan_id,
            ),
        )

    def set_report_path(self, scan_id: int, report_path: str) -> None:
        self._exec("UPDATE scans SET report_path=? WHERE id=?", (report_path, scan_id))

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM scans WHERE id=?", (scan_id,))
        return dict(rows[0]) if rows else None

    def list_scans(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (int(limit),)
        )
        return [dict(row) for row in rows]

    def delete_scan(self, scan_id: int) -> bool:
        cur = self._exec("DELETE FROM scans WHERE id=?", (scan_id,))
        return cur.rowcount > 0

    # -- results -------------------------------------------------------
    def add_result(self, scan_id: int, result: Any) -> int:
        data = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        name = data.get("name") or os.path.basename(str(data.get("path", "")).rstrip("\\/"))
        extra = {
            "iocs": data.get("iocs") or {},
            "archive": data.get("archive"),
            "process": data.get("process"),
        }
        cur = self._exec(
            "INSERT INTO results(scan_id, path, name, size, mtime, sha256, sha1, md5, "
            "verdict, score, findings, pe, signature, error, cached, duration_ms, "
            "skipped, quarantined, quarantine_id, extra) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                scan_id,
                data.get("path", ""),
                name,
                int(data.get("size", 0)),
                float(data.get("mtime", 0.0)),
                data.get("sha256", ""),
                data.get("sha1", ""),
                data.get("md5", ""),
                data.get("verdict", "clean"),
                int(data.get("score", 0)),
                _dumps(data.get("findings", [])),
                _dumps(data["pe"]) if data.get("pe") is not None else None,
                data.get("signature", ""),
                data.get("error", ""),
                1 if data.get("cached") else 0,
                int(data.get("duration_ms", 0)),
                1 if data.get("skipped") else 0,
                1 if data.get("quarantined") else 0,
                data.get("quarantine_id"),
                _dumps(extra),
            ),
        )
        return int(cur.lastrowid)

    def get_results(
        self,
        scan_id: int,
        verdicts: Iterable[str] | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM results WHERE scan_id=?"
        params: list[Any] = [scan_id]
        if verdicts:
            values = [v for v in verdicts]
            sql += f" AND verdict IN ({','.join('?' for _ in values)})"
            params.extend(values)
        sql += " ORDER BY score DESC, id ASC"
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        rows = self._query(sql, params)
        return [self._result_row(row) for row in rows]

    def _result_row(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["findings"] = _loads(item.get("findings"), [])
        item["pe"] = _loads(item.get("pe"), None)
        extra = _loads(item.pop("extra", None), {})
        item["iocs"] = extra.get("iocs") or {}
        item["archive"] = extra.get("archive")
        item["process"] = extra.get("process")
        item["cached"] = bool(item.get("cached"))
        item["skipped"] = bool(item.get("skipped"))
        item["quarantined"] = bool(item.get("quarantined"))
        return item

    def recent_threats(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM results WHERE verdict IN ('malicious','suspicious') "
            "ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
        return [self._result_row(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        scans = self._query(
            "SELECT COUNT(*) AS total, COALESCE(SUM(files),0) AS files, "
            "COALESCE(SUM(detections),0) AS detections, "
            "COALESCE(SUM(suspicious),0) AS suspicious, MAX(started_at) AS last_at "
            "FROM scans WHERE status='done'"
        )[0]
        last = self._query(
            "SELECT * FROM scans WHERE status='done' ORDER BY started_at DESC LIMIT 1"
        )
        return {
            "scans": int(scans["total"]),
            "files": int(scans["files"]),
            "detections": int(scans["detections"]),
            "suspicious": int(scans["suspicious"]),
            "last_at": scans["last_at"],
            "last_scan": dict(last[0]) if last else None,
            "quarantine": int(
                self._query(
                    "SELECT COUNT(*) AS n FROM quarantine WHERE status='active'"
                )[0]["n"]
            ),
            "allowlist": int(
                self._query(
                    "SELECT COUNT(*) AS n FROM allowlist WHERE source='user'"
                )[0]["n"]
            ),
            "known_good": int(
                self._query(
                    "SELECT COUNT(*) AS n FROM allowlist WHERE source='nsrl'"
                )[0]["n"]
            ),
            "iocs": int(self._query("SELECT COUNT(*) AS n FROM iocs")[0]["n"]),
            "cache": int(self._query("SELECT COUNT(*) AS n FROM cache")[0]["n"]),
        }

    # -- cache ---------------------------------------------------------
    def get_cache(
        self, path: str, size: int, mtime: float, sig_version: str = ""
    ) -> dict[str, Any] | None:
        rows = self._query(
            "SELECT * FROM cache WHERE path=? AND size=? AND mtime=? AND sig_version=?",
            (path, int(size), float(mtime), sig_version),
        )
        if not rows:
            return None
        item = dict(rows[0])
        item["findings"] = _loads(item.get("findings"), [])
        item["pe"] = _loads(item.get("pe"), None)
        return item

    def put_cache(self, result: Any, sig_version: str = "") -> None:
        data = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        if not data.get("sha256"):
            return
        self._exec(
            "INSERT OR REPLACE INTO cache(path, size, mtime, sig_version, verdict, "
            "score, sha256, sha1, md5, findings, pe, signature, scanned_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                data.get("path", ""),
                int(data.get("size", 0)),
                float(data.get("mtime", 0.0)),
                sig_version,
                data.get("verdict", "clean"),
                int(data.get("score", 0)),
                data.get("sha256", ""),
                data.get("sha1", ""),
                data.get("md5", ""),
                _dumps(data.get("findings", [])),
                _dumps(data["pe"]) if data.get("pe") is not None else None,
                data.get("signature", ""),
                time.time(),
            ),
        )

    def clear_cache(self) -> int:
        cur = self._exec("DELETE FROM cache")
        return cur.rowcount

    def prune_cache(self, max_age_days: int = 30) -> int:
        cutoff = time.time() - max_age_days * 86400
        cur = self._exec("DELETE FROM cache WHERE scanned_at < ?", (cutoff,))
        return cur.rowcount

    # -- allowlist -----------------------------------------------------
    def add_allow(
        self,
        sha256: str,
        note: str = "",
        path_pattern: str = "",
        source: str = "user",
    ) -> int:
        cur = self._exec(
            "INSERT INTO allowlist(sha256, path_pattern, note, source, created_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(sha256) DO UPDATE SET "
            "note=excluded.note, source=excluded.source",
            (sha256.lower(), path_pattern, note, source, time.time()),
        )
        return int(cur.lastrowid or 0)

    def add_allow_many(
        self, hashes: Iterable[str], *, source: str = "nsrl", note: str = ""
    ) -> int:
        """Bulk-insert known-good hashes without one commit per row."""
        now = time.time()
        rows = [
            (value.lower(), "", note, source, now)
            for value in hashes
            if isinstance(value, str) and len(value) == 64
        ]
        if not rows:
            return 0
        with self._lock:
            before = self._conn.total_changes
            self._conn.executemany(
                "INSERT OR IGNORE INTO allowlist"
                "(sha256, path_pattern, note, source, created_at) "
                "VALUES(?,?,?,?,?)",
                rows,
            )
            self._conn.commit()
            return int(self._conn.total_changes - before)

    def is_allowed(self, sha256: str) -> bool:
        if not sha256:
            return False
        rows = self._query(
            "SELECT 1 FROM allowlist WHERE sha256=?", (sha256.lower(),)
        )
        return bool(rows)

    def count_allow(self, source: str = "") -> int:
        if source:
            rows = self._query(
                "SELECT COUNT(*) AS n FROM allowlist WHERE source=?", (source,)
            )
        else:
            rows = self._query("SELECT COUNT(*) AS n FROM allowlist")
        return int(rows[0]["n"]) if rows else 0

    def list_allow(self, limit: int = 0, source: str = "") -> list[dict[str, Any]]:
        sql = "SELECT * FROM allowlist"
        params: list[Any] = []
        if source:
            sql += " WHERE source=?"
            params.append(source)
        sql += " ORDER BY created_at DESC"
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        return [dict(row) for row in self._query(sql, params)]

    def clear_allow_source(self, source: str) -> int:
        return self._exec(
            "DELETE FROM allowlist WHERE source=?", (source,)
        ).rowcount

    def remove_allow(self, item_id: int) -> bool:
        return self._exec("DELETE FROM allowlist WHERE id=?", (item_id,)).rowcount > 0

    # -- IOC feeds -----------------------------------------------------
    def replace_iocs(self, source: str, items: Iterable[tuple[str, str, str]]) -> int:
        """Replace every IOC belonging to one feed.

        ``items`` yields ``(kind, value, note)``.  Duplicate values inside the
        same feed are collapsed by the UNIQUE constraint.
        """
        now = time.time()
        rows = [
            (kind, value.lower(), source, note, now, now)
            for kind, value, note in items
            if kind and value
        ]
        with self._lock:
            self._conn.execute("DELETE FROM iocs WHERE source=?", (source,))
            if rows:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO iocs"
                    "(kind, value, source, note, first_seen, last_seen) "
                    "VALUES(?,?,?,?,?,?)",
                    rows,
                )
            self._conn.commit()
        return len(rows)

    def match_iocs(self, iocs: dict[str, list[str]]) -> list[dict[str, Any]]:
        from urllib.parse import urlparse

        kind_map = {"urls": "url", "domains": "domain", "ips": "ip"}
        values_map: dict[str, list[str]] = {
            "url": [v.lower() for v in (iocs.get("urls") or []) if v],
            "domain": [v.lower() for v in (iocs.get("domains") or []) if v],
            "ip": [v.lower() for v in (iocs.get("ips") or []) if v],
        }
        for url in list(values_map["url"]):
            try:
                host = (urlparse(url).hostname or "").lower().strip(".")
            except ValueError:
                continue
            if not host:
                continue
            try:
                import ipaddress

                ipaddress.ip_address(host)
                values_map["ip"].append(host)
            except ValueError:
                values_map["domain"].append(host)
        found: list[dict[str, Any]] = []
        for key, kind in kind_map.items():
            values = list(dict.fromkeys(values_map[kind]))
            for start in range(0, len(values), 400):
                chunk = values[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                found.extend(
                    dict(row)
                    for row in self._query(
                        f"SELECT kind, value, source, note FROM iocs "
                        f"WHERE kind=? AND value IN ({placeholders})",
                        [kind, *chunk],
                    )
                )
        return found

    def ioc_stats(self) -> dict[str, int]:
        rows = self._query(
            "SELECT kind, COUNT(*) AS n FROM iocs GROUP BY kind ORDER BY kind"
        )
        return {str(row["kind"]): int(row["n"]) for row in rows}

    def set_feed_state(
        self, name: str, *, count: int = 0, status: str = "", message: str = ""
    ) -> None:
        self._exec(
            "INSERT INTO feed_state(name, updated_at, count, status, message) "
            "VALUES(?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
            "updated_at=excluded.updated_at, count=excluded.count, "
            "status=excluded.status, message=excluded.message",
            (name, time.time() if status == "ok" else 0.0, int(count), status, message[:500]),
        )

    def list_feed_states(self) -> list[dict[str, Any]]:
        return [dict(row) for row in self._query("SELECT * FROM feed_state ORDER BY name")]

    # -- quarantine ----------------------------------------------------
    def add_quarantine(
        self,
        *,
        original_path: str,
        stored_name: str,
        sha256: str,
        size: int,
        threat_name: str,
        severity: str = "high",
        findings: Any = None,
        note: str = "",
    ) -> int:
        cur = self._exec(
            "INSERT INTO quarantine(original_path, stored_name, sha256, size, "
            "threat_name, severity, findings, note, created_at, status) "
            "VALUES(?,?,?,?,?,?,?,?,?, 'active')",
            (
                original_path,
                stored_name,
                sha256,
                int(size),
                threat_name,
                severity,
                _dumps(findings or []),
                note,
                time.time(),
            ),
        )
        return int(cur.lastrowid)

    def list_quarantine(
        self, active_only: bool = True, limit: int = 500
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM quarantine"
        if active_only:
            sql += " WHERE status='active'"
        sql += " ORDER BY created_at DESC LIMIT ?"
        rows = self._query(sql, (int(limit),))
        out = []
        for row in rows:
            item = dict(row)
            item["findings"] = _loads(item.get("findings"), [])
            out.append(item)
        return out

    def get_quarantine(self, item_id: int) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM quarantine WHERE id=?", (item_id,))
        if not rows:
            return None
        item = dict(rows[0])
        item["findings"] = _loads(item.get("findings"), [])
        return item

    def mark_restored(self, item_id: int) -> None:
        self._exec(
            "UPDATE quarantine SET status='restored', restored_at=? WHERE id=?",
            (time.time(), item_id),
        )

    def mark_deleted(self, item_id: int) -> None:
        self._exec(
            "UPDATE quarantine SET status='deleted', deleted_at=? WHERE id=?",
            (time.time(), item_id),
        )

    def purge_quarantine(self, older_than_days: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM quarantine WHERE status='active'"
        params: list[Any] = []
        if older_than_days is not None:
            sql += " AND created_at < ?"
            params.append(time.time() - older_than_days * 86400)
        return [dict(row) for row in self._query(sql, params)]

    # -- events --------------------------------------------------------
    def log_event(
        self, message: str, level: str = "info", category: str = "app"
    ) -> int:
        cur = self._exec(
            "INSERT INTO events(ts, level, category, message) VALUES(?,?,?,?)",
            (time.time(), level, category, message),
        )
        return int(cur.lastrowid)

    def list_events(self, limit: int = 200) -> list[dict[str, Any]]:
        return [
            dict(row)
            for row in self._query(
                "SELECT * FROM events ORDER BY ts DESC LIMIT ?", (int(limit),)
            )
        ]

    def clear_events(self) -> int:
        return self._exec("DELETE FROM events").rowcount

    # -- maintenance ---------------------------------------------------
    def integrity_check(self) -> str:
        rows = self._query("PRAGMA integrity_check")
        return str(rows[0][0]) if rows else "unknown"

    def vacuum(self) -> None:
        with self._lock:
            self._conn.execute("VACUUM")
            self._conn.commit()
