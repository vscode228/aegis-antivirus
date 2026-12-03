"""Offline IOC feeds, NSRL known-good import and MalwareBazaar helpers.

Only hashes, URLs, domains and IP addresses are handled here.  No malware
sample is downloaded or written to disk.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

DEFAULT_FEEDS = {
    "urlhaus": "https://urlhaus.abuse.ch/downloads/csv_recent/",
    "threatfox": "https://threatfox.abuse.ch/export/csv/recent/",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
}

USER_AGENT = "Aegis/1.3 (+https://github.com/vscode228/aegis-antivirus)"
FETCH_TIMEOUT_S = 30


class FeedError(RuntimeError):
    """A feed could not be fetched or parsed."""


def _rows(text: str) -> Iterator[dict[str, str]]:
    lines: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("#"):
            candidate = line.lstrip("#").strip()
            if not lines and ("," in candidate or "\t" in candidate):
                lines.append(candidate)
            continue
        lines.append(line)
    if not lines:
        return
    sample = lines[0]
    delimiter = "\t" if sample.count("\t") > sample.count(",") else ","
    reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    for row in reader:
        yield {str(key or "").strip(): (value or "").strip() for key, value in row.items()}


def _host_from_url(value: str) -> str:
    try:
        from urllib.parse import urlparse

        host = urlparse(value).hostname or ""
        return host.lower().strip(".")
    except ValueError:
        return ""


def _valid_ip(value: str) -> bool:
    try:
        import ipaddress

        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_urlhaus(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for row in _rows(text):
        url = row.get("url", "")
        if not url:
            continue
        note = " ".join(
            part for part in (row.get("threat", ""), row.get("tags", "")) if part
        )
        items.append(("url", url, note))
        host = _host_from_url(url)
        if host:
            items.append(("ip" if _valid_ip(host) else "domain", host, note))
    return items


def parse_feodo(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for row in _rows(text):
        ip = row.get("dst_ip") or row.get("ip") or ""
        if not _valid_ip(ip):
            continue
        port = row.get("dst_port", "")
        note = " ".join(
            part for part in (row.get("malware", ""), f"port {port}" if port else "") if part
        )
        items.append(("ip", ip, note))
    return items


def parse_threatfox(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for row in _rows(text):
        value = row.get("ioc_value", "")
        kind = row.get("ioc_type", "").lower()
        if not value:
            continue
        note = " ".join(
            part
            for part in (
                row.get("malware_printable", ""),
                row.get("threat_type", ""),
                f"confidence {row['confidence_level']}"
                if row.get("confidence_level")
                else "",
            )
            if part
        )
        if kind == "domain":
            items.append(("domain", value.lower().strip("."), note))
        elif kind == "url":
            items.append(("url", value, note))
            host = _host_from_url(value)
            if host:
                items.append(
                    ("ip" if _valid_ip(host) else "domain", host, note)
                )
        elif kind.startswith("ip"):
            items.append(("ip", value.split(":")[0], note))
        elif kind.endswith("_hash"):
            items.append(("hash", value.lower(), note))
    return items


PARSERS: dict[str, Callable[[str], list[tuple[str, str, str]]]] = {
    "urlhaus": parse_urlhaus,
    "threatfox": parse_threatfox,
    "feodo": parse_feodo,
}


def detect_parser(text: str) -> Callable[[str], list[tuple[str, str, str]]]:
    header = "\n".join(
        line for line in text.splitlines()[:20] if line.strip() and not line.startswith("#")
    )
    lower = header.lower()
    if "ioc_value" in lower or "ioc_type" in lower:
        return parse_threatfox
    if "dst_ip" in lower:
        return parse_feodo
    return parse_urlhaus


def parse_iocs(text: str, source: str = "") -> list[tuple[str, str, str]]:
    parser = PARSERS.get(source.lower()) if source else None
    if parser is None:
        parser = detect_parser(text)
    return parser(text)


def fetch_text(url: str, *, headers: dict[str, str] | None = None) -> str:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_S) as response:
            raw = response.read()
    except (urllib.error.URLError, OSError) as exc:
        raise FeedError(str(exc)) from exc
    return raw.decode("utf-8-sig", errors="replace")


def import_ioc_text(storage: Any, text: str, *, source: str) -> int:
    items = parse_iocs(text, source)
    count = storage.replace_iocs(source, items)
    storage.set_feed_state(source, count=count, status="ok")
    return count


def import_ioc_file(storage: Any, path: str | os.PathLike[str], *, source: str = "") -> int:
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    name = source or Path(path).stem.lower()
    return import_ioc_text(storage, text, source=name)


def update_ioc_feed(
    storage: Any,
    name: str,
    *,
    url: str = "",
    headers: dict[str, str] | None = None,
) -> int:
    feed_url = url or DEFAULT_FEEDS.get(name, "")
    if not feed_url:
        raise FeedError(f"unknown feed: {name}")
    try:
        text = fetch_text(feed_url, headers=headers)
        return import_ioc_text(storage, text, source=name)
    except Exception as exc:
        storage.set_feed_state(name, status="error", message=str(exc))
        if isinstance(exc, FeedError):
            raise
        raise FeedError(str(exc)) from exc


def import_nsrl(
    storage: Any,
    path: str | os.PathLike[str],
    *,
    source: str = "nsrl",
    batch_size: int = 10000,
) -> int:
    """Import SHA-256 rows from an NSRL RDS file (CSV or TSV)."""
    text_path = Path(path)
    total = 0
    batch: list[str] = []
    with text_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        sample = handle.readline()
        handle.seek(0)
        delimiter = "\t" if sample.count("\t") > sample.count(",") else ","
        reader = csv.DictReader(handle, delimiter=delimiter)
        fields = {str(name).strip().lower(): name for name in (reader.fieldnames or [])}
        sha_key = None
        for candidate in ("sha-256", "sha256", "sha_256", "sha-256 (hex)"):
            if candidate in fields:
                sha_key = fields[candidate]
                break
        if sha_key is None:
            raise FeedError("NSRL file has no SHA-256 column")
        for row in reader:
            value = (row.get(sha_key) or "").strip().lower()
            if len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
                continue
            batch.append(value)
            if len(batch) >= batch_size:
                total += storage.add_allow_many(batch, source=source, note="NIST NSRL")
                batch.clear()
    if batch:
        total += storage.add_allow_many(batch, source=source, note="NIST NSRL")
    storage.set_feed_state(source, count=storage.count_allow(source), status="ok")
    return total


def malwarebazaar_hashes(
    api_key: str, *, limit: int = 1000, timeout: int = FETCH_TIMEOUT_S
) -> list[dict[str, Any]]:
    """Fetch recent malware hashes from MalwareBazaar (no samples)."""
    if not api_key:
        raise FeedError("MalwareBazaar requires an Auth-Key")
    body = b"query=get_recent&selector=time"
    request = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/",
        data=body,
        headers={"User-Agent": USER_AGENT, "Auth-Key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise FeedError(str(exc)) from exc
    if data.get("query_status") != "ok":
        raise FeedError(str(data.get("query_status") or "MalwareBazaar error"))
    return list(data.get("data") or [])[:limit]


def write_hash_rules(items: Iterable[dict[str, Any]], path: str | os.PathLike[str]) -> int:
    hashes: dict[str, dict[str, Any]] = {}
    for item in items:
        value = str(item.get("sha256_hash") or "").lower()
        if len(value) != 64:
            continue
        hashes[value] = {
            "name": str(item.get("signature") or "MalwareBazaar sample"),
            "severity": "critical",
            "score": 100,
            "description": "SHA-256 найден в MalwareBazaar.",
            "technique": "T1204",
            "family": str(item.get("signature") or ""),
        }
    payload = {
        "name": "MalwareBazaar recent hashes",
        "version": 1,
        "updated": "",
        "description": "Recent malware SHA-256 hashes from abuse.ch MalwareBazaar.",
        "hashes": {"sha256": hashes},
        "rules": [],
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, target)
    return len(hashes)
