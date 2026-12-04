"""Hash-only cloud reputation through the VirusTotal public API.

The file itself never leaves the machine: Aegis computes SHA-256 locally and
sends only that hash.  This keeps the privacy model simple and makes the
feature useful even for large or sensitive files.

The API key is optional.  It can be passed with ``--vt-key`` or through the
``VIRUSTOTAL_API_KEY`` environment variable.  Without a key the rest of Aegis
works exactly as before.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .engine.hashes import hash_file

VT_API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"
VT_TIMEOUT_S = 30
USER_AGENT = "Aegis/1.7 (+https://github.com/vscode228/aegis-antivirus)"


class ReputationError(RuntimeError):
    """A reputation lookup could not be completed."""


def valid_sha256(value: str) -> bool:
    text = str(value or "").strip().lower()
    return len(text) == 64 and all(ch in "0123456789abcdef" for ch in text)


def _verdict(malicious: int, suspicious: int, total: int) -> tuple[str, int]:
    if total <= 0:
        return "unknown", 0
    if malicious >= 3:
        return "malicious", 90
    if malicious + suspicious >= 2:
        return "suspicious", 55
    return "clean", 0


def parse_virustotal(data: dict[str, Any], sha256: str = "") -> dict[str, Any]:
    """Turn a VirusTotal ``/files/{hash}`` response into a flat result."""
    payload = data.get("data") if isinstance(data, dict) else None
    attributes = (payload or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    timeout = int(stats.get("timeout") or 0)
    total = malicious + suspicious + harmless + undetected + timeout
    verdict, score = _verdict(malicious, suspicious, total)
    classification = attributes.get("popular_threat_classification") or {}
    tags = attributes.get("tags") or []
    return {
        "sha256": str(sha256 or (payload or {}).get("id") or "").lower(),
        "status": "found",
        "verdict": verdict,
        "score": score,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "total": total,
        "name": str(attributes.get("meaningful_name") or ""),
        "type": str(attributes.get("type_description") or ""),
        "threat": str(classification.get("suggested_threat_label") or ""),
        "tags": [str(tag) for tag in tags][:10],
    }


def unknown_result(sha256: str = "") -> dict[str, Any]:
    return {
        "sha256": str(sha256 or "").lower(),
        "status": "unknown",
        "verdict": "unknown",
        "score": 0,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "timeout": 0,
        "total": 0,
        "name": "",
        "type": "",
        "threat": "",
        "tags": [],
    }


def lookup_hash(
    api_key: str, sha256: str, *, timeout: int = VT_TIMEOUT_S
) -> dict[str, Any]:
    """Look one SHA-256 up in VirusTotal.  Only the hash is transmitted."""
    key = str(api_key or "").strip()
    digest = str(sha256 or "").strip().lower()
    if not key:
        raise ReputationError("нужен API-ключ VirusTotal")
    if not valid_sha256(digest):
        raise ReputationError("нужен SHA-256 из 64 hex-символов")
    request = urllib.request.Request(
        VT_API_URL.format(sha256=digest),
        headers={"x-apikey": key, "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return unknown_result(digest)
        if exc.code in (401, 403):
            raise ReputationError("VirusTotal отклонил API-ключ") from exc
        if exc.code == 429:
            raise ReputationError("превышен лимит запросов VirusTotal") from exc
        raise ReputationError(f"VirusTotal HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ReputationError(str(exc)) from exc
    return parse_virustotal(data, digest)


def check_file(
    path: str | os.PathLike[str],
    api_key: str,
    *,
    timeout: int = VT_TIMEOUT_S,
) -> dict[str, Any]:
    """Hash a local file and look the hash up.  The file is not uploaded."""
    target = Path(path)
    if not target.is_file():
        raise ReputationError(f"файл не найден: {target}")
    try:
        digest = hash_file(target, ("sha256",))["sha256"]
    except OSError as exc:
        raise ReputationError(str(exc)) from exc
    result = lookup_hash(api_key, digest, timeout=timeout)
    result["path"] = str(target)
    result["size"] = target.stat().st_size
    return result


def check_target(
    target: str,
    api_key: str,
    *,
    timeout: int = VT_TIMEOUT_S,
) -> dict[str, Any]:
    """Accept either a SHA-256 or a path and return one reputation result."""
    text = str(target or "").strip()
    if valid_sha256(text):
        return lookup_hash(api_key, text, timeout=timeout)
    if text and Path(text).is_file():
        return check_file(text, api_key, timeout=timeout)
    raise ReputationError("укажите файл или SHA-256")
