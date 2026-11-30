"""String and indicator extraction from raw file bytes."""

from __future__ import annotations

import re
from typing import Iterable

ASCII_PATTERN = re.compile(rb"[\x20-\x7E]{4,}")
UTF16_PATTERN = re.compile(rb"(?:[\x20-\x7E]\x00){4,}")

URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\[}{|\\^`]{4,2048}", re.I)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b", re.I)
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|ru|io|xyz|top|info|biz|onion|su|cn|br|in|uk|de|fr|nl|pl|ua|kz|by|"
    r"me|cc|tk|ml|ga|cf|gq|pw|ws|club|online|site|space|live|shop|fun|icu|cyou|rest|"
    r"monster|app|dev|cloud|link|click|download|zip|mov|pro|vip|work|today|life)\b",
    re.I,
)
REGISTRY_PATTERN = re.compile(
    r"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|"
    r"HKLM|HKCU|HKCR|HKU)\\[^\s\"'<>|]{2,260}",
    re.I,
)
WINDOWS_PATH_PATTERN = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\){0,12}[^\\/:*?\"<>|\r\n]{1,120}"
)
BTC_PATTERN = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
BASE64_PATTERN = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")

MAX_STRINGS = 20000
MAX_IOCS = 100


def extract_strings(
    data: bytes,
    min_length: int = 4,
    limit: int = MAX_STRINGS,
    unicode: bool = True,
) -> list[str]:
    """Extract printable ASCII (and optionally UTF-16LE) strings.

    The order is preserved and duplicates are removed, which keeps rule
    evidence readable and avoids quadratic matching work.
    """
    if min_length < 1:
        raise ValueError("min_length must be positive")
    pattern = re.compile(rb"[\x20-\x7E]{%d,}" % min_length)
    found: list[str] = []
    seen: set[str] = set()

    for match in pattern.finditer(data):
        text = match.group().decode("ascii", "ignore")
        if text and text not in seen:
            seen.add(text)
            found.append(text)
            if len(found) >= limit:
                return found

    if unicode:
        wide = re.compile(rb"(?:[\x20-\x7E]\x00){%d,}" % min_length)
        for match in wide.finditer(data):
            text = match.group().decode("utf-16le", "ignore")
            if text and text not in seen:
                seen.add(text)
                found.append(text)
                if len(found) >= limit:
                    break
    return found


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _add(bucket: dict[str, list[str]], key: str, value: str) -> None:
    items = bucket.setdefault(key, [])
    if value and value not in items and len(items) < MAX_IOCS:
        items.append(value)


def extract_iocs(strings: Iterable[str]) -> dict[str, list[str]]:
    """Pull network, registry, path and crypto indicators out of strings."""
    out: dict[str, list[str]] = {
        "urls": [],
        "ips": [],
        "domains": [],
        "emails": [],
        "registry": [],
        "paths": [],
        "wallets": [],
        "base64": [],
    }
    for text in strings:
        for match in URL_PATTERN.findall(text):
            _add(out, "urls", match.rstrip(".,;:)"))
        for match in IPV4_PATTERN.findall(text):
            if _valid_ipv4(match):
                _add(out, "ips", match)
        for match in EMAIL_PATTERN.findall(text):
            _add(out, "emails", match.lower())
        for match in DOMAIN_PATTERN.findall(text):
            _add(out, "domains", match.lower())
        for match in REGISTRY_PATTERN.findall(text):
            _add(out, "registry", match)
        for match in WINDOWS_PATH_PATTERN.findall(text):
            _add(out, "paths", match)
        for match in BTC_PATTERN.findall(text):
            _add(out, "wallets", match)
        for match in BASE64_PATTERN.findall(text):
            _add(out, "base64", match[:120])
    return out


def count_iocs(iocs: dict[str, list[str]]) -> int:
    return sum(len(v) for v in iocs.values())
