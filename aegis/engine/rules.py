"""JSON rule engine and hash signature database.

Rules are intentionally simple and auditable. Every rule is a list of
patterns grouped into ``all`` / ``any`` / ``none`` conditions. A pattern is
``string:...`` (default), ``regex:...`` or ``hex:...``. Rules are scoped to
extracted strings, file name, full path, PE facts, or ``any`` of those.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITIES = {"info", "low", "medium", "high", "critical"}
SCOPES = {"strings", "filename", "path", "pe", "any", "data"}


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    name: str
    severity: str
    score: int
    description: str = ""
    evidence: str = ""
    technique: str = ""
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "evidence": self.evidence,
            "technique": self.technique,
            "tags": list(self.tags),
        }


@dataclass
class _Pattern:
    kind: str
    source: str
    literal: str = ""
    regex: re.Pattern[str] | None = None
    raw: bytes = b""


@dataclass
class Rule:
    id: str
    name: str
    severity: str = "medium"
    score: int = 30
    description: str = ""
    technique: str = ""
    scope: str = "strings"
    all: list[_Pattern] = field(default_factory=list)
    any: list[_Pattern] = field(default_factory=list)
    none: list[_Pattern] = field(default_factory=list)
    tags: tuple[str, ...] = ()
    source: str = ""
    enabled: bool = True

    def matches(self, context: "RuleContext") -> str | None:
        if not self.enabled:
            return None
        haystack = context.haystack(self.scope)
        evidence = ""
        for pattern in self.all:
            hit = _match(pattern, haystack, context.raw)
            if hit is None:
                return None
            evidence = evidence or hit
        if self.any:
            hit_any = None
            for pattern in self.any:
                hit = _match(pattern, haystack, context.raw)
                if hit is not None:
                    hit_any = hit
                    break
            if hit_any is None:
                return None
            evidence = evidence or hit_any
        for pattern in self.none:
            if _match(pattern, haystack, context.raw) is not None:
                return None
        return evidence or (self.all + self.any)[0].source if (self.all or self.any) else ""


@dataclass
class RuleContext:
    strings: str = ""
    filename: str = ""
    path: str = ""
    pe_text: str = ""
    raw: bytes = b""

    def haystack(self, scope: str) -> str:
        if scope == "strings":
            return self.strings
        if scope == "filename":
            return self.filename
        if scope == "path":
            return self.path
        if scope == "pe":
            return self.pe_text
        if scope == "data":
            return ""
        return "\n".join((self.strings, self.filename, self.path, self.pe_text))


def _compile_pattern(source: str, ignore_case: bool = True) -> _Pattern:
    text = str(source).strip()
    if not text:
        raise ValueError("empty pattern")
    if text.startswith("regex:"):
        expression = text[6:]
        flags = re.IGNORECASE if ignore_case else 0
        return _Pattern("regex", text, regex=re.compile(expression, flags))
    if text.startswith("hex:"):
        hex_text = re.sub(r"[\s:_-]", "", text[4:])
        if len(hex_text) % 2:
            raise ValueError("hex pattern must have an even number of digits")
        return _Pattern("hex", text, raw=bytes.fromhex(hex_text))
    if text.startswith("string:"):
        text = text[7:]
    return _Pattern("string", source, literal=text.casefold() if ignore_case else text)


def _match(pattern: _Pattern, haystack: str, raw: bytes) -> str | None:
    if pattern.kind == "hex":
        return pattern.source if pattern.raw and pattern.raw in raw else None
    if pattern.kind == "regex":
        if pattern.regex is None:
            return None
        found = pattern.regex.search(haystack)
        if not found:
            return None
        value = found.group(0).strip()
        return value[:160] if value else pattern.source
    if not pattern.literal:
        return None
    if pattern.literal in haystack.casefold():
        return pattern.literal[:160]
    return None


def _compile_group(values: Any, ignore_case: bool) -> list[_Pattern]:
    if not isinstance(values, list):
        return []
    patterns: list[_Pattern] = []
    for value in values:
        if isinstance(value, str) and value.strip():
            patterns.append(_compile_pattern(value, ignore_case))
    return patterns


def rule_from_dict(data: Any, source: str = "") -> Rule:
    if not isinstance(data, dict):
        raise ValueError("rule must be an object")
    rule_id = str(data.get("id", "")).strip()
    name = str(data.get("name", "")).strip()
    if not rule_id or not name:
        raise ValueError("rule needs id and name")
    severity = str(data.get("severity", "medium")).lower()
    if severity not in SEVERITIES:
        severity = "medium"
    scope = str(data.get("scope", "strings")).lower()
    if scope not in SCOPES:
        scope = "strings"
    try:
        score = int(data.get("score", 30))
    except (TypeError, ValueError):
        score = 30
    score = max(0, min(100, score))
    ignore_case = bool(data.get("ignore_case", True))
    tags = data.get("tags") or []
    if not isinstance(tags, (list, tuple)):
        tags = []
    rule = Rule(
        id=rule_id,
        name=name,
        severity=severity,
        score=score,
        description=str(data.get("description", "")),
        technique=str(data.get("technique", "")),
        scope=scope,
        all=_compile_group(data.get("all"), ignore_case),
        any=_compile_group(data.get("any"), ignore_case),
        none=_compile_group(data.get("none"), ignore_case),
        tags=tuple(str(tag) for tag in tags),
        source=source,
        enabled=bool(data.get("enabled", True)),
    )
    if not (rule.all or rule.any or rule.none):
        raise ValueError(f"rule {rule_id} has no conditions")
    return rule


@dataclass(frozen=True)
class HashSignature:
    name: str
    severity: str = "critical"
    score: int = 100
    description: str = ""
    technique: str = ""
    family: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "severity": self.severity,
            "score": self.score,
            "description": self.description,
            "technique": self.technique,
            "family": self.family,
            "source": self.source,
        }


class HashDatabase:
    """Lookup table for MD5 / SHA-1 / SHA-256 / imphash indicators."""

    ALGORITHMS = ("md5", "sha1", "sha256", "imphash")

    def __init__(self) -> None:
        self._tables: dict[str, dict[str, HashSignature]] = {
            name: {} for name in self.ALGORITHMS
        }

    def add(self, algorithm: str, digest: str, signature: HashSignature) -> None:
        algo = algorithm.lower().replace("-", "")
        if algo not in self._tables:
            raise ValueError(f"unsupported hash algorithm: {algorithm}")
        value = digest.strip().lower()
        if not value:
            raise ValueError("empty hash")
        self._tables[algo][value] = signature

    def lookup(self, hashes: dict[str, str]) -> tuple[str, HashSignature] | None:
        for algorithm in self.ALGORITHMS:
            value = (hashes.get(algorithm) or "").lower()
            if value and value in self._tables[algorithm]:
                return algorithm, self._tables[algorithm][value]
        return None

    def __len__(self) -> int:
        return sum(len(table) for table in self._tables.values())

    def counts(self) -> dict[str, int]:
        return {name: len(table) for name, table in self._tables.items()}


@dataclass
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def add(self, rule: Rule) -> None:
        for index, existing in enumerate(self.rules):
            if existing.id == rule.id:
                # Later sources (user rules) override built-in ones.
                self.rules[index] = rule
                return
        self.rules.append(rule)

    def evaluate(self, context: RuleContext, limit: int = 60) -> list[RuleMatch]:
        matches: list[RuleMatch] = []
        for rule in self.rules:
            evidence = rule.matches(context)
            if evidence is None:
                continue
            matches.append(
                RuleMatch(
                    rule_id=rule.id,
                    name=rule.name,
                    severity=rule.severity,
                    score=rule.score,
                    description=rule.description,
                    evidence=evidence,
                    technique=rule.technique,
                    tags=rule.tags,
                )
            )
        matches.sort(key=lambda m: (-m.score, m.rule_id))
        return matches[:limit]

    def __len__(self) -> int:
        return len(self.rules)


def load_rules(path: Path | str, source: str = "") -> tuple[list[Rule], list[str]]:
    """Load rules from one JSON file, collecting per-rule errors."""
    path = Path(path)
    label = source or str(path)
    rules: list[Rule] = []
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return [], [f"{label}: {exc}"]
    items = data.get("rules", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return [], [f"{label}: 'rules' must be a list"]
    for index, item in enumerate(items):
        try:
            rules.append(rule_from_dict(item, source=label))
        except (ValueError, re.error) as exc:
            errors.append(f"{label}[{index}]: {exc}")
    return rules, errors


def load_hash_database(path: Path | str, source: str = "") -> tuple[HashDatabase, list[str]]:
    path = Path(path)
    label = source or str(path)
    database = HashDatabase()
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return database, [f"{label}: {exc}"]
    hashes = data.get("hashes", {}) if isinstance(data, dict) else {}
    if not isinstance(hashes, dict):
        return database, [f"{label}: 'hashes' must be an object"]
    for algorithm, entries in hashes.items():
        if algorithm.lower().replace("-", "") not in HashDatabase.ALGORITHMS:
            errors.append(f"{label}: unsupported hash table '{algorithm}'")
            continue
        if not isinstance(entries, dict):
            errors.append(f"{label}: hash table '{algorithm}' must be an object")
            continue
        for digest, payload in entries.items():
            if not isinstance(payload, dict):
                errors.append(f"{label}: bad entry for {digest[:12]}...")
                continue
            try:
                database.add(
                    algorithm,
                    digest,
                    HashSignature(
                        name=str(payload.get("name", "Unknown threat")),
                        severity=str(payload.get("severity", "critical")),
                        score=int(payload.get("score", 100)),
                        description=str(payload.get("description", "")),
                        technique=str(payload.get("technique", "")),
                        family=str(payload.get("family", "")),
                        source=label,
                    ),
                )
            except ValueError as exc:
                errors.append(f"{label}: {digest[:12]}...: {exc}")
    return database, errors


def rule_stats(ruleset: RuleSet, hashes: HashDatabase) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    by_scope: dict[str, int] = {}
    for rule in ruleset.rules:
        by_severity[rule.severity] = by_severity.get(rule.severity, 0) + 1
        by_scope[rule.scope] = by_scope.get(rule.scope, 0) + 1
    return {
        "rules": len(ruleset.rules),
        "hashes": len(hashes),
        "hash_tables": hashes.counts(),
        "by_severity": by_severity,
        "by_scope": by_scope,
        "sources": list(ruleset.sources),
        "errors": list(ruleset.errors),
    }


def iter_rule_dicts(ruleset: RuleSet) -> Iterable[dict[str, Any]]:
    for rule in ruleset.rules:
        yield {
            "id": rule.id,
            "name": rule.name,
            "severity": rule.severity,
            "score": rule.score,
            "scope": rule.scope,
            "technique": rule.technique,
            "enabled": rule.enabled,
            "tags": list(rule.tags),
        }
