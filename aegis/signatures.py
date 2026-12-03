"""Signature store: bundled core rules plus user JSON files.

The store is reloadable at runtime, which is what ``aegis signatures reload``
and the GUI button use. Its ``version`` is a content hash, so the scan cache
invalidates automatically whenever a signature file changes.
"""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from . import paths
from .engine.rules import (
    HashDatabase,
    RuleContext,
    RuleMatch,
    RuleSet,
    load_hash_database,
    load_rules,
    rule_stats,
)


class SignatureStore:
    def __init__(
        self,
        builtin_dir: Path | str | None = None,
        user_dir: Path | str | None = None,
        extra_files: Iterable[Path | str] = (),
    ):
        self.builtin_dir = Path(builtin_dir or paths.SIGNATURES_DIR)
        self.user_dir = Path(user_dir or paths.USER_SIGNATURES_DIR)
        self.extra_files = [Path(item) for item in extra_files]
        self._lock = threading.RLock()
        self.ruleset = RuleSet()
        self.hashes = HashDatabase()
        self.version = "0"
        self.loaded_at = 0.0
        self.files: list[str] = []
        self.errors: list[str] = []
        self.reload()

    # -- loading -------------------------------------------------------
    def _candidate_files(self) -> list[Path]:
        files: list[Path] = []
        if self.builtin_dir.is_dir():
            files.extend(
                path
                for path in sorted(self.builtin_dir.glob("*.json"))
                if path.name != "trusted_keys.json"
            )
        files.extend(self.extra_files)
        if self.user_dir.is_dir():
            files.extend(sorted(self.user_dir.glob("*.json")))
        unique: list[Path] = []
        seen: set[str] = set()
        for path in files:
            key = str(path.resolve()).lower()
            if key not in seen:
                seen.add(key)
                unique.append(path)
        return unique

    def reload(self) -> dict[str, Any]:
        with self._lock:
            ruleset = RuleSet()
            hashes = HashDatabase()
            errors: list[str] = []
            digest = hashlib.sha256()
            loaded: list[str] = []
            for path in self._candidate_files():
                if not path.is_file():
                    errors.append(f"{path}: not found")
                    continue
                try:
                    raw = path.read_bytes()
                except OSError as exc:
                    errors.append(f"{path}: {exc}")
                    continue
                digest.update(path.name.encode("utf-8"))
                digest.update(raw)
                rules, rule_errors = load_rules(path, source=str(path))
                database, hash_errors = load_hash_database(path, source=str(path))
                for rule in rules:
                    ruleset.add(rule)
                for algorithm, table in database._tables.items():
                    for value, signature in table.items():
                        hashes.add(algorithm, value, signature)
                errors.extend(rule_errors)
                errors.extend(hash_errors)
                loaded.append(str(path))
            ruleset.errors = errors
            ruleset.sources = loaded
            self.ruleset = ruleset
            self.hashes = hashes
            self.errors = errors
            self.files = loaded
            self.version = digest.hexdigest()[:16] if loaded else "0"
            self.loaded_at = time.time()
            return self.stats()

    # -- queries -------------------------------------------------------
    def lookup(self, hashes: dict[str, str]):
        with self._lock:
            return self.hashes.lookup(hashes)

    def evaluate(self, context: RuleContext, limit: int = 60) -> list[RuleMatch]:
        with self._lock:
            return self.ruleset.evaluate(context, limit=limit)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            data = rule_stats(self.ruleset, self.hashes)
            data.update(
                {
                    "version": self.version,
                    "loaded_at": self.loaded_at,
                    "files": list(self.files),
                    "errors": list(self.errors),
                }
            )
            return data

    def __len__(self) -> int:
        with self._lock:
            return len(self.ruleset.rules)
