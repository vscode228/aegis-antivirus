"""Quarantine: move a detected file to an isolated, obfuscated storage.

The payload is XOR-obfuscated with a random key kept in the database. This is
*not* encryption and is not meant to resist a determined attacker; it stops
casual inspection, accidental execution and simple signature re-use. Document
this honestly in security notes.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

from .db import Storage
from .models import Finding
from .paths import QUARANTINE_DIR

CHUNK = 1024 * 1024


def _safe_basename(name: str) -> str:
    base = os.path.basename(name.replace("/", "\\")).strip()
    base = "".join(ch for ch in base if ch.isprintable() and ch not in '\\/:*?"<>|')
    base = base.strip(". ")
    if not base:
        base = "file"
    if len(base) > 60:
        stem, dot, suffix = base.rpartition(".")
        if dot and len(suffix) <= 10:
            base = stem[: 60 - len(suffix) - 1] + "." + suffix
        else:
            base = base[:60]
    return base


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("empty quarantine key")
    length = len(key)
    return bytes(byte ^ key[index % length] for index, byte in enumerate(data))


class Quarantine:
    def __init__(self, storage: Storage, directory: Path | str = QUARANTINE_DIR):
        self.storage = storage
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._key = self._load_key()

    # -- key -----------------------------------------------------------
    def _load_key(self) -> bytes:
        existing = self.storage.get_meta("quarantine_key", "")
        if existing:
            try:
                key = bytes.fromhex(existing)
            except ValueError:
                key = b""
            if len(key) >= 16:
                return key
        key = os.urandom(32)
        self.storage.set_meta("quarantine_key", key.hex())
        return key

    # -- helpers -------------------------------------------------------
    def _xor_stream(self, source: Path, target: Path) -> None:
        key = self._key
        length = len(key)
        with open(source, "rb") as src, open(target, "wb") as dst:
            offset = 0
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                dst.write(
                    bytes(
                        byte ^ key[(offset + index) % length]
                        for index, byte in enumerate(chunk)
                    )
                )
                offset += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())

    def _xor_hash(self, source: Path, algorithm: str = "sha256") -> str:
        digest = hashlib.new(algorithm)
        key = self._key
        length = len(key)
        with open(source, "rb") as handle:
            offset = 0
            while True:
                chunk = handle.read(CHUNK)
                if not chunk:
                    break
                digest.update(
                    bytes(
                        byte ^ key[(offset + index) % length]
                        for index, byte in enumerate(chunk)
                    )
                )
                offset += len(chunk)
        return digest.hexdigest()

    # -- public API ----------------------------------------------------
    def quarantine_file(
        self,
        path: Path | str,
        threat_name: str,
        *,
        severity: str = "high",
        sha256: str = "",
        findings: Iterable[Finding] | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        source = Path(path)
        if not source.is_file():
            raise FileNotFoundError(f"file not found: {source}")
        with self._lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            size = source.stat().st_size
            if not sha256:
                digest = hashlib.sha256()
                with open(source, "rb") as handle:
                    for chunk in iter(lambda: handle.read(CHUNK), b""):
                        digest.update(chunk)
                sha256 = digest.hexdigest()
            stored_name = (
                f"{int(time.time())}-{uuid.uuid4().hex[:8]}-{_safe_basename(source.name)}.qtn"
            )
            destination = self.directory / stored_name
            temporary = self.directory / (stored_name + ".tmp")
            try:
                self._xor_stream(source, temporary)
                if self._xor_hash(temporary) != sha256.lower():
                    raise ValueError("quarantine verification failed")
                temporary.replace(destination)
            except Exception:
                temporary.unlink(missing_ok=True)
                destination.unlink(missing_ok=True)
                raise

            payload = [
                f.to_dict() if hasattr(f, "to_dict") else dict(f)
                for f in (findings or [])
            ]
            item_id = self.storage.add_quarantine(
                original_path=str(source.absolute()),
                stored_name=stored_name,
                sha256=sha256.lower(),
                size=size,
                threat_name=threat_name,
                severity=severity,
                findings=payload,
                note=note,
            )
            try:
                source.unlink()
            except OSError:
                # Could not remove the original (running process, ACL). Undo.
                destination.unlink(missing_ok=True)
                self.storage.mark_deleted(item_id)
                raise
            item = self.storage.get_quarantine(item_id)
            assert item is not None
            return item

    def _target_for_restore(self, original: Path, overwrite: bool) -> Path:
        if overwrite or not original.exists():
            return original
        stem, suffix = original.stem, original.suffix
        for index in range(1, 1000):
            candidate = original.with_name(f"{stem} (restored {index}){suffix}")
            if not candidate.exists():
                return candidate
        raise FileExistsError(f"cannot find a free name for {original}")

    def restore(
        self,
        item_id: int,
        target: Path | str | None = None,
        *,
        overwrite: bool = False,
    ) -> Path:
        with self._lock:
            item = self.storage.get_quarantine(item_id)
            if not item:
                raise KeyError(f"quarantine item {item_id} not found")
            if item.get("status") != "active":
                raise ValueError(f"quarantine item {item_id} is {item.get('status')}")
            stored = self.directory / item["stored_name"]
            if not stored.is_file():
                raise FileNotFoundError(f"stored payload missing: {stored}")

            original = Path(item["original_path"])
            destination = Path(target) if target else self._target_for_restore(
                original, overwrite
            )
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(
                destination.name + f".restore-{uuid.uuid4().hex[:6]}.tmp"
            )
            try:
                self._xor_stream(stored, temporary)
                if self._xor_hash(stored) != item["sha256"].lower():
                    raise ValueError("restored payload failed hash verification")
                if overwrite:
                    os.replace(temporary, destination)
                else:
                    if destination.exists():
                        raise FileExistsError(str(destination))
                    temporary.rename(destination)
            except Exception:
                temporary.unlink(missing_ok=True)
                raise
            self.storage.mark_restored(item_id)
            stored.unlink(missing_ok=True)
            return destination

    def delete(self, item_id: int, *, secure: bool = True) -> bool:
        with self._lock:
            item = self.storage.get_quarantine(item_id)
            if not item:
                return False
            stored = self.directory / item["stored_name"]
            if stored.is_file() and secure:
                try:
                    size = stored.stat().st_size
                    with open(stored, "r+b") as handle:
                        remaining = size
                        while remaining > 0:
                            block = min(CHUNK, remaining)
                            handle.write(os.urandom(block))
                            remaining -= block
                        handle.flush()
                        os.fsync(handle.fileno())
                except OSError:
                    pass
            stored.unlink(missing_ok=True)
            self.storage.mark_deleted(item_id)
            return True

    def verify(self, item_id: int) -> bool:
        item = self.storage.get_quarantine(item_id)
        if not item:
            return False
        stored = self.directory / item["stored_name"]
        if not stored.is_file():
            return False
        try:
            return self._xor_hash(stored) == item["sha256"].lower()
        except OSError:
            return False

    def purge_expired(self, days: int | None = None) -> int:
        days = 30 if days is None else max(1, int(days))
        removed = 0
        for item in self.storage.purge_quarantine(older_than_days=days):
            if self.delete(item["id"], secure=True):
                removed += 1
        return removed

    def stats(self) -> dict[str, Any]:
        items = self.storage.list_quarantine(active_only=True, limit=10000)
        return {
            "active": len(items),
            "bytes": sum(int(item.get("size") or 0) for item in items),
            "directory": str(self.directory),
        }
