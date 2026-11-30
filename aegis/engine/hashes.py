"""Streaming file hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable

DEFAULT_ALGORITHMS = ("sha256", "sha1", "md5")
CHUNK_SIZE = 1024 * 1024


def hash_bytes(
    data: bytes, algorithms: Iterable[str] = DEFAULT_ALGORITHMS
) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in algorithms:
        digest = hashlib.new(name)
        digest.update(data)
        out[name] = digest.hexdigest()
    return out


def hash_file(
    path: Path | str,
    algorithms: Iterable[str] = DEFAULT_ALGORITHMS,
    chunk_size: int = CHUNK_SIZE,
) -> dict[str, str]:
    """Hash a file without loading it into memory.

    Raises ``OSError`` if the file cannot be read; callers decide whether that
    is a scan error or a skipped item.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digests = {name: hashlib.new(name) for name in algorithms}
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def verify_hash(path: Path | str, expected: str, algorithm: str = "sha256") -> bool:
    try:
        return hash_file(path, (algorithm,))[algorithm].lower() == expected.lower()
    except (OSError, ValueError):
        return False
