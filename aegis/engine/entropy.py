"""Shannon entropy helpers used to spot packed and encrypted payloads."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Return entropy in bits per byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def byte_histogram(data: bytes) -> list[int]:
    """256-bin histogram, handy for tests and future visualisations."""
    hist = [0] * 256
    for byte in data:
        hist[byte] += 1
    return hist


def entropy_level(value: float) -> str:
    if value >= 7.5:
        return "very_high"
    if value >= 7.0:
        return "high"
    if value >= 6.0:
        return "elevated"
    return "normal"


def is_likely_packed(value: float, threshold: float = 7.2) -> bool:
    return value >= threshold


def chunk_entropy(data: bytes, chunk_size: int = 4096) -> list[float]:
    """Entropy per chunk; useful to find a single encrypted section blob."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    return [
        shannon_entropy(data[i : i + chunk_size])
        for i in range(0, len(data), chunk_size)
    ]
