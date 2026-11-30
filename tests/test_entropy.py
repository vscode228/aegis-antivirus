"""Entropy helpers."""

from __future__ import annotations

import unittest

from aegis.engine.entropy import (
    byte_histogram,
    chunk_entropy,
    entropy_level,
    is_likely_packed,
    shannon_entropy,
)


class EntropyTests(unittest.TestCase):
    def test_empty_is_zero(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)

    def test_single_symbol_is_zero(self) -> None:
        self.assertEqual(shannon_entropy(b"A" * 4096), 0.0)

    def test_two_symbols_is_one_bit(self) -> None:
        self.assertAlmostEqual(shannon_entropy(b"AB" * 100), 1.0, places=6)

    def test_uniform_bytes_is_eight_bits(self) -> None:
        data = bytes(range(256))
        self.assertAlmostEqual(shannon_entropy(data), 8.0, places=6)

    def test_histogram_sums_to_length(self) -> None:
        data = b"aabbcc" + bytes(range(16))
        hist = byte_histogram(data)
        self.assertEqual(len(hist), 256)
        self.assertEqual(sum(hist), len(data))
        self.assertEqual(hist[ord("a")], 2)

    def test_levels(self) -> None:
        self.assertEqual(entropy_level(7.9), "very_high")
        self.assertEqual(entropy_level(7.0), "high")
        self.assertEqual(entropy_level(6.5), "elevated")
        self.assertEqual(entropy_level(3.0), "normal")

    def test_packed_threshold(self) -> None:
        self.assertTrue(is_likely_packed(7.2))
        self.assertFalse(is_likely_packed(7.19))
        self.assertTrue(is_likely_packed(7.0, threshold=7.0))

    def test_chunk_entropy(self) -> None:
        chunks = chunk_entropy(b"A" * 100 + bytes(range(256)), chunk_size=100)
        self.assertEqual(len(chunks), 4)
        self.assertEqual(chunks[0], 0.0)
        self.assertGreater(chunks[1], 6.0)

    def test_chunk_size_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            chunk_entropy(b"data", chunk_size=0)


if __name__ == "__main__":
    unittest.main()
