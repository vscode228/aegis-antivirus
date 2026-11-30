"""Streaming hash helpers."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from aegis.engine.hashes import hash_bytes, hash_file, verify_hash

ABC = b"abc"
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA1_ABC = "a9993e364706816aba3e25717850c26c9cd0d89d"
MD5_ABC = "900150983cd24fb0d6963f7d28e17f72"


class HashTests(unittest.TestCase):
    def test_known_digests(self) -> None:
        digests = hash_bytes(ABC)
        self.assertEqual(digests["sha256"], SHA256_ABC)
        self.assertEqual(digests["sha1"], SHA1_ABC)
        self.assertEqual(digests["md5"], MD5_ABC)

    def test_subset_of_algorithms(self) -> None:
        digests = hash_bytes(ABC, ("sha256",))
        self.assertEqual(list(digests), ["sha256"])

    def test_file_hashing_matches_memory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(ABC * 1000)
            digests = hash_file(path, chunk_size=7)
            self.assertEqual(digests["sha256"], hashlib.sha256(ABC * 1000).hexdigest())

    def test_verify_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(ABC)
            self.assertTrue(verify_hash(path, SHA256_ABC))
            self.assertTrue(verify_hash(path, SHA256_ABC.upper()))
            self.assertFalse(verify_hash(path, "0" * 64))
            self.assertTrue(verify_hash(path, SHA1_ABC, "sha1"))

    def test_verify_missing_file(self) -> None:
        self.assertFalse(verify_hash("definitely-not-here.bin", SHA256_ABC))

    def test_chunk_size_must_be_positive(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(ABC)
            with self.assertRaises(ValueError):
                hash_file(path, chunk_size=0)


if __name__ == "__main__":
    unittest.main()
