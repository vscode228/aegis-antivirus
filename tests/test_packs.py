"""Signed pack verification and installation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis import packs
from aegis.db import Storage
from aegis.signatures import SignatureStore

SEED = b"\x42" * 32

PAYLOAD = {
    "format": packs.PACK_FORMAT,
    "name": "test-pack",
    "version": "2026.12.03",
    "description": "Synthetic signed pack",
    "rules": [
        {
            "id": "PACK-TEST-001",
            "name": "Pack test rule",
            "severity": "high",
            "score": 55,
            "scope": "strings",
            "description": "Synthetic rule installed from a signed pack.",
            "technique": "T1204",
            "all": ["string:aegis-pack-synthetic"],
        }
    ],
    "hashes": {
        "sha256": {
            "c" * 64: {
                "name": "Pack.Hash",
                "severity": "critical",
                "score": 100,
                "description": "Hash from a signed pack.",
                "technique": "T1204",
            }
        }
    },
    "iocs": [
        {"kind": "domain", "value": "pack.example", "note": "signed pack test"}
    ],
}


class PackTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.storage = Storage(self.root / "packs.db")

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def test_verify_and_install(self) -> None:
        from aegis import ed25519

        signed = packs.build_pack(PAYLOAD, SEED)
        public = ed25519.public_key(SEED)
        self.assertEqual(packs.verify_pack(signed, [public]), PAYLOAD)

        target = self.root / "signatures"
        result = packs.install_pack(
            signed, self.storage, signatures_dir=target, keys=[public]
        )
        self.assertEqual(result["name"], "test-pack")
        self.assertTrue(Path(result["path"]).is_file())
        self.assertEqual(self.storage.ioc_stats().get("domain"), 1)

        store = SignatureStore(builtin_dir=self.root / "empty", user_dir=target)
        ids = {rule.id for rule in store.ruleset.rules}
        self.assertIn("PACK-TEST-001", ids)
        self.assertIsNotNone(store.hashes.lookup({"sha256": "c" * 64}))

    def test_untrusted_signature_is_rejected(self) -> None:
        signed = packs.build_pack(PAYLOAD, SEED)
        with self.assertRaises(packs.PackError):
            packs.verify_pack(signed, [b"\x01" * 32])

    def test_tampered_payload_is_rejected(self) -> None:
        from aegis import ed25519

        signed = packs.build_pack(PAYLOAD, SEED)
        signed["payload"] = dict(PAYLOAD)
        signed["payload"]["version"] = "evil"
        with self.assertRaises(packs.PackError):
            packs.verify_pack(signed, [ed25519.public_key(SEED)])

    def test_malformed_pack_is_rejected(self) -> None:
        with self.assertRaises(packs.PackError):
            packs.verify_pack({"payload": {"format": "other"}, "signature": ""}, [b"\x00" * 32])


if __name__ == "__main__":
    unittest.main()
