"""VirusTotal response parsing and hash-only lookup guards."""

from __future__ import annotations

import io
import unittest
import urllib.error
from unittest import mock

from aegis import reputation

HASH = "a" * 64


def vt_response(malicious: int, suspicious: int, harmless: int = 60) -> dict:
    return {
        "data": {
            "id": HASH,
            "attributes": {
                "meaningful_name": "sample.exe",
                "type_description": "Win32 EXE",
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": 5,
                    "timeout": 0,
                },
                "popular_threat_classification": {
                    "suggested_threat_label": "trojan.test/family"
                },
                "tags": ["pe", "exe"],
            },
        }
    }


class ReputationParsingTests(unittest.TestCase):
    def test_valid_sha256(self) -> None:
        self.assertTrue(reputation.valid_sha256(HASH))
        self.assertTrue(reputation.valid_sha256(HASH.upper()))
        self.assertFalse(reputation.valid_sha256("a" * 63))
        self.assertFalse(reputation.valid_sha256("z" * 64))
        self.assertFalse(reputation.valid_sha256(""))

    def test_parse_malicious(self) -> None:
        result = reputation.parse_virustotal(vt_response(10, 2), HASH)
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["score"], 90)
        self.assertEqual(result["malicious"], 10)
        self.assertEqual(result["name"], "sample.exe")
        self.assertEqual(result["threat"], "trojan.test/family")
        self.assertIn("exe", result["tags"])

    def test_parse_suspicious(self) -> None:
        result = reputation.parse_virustotal(vt_response(1, 1), HASH)
        self.assertEqual(result["verdict"], "suspicious")
        self.assertEqual(result["score"], 55)

    def test_parse_clean(self) -> None:
        result = reputation.parse_virustotal(vt_response(0, 0), HASH)
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["score"], 0)

    def test_parse_empty_is_unknown(self) -> None:
        result = reputation.parse_virustotal({}, HASH)
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["total"], 0)

    def test_unknown_result(self) -> None:
        result = reputation.unknown_result(HASH)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["verdict"], "unknown")
        self.assertEqual(result["sha256"], HASH)


class ReputationLookupTests(unittest.TestCase):
    def test_missing_key_is_rejected(self) -> None:
        with self.assertRaises(reputation.ReputationError):
            reputation.lookup_hash("", HASH)

    def test_bad_hash_is_rejected(self) -> None:
        with self.assertRaises(reputation.ReputationError):
            reputation.lookup_hash("key", "short")

    def test_check_target_requires_file_or_hash(self) -> None:
        with self.assertRaises(reputation.ReputationError):
            reputation.check_target("definitely-not-a-file-or-hash", "key")

    def test_404_returns_unknown(self) -> None:
        error = urllib.error.HTTPError(
            "https://example.invalid", 404, "not found", {}, io.BytesIO(b"")
        )
        with mock.patch.object(
            reputation.urllib.request, "urlopen", side_effect=error
        ):
            result = reputation.lookup_hash("key", HASH)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["verdict"], "unknown")

    def test_401_is_reported(self) -> None:
        error = urllib.error.HTTPError(
            "https://example.invalid", 401, "unauthorized", {}, io.BytesIO(b"")
        )
        with mock.patch.object(
            reputation.urllib.request, "urlopen", side_effect=error
        ):
            with self.assertRaises(reputation.ReputationError):
                reputation.lookup_hash("key", HASH)

    def test_successful_lookup(self) -> None:
        response = mock.MagicMock()
        response.read.return_value = (
            b'{"data": {"id": "' + HASH.encode() + b'", "attributes": '
            b'{"last_analysis_stats": {"malicious": 4, "suspicious": 0, '
            b'"harmless": 10, "undetected": 1, "timeout": 0}}}}'
        )
        response.__enter__.return_value = response
        with mock.patch.object(
            reputation.urllib.request, "urlopen", return_value=response
        ):
            result = reputation.lookup_hash("key", HASH)
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["malicious"], 4)


if __name__ == "__main__":
    unittest.main()
