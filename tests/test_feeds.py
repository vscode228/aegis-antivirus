"""Feed parsers, NSRL import, IOC matching and hash-rule generation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis import feeds
from aegis.config import Settings
from aegis.db import Storage
from aegis.scanner import ScanOptions, Scanner
from aegis.signatures import SignatureStore

URLHAUS = """\
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
1,2026-12-01 10:00:00,http://evil.example/payload.exe,online,2026-12-01,malware_download,exe,http://urlhaus.example/1,analyst
"""

FEODO = """\
# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware
2026-12-01 10:00:00,203.0.113.7,443,online,2026-12-01,TestBot
"""

THREATFOX = """\
# first_seen_utc,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,malware_printable,confidence_level,reporter
2026-12-01 10:00:00,1,evil.example,domain,payload_delivery,1,TestLoader,90,analyst
2026-12-01 10:00:00,2,198.51.100.9:443,ip:port,c2,2,TestBot,80,analyst
2026-12-01 10:00:00,3,http://bad.example/a.exe,url,payload_delivery,3,TestLoader,75,analyst
"""

NSRL = """\
"SHA-256","SHA-1","MD5","FileName"
"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bbbb","cccc","clean.txt"
"not-a-hash","dddd","eeee","bad.txt"
"""


class FeedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.storage = Storage(self.root / "feeds.db")

    def tearDown(self) -> None:
        self.storage.close()
        self._temp.cleanup()

    def test_parsers(self) -> None:
        urlhaus = feeds.parse_urlhaus(URLHAUS)
        self.assertIn(("url", "http://evil.example/payload.exe", "malware_download exe"), urlhaus)
        self.assertIn(("domain", "evil.example", "malware_download exe"), urlhaus)

        feodo = feeds.parse_feodo(FEODO)
        self.assertIn(("ip", "203.0.113.7", "TestBot port 443"), feodo)

        fox = feeds.parse_threatfox(THREATFOX)
        self.assertIn(("domain", "evil.example", "TestLoader payload_delivery confidence 90"), fox)
        self.assertIn(("ip", "198.51.100.9", "TestBot c2 confidence 80"), fox)
        self.assertIn(("url", "http://bad.example/a.exe", "TestLoader payload_delivery confidence 75"), fox)

    def test_import_sets_state(self) -> None:
        count = feeds.import_ioc_text(self.storage, URLHAUS, source="urlhaus")
        self.assertEqual(count, 2)
        self.assertEqual(self.storage.ioc_stats(), {"domain": 1, "url": 1})
        states = {item["name"]: item for item in self.storage.list_feed_states()}
        self.assertEqual(states["urlhaus"]["status"], "ok")
        self.assertEqual(states["urlhaus"]["count"], 2)

    def test_nsrl_import(self) -> None:
        path = self.root / "NSRLFile.csv"
        path.write_text(NSRL, encoding="utf-8")
        count = feeds.import_nsrl(self.storage, path)
        self.assertEqual(count, 1)
        self.assertTrue(self.storage.is_allowed("a" * 64))
        self.assertEqual(self.storage.count_allow("nsrl"), 1)
        self.assertFalse(self.storage.is_allowed("f" * 64))

    def test_scanner_reports_ioc_match(self) -> None:
        self.storage.replace_iocs(
            "urlhaus", [("domain", "evil.example", "malware_download")]
        )
        sample = self.root / "sample.txt"
        sample.write_text("Download http://evil.example/payload.exe now", encoding="utf-8")
        scanner = Scanner(self.storage, SignatureStore())
        options = ScanOptions.from_settings(
            Settings(), use_cache=False, auto_quarantine=False, scan_archives=False
        )
        result = scanner.scan_file(str(sample), options)
        self.assertIn("IOC-MATCH", {item.rule_id for item in result.findings})
        self.assertEqual(result.verdict, "suspicious")

    def test_malwarebazaar_hash_rules(self) -> None:
        target = self.root / "malwarebazaar.json"
        count = feeds.write_hash_rules(
            [
                {
                    "sha256_hash": "b" * 64,
                    "signature": "Test.Family",
                },
                {"sha256_hash": "bad", "signature": "ignored"},
            ],
            target,
        )
        self.assertEqual(count, 1)
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertIn("b" * 64, data["hashes"]["sha256"])

    def test_malwarebazaar_payload(self) -> None:
        body = feeds._mb_payload(
            "recent_detections", hours=24, empty="", selector="time"
        )
        self.assertIn(b"query=recent_detections", body)
        self.assertIn(b"hours=24", body)
        self.assertIn(b"selector=time", body)
        self.assertNotIn(b"empty", body)

    def test_parse_malwarebazaar_all_hashes(self) -> None:
        items = [
            {
                "sha256_hash": "a" * 64,
                "sha1_hash": "b" * 40,
                "md5_hash": "c" * 32,
                "imphash": "d" * 32,
                "signature": "Test.Family",
                "tags": ["exe", "loader"],
                "file_type": "exe",
                "file_name": "sample.exe",
                "cscb_listed": True,
                "cscb_reason": "abused certificate",
                "code_sign_subject": "CN=Test",
            }
        ]
        parsed = feeds.parse_malwarebazaar(items)
        for algorithm, digest in (
            ("sha256", "a" * 64),
            ("sha1", "b" * 40),
            ("md5", "c" * 32),
            ("imphash", "d" * 32),
        ):
            self.assertIn(digest, parsed["hashes"][algorithm])
        self.assertEqual(parsed["families"], ["Test.Family"])
        self.assertIn("loader", parsed["tags"])
        self.assertEqual(parsed["cscb"][0]["subject"], "CN=Test")

    def test_write_hash_rules_includes_imphash(self) -> None:
        target = self.root / "mb-full.json"
        count = feeds.write_hash_rules(
            [
                {
                    "sha256_hash": "e" * 64,
                    "md5_hash": "f" * 32,
                    "imphash": "1" * 32,
                    "signature": "Full.Family",
                }
            ],
            target,
        )
        self.assertEqual(count, 3)
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertIn("1" * 32, data["hashes"]["imphash"])
        self.assertIn("f" * 32, data["hashes"]["md5"])


if __name__ == "__main__":
    unittest.main()
