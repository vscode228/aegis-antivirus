"""String and IOC extraction."""

from __future__ import annotations

import unittest

from aegis.engine.strings import count_iocs, extract_iocs, extract_strings


class StringExtractionTests(unittest.TestCase):
    def test_ascii_strings(self) -> None:
        data = b"\x00\x01hello\x00world!\x00\xff"
        self.assertEqual(extract_strings(data), ["hello", "world!"])

    def test_min_length(self) -> None:
        data = b"abc\x00abcd\x00abcde"
        self.assertEqual(extract_strings(data, min_length=4), ["abcd", "abcde"])

    def test_unicode_strings(self) -> None:
        data = "secret".encode("utf-16le")
        self.assertEqual(extract_strings(data), ["secret"])

    def test_unicode_can_be_disabled(self) -> None:
        data = "secret".encode("utf-16le")
        self.assertEqual(extract_strings(data, unicode=False), [])

    def test_duplicates_removed(self) -> None:
        self.assertEqual(extract_strings(b"hello\x00hello\x00"), ["hello"])

    def test_limit(self) -> None:
        data = b"\x00".join(f"word{index}".encode() for index in range(50))
        self.assertEqual(len(extract_strings(data, limit=5)), 5)

    def test_min_length_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            extract_strings(b"data", min_length=0)


class IocTests(unittest.TestCase):
    def test_common_indicators(self) -> None:
        strings = [
            "http://evil.example.com/payload.bin",
            "192.168.1.10",
            "user@example.org",
            "malware.ru",
            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
            r"C:\Windows\System32\cmd.exe",
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            "A" * 100,
        ]
        iocs = extract_iocs(strings)
        self.assertIn("http://evil.example.com/payload.bin", iocs["urls"])
        self.assertIn("192.168.1.10", iocs["ips"])
        self.assertIn("user@example.org", iocs["emails"])
        self.assertIn("malware.ru", iocs["domains"])
        self.assertTrue(iocs["registry"])
        self.assertTrue(iocs["paths"])
        self.assertIn("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", iocs["wallets"])
        self.assertTrue(iocs["base64"])

    def test_invalid_ipv4_rejected(self) -> None:
        iocs = extract_iocs(["999.999.999.999"])
        self.assertEqual(iocs["ips"], [])

    def test_empty_input(self) -> None:
        iocs = extract_iocs([])
        self.assertEqual(count_iocs(iocs), 0)

    def test_deduplicates(self) -> None:
        iocs = extract_iocs(["http://a.example/x", "http://a.example/x"])
        self.assertEqual(iocs["urls"], ["http://a.example/x"])


if __name__ == "__main__":
    unittest.main()
