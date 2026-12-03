"""Authenticode helper behaviour on both platforms."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from aegis.engine.authenticode import is_available, is_bad_status, verify_authenticode


class AuthenticodeTests(unittest.TestCase):
    def test_availability_matches_platform(self) -> None:
        self.assertEqual(is_available(), os.name == "nt")

    def test_unsupported_platform_is_unavailable(self) -> None:
        if os.name == "nt":
            self.skipTest("Windows runs the real WinVerifyTrust path")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(b"MZ" + b"\x00" * 64)
            info = verify_authenticode(str(path))
            self.assertFalse(info["available"])
            self.assertEqual(info["status"], "unavailable")

    def test_bad_status_classification(self) -> None:
        self.assertTrue(is_bad_status("bad-digest"))
        self.assertTrue(is_bad_status("untrusted-chain"))
        self.assertFalse(is_bad_status("valid"))
        self.assertFalse(is_bad_status("no-signature"))
        self.assertFalse(is_bad_status("expired"))

    def test_missing_file_is_reported(self) -> None:
        if os.name != "nt":
            self.skipTest("file check happens inside WinVerifyTrust path")
        info = verify_authenticode(str(Path(tempfile.gettempdir()) / "does-not-exist-aegis.exe"))
        self.assertEqual(info["status"], "file-error")


if __name__ == "__main__":
    unittest.main()
