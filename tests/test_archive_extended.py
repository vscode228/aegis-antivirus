"""Tests for extended archive support (tar, gzip, bzip2, xz)."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import unittest

from aegis.engine.archive import detect_archive, inspect_archive


def make_tar(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


class ExtendedArchiveTests(unittest.TestCase):
    def test_detect_formats(self) -> None:
        self.assertEqual(detect_archive(gzip.compress(b"x")), "gzip")
        self.assertEqual(detect_archive(bz2.compress(b"x")), "bzip2")
        self.assertEqual(detect_archive(lzma.compress(b"x")), "xz")
        self.assertEqual(detect_archive(make_tar({"a.txt": b"x"})), "tar")
        self.assertEqual(detect_archive(b"Rar!\x1a\x07\x00"), "rar")

    def test_gzip_executable(self) -> None:
        data = gzip.compress(b"MZ" + b"\x90" * 64)
        report = inspect_archive(data, label="malware.exe.gz")
        self.assertEqual(report.kind, "gzip")
        rules = {finding.rule_id for finding in report.findings}
        self.assertIn("ARCH-EXECUTABLE", rules)
        self.assertEqual([name for name, _ in report.nested], ["malware.exe"])

    def test_bzip2_plain_text(self) -> None:
        report = inspect_archive(bz2.compress(b"hello" * 100), label="notes.txt.bz2")
        self.assertEqual(report.kind, "bzip2")
        self.assertEqual(report.entries, 1)
        self.assertGreater(report.total_uncompressed, 0)

    def test_xz_plain_text(self) -> None:
        report = inspect_archive(lzma.compress(b"hello" * 100), label="notes.txt.xz")
        self.assertEqual(report.kind, "xz")
        self.assertEqual(report.entries, 1)

    def test_tar_traversal_and_executable(self) -> None:
        data = make_tar({"../evil.exe": b"MZ", "docs/readme.txt": b"ok"})
        report = inspect_archive(data, label="bundle.tar")
        rules = {finding.rule_id for finding in report.findings}
        self.assertIn("ARCH-TRAVERSAL", rules)
        self.assertIn("ARCH-EXECUTABLE", rules)
        self.assertIn("../evil.exe", [name for name, _ in report.nested] or [])

    def test_tar_gz_is_inspected(self) -> None:
        inner = make_tar({"run.ps1": b"Write-Host hi"})
        report = inspect_archive(gzip.compress(inner), label="bundle.tar.gz")
        self.assertEqual(report.kind, "tar")
        self.assertEqual(report.entries, 1)
        self.assertIn("ARCH-SCRIPT", {f.rule_id for f in report.findings})
        self.assertEqual(len(report.nested), 1)

    def test_gzip_limit_marks_truncated(self) -> None:
        data = gzip.compress(b"\x00" * (2 * 1024 * 1024))
        report = inspect_archive(
            data, label="huge.bin.gz", max_uncompressed_mb=1
        )
        rules = {finding.rule_id for finding in report.findings}
        self.assertIn("ARCH-TRUNCATED", rules)
        self.assertNotIn("ARCH-BOMB", rules)

    def test_gzip_extreme_ratio_marks_bomb(self) -> None:
        data = gzip.compress(b"\x00" * (10 * 1024 * 1024))
        report = inspect_archive(
            data, label="bomb.bin.gz", max_uncompressed_mb=20
        )
        self.assertIn("ARCH-BOMB", {f.rule_id for f in report.findings})

    def test_unsupported_rar(self) -> None:
        report = inspect_archive(b"Rar!\x1a\x07\x00" + b"\x00" * 32, label="x.rar")
        self.assertEqual(report.kind, "rar")
        self.assertIn("ARCH-UNSUPPORTED", {f.rule_id for f in report.findings})

    def test_broken_gzip(self) -> None:
        report = inspect_archive(b"\x1f\x8bnot really gzip", label="broken.gz")
        self.assertEqual(report.kind, "gzip")
        self.assertIn("ARCH-BROKEN", {f.rule_id for f in report.findings})

    def test_zip_still_works(self) -> None:
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../evil.exe", b"MZ")
        report = inspect_archive(buffer.getvalue(), label="x.zip")
        rules = {finding.rule_id for finding in report.findings}
        self.assertIn("ARCH-TRAVERSAL", rules)
        self.assertIn("ARCH-EXECUTABLE", rules)


if __name__ == "__main__":
    unittest.main()
