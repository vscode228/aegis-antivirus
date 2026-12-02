"""ZIP inspection and archive format detection."""

from __future__ import annotations

import io
import unittest
import zipfile

from aegis.engine.archive import detect_archive, inspect_archive


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def finding_ids(report) -> set[str]:
    return {finding.rule_id for finding in report.findings}


class DetectTests(unittest.TestCase):
    def test_signatures(self) -> None:
        self.assertEqual(detect_archive(make_zip({"a.txt": b"x"})), "zip")
        self.assertEqual(detect_archive(b"Rar!\x1a\x07\x00rest"), "rar")
        self.assertEqual(detect_archive(b"7z\xbc\xaf\x27\x1crest"), "7z")
        self.assertEqual(detect_archive(b"\x1f\x8b\x08rest"), "gzip")
        self.assertEqual(detect_archive(b"MSCFrest"), "cab")
        self.assertEqual(detect_archive(b"BZrest"), "bzip2")
        self.assertEqual(detect_archive(b"\xfd7zXZ\x00rest"), "xz")

    def test_tar_and_iso(self) -> None:
        tar = bytearray(600)
        tar[257:262] = b"ustar"
        self.assertEqual(detect_archive(bytes(tar)), "tar")
        iso = bytearray(0x8008)
        iso[0x8001:0x8006] = b"CD001"
        self.assertEqual(detect_archive(bytes(iso)), "iso")

    def test_plain_data(self) -> None:
        self.assertEqual(detect_archive(b"hello world"), "")


class InspectTests(unittest.TestCase):
    def test_clean_zip(self) -> None:
        report = inspect_archive(make_zip({"hello.txt": b"hello"}))
        self.assertTrue(report.is_archive)
        self.assertEqual(report.kind, "zip")
        self.assertEqual(report.entries, 1)
        self.assertEqual(report.total_uncompressed, 5)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.nested, [])

    def test_executable_is_nested(self) -> None:
        payload = b"MZ" + b"\x00" * 64
        report = inspect_archive(make_zip({"setup.exe": payload}))
        self.assertIn("ARCH-EXECUTABLE", finding_ids(report))
        self.assertEqual(len(report.nested), 1)
        self.assertEqual(report.nested[0][0], "setup.exe")
        self.assertEqual(report.nested[0][1], payload)

    def test_nested_can_be_disabled(self) -> None:
        report = inspect_archive(
            make_zip({"setup.exe": b"MZ" + b"\x00" * 64}), extract_nested=False
        )
        self.assertEqual(report.nested, [])

    def test_path_traversal(self) -> None:
        report = inspect_archive(make_zip({"../evil.exe": b"MZ"}))
        self.assertIn("ARCH-TRAVERSAL", finding_ids(report))

    def test_too_many_entries(self) -> None:
        data = make_zip({"a.txt": b"a", "b.txt": b"b"})
        report = inspect_archive(data, max_entries=1)
        self.assertIn("ARCH-TOO-MANY", finding_ids(report))

    def test_zip_bomb(self) -> None:
        report = inspect_archive(
            make_zip({"huge.bin": b"\x00" * (10 * 1024 * 1024)}),
            max_uncompressed_mb=1,
        )
        self.assertIn("ARCH-BOMB", finding_ids(report))

    def test_source_archive_is_not_executable_drop(self) -> None:
        report = inspect_archive(
            make_zip(
                {
                    "src/main.py": b"print('hello')",
                    "src/app.js": b"console.log('hello')",
                    "README.md": b"# project",
                }
            )
        )
        self.assertNotIn("ARCH-EXECUTABLE", finding_ids(report))
        self.assertIn("ARCH-SCRIPT", finding_ids(report))
        executable = [f for f in report.findings if f.rule_id == "ARCH-EXECUTABLE"]
        self.assertEqual(executable, [])

    def test_executables_are_reported_once(self) -> None:
        report = inspect_archive(
            make_zip(
                {
                    "a.exe": b"MZ" + b"\x00" * 16,
                    "b.exe": b"MZ" + b"\x00" * 16,
                    "c.dll": b"MZ" + b"\x00" * 16,
                }
            ),
            extract_nested=False,
        )
        executable = [f for f in report.findings if f.rule_id == "ARCH-EXECUTABLE"]
        self.assertEqual(len(executable), 1)
        self.assertIn("3", executable[0].description)

    def test_normal_large_archive_is_not_a_bomb(self) -> None:
        payload = bytes(range(256)) * (48 * 1024)
        report = inspect_archive(
            make_zip({"game/data.bin": payload}), max_uncompressed_mb=512
        )
        self.assertNotIn("ARCH-BOMB", finding_ids(report))
        self.assertNotIn("ARCH-LARGE", finding_ids(report))

    def test_unsupported_format(self) -> None:
        report = inspect_archive(b"Rar!\x1a\x07\x00rest")
        self.assertTrue(report.is_archive)
        self.assertEqual(report.kind, "rar")
        self.assertIn("ARCH-UNSUPPORTED", finding_ids(report))

    def test_broken_zip(self) -> None:
        report = inspect_archive(b"PK\x03\x04this is not a zip")
        self.assertTrue(report.is_archive)
        self.assertTrue(report.error)
        self.assertIn("ARCH-BROKEN", finding_ids(report))

    def test_non_archive(self) -> None:
        report = inspect_archive(b"plain text")
        self.assertFalse(report.is_archive)
        self.assertEqual(report.findings, [])

    def test_report_serialisation(self) -> None:
        report = inspect_archive(make_zip({"setup.exe": b"MZ"}))
        payload = report.to_dict()
        self.assertEqual(payload["kind"], "zip")
        self.assertEqual(payload["nested"], ["setup.exe"])
        self.assertTrue(payload["findings"])


if __name__ == "__main__":
    unittest.main()
