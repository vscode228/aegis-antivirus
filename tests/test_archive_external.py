"""Optional 7z/RAR archive support.

The real packages are not required: fakes are injected into ``sys.modules`` so
the integration logic is covered on every CI platform.
"""

from __future__ import annotations

import io
import sys
import unittest

from aegis.engine import archive


SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32
RAR_MAGIC = b"Rar!\x1a\x07\x00" + b"\x00" * 32


class _FakeBuffer(io.BytesIO):
    pass


class _FakeSevenZipFile:
    def __init__(self, path: str, mode: str = "r") -> None:
        self.path = path

    def __enter__(self) -> "_FakeSevenZipFile":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def getnames(self) -> list[str]:
        return ["setup.exe", "docs/readme.txt", "run.ps1"]

    def needs_password(self) -> bool:
        return False

    def read(self, targets: list[str] | None = None) -> dict[str, io.BytesIO]:
        return {
            name: _FakeBuffer(b"MZ synthetic payload")
            for name in (targets or [])
        }


class _FakePy7zr:
    SevenZipFile = _FakeSevenZipFile


class _FakeRarInfo:
    def __init__(self, filename: str, size: int) -> None:
        self.filename = filename
        self.file_size = size
        self.compress_size = max(1, size // 2)

    def isdir(self) -> bool:
        return False

    def needs_password(self) -> bool:
        return False


class _FakeRarFile:
    def __init__(self, path: str) -> None:
        self.path = path

    def __enter__(self) -> "_FakeRarFile":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def infolist(self) -> list[_FakeRarInfo]:
        return [
            _FakeRarInfo("installer.exe", 2048),
            _FakeRarInfo("notes.txt", 64),
        ]

    def read(self, info: _FakeRarInfo) -> bytes:
        return b"MZ synthetic rar payload"


class _FakeRarfile:
    RarFile = _FakeRarFile


class OptionalArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = {name: sys.modules.get(name) for name in ("py7zr", "rarfile")}

    def tearDown(self) -> None:
        for name, value in self._saved.items():
            if value is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value

    def test_7z_without_package_is_unsupported(self) -> None:
        sys.modules["py7zr"] = None  # type: ignore[assignment]
        report = archive.inspect_archive(SEVEN_ZIP_MAGIC, label="sample.7z")
        self.assertEqual(report.kind, "7z")
        self.assertIn("ARCH-UNSUPPORTED", {f.rule_id for f in report.findings})

    def test_7z_with_fake_package_is_inspected(self) -> None:
        sys.modules["py7zr"] = _FakePy7zr()  # type: ignore[assignment]
        report = archive.inspect_archive(SEVEN_ZIP_MAGIC, label="sample.7z")
        self.assertEqual(report.entries, 3)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("ARCH-EXECUTABLE", ids)
        self.assertIn("ARCH-SCRIPT", ids)
        names = {name for name, _ in report.nested}
        self.assertIn("setup.exe", names)
        self.assertNotIn("ARCH-UNSUPPORTED", ids)

    def test_rar_without_package_is_unsupported(self) -> None:
        sys.modules["rarfile"] = None  # type: ignore[assignment]
        report = archive.inspect_archive(RAR_MAGIC, label="sample.rar")
        self.assertEqual(report.kind, "rar")
        self.assertIn("ARCH-UNSUPPORTED", {f.rule_id for f in report.findings})

    def test_rar_with_fake_package_is_inspected(self) -> None:
        sys.modules["rarfile"] = _FakeRarfile()  # type: ignore[assignment]
        report = archive.inspect_archive(RAR_MAGIC, label="sample.rar")
        self.assertEqual(report.entries, 2)
        self.assertIn("ARCH-EXECUTABLE", {f.rule_id for f in report.findings})
        self.assertEqual([name for name, _ in report.nested], ["installer.exe"])


if __name__ == "__main__":
    unittest.main()
