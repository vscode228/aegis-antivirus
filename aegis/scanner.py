"""Scan orchestration: walking targets, analysing files and storing results."""

from __future__ import annotations

import ctypes
import os
import stat
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .config import Settings
from .engine.archive import inspect_archive
from .engine.content import inspect_content
from .engine.authenticode import is_bad_status, verify_authenticode
from .engine.hashes import hash_bytes, hash_file
from .engine.heuristics import EXECUTABLE_EXTENSIONS, evaluate_file
from .engine.pe import parse_pe, pe_rule_text
from .engine.rules import RuleContext
from .engine.strings import extract_iocs, extract_strings
from .models import FileScan, Finding, ScanSummary
from .paths import BASE_DIR, SIGNATURES_DIR
from .yara_engine import YaraEngine

MB = 1024 * 1024
SKIP_NAMES = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
    "dumpstack.log",
}
SKIP_EXTENSIONS = {".tmp", ".etl", ".cache", ".lock"}
MAX_FINDINGS = 80

# Windows keeps catalog signatures outside the PE for many system components,
# so ``pe["signed"]`` is often false even for genuine System32 DLLs.  Files in
# these directories are protected by ACLs and catalog-signed; broad string
# rules must not turn their internal symbol names into verdicts.
SYSTEM_TRUST_DIRS = (
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\winsxs\\",
)
PROGRAM_TRUST_DIRS = (
    "\\program files\\",
    "\\program files (x86)\\",
)


def _trusted_pe_context(path: str, pe: dict[str, Any] | None) -> bool:
    """True when a PE belongs to a trusted Windows installation directory."""
    if not pe or not pe.get("valid"):
        return False
    normalized = path.lower().replace("/", "\\")
    if any(part in normalized for part in SYSTEM_TRUST_DIRS):
        return True
    return bool(pe.get("signed")) and any(
        part in normalized for part in PROGRAM_TRUST_DIRS
    )


def _apply_trust_context(
    findings: list[Finding],
    path: str,
    pe: dict[str, Any] | None,
    signature_status: str = "",
) -> list[Finding]:
    """Keep hard detections, demote weak context in trusted files.

    A file in System32 or Program Files is trusted context.  A file whose
    embedded or catalog signature Windows validated is trusted anywhere.
    Hash, imphash, YARA, IOC and allowlist matches are never demoted; broad
    string/heuristic hits become informational so a signed application cannot
    reach the suspicious threshold on symbol names alone.
    """
    valid_signature = signature_status == "valid"
    if not (_trusted_pe_context(path, pe) or valid_signature):
        return findings
    hard_prefixes = ("SIG-", "YARA-")
    hard_ids = {"IOC-MATCH", "ALLOWLIST", "AUTHENTICODE-BAD"}
    adjusted: list[Finding] = []
    for finding in findings:
        if finding.rule_id.startswith(hard_prefixes) or finding.rule_id in hard_ids:
            adjusted.append(finding)
        elif finding.severity != "info" or finding.score:
            adjusted.append(replace(finding, severity="info", score=0))
        else:
            adjusted.append(finding)
    return adjusted


def _should_check_signature(path: str, pe: dict[str, Any] | None) -> bool:
    """Avoid a WinVerifyTrust call for every unsigned user binary.

    Embedded signatures are cheap to notice from the PE header.  Catalog
    signatures are invisible there, so they are only checked for files in
    Windows/Program Files directories where catalog signing is the norm.
    """
    if not pe or not pe.get("valid"):
        return False
    if pe.get("signed"):
        return True
    normalized = path.lower().replace("/", "\\")
    return any(part in normalized for part in SYSTEM_TRUST_DIRS + PROGRAM_TRUST_DIRS)


SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".py", ".pyw",
}
POWERSHELL_DOWNLOAD_TOKENS = (
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "start-bitstransfer",
    "net.webclient",
)
ENCODED_SCRIPT_MARKERS = (
    "frombase64string",
    "atob(",
    "base64,",
    "-encodedcommand",
    " -enc ",
)


def _apply_binary_noise_context(
    findings: list[Finding],
    *,
    path: str,
    data: bytes,
    pe_valid: bool,
    strings_text: str,
) -> list[Finding]:
    """Drop informational string noise that is meaningless inside binaries.

    Long Base64-looking runs occur in every compiled file (section padding,
    lookup tables).  The rule stays useful for scripts and command lines, so
    only suppress it when there is no script/encoding context.
    """
    if not findings:
        return findings
    suffix = os.path.splitext(path)[1].lower()
    script_context = suffix in SCRIPT_EXTENSIONS
    binary_data = pe_valid or b"\x00" in data[:8192]
    if script_context or not binary_data:
        return findings
    lowered = strings_text.lower()
    if any(marker in lowered for marker in ENCODED_SCRIPT_MARKERS):
        return findings
    return [f for f in findings if f.rule_id != "AEG-EVAS-001"]


def _powershell_script_context(path: str, strings_text: str) -> bool:
    """Detect download APIs in an actual PowerShell script file."""
    if not path.lower().endswith((".ps1", ".psm1")):
        return False
    lowered = strings_text.lower()
    return any(token in lowered for token in POWERSHELL_DOWNLOAD_TOKENS)


ProgressCallback = Callable[[int, str, FileScan], None]


@dataclass
class ScanOptions:
    recursive: bool = True
    max_file_size_mb: int = 128
    deep_analysis_mb: int = 32
    scan_archives: bool = True
    max_archive_entries: int = 5000
    max_archive_mb: int = 512
    use_cache: bool = True
    auto_quarantine: bool = False
    follow_symlinks: bool = False
    excluded_dirs: list[str] = field(default_factory=list)
    excluded_extensions: list[str] = field(default_factory=list)
    malicious_threshold: int = 70
    suspicious_threshold: int = 40
    max_files: int = 0

    @classmethod
    def from_settings(cls, settings: Settings, **overrides: Any) -> "ScanOptions":
        options = cls(
            max_file_size_mb=settings.max_file_size_mb,
            deep_analysis_mb=settings.deep_analysis_mb,
            scan_archives=settings.scan_archives,
            max_archive_entries=settings.max_archive_entries,
            max_archive_mb=settings.max_archive_mb,
            auto_quarantine=settings.auto_quarantine,
            follow_symlinks=settings.follow_symlinks,
            excluded_dirs=list(settings.excluded_dirs),
            excluded_extensions=list(settings.excluded_extensions),
            malicious_threshold=settings.malicious_threshold,
            suspicious_threshold=settings.suspicious_threshold,
        )
        for key, value in overrides.items():
            if hasattr(options, key):
                setattr(options, key, value)
        return options


def _under(path: str, root: str) -> bool:
    try:
        left = os.path.normcase(os.path.abspath(path))
        right = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([left, right]) == right
    except (ValueError, OSError):
        return False


def _is_reparse_point(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attributes = getattr(st, "st_file_attributes", 0)
    return bool(attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def default_quick_targets() -> list[str]:
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    programdata = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    candidates = [
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        str(home / "Downloads"),
        str(home / "Desktop"),
        str(home / "Documents"),
        str(appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
        str(programdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
    ]
    seen: set[str] = set()
    out: list[str] = []
    for item in candidates:
        if not item:
            continue
        path = os.path.abspath(item)
        key = os.path.normcase(path)
        if key in seen or not os.path.isdir(path):
            continue
        if _under(path, str(BASE_DIR)):
            continue
        seen.add(key)
        out.append(path)
    return out


def default_full_targets() -> list[str]:
    if os.name == "nt":
        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            drives: list[str] = []
            for index, letter in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
                if not mask & (1 << index):
                    continue
                root = f"{letter}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                    drives.append(root)
            if drives:
                return drives
        except (AttributeError, OSError):
            pass
    return [os.path.abspath(os.sep)]


class Scanner:
    def __init__(
        self,
        storage: Any,
        signatures: Any,
        *,
        quarantine: Any = None,
        self_paths: Iterable[str] | None = None,
        yara: YaraEngine | None = None,
    ):
        self.storage = storage
        self.signatures = signatures
        self.quarantine = quarantine
        self.yara = yara if yara is not None else YaraEngine()
        self.self_paths = [
            os.path.abspath(path)
            for path in (self_paths if self_paths is not None else (BASE_DIR, SIGNATURES_DIR))
        ]

    # -- walking -------------------------------------------------------
    def _skip_dir(self, path: str, options: ScanOptions) -> bool:
        lower = path.lower()
        for root in self.self_paths:
            if _under(path, root):
                return True
        for fragment in options.excluded_dirs:
            if fragment and fragment.lower() in lower:
                return True
        if not options.follow_symlinks and _is_reparse_point(path):
            return True
        name = os.path.basename(path.rstrip("\\/")).lower()
        if name in {"$recycle.bin", "system volume information"}:
            return True
        return False

    def _skip_file(self, path: str, options: ScanOptions) -> bool:
        for root in self.self_paths:
            if _under(path, root):
                return True
        name = os.path.basename(path).lower()
        if name in SKIP_NAMES:
            return True
        suffix = os.path.splitext(name)[1]
        if suffix in SKIP_EXTENSIONS:
            return True
        for excluded in options.excluded_extensions:
            if excluded and suffix == excluded.lower():
                return True
        if not options.follow_symlinks and _is_reparse_point(path):
            return True
        return False

    def iter_files(self, target: str, options: ScanOptions) -> Iterator[str]:
        target = os.path.abspath(target)
        if os.path.isfile(target):
            if not self._skip_file(target, options):
                yield target
            return
        if not os.path.isdir(target):
            return
        if not options.recursive:
            try:
                entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
            except OSError:
                return
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=options.follow_symlinks):
                        if not self._skip_file(entry.path, options):
                            yield entry.path
                except OSError:
                    continue
            return
        for root, dirs, files in os.walk(
            target,
            topdown=True,
            followlinks=options.follow_symlinks,
            onerror=lambda _exc: None,
        ):
            dirs[:] = sorted(
                (d for d in dirs if not self._skip_dir(os.path.join(root, d), options)),
                key=str.lower,
            )
            for name in sorted(files, key=str.lower):
                path = os.path.join(root, name)
                if not self._skip_file(path, options):
                    yield path

    def _iter_targets(
        self, targets: Iterable[str], options: ScanOptions
    ) -> Iterator[str]:
        seen: set[str] = set()
        emitted = 0
        for target in targets:
            for path in self.iter_files(target, options):
                key = os.path.normcase(path)
                if key in seen:
                    continue
                seen.add(key)
                yield path
                emitted += 1
                if options.max_files and emitted >= options.max_files:
                    return

    # -- single file ---------------------------------------------------
    def scan_file(
        self, path: str, options: ScanOptions, *, depth: int = 0
    ) -> FileScan:
        started = time.perf_counter()
        path = os.path.abspath(path)

        def finish(result: FileScan) -> FileScan:
            result.duration_ms = int((time.perf_counter() - started) * 1000)
            return result

        try:
            st = os.stat(path)
        except OSError as exc:
            return finish(FileScan(path=path, verdict="error", error=str(exc)))
        if not stat.S_ISREG(st.st_mode):
            return finish(FileScan(path=path, verdict="clean", skipped=True))

        size = int(st.st_size)
        mtime = float(st.st_mtime)
        attributes = int(getattr(st, "st_file_attributes", 0) or 0)
        if size > options.max_file_size_mb * MB:
            return finish(
                FileScan(
                    path=path,
                    size=size,
                    mtime=mtime,
                    verdict="clean",
                    skipped=True,
                    error=f"больше лимита {options.max_file_size_mb} МБ",
                )
            )

        sig_version = getattr(self.signatures, "version", "")
        if options.use_cache and self.storage is not None:
            cached = self.storage.get_cache(path, size, mtime, sig_version)
            if cached:
                data = dict(cached)
                data["path"] = path
                data["mtime"] = mtime
                data["cached"] = True
                result = FileScan.from_dict(data)
                result.duration_ms = int((time.perf_counter() - started) * 1000)
                if result.sha256 and self.storage.is_allowed(result.sha256):
                    result.verdict = "clean"
                    result.score = 0
                    result.signature = ""
                    result.findings = [
                        Finding(
                            rule_id="ALLOWLIST",
                            name="Файл в белом списке",
                            severity="info",
                            score=0,
                            description="Хеш файла добавлен в доверенные.",
                            evidence=result.sha256,
                        )
                    ]
                if (
                    options.auto_quarantine
                    and result.verdict == "malicious"
                    and depth == 0
                    and not result.quarantined
                ):
                    self._quarantine_result(result, attributes)
                return result

        try:
            hashes = hash_file(path)
        except (OSError, ValueError) as exc:
            return finish(FileScan(path=path, size=size, mtime=mtime, verdict="error", error=str(exc)))

        read_limit = max(1, options.deep_analysis_mb) * MB
        try:
            with open(path, "rb") as handle:
                data = handle.read(read_limit)
        except OSError as exc:
            return finish(
                FileScan(
                    path=path,
                    size=size,
                    mtime=mtime,
                    verdict="error",
                    error=str(exc),
                    **hashes,
                )
            )

        result = self._analyze(
            path,
            data,
            size=size,
            mtime=mtime,
            options=options,
            depth=depth,
            hashes=hashes,
            attributes=attributes,
        )
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        if self.storage is not None and result.verdict != "error":
            self.storage.put_cache(result, sig_version)
        if (
            options.auto_quarantine
            and result.verdict == "malicious"
            and depth == 0
        ):
            self._quarantine_result(result, attributes)
        return result

    def scan_bytes(
        self, label: str, data: bytes, options: ScanOptions, *, depth: int = 1
    ) -> FileScan:
        hashes = hash_bytes(data)
        return self._analyze(
            label,
            data,
            size=len(data),
            mtime=0.0,
            options=options,
            depth=depth,
            hashes=hashes,
            attributes=0,
        )

    # -- analysis ------------------------------------------------------
    def _add_authenticode_finding(
        self, findings: list[Finding], path: str
    ) -> str:
        info = verify_authenticode(path)
        if not info.get("available"):
            return ""
        status = str(info.get("status") or "")
        if is_bad_status(status):
            findings.append(
                Finding(
                    rule_id="AUTHENTICODE-BAD",
                    name="Недействительная подпись Authenticode",
                    severity="medium",
                    score=35,
                    description=(
                        "Встроенная подпись не проходит проверку Windows: "
                        f"{status}. Файл мог быть изменён после подписи."
                    ),
                    evidence=f"authenticode:{status}"[:200],
                    technique="T1553.002",
                )
            )
        elif status == "valid":
            kind = str(info.get("kind") or "embedded")
            findings.append(
                Finding(
                    rule_id="AUTHENTICODE-OK",
                    name="Действительная подпись Authenticode",
                    severity="info",
                    score=0,
                    description=(
                        "Подпись файла проверена Windows "
                        f"({'каталожная' if kind == 'catalog' else 'встроенная'})."
                    ),
                    evidence=f"authenticode:valid:{kind}",
                    technique="",
                )
            )
        return status

    def _ioc_findings(
        self,
        iocs: dict[str, list[str]],
        *,
        path: str = "",
        pe_valid: bool = False,
    ) -> list[Finding]:
        if self.storage is None or not iocs:
            return []
        matcher = getattr(self.storage, "match_iocs", None)
        if not callable(matcher):
            return []
        try:
            matches = matcher(iocs)
        except Exception:
            return []
        if not matches:
            return []
        # A URL inside a plain text file (browser history, notes, a report)
        # is weak evidence.  It becomes a scored hit only for executables,
        # for multiple independent matches, or when the feed marks it as a
        # malware download.
        executable_context = pe_valid or Path(path).suffix.lower() in EXECUTABLE_EXTENSIONS
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        for item in matches[:10]:
            kind = str(item.get("kind", ""))
            value = str(item.get("value", ""))
            source = str(item.get("source", "feed"))
            note = str(item.get("note") or "")
            if (kind, value) in seen:
                continue
            seen.add((kind, value))
            strong = (
                executable_context
                or len(matches) >= 2
                or "malware" in note.lower()
            )
            findings.append(
                Finding(
                    rule_id="IOC-MATCH",
                    name=f"Индикатор из фида {source}",
                    severity="high" if strong else "info",
                    score=45 if strong else 0,
                    description=note or "Совпадение с IOC-фидом.",
                    evidence=f"{kind}: {value}"[:200],
                    technique="T1071",
                )
            )
        return findings

    def _yara_findings(self, data: bytes) -> list[Finding]:
        if not data or self.yara is None:
            return []
        findings: list[Finding] = []
        for hit in self.yara.match(data)[:10]:
            findings.append(
                Finding(
                    rule_id=f"YARA-{hit.get('rule', 'rule')}"[:80],
                    name=f"YARA: {hit.get('rule', 'rule')}",
                    severity=str(hit.get("severity", "high")),
                    score=int(hit.get("score", 60)),
                    description=str(hit.get("description", "")),
                    evidence=str(hit.get("evidence", ""))[:200],
                    technique=str(hit.get("technique", "")),
                )
            )
        return findings

    def _analyze(
        self,
        path: str,
        data: bytes,
        *,
        size: int,
        mtime: float,
        options: ScanOptions,
        depth: int,
        hashes: dict[str, str],
        attributes: int,
    ) -> FileScan:
        findings: list[Finding] = []
        signature_name = ""
        sha256 = (hashes.get("sha256") or "").lower()

        if sha256 and self.storage is not None and self.storage.is_allowed(sha256):
            return FileScan(
                path=path,
                size=size,
                mtime=mtime,
                verdict="clean",
                score=0,
                findings=[
                    Finding(
                        rule_id="ALLOWLIST",
                        name="Файл в белом списке",
                        severity="info",
                        score=0,
                        description="Хеш файла добавлен в доверенные.",
                        evidence=sha256,
                    )
                ],
                **hashes,
            )

        hash_hit = self.signatures.lookup(hashes)
        if hash_hit:
            algorithm, signature = hash_hit
            signature_name = signature.name
            findings.append(
                Finding(
                    rule_id=f"SIG-{algorithm.upper()}",
                    name=signature.name,
                    severity=signature.severity,
                    score=signature.score,
                    description=signature.description,
                    evidence=f"{algorithm}:{hashes.get(algorithm, '')}",
                    technique=signature.technique,
                )
            )

        pe = parse_pe(data) if data[:2] == b"MZ" else None
        pe_valid = bool(pe and pe.get("valid"))
        signature_status = ""
        if pe_valid and _should_check_signature(path, pe):
            signature_status = self._add_authenticode_finding(findings, path)
        signed_valid = signature_status == "valid"
        if pe_valid and not hash_hit:
            imphash = str(pe.get("imphash") or "")
            if imphash:
                imp_hit = self.signatures.lookup({"imphash": imphash})
                if imp_hit:
                    _algorithm, signature = imp_hit
                    signature_name = signature.name
                    findings.append(
                        Finding(
                            rule_id="SIG-IMPHASH",
                            name=signature.name,
                            severity=signature.severity,
                            score=signature.score,
                            description=signature.description,
                            evidence=f"imphash:{imphash}",
                            technique=signature.technique,
                        )
                    )
        for hit in evaluate_file(
            path,
            size=size,
            pe=pe if pe_valid else None,
            attributes=attributes,
            signed_valid=signed_valid,
        ):
            findings.append(
                Finding(
                    rule_id=hit.rule_id,
                    name=hit.name,
                    severity=hit.severity,
                    score=hit.score,
                    description=hit.description,
                    evidence=hit.evidence,
                    technique=hit.technique,
                )
            )

        strings_text = ""
        iocs: dict[str, list[str]] = {}
        if data:
            extracted = extract_strings(data, limit=20000)
            strings_text = "\n".join(extracted)
            iocs = extract_iocs(extracted[:3000])
        context = RuleContext(
            strings=strings_text,
            filename=os.path.basename(path),
            path=path,
            pe_text=pe_rule_text(pe if pe_valid else None),
            raw=data,
        )
        for match in self.signatures.evaluate(context):
            findings.append(
                Finding(
                    rule_id=match.rule_id,
                    name=match.name,
                    severity=match.severity,
                    score=match.score,
                    description=match.description,
                    evidence=match.evidence,
                    technique=match.technique,
                )
            )
        findings.extend(self._ioc_findings(iocs, path=path, pe_valid=pe_valid))
        findings.extend(self._yara_findings(data))
        if _powershell_script_context(path, strings_text) and not any(
            finding.rule_id == "AEG-CMD-003" for finding in findings
        ):
            findings.append(
                Finding(
                    rule_id="AEG-CMD-003",
                    name="Загрузка файла через PowerShell",
                    severity="high",
                    score=50,
                    description="Скрипт PowerShell содержит вызов загрузки второй стадии.",
                    evidence=os.path.basename(path)[:200],
                    technique="T1105",
                )
            )
        findings = _apply_binary_noise_context(
            findings,
            path=path,
            data=data,
            pe_valid=pe_valid,
            strings_text=strings_text,
        )

        if data and depth < 2:
            try:
                findings.extend(inspect_content(data, path))
            except Exception:
                # Content inspection is best-effort; never fail a scan because
                # a document parser dislikes a malformed file.
                pass

        archive_info: dict[str, Any] | None = None
        if options.scan_archives and data and depth < 2:
            report = inspect_archive(
                data,
                label=path,
                max_entries=options.max_archive_entries,
                max_uncompressed_mb=options.max_archive_mb,
                extract_nested=depth == 0,
            )
            if report.is_archive:
                findings.extend(report.findings)
                archive_info = report.to_dict()
                for entry_name, payload in report.nested[:10]:
                    nested = self.scan_bytes(
                        f"{path}!{entry_name}", payload, options, depth=depth + 1
                    )
                    # Informational nested hits (unsigned, TLS, temp path, ...)
                    # are expected inside every distribution and would bury
                    # the real signal.  Keep only scored findings from members.
                    for finding in nested.findings[:10]:
                        if finding.score <= 0:
                            continue
                        findings.append(
                            Finding(
                                rule_id=finding.rule_id,
                                name=f"{finding.name} [{entry_name}]",
                                severity=finding.severity,
                                score=finding.score,
                                description=finding.description,
                                evidence=f"{entry_name}: {finding.evidence}"[:200],
                                technique=finding.technique,
                            )
                        )

        # Signed/system context: keep hash matches, demote broad string and
        # heuristic noise from catalog-signed Windows components.
        findings = _apply_trust_context(
            findings, path, pe if pe_valid else None, signature_status
        )

        # Deduplicate and keep the strongest findings.
        unique: dict[tuple[str, str, str], Finding] = {}
        for finding in findings:
            key = (finding.rule_id, finding.name, finding.evidence)
            if key not in unique:
                unique[key] = finding
        ordered = sorted(
            unique.values(), key=lambda f: (-f.score, f.rule_id)
        )[:MAX_FINDINGS]

        score = combine_score(ordered)
        verdict = "clean"
        if any(
            f.severity == "critical" and f.score > 0 for f in ordered
        ) or score >= options.malicious_threshold:
            verdict = "malicious"
        elif score >= options.suspicious_threshold:
            verdict = "suspicious"

        return FileScan(
            path=path,
            size=size,
            mtime=mtime,
            verdict=verdict,
            score=score,
            findings=ordered,
            pe=pe if pe_valid else None,
            signature=signature_name,
            iocs=iocs,
            archive=archive_info,
            **hashes,
        )

    # -- quarantine ----------------------------------------------------
    def _quarantine_result(self, result: FileScan, attributes: int = 0) -> None:
        if self.quarantine is None or result.quarantined:
            return
        top = result.top_finding()
        threat_name = result.signature or (top.name if top else "Обнаруженная угроза")
        severity = top.severity if top else "high"
        try:
            item = self.quarantine.quarantine_file(
                result.path,
                threat_name,
                severity=severity,
                sha256=result.sha256,
                findings=result.findings,
                note=f"scan verdict={result.verdict} score={result.score}",
            )
            result.quarantined = True
            result.quarantine_id = int(item["id"])
            result.findings.append(
                Finding(
                    rule_id="ACTION-QUARANTINE",
                    name="Файл перемещён в карантин",
                    severity="info",
                    score=0,
                    description="Оригинал удалён, копия сохранена в карантине.",
                    evidence=item["stored_name"],
                )
            )
        except (OSError, ValueError, KeyError) as exc:
            result.findings.append(
                Finding(
                    rule_id="ACTION-QUARANTINE-FAILED",
                    name="Не удалось переместить в карантин",
                    severity="low",
                    score=0,
                    description=str(exc)[:200],
                    evidence=result.path,
                )
            )

    # -- multi-file scans ----------------------------------------------
    def scan_paths(
        self,
        targets: Iterable[str],
        options: ScanOptions | None = None,
        *,
        progress: ProgressCallback | None = None,
        cancel: Any = None,
        kind: str = "custom",
        target_label: str = "",
    ) -> ScanSummary:
        options = options or ScanOptions()
        clean_targets = [os.path.abspath(t) for t in targets if t]
        if not clean_targets:
            raise ValueError("no scan targets")
        label = target_label or "; ".join(clean_targets)
        scan_id = self.storage.add_scan(label, kind)
        summary = ScanSummary(
            scan_id=scan_id,
            target=label,
            kind=kind,
            started_at=time.time(),
        )
        status = "done"
        try:
            for index, path in enumerate(
                self._iter_targets(clean_targets, options), start=1
            ):
                if cancel is not None and cancel.is_set():
                    status = "cancelled"
                    break
                result = self.scan_file(path, options)
                summary.results.append(result)
                summary.files += 1
                if result.verdict == "malicious":
                    summary.detections += 1
                elif result.verdict == "suspicious":
                    summary.suspicious += 1
                if result.verdict == "error":
                    summary.errors += 1
                if result.skipped:
                    summary.skipped += 1
                self.storage.add_result(scan_id, result)
                if progress is not None:
                    try:
                        progress(index, path, result)
                    except Exception:
                        pass
        except Exception as exc:  # never leave a scan stuck in "running"
            status = "error"
            summary.status = "error"
            summary.error = str(exc)
            self.storage.log_event(
                f"Ошибка сканирования: {exc}", level="error", category="scan"
            )
        finally:
            summary.status = status
            summary.finished_at = time.time()
            self.storage.finish_scan(
                scan_id,
                files=summary.files,
                detections=summary.detections,
                suspicious=summary.suspicious,
                errors=summary.errors,
                skipped=summary.skipped,
                status=status,
                report_path=summary.report_path,
            )
        return summary

    def scan_path(
        self,
        target: str,
        options: ScanOptions | None = None,
        *,
        progress: ProgressCallback | None = None,
        cancel: Any = None,
        kind: str = "custom",
    ) -> ScanSummary:
        kind = kind or ("file" if os.path.isfile(target) else "folder")
        return self.scan_paths(
            [target],
            options,
            progress=progress,
            cancel=cancel,
            kind=kind,
            target_label=os.path.abspath(target),
        )


def combine_score(findings: Iterable[Finding]) -> int:
    """Strongest finding plus a bounded contribution from the rest.

    Informational findings never raise the score. A pile of tiny contextual
    hits (unsigned file, TLS callback, network imports, ...) is capped so a
    normal application cannot become "suspicious" by accumulation alone.
    """
    scores = sorted(
        (
            finding.score
            for finding in findings
            if finding.score > 0 and finding.severity != "info"
        ),
        reverse=True,
    )
    if not scores:
        return 0
    head = scores[0]
    strong = [score for score in scores[1:] if score >= 15]
    weak = [score for score in scores[1:] if score < 15]
    bonus = sum(strong) * 0.35 + min(10.0, sum(weak) * 0.2)
    bonus = min(30.0, bonus)
    return min(100, int(round(head + bonus)))
