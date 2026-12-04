"""Command line interface for Aegis."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from . import APP_NAME, TAGLINE, __version__
from .config import Config
from .db import Storage
from . import feeds
from .feeds import FeedError
from .guard import Guard
from . import response
from .response import ResponseError
from . import rootkit
from . import scheduler
from .scheduler import ScheduleError
from . import network as network_shield
from . import reputation
from .reputation import ReputationError
from .monitor import DirectoryMonitor, FileEvent
from . import packs
from .packs import PackError
from .paths import BASE_DIR, DB_PATH, REPORTS_DIR, USER_SIGNATURES_DIR, ensure_dirs
from .processes import is_admin, list_processes, scan_processes
from .quarantine import Quarantine
from .report import (
    fmt_duration,
    fmt_size,
    fmt_time,
    load_summary,
    open_report,
    save_reports,
    write_json_report,
    write_report,
)
from .scanner import (
    ScanOptions,
    Scanner,
    default_full_targets,
    default_quick_targets,
)
from .selfcheck import init_manifest, self_check
from .signatures import SignatureStore
from .system_audit import (
    CATEGORY_LABELS,
    COLLECTORS,
    RISK_ORDER,
    audit_system,
    default_audit_path,
    write_audit_report,
)
from .web import check_url
from .yara_engine import YaraEngine

VERDICT_ICON = {
    "malicious": "!!",
    "suspicious": " !",
    "clean": "  ",
    "error": "??",
}


def _table(headers: Iterable[str], rows: Iterable[Iterable[Any]]) -> str:
    rows = [[str(cell) for cell in row] for row in rows]
    headers = [str(header) for header in headers]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(cell))
    lines = ["  ".join(header.ljust(widths[i]) for i, header in enumerate(headers))]
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        lines.append(
            "  ".join(
                (row[i] if i < len(row) else "").ljust(widths[i])
                for i in range(len(headers))
            )
        )
    return "\n".join(lines)


def _json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def _short(value: str, limit: int = 70) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return "..." + text[-(limit - 3) :]


def _make_storage(args: argparse.Namespace) -> Storage:
    path = args.db or os.environ.get("AEGIS_DB") or DB_PATH
    return Storage(path)


def _make_scanner(
    storage: Storage,
    *,
    settings: Any | None = None,
) -> tuple[Scanner, SignatureStore, Quarantine]:
    signatures = SignatureStore()
    quarantine = Quarantine(storage)
    scanner = Scanner(storage, signatures, quarantine=quarantine)
    return scanner, signatures, quarantine


def _scan_options(
    settings: Any,
    *,
    auto_quarantine: bool = False,
    use_cache: bool = True,
    max_files: int = 0,
    max_size_mb: int | None = None,
) -> ScanOptions:
    options = ScanOptions.from_settings(
        settings,
        auto_quarantine=auto_quarantine,
        use_cache=use_cache,
        max_files=max_files,
    )
    if max_size_mb:
        options.max_file_size_mb = max(1, max_size_mb)
        options.deep_analysis_mb = min(options.deep_analysis_mb, options.max_file_size_mb)
    return options


def _print_result(result: Any, *, verbose: bool = False) -> None:
    if result.verdict in ("malicious", "suspicious"):
        top = result.top_finding()
        threat = result.signature or (top.name if top else result.verdict)
        print(
            f"[{VERDICT_ICON.get(result.verdict, '??')}] {result.path}  "
            f"(оценка {result.score}, {threat})"
        )
    elif verbose:
        print(f"[ok] {result.path}")


def _print_summary(summary: Any) -> None:
    print()
    print(f"Скан #{summary.scan_id} · {summary.kind} · {summary.status}")
    print(f"Цель: {summary.target}")
    print(
        f"Файлов: {summary.files} · угроз: {summary.detections} · "
        f"подозрительных: {summary.suspicious} · ошибок: {summary.errors} · "
        f"пропущено: {summary.skipped}"
    )
    print(f"Длительность: {fmt_duration(summary.duration_s)}")
    if summary.report_path:
        print(f"Отчёт: {summary.report_path}")
    detections = [
        r for r in summary.results if r.verdict in ("malicious", "suspicious")
    ]
    if detections:
        print()
        rows = []
        for result in sorted(detections, key=lambda r: -r.score)[:15]:
            top = result.top_finding()
            rows.append(
                [
                    result.verdict,
                    result.score,
                    _short(result.path, 80),
                    (result.signature or (top.name if top else ""))[:45],
                    (top.technique if top else ""),
                ]
            )
        print(_table(["Вердикт", "Оценка", "Файл", "Угроза", "ATT&CK"], rows))


def _scan_exit_code(summary: Any) -> int:
    if summary.detections:
        return 1
    if summary.suspicious:
        return 2
    return 0


# -- commands ---------------------------------------------------------
def cmd_scan(args: argparse.Namespace) -> int:
    config = Config()
    settings = config.load()
    storage = _make_storage(args)
    try:
        scanner, signatures, _quarantine = _make_scanner(storage, settings=settings)
        targets = [os.path.abspath(t) for t in args.targets]
        kind = args.kind
        if not targets:
            if kind == "quick":
                targets = default_quick_targets()
            elif kind == "full":
                targets = default_full_targets()
            else:
                print("Укажи файл или папку для сканирования.")
                return 2
        if not targets:
            print("Не найдено целей для сканирования.")
            return 2
        if not kind:
            if len(targets) > 1:
                kind = "custom"
            else:
                kind = "file" if os.path.isfile(targets[0]) else "folder"
        options = _scan_options(
            settings,
            auto_quarantine=args.quarantine,
            use_cache=not args.no_cache,
            max_files=args.max_files,
            max_size_mb=args.max_size,
        )
        cancel = threading.Event()
        previous = None
        try:
            previous = signal.signal(signal.SIGINT, lambda *_: cancel.set())
        except (ValueError, AttributeError):
            previous = None

        if not args.json:
            print(f"Aegis {__version__} · сигнатуры {signatures.version} · "
                  f"правил {len(signatures.ruleset.rules)}")
            print(f"Сканирую: {', '.join(targets)}")

        def progress(index: int, path: str, result: Any) -> None:
            if not args.json:
                _print_result(result, verbose=args.verbose)
                if not args.verbose and index % 250 == 0:
                    print(f"  ... {index} файлов")

        try:
            summary = scanner.scan_paths(
                targets,
                options,
                progress=progress,
                cancel=cancel,
                kind=kind or "custom",
                target_label="; ".join(targets),
            )
        finally:
            if previous is not None:
                try:
                    signal.signal(signal.SIGINT, previous)
                except (ValueError, AttributeError):
                    pass

        if not args.no_report:
            html_path, json_path = save_reports(summary)
            storage.set_report_path(summary.scan_id, str(html_path))
            summary.report_path = str(html_path)
        else:
            json_path = None

        if args.json:
            payload = summary.to_dict(include_results=False)
            payload["detections_detail"] = [
                {
                    "path": r.path,
                    "verdict": r.verdict,
                    "score": r.score,
                    "signature": r.signature,
                    "findings": [f.to_dict() for f in r.findings[:5]],
                }
                for r in summary.results
                if r.verdict in ("malicious", "suspicious")
            ]
            _json(payload)
        else:
            _print_summary(summary)
            if json_path:
                print(f"JSON: {json_path}")
        return _scan_exit_code(summary)
    finally:
        storage.close()


def cmd_watch(args: argparse.Namespace) -> int:
    config = Config()
    settings = config.load()
    storage = _make_storage(args)
    try:
        scanner, signatures, _quarantine = _make_scanner(storage, settings=settings)
        paths = args.paths or settings.monitor_paths or default_quick_targets()
        paths = [os.path.abspath(p) for p in paths if p]
        if not paths:
            print("Нет папок для мониторинга.")
            return 2
        options = _scan_options(
            settings,
            auto_quarantine=args.quarantine,
            max_files=args.max_files,
        )
        detections = {"count": 0}

        def on_event(event: FileEvent) -> None:
            result = scanner.scan_file(event.path, options)
            if result.verdict in ("malicious", "suspicious"):
                detections["count"] += 1
                _print_result(result)
                if result.quarantined:
                    print(f"    перемещён в карантин #{result.quarantine_id}")
            elif args.verbose:
                print(f"[{event.kind}] {event.path}")

        monitor = DirectoryMonitor(
            paths,
            interval=args.interval or settings.monitor_interval_s,
            on_event=on_event,
            excludes=settings.excluded_dirs,
        )
        print(f"Aegis · мониторинг {len(paths)} папок, интервал {monitor.interval:.1f} с")
        for path in paths:
            print(f"  · {path}")
        if args.once:
            monitor.poll_once()
            time.sleep(monitor.interval + 0.1)
            events = monitor.poll_once()
            for event in events:
                on_event(event)
            print(f"Событий: {len(events)} · обнаружений: {detections['count']}")
            return 1 if detections["count"] else 0
        monitor.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nОстановка мониторинга...")
        finally:
            monitor.stop()
        print(f"Всего событий: {monitor.events_seen} · обнаружений: {detections['count']}")
        return 1 if detections["count"] else 0
    finally:
        storage.close()


def cmd_processes(args: argparse.Namespace) -> int:
    config = Config()
    settings = config.load()
    storage = _make_storage(args)
    try:
        if not args.scan:
            processes = list_processes(with_cpu=not args.json)
            if args.json:
                _json([proc.to_dict() for proc in processes])
                return 0
            rows = [
                [
                    proc.pid,
                    proc.ppid,
                    proc.name,
                    f"{proc.cpu_pct:.1f}",
                    fmt_size(proc.working_set),
                    ", ".join(proc.flags) or "-",
                ]
                for proc in processes
            ]
            print(_table(["PID", "PPID", "Имя", "CPU%", "Память", "Флаги"], rows))
            print(f"\nВсего процессов: {len(processes)}")
            return 0

        scanner, signatures, _quarantine = _make_scanner(storage, settings=settings)
        options = _scan_options(settings, use_cache=False)
        print("Сканирую образы процессов...")
        results = scan_processes(
            scanner,
            options,
            progress=lambda index, path, result: _print_result(result, verbose=args.verbose),
        )
        found = [r for r in results if r.verdict in ("malicious", "suspicious")]
        if args.json:
            _json(
                {
                    "scanned": len(results),
                    "detections": len(found),
                    "results": [r.to_dict() for r in found],
                }
            )
            return 1 if found else 0
        print(
            f"Проверено образов: {len(results)} · обнаружений: {len(found)} · "
            f"правил: {len(signatures.ruleset.rules)}"
        )
        return 1 if found else 0
    finally:
        storage.close()


def cmd_quarantine(args: argparse.Namespace) -> int:
    storage = _make_storage(args)
    try:
        quarantine = Quarantine(storage)
        if args.qaction == "list":
            items = storage.list_quarantine(active_only=False)
            if not items:
                print("Карантин пуст.")
                return 0
            rows = [
                [
                    item["id"],
                    fmt_time(item["created_at"]),
                    item["status"],
                    fmt_size(item["size"]),
                    item["threat_name"][:40],
                    _short(item["original_path"], 60),
                ]
                for item in items
            ]
            print(
                _table(
                    ["ID", "Дата", "Статус", "Размер", "Угроза", "Оригинал"], rows
                )
            )
            return 0
        if args.qaction == "restore":
            path = quarantine.restore(
                args.id, args.to, overwrite=args.overwrite
            )
            print(f"Восстановлено: {path}")
            return 0
        if args.qaction == "delete":
            if quarantine.delete(args.id):
                print(f"Элемент #{args.id} удалён.")
                return 0
            print(f"Элемент #{args.id} не найден.")
            return 1
        if args.qaction == "purge":
            count = quarantine.purge_expired(args.days)
            print(f"Удалено элементов: {count}")
            return 0
        if args.qaction == "verify":
            ok = quarantine.verify(args.id)
            print("OK: хеш совпадает." if ok else "FAIL: хеш не совпадает.")
            return 0 if ok else 1
        return 2
    finally:
        storage.close()


def cmd_allow(args: argparse.Namespace) -> int:
    storage = _make_storage(args)
    try:
        if args.aaction == "list":
            items = storage.list_allow()
            if not items:
                print("Белый список пуст.")
                return 0
            rows = [
                [item["id"], item["sha256"], fmt_time(item["created_at"]), item["note"]]
                for item in items
            ]
            print(_table(["ID", "SHA-256", "Добавлен", "Заметка"], rows))
            return 0
        if args.aaction == "add":
            digest = args.sha256.strip().lower()
            if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
                print("Нужен SHA-256 в hex (64 символа).")
                return 2
            item_id = storage.add_allow(digest, note=args.note)
            print(f"Добавлено в белый список (ID {item_id}): {digest}")
            return 0
        if args.aaction == "remove":
            if storage.remove_allow(args.id):
                print(f"Запись #{args.id} удалена.")
                return 0
            print(f"Запись #{args.id} не найдена.")
            return 1
        return 2
    finally:
        storage.close()


def cmd_history(args: argparse.Namespace) -> int:
    storage = _make_storage(args)
    try:
        scans = storage.list_scans(limit=args.limit)
        if args.json:
            _json(scans)
            return 0
        if not scans:
            print("История пуста.")
            return 0
        rows = []
        for scan in scans:
            duration = (scan.get("finished_at") or scan.get("started_at") or 0) - (
                scan.get("started_at") or 0
            )
            rows.append(
                [
                    scan["id"],
                    fmt_time(scan["started_at"]),
                    fmt_duration(duration),
                    scan.get("files", 0),
                    scan.get("detections", 0),
                    scan.get("suspicious", 0),
                    scan.get("status", ""),
                    _short(scan.get("target", ""), 55),
                ]
            )
        print(
            _table(
                ["ID", "Начало", "Длит.", "Файлов", "Угроз", "Подозр.", "Статус", "Цель"],
                rows,
            )
        )
        return 0
    finally:
        storage.close()


def cmd_report(args: argparse.Namespace) -> int:
    storage = _make_storage(args)
    try:
        summary = load_summary(storage, args.scan_id)
        if not summary:
            print(f"Скан #{args.scan_id} не найден.")
            return 1
        if args.json:
            path = write_json_report(REPORTS_DIR / f"scan-{args.scan_id}.json", summary)
        else:
            path = write_report(REPORTS_DIR / f"scan-{args.scan_id}.html", summary)
            storage.set_report_path(args.scan_id, str(path))
        print(f"Отчёт: {path}")
        if args.open:
            open_report(path)
        return 0
    finally:
        storage.close()


def cmd_signatures(args: argparse.Namespace) -> int:
    storage = None
    details: dict[str, Any] = {}
    changed = False
    try:
        needs_storage = bool(
            args.update_pack
            or args.update_url
            or args.import_nsrl
            or args.import_iocs
            or args.mb_key
        )
        if needs_storage:
            storage = _make_storage(args)
        if args.update_pack or args.update_url:
            try:
                if args.update_url:
                    pack = json.loads(feeds.fetch_text(args.update_url))
                else:
                    pack = packs.load_pack_file(args.update_pack)
                details["installed"] = packs.install_pack(pack, storage)
                changed = True
            except (PackError, FeedError, ValueError) as exc:
                print(f"Ошибка установки пака: {exc}")
                return 1
        if args.import_nsrl:
            try:
                details["nsrl"] = feeds.import_nsrl(storage, args.import_nsrl)
                changed = True
            except (OSError, FeedError) as exc:
                print(f"Ошибка импорта NSRL: {exc}")
                return 1
        if args.import_iocs:
            try:
                details["iocs"] = feeds.import_ioc_file(
                    storage, args.import_iocs, source=args.source
                )
                changed = True
            except (OSError, FeedError) as exc:
                print(f"Ошибка импорта IOC: {exc}")
                return 1
        if args.mb_key:
            query = args.mb_query or "recent"
            try:
                if query == "info":
                    items = feeds.malwarebazaar_info(args.mb_key, args.mb_hash)
                elif query == "imphash":
                    items = feeds.malwarebazaar_by_imphash(
                        args.mb_key, args.mb_imphash, limit=args.mb_limit
                    )
                elif query == "detections":
                    items = feeds.malwarebazaar_recent_detections(
                        args.mb_key, hours=args.mb_hours, limit=args.mb_limit
                    )
                else:
                    items = feeds.malwarebazaar_hashes(
                        args.mb_key, limit=args.mb_limit
                    )
                target = USER_SIGNATURES_DIR / f"malwarebazaar-{query}.json"
                details["malwarebazaar"] = feeds.write_hash_rules(items, target)
                changed = True
            except (FeedError, OSError) as exc:
                print(f"Ошибка MalwareBazaar: {exc}")
                return 1
        if args.yara_status:
            details["yara"] = YaraEngine().status()
        store = SignatureStore()
        if args.reload or changed:
            store.reload()
        stats = store.stats()
        stats["yara"] = details.get("yara") or YaraEngine().status()
        if details:
            stats["details"] = details
        if args.json:
            _json(stats)
            return 0
        print(f"Версия сигнатур: {stats['version']}")
        print(f"Правил: {stats['rules']} · хешей: {stats['hashes']}")
        print(f"Файлов: {len(stats['files'])}")
        for path in stats["files"]:
            print(f"  · {path}")
        for key, value in details.items():
            print(f"{key}: {value}")
        yara = stats["yara"]
        print(
            "YARA: "
            + ("доступен" if yara.get("available") else "не установлен")
            + f" · правил: {yara.get('rules', 0)}"
        )
        if stats["errors"]:
            print("Ошибки:")
            for error in stats["errors"]:
                print(f"  ! {error}")
        return 0 if not stats["errors"] else 1
    finally:
        if storage is not None:
            storage.close()


def cmd_feeds(args: argparse.Namespace) -> int:
    storage = _make_storage(args)
    try:
        if args.faction == "status":
            payload = {
                "iocs": storage.ioc_stats(),
                "sources": storage.list_feed_states(),
                "known_good": storage.count_allow("nsrl"),
                "user_allowlist": storage.count_allow("user"),
            }
            if args.json:
                _json(payload)
                return 0
            print(f"IOC всего: {sum(payload['iocs'].values())}")
            for kind, count in payload["iocs"].items():
                print(f"  {kind}: {count}")
            print(f"NSRL known-good: {payload['known_good']}")
            for source in payload["sources"]:
                state = source.get("status") or "—"
                print(
                    f"  {source['name']}: {state}, {source['count']} записей"
                    + (f" ({source['message']})" if source.get("message") else "")
                )
            return 0
        if args.faction == "import":
            try:
                count = feeds.import_ioc_file(
                    storage, args.path, source=args.source
                )
            except (OSError, FeedError) as exc:
                print(f"Ошибка импорта: {exc}")
                return 1
            print(f"Импортировано IOC: {count}")
            return 0
        if args.faction == "update":
            names = args.names or ["urlhaus", "threatfox", "feodo"]
            headers = {}
            key = os.environ.get("AEGIS_ABUSECH_KEY", "")
            if key:
                headers["Auth-Key"] = key
            failed = 0
            results: dict[str, Any] = {}
            for name in names:
                try:
                    count = feeds.update_ioc_feed(
                        storage, name, headers=headers or None
                    )
                    results[name] = count
                    print(f"{name}: {count} IOC")
                except FeedError as exc:
                    failed += 1
                    results[name] = f"error: {exc}"
                    print(f"{name}: ошибка — {exc}")
            if args.json:
                _json(results)
            return 1 if failed else 0
        return 2
    finally:
        storage.close()


def cmd_response(args: argparse.Namespace) -> int:
    storage = None
    try:
        if args.raction == "kill":
            try:
                result = response.kill_process(args.pid)
            except ResponseError as exc:
                print(f"Ошибка: {exc}")
                return 1
            if args.json:
                _json(result)
            else:
                print(f"Процесс {result['pid']} завершён.")
            return 0
        if args.raction == "quarantine":
            storage = _make_storage(args)
            try:
                result = response.quarantine_path(
                    storage,
                    args.path,
                    threat_name=args.threat_name,
                    severity=args.severity,
                    note=args.note,
                )
            except ResponseError as exc:
                print(f"Ошибка: {exc}")
                return 1
            if args.json:
                _json(result)
            else:
                print(
                    f"В карантин: {result['original_path']} "
                    f"(id {result['id']}, sha256 {result['sha256'][:12]}…)"
                )
            return 0
        if args.raction == "restore":
            storage = _make_storage(args)
            try:
                destination = response.restore_quarantine(
                    storage, args.item_id, *([args.target] if args.target else [])
                )
            except ResponseError as exc:
                print(f"Ошибка: {exc}")
                return 1
            print(f"Восстановлено: {destination}")
            return 0
        return 2
    finally:
        if storage is not None:
            storage.close()


def cmd_rootkit(args: argparse.Namespace) -> int:
    report = rootkit.scan_rootkit(
        include_processes=not args.no_processes,
        include_drivers=not args.no_drivers,
        driver_limit=args.limit,
    )
    if args.json:
        _json(report)
        return 0 if report["verdict"] == "clean" else 1
    if not report["available"]:
        print("Anti-rootkit доступен только на Windows.")
        return 1
    print(
        f"Anti-rootkit: {report['verdict']} · score {report['score']}"
        + ("" if report["elevated"] else " · без прав администратора")
    )
    if not report["findings"]:
        print("Скрытых процессов и проблемных драйверов не найдено.")
    for item in report["findings"]:
        print(
            f"  [{item['severity']}] {item['name']}: {item['evidence']}"
        )
    for error in report["errors"]:
        print(f"  ! {error}")
    return 0 if report["verdict"] == "clean" else 1


def cmd_schedule(args: argparse.Namespace) -> int:
    try:
        if args.saction == "list":
            tasks = scheduler.list_tasks()
            if args.json:
                _json(tasks)
                return 0
            if not tasks:
                print("Запланированных сканов нет.")
            for task in tasks:
                print(
                    f"  {task.get('name')}: "
                    f"{task.get('next_run') or task.get('line') or ''}"
                )
            return 0
        if args.saction == "add":
            try:
                executable, base = scheduler.scan_executable(args.exe)
            except ScheduleError as exc:
                print(f"Ошибка расписания: {exc}")
                return 1
            if args.paths:
                base += " " + " ".join(f'"{path}"' for path in args.paths)
            result = scheduler.install(
                args.name,
                executable,
                base,
                schedule=args.schedule,
                at=args.at,
                interval=args.interval,
            )
            if args.json:
                _json(result)
            else:
                print(
                    f"Задача {result['name']} создана "
                    f"({result['backend']}, {args.schedule})."
                )
            return 0
        if args.saction == "remove":
            result = scheduler.remove(args.name)
            if args.json:
                _json(result)
            else:
                print(
                    f"Задача {result['name']} "
                    + ("удалена." if result["removed"] else "не найдена.")
                )
            return 0
        return 2
    except ScheduleError as exc:
        print(f"Ошибка расписания: {exc}")
        return 1



def cmd_network(args: argparse.Namespace) -> int:
    storage = None
    try:
        storage = _make_storage(args)
        report = network_shield.scan_network(storage, limit=args.limit)
    finally:
        if storage is not None:
            storage.close()
    if args.json:
        _json(report)
        return 0 if report["verdict"] == "clean" else 1
    print(
        f"Сетевой щит: {report['verdict']} · score {report['score']} · "
        f"соединений {report['connections']} (публичных {report['public']})"
    )
    if not report["findings"]:
        print("Подключений к известным C2 не найдено.")
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['name']}: {item['evidence']}")
    for error in report["errors"]:
        print(f"  ! {error}")
    return 0 if report["verdict"] == "clean" else 1


def cmd_reputation(args: argparse.Namespace) -> int:
    key = args.vt_key or os.environ.get("VIRUSTOTAL_API_KEY", "")
    try:
        result = reputation.check_target(args.target, key)
    except ReputationError as exc:
        print(f"Ошибка репутации: {exc}")
        return 2
    if args.json:
        _json(result)
    else:
        labels = {
            "clean": "чисто",
            "suspicious": "подозрительно",
            "malicious": "опасно",
            "unknown": "нет данных",
        }
        label = labels.get(result["verdict"], result["verdict"])
        print(
            f"VirusTotal: {label} · {result['malicious']}/{result['total']} "
            f"детектов · SHA-256 {result['sha256']}"
        )
        if result.get("name"):
            print(f"  имя: {result['name']}")
        if result.get("threat"):
            print(f"  семейство: {result['threat']}")
        if result.get("type"):
            print(f"  тип: {result['type']}")
        print("  отправлялся только SHA-256, файл не загружался.")
    return 1 if result["verdict"] in ("malicious", "suspicious") else 0


RISK_LABELS = {
    "critical": "критично",
    "high": "высоко",
    "medium": "средне",
    "low": "низко",
}


def cmd_audit(args: argparse.Namespace) -> int:
    report = audit_system(categories=args.categories or None)
    if args.report is not None:
        path = args.report or default_audit_path()
        written = write_audit_report(path, report)
        if not args.json:
            print(f"Отчёт сохранён: {written}")

    if args.json:
        _json(report.to_dict())
    else:
        items = report.filtered(
            min_risk=args.min_risk, categories=args.categories or None
        )
        rows = [
            [
                RISK_LABELS.get(item.risk, item.risk),
                item.category_label,
                _short(item.name, 34),
                _short(item.command, 62),
                _short(item.location, 48),
            ]
            for item in items
        ]
        if rows:
            print(
                _table(
                    ["Риск", "Категория", "Элемент", "Команда / путь", "Источник"],
                    rows,
                )
            )
        else:
            print("Подозрительных элементов не найдено.")
        print()
        print(report.summary_text())
        for item in items:
            if item.issues:
                print(f"  · {item.name}: {'; '.join(item.issues)}")
        if report.errors:
            print("Ошибки чтения:")
            for error in report.errors:
                print(f"  ! {error}")

    if args.fail_on == "none":
        return 0
    floor = RISK_ORDER[args.fail_on]
    return 1 if RISK_ORDER.get(report.highest_risk, 0) >= floor else 0


def cmd_guard(args: argparse.Namespace) -> int:
    config = Config()
    settings = config.load()
    storage = _make_storage(args)
    try:
        scanner, _signatures, _quarantine = _make_scanner(storage, settings=settings)
        paths = [os.path.abspath(path) for path in (args.paths or []) if path]
        if not paths:
            paths = settings.realtime_paths or settings.monitor_paths or default_quick_targets()
        if args.interval:
            settings.guard_interval_s = max(1.0, float(args.interval))
        guard = Guard(
            storage,
            scanner,
            settings,
            paths=paths,
            auto_quarantine=args.quarantine or settings.guard_quarantine,
            behavior=not args.no_behavior,
            canary=not args.no_canary,
            network=True if args.network else None,
            use_native=not args.no_native,
        )
        if not paths:
            print("Нет папок для защиты.")
            return 2

        if args.once:
            alerts = guard.run_once()
            if args.json:
                _json(
                    {
                        "alerts": [alert.to_dict() for alert in alerts],
                        "stats": guard.stats(),
                    }
                )
            else:
                if alerts:
                    rows = [
                        [
                            alert.severity,
                            alert.kind,
                            _short(alert.title, 45),
                            _short(alert.detail or alert.path, 70),
                        ]
                        for alert in alerts[:30]
                    ]
                    print(_table(["Риск", "Тип", "Событие", "Детали"], rows))
                else:
                    print("Щит: событий не обнаружено.")
                stats = guard.stats()
                print(
                    f"\nФайлов проверено: {stats['files_scanned']} · "
                    f"процессы: {'вкл' if stats['behavior'] else 'выкл'} · "
                    f"canary: {stats['canary_stats'].get('installed', 0)} · "
                    f"слежение: {'вкл' if stats['running'] else 'выкл'}"
                )
                if stats["last_error"]:
                    print(f"Ошибка: {stats['last_error']}")
            risky = any(
                alert.severity in ("critical", "high") for alert in alerts
            )
            return 1 if risky else 0

        print(f"Aegis {__version__} · щит реального времени")
        for path in paths:
            print(f"  · {path}")
        print(
            f"компоненты: файлы=да, процессы={'да' if not args.no_behavior else 'нет'}, "
            f"canary={'да' if not args.no_canary else 'нет'}, "
            f"native={'да' if not args.no_native else 'нет'}"
        )

        def on_alert(alert: Any) -> None:
            if args.json:
                print(json.dumps(alert.to_dict(), ensure_ascii=False), flush=True)
                return
            print(
                f"[{alert.severity}] {alert.kind}: {alert.title} — "
                f"{alert.detail or alert.path}",
                flush=True,
            )

        guard.on_alert = on_alert
        guard.start()
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("\nОстановка щита...")
        finally:
            guard.stop()
        stats = guard.stats()
        print(
            f"Файлов проверено: {stats['files_scanned']} · "
            f"событий: {len(stats['alerts'])}"
        )
        return 0
    finally:
        storage.close()


def cmd_web(args: argparse.Namespace) -> int:
    verdict = check_url(args.url, online=args.online, timeout=args.timeout)
    if args.json:
        _json(verdict.to_dict())
    else:
        print(f"URL: {verdict.normalized or verdict.url}")
        print(f"Домен: {verdict.host or '—'}")
        print(f"Вердикт: {verdict.verdict} (оценка {verdict.score})")
        if verdict.error:
            print(f"Ошибка проверки: {verdict.error}")
        if verdict.hits:
            print()
            rows = [
                [
                    hit.severity,
                    hit.score,
                    hit.name,
                    _short(hit.evidence, 64),
                ]
                for hit in verdict.hits
            ]
            print(_table(["Риск", "Балл", "Признак", "Детали"], rows))
            for hit in verdict.hits:
                if hit.description:
                    print(f"  · {hit.name}: {hit.description}")
        else:
            print("Подозрительных признаков не найдено.")
    if verdict.verdict == "error":
        return 3
    if verdict.verdict == "malicious":
        return 1
    if verdict.verdict == "suspicious":
        return 2
    return 0


def cmd_selfcheck(args: argparse.Namespace) -> int:
    if args.init:
        path, manifest = init_manifest(
            paths=args.paths or None, path=args.manifest
        )
        payload = {
            "manifest": str(path),
            "files": len(manifest.get("files") or {}),
            "watch_paths": manifest.get("watch_paths") or [],
        }
        if args.json:
            _json(payload)
        else:
            print(f"Эталон создан: {path}")
            print(f"Файлов в манифесте: {payload['files']}")
        return 0

    storage = None
    signatures = None
    try:
        if not args.no_storage:
            storage = _make_storage(args)
        if not args.no_signatures:
            signatures = SignatureStore()
        report = self_check(
            storage=storage,
            signatures=signatures,
            manifest_path=args.manifest,
            watch_paths=args.paths or None,
            check_canary=not args.no_canary,
        )
        if args.report:
            path = Path(args.report)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            if not args.json:
                print(f"Отчёт: {path}")
        if args.json:
            _json(report.to_dict())
        else:
            rows = [
                [
                    "OK" if item.status == "ok" else ("WARN" if item.status == "warn" else "FAIL"),
                    item.name,
                    _short(item.detail, 90),
                ]
                for item in report.items
            ]
            if rows:
                print(_table(["Статус", "Проверка", "Детали"], rows))
            print()
            print(report.summary_text())
        return 0 if report.ok else 1
    finally:
        if storage is not None:
            storage.close()


def cmd_doctor(args: argparse.Namespace) -> int:
    checks: list[tuple[str, str, str]] = []

    def add(ok: bool | None, name: str, detail: str) -> None:
        status = "OK" if ok is True else ("WARN" if ok is None else "FAIL")
        checks.append((status, name, detail))

    add(
        sys.version_info >= (3, 10),
        "Python",
        f"{sys.version.split()[0]} ({sys.executable})",
    )
    try:
        ensure_dirs()
        probe = BASE_DIR / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        add(True, "Каталог данных", str(BASE_DIR))
    except OSError as exc:
        add(False, "Каталог данных", f"{BASE_DIR}: {exc}")

    storage = None
    try:
        storage = _make_storage(args)
        integrity = storage.integrity_check()
        add(integrity == "ok", "База данных", f"{storage.path} · {integrity}")
        add(True, "Сканов в истории", str(storage.stats()["scans"]))
    except Exception as exc:
        add(False, "База данных", str(exc))
    finally:
        if storage is not None:
            storage.close()

    try:
        store = SignatureStore()
        stats = store.stats()
        add(
            stats["rules"] > 0,
            "Сигнатуры",
            f"{stats['rules']} правил, {stats['hashes']} хешей, версия {stats['version']}",
        )
        if stats["errors"]:
            add(None, "Ошибки сигнатур", "; ".join(stats["errors"][:3]))
    except Exception as exc:
        add(False, "Сигнатуры", str(exc))

    try:
        import tkinter  # noqa: F401

        add(True, "Tkinter", "доступен")
    except Exception as exc:
        add(None, "Tkinter", f"GUI не запустится: {exc}")

    try:
        import PyInstaller  # noqa: F401

        add(True, "PyInstaller", getattr(PyInstaller, "__version__", "есть"))
    except Exception:
        add(None, "PyInstaller", "не установлен (нужен только для сборки exe)")

    add(None if not is_admin() else True, "Права администратора", "да" if is_admin() else "нет")
    try:
        usage = shutil.disk_usage(str(BASE_DIR))
        free_gb = usage.free / (1024**3)
        add(free_gb > 1, "Свободно на диске", f"{free_gb:.1f} ГБ")
    except OSError as exc:
        add(None, "Свободно на диске", str(exc))

    rows = [[status, name, detail] for status, name, detail in checks]
    print(_table(["Статус", "Проверка", "Детали"], rows))
    failures = sum(1 for status, _, _ in checks if status == "FAIL")
    print(f"\nПровалов: {failures}")
    return 1 if failures else 0


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        from .gui.app import run
    except Exception as exc:
        print(f"Не удалось загрузить GUI: {exc}")
        return 1
    return run(db_path=args.db)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description=f"{APP_NAME} {__version__} — {TAGLINE}. Статический сканер, "
        "эвристики PE, карантин и мониторинг папок.",
    )
    parser.add_argument(
        "--db", help="путь к SQLite-базе (по умолчанию LOCALAPPDATA\\Aegis\\aegis.db)"
    )
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="проверить файл или папку")
    scan.add_argument("targets", nargs="*", help="файлы и папки")
    scan.add_argument(
        "--kind",
        choices=["file", "folder", "quick", "full", "custom"],
        help="тип сканирования",
    )
    scan.add_argument("--quarantine", action="store_true", help="перемещать угрозы в карантин")
    scan.add_argument("--no-cache", action="store_true", help="игнорировать кэш")
    scan.add_argument("--no-report", action="store_true", help="не создавать отчёт")
    scan.add_argument("--json", action="store_true", help="машиночитаемый вывод")
    scan.add_argument("--verbose", action="store_true", help="печатать каждый файл")
    scan.add_argument("--max-size", type=int, help="лимит размера файла в МБ")
    scan.add_argument("--max-files", type=int, default=0, help="остановиться после N файлов")

    watch = sub.add_parser("watch", help="следить за папками и сканировать новое")
    watch.add_argument("paths", nargs="*")
    watch.add_argument("--interval", type=float, help="интервал опроса, секунды")
    watch.add_argument("--quarantine", action="store_true")
    watch.add_argument("--once", action="store_true", help="один проход и выход")
    watch.add_argument("--verbose", action="store_true")
    watch.add_argument("--max-files", type=int, default=0)

    processes = sub.add_parser("processes", help="список процессов или скан их образов")
    processes.add_argument("--scan", action="store_true", help="сканировать exe-файлы процессов")
    processes.add_argument("--json", action="store_true")
    processes.add_argument("--verbose", action="store_true")

    audit = sub.add_parser(
        "audit", help="аудит автозапуска, служб, задач и настроек защиты"
    )
    audit.add_argument(
        "--category",
        dest="categories",
        action="append",
        choices=sorted(COLLECTORS),
        help="проверить только выбранные категории (можно несколько раз)",
    )
    audit.add_argument(
        "--min-risk",
        choices=["low", "medium", "high", "critical"],
        default="low",
        help="показывать элементы не ниже указанного риска",
    )
    audit.add_argument(
        "--fail-on",
        choices=["none", "high", "critical"],
        default="none",
        help="код возврата 1 при находке указанного уровня",
    )
    audit.add_argument(
        "--report",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="сохранить JSON-отчёт (по умолчанию в каталог отчётов)",
    )
    audit.add_argument("--json", action="store_true", help="машиночитаемый вывод")

    guard = sub.add_parser(
        "guard", help="включить щит: файлы, процессы и canary в реальном времени"
    )
    guard.add_argument("paths", nargs="*", help="папки под защитой")
    guard.add_argument("--once", action="store_true", help="одна проверка и выход")
    guard.add_argument("--interval", type=float, help="период опроса, секунды")
    guard.add_argument("--quarantine", action="store_true", help="изолировать находки")
    guard.add_argument("--no-behavior", action="store_true", help="без монитора процессов")
    guard.add_argument("--no-canary", action="store_true", help="без canary-файлов")
    guard.add_argument("--network", action="store_true", help="сетевой щит: IOC по соединениям")
    guard.add_argument("--no-native", action="store_true", help="только polling")
    guard.add_argument("--json", action="store_true", help="JSON-вывод")

    web = sub.add_parser("web", help="проверить URL на фишинг")
    web.add_argument("url")
    web.add_argument("--online", action="store_true", help="загрузить страницу и заголовки")
    web.add_argument("--timeout", type=float, default=8.0)
    web.add_argument("--json", action="store_true")

    selfcheck = sub.add_parser(
        "selfcheck", help="проверить целостность установки и компонентов"
    )
    selfcheck.add_argument("--init", action="store_true", help="создать эталонный манифест")
    selfcheck.add_argument("--manifest", help=argparse.SUPPRESS)
    selfcheck.add_argument("--paths", nargs="*", help="каталоги для манифеста")
    selfcheck.add_argument("--report", metavar="PATH", help="сохранить JSON-отчёт")
    selfcheck.add_argument("--no-storage", action="store_true")
    selfcheck.add_argument("--no-signatures", action="store_true")
    selfcheck.add_argument("--no-canary", action="store_true")
    selfcheck.add_argument("--json", action="store_true")

    quarantine = sub.add_parser("quarantine", help="управление карантином")
    qsub = quarantine.add_subparsers(dest="qaction", required=True)
    qsub.add_parser("list", help="показать элементы")
    restore = qsub.add_parser("restore", help="восстановить файл")
    restore.add_argument("id", type=int)
    restore.add_argument("--to", help="куда восстановить")
    restore.add_argument("--overwrite", action="store_true")
    delete = qsub.add_parser("delete", help="удалить элемент")
    delete.add_argument("id", type=int)
    purge = qsub.add_parser("purge", help="удалить старые элементы")
    purge.add_argument("--days", type=int, default=30)
    verify = qsub.add_parser("verify", help="проверить целостность")
    verify.add_argument("id", type=int)

    allow = sub.add_parser("allow", help="белый список по SHA-256")
    asub = allow.add_subparsers(dest="aaction", required=True)
    asub.add_parser("list")
    add = asub.add_parser("add")
    add.add_argument("sha256")
    add.add_argument("--note", default="")
    remove = asub.add_parser("remove")
    remove.add_argument("id", type=int)

    history = sub.add_parser("history", help="история сканирований")
    history.add_argument("--limit", type=int, default=20)
    history.add_argument("--json", action="store_true")

    report = sub.add_parser("report", help="пересобрать отчёт по скану")
    report.add_argument("scan_id", type=int)
    report.add_argument("--json", action="store_true")
    report.add_argument("--open", action="store_true")

    signatures = sub.add_parser("signatures", help="статистика и перезагрузка сигнатур")
    signatures.add_argument("--reload", action="store_true")
    signatures.add_argument("--stats", action="store_true")
    signatures.add_argument("--update-pack", metavar="PATH", help="установить подписанный пак")
    signatures.add_argument("--update-url", metavar="URL", help="скачать и установить пак")
    signatures.add_argument("--import-nsrl", metavar="PATH", help="импорт NSRL known-good")
    signatures.add_argument("--import-iocs", metavar="PATH", help="импорт IOC-файла")
    signatures.add_argument("--source", default="", help="имя источника IOC")
    signatures.add_argument("--mb-key", default="", help="Auth-Key MalwareBazaar")
    signatures.add_argument("--mb-limit", type=int, default=1000)
    signatures.add_argument(
        "--mb-query",
        choices=["recent", "detections", "info", "imphash"],
        default="recent",
        help="тип запроса MalwareBazaar",
    )
    signatures.add_argument("--mb-hours", type=int, default=24, help="окно recent_detections")
    signatures.add_argument("--mb-hash", default="", help="SHA-256 для get_info")
    signatures.add_argument("--mb-imphash", default="", help="imphash для get_imphash")
    signatures.add_argument("--yara-status", action="store_true")
    signatures.add_argument("--json", action="store_true")

    feeds_parser = sub.add_parser("feeds", help="IOC-фиды и известные хорошие файлы")
    fsub = feeds_parser.add_subparsers(dest="faction", required=True)
    fupdate = fsub.add_parser("update", help="обновить IOC-фиды")
    fupdate.add_argument("names", nargs="*", help="urlhaus, threatfox, feodo")
    fupdate.add_argument("--json", action="store_true")
    fstatus = fsub.add_parser("status", help="статус фидов")
    fstatus.add_argument("--json", action="store_true")
    fimport = fsub.add_parser("import", help="импорт IOC из CSV")
    fimport.add_argument("path")
    fimport.add_argument("--source", default="")
    feeds_parser.add_argument("--db", help=argparse.SUPPRESS)

    response_parser = sub.add_parser("response", help="действия реагирования")
    rsub = response_parser.add_subparsers(dest="raction", required=True)
    rkill = rsub.add_parser("kill", help="завершить процесс по PID")
    rkill.add_argument("pid", type=int)
    rkill.add_argument("--json", action="store_true")
    rq = rsub.add_parser("quarantine", help="отправить файл в карантин")
    rq.add_argument("path")
    rq.add_argument("--threat-name", default="Ручной карантин")
    rq.add_argument("--severity", default="high", choices=["low", "medium", "high", "critical"])
    rq.add_argument("--note", default="")
    rq.add_argument("--json", action="store_true")
    rr = rsub.add_parser("restore", help="восстановить файл из карантина")
    rr.add_argument("item_id", type=int)
    rr.add_argument("--target", default="")
    response_parser.add_argument("--db", help=argparse.SUPPRESS)

    rootkit_parser = sub.add_parser(
        "rootkit", help="проверка скрытых процессов и драйверов"
    )
    rootkit_parser.add_argument("--no-processes", action="store_true")
    rootkit_parser.add_argument("--no-drivers", action="store_true")
    rootkit_parser.add_argument("--limit", type=int, default=300)
    rootkit_parser.add_argument("--json", action="store_true")

    schedule_parser = sub.add_parser("schedule", help="расписание быстрых сканов")
    ssub = schedule_parser.add_subparsers(dest="saction", required=True)
    slist = ssub.add_parser("list", help="показать задачи")
    slist.add_argument("--json", action="store_true")
    sadd = ssub.add_parser("add", help="создать задачу")
    sadd.add_argument("--name", default="scan")
    sadd.add_argument("--exe", default="", help="исполняемый файл Aegis")
    sadd.add_argument(
        "--schedule", choices=list(scheduler.SCHEDULES), default="daily"
    )
    sadd.add_argument("--at", default="03:00", help="время HH:MM")
    sadd.add_argument("--interval", type=int, default=1, help="часы для hourly")
    sadd.add_argument("paths", nargs="*", help="папки для быстрого скана")
    sadd.add_argument("--json", action="store_true")
    srem = ssub.add_parser("remove", help="удалить задачу")
    srem.add_argument("--name", default="scan")
    srem.add_argument("--json", action="store_true")

    network_parser = sub.add_parser(
        "network", help="проверить активные соединения по IOC-фидам"
    )
    network_parser.add_argument("--limit", type=int, default=2000)
    network_parser.add_argument("--json", action="store_true")

    reputation_parser = sub.add_parser(
        "reputation", help="репутация файла или SHA-256 в VirusTotal"
    )
    reputation_parser.add_argument("target", help="путь к файлу или SHA-256")
    reputation_parser.add_argument(
        "--vt-key", default="", help="API-ключ VirusTotal (или VIRUSTOTAL_API_KEY)"
    )
    reputation_parser.add_argument("--json", action="store_true")

    sub.add_parser("doctor", help="диагностика установки")
    sub.add_parser("version", help="версия")
    gui = sub.add_parser("gui", help="открыть приложение")
    gui.add_argument("--db", help=argparse.SUPPRESS)
    return parser


def _configure_streams() -> None:
    """Avoid UnicodeEncodeError when output is piped on a non-UTF-8 locale."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            if stream.isatty():
                reconfigure(errors="replace")
            else:
                reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    handlers = {
        "scan": cmd_scan,
        "watch": cmd_watch,
        "processes": cmd_processes,
        "audit": cmd_audit,
        "guard": cmd_guard,
        "web": cmd_web,
        "selfcheck": cmd_selfcheck,
        "quarantine": cmd_quarantine,
        "allow": cmd_allow,
        "history": cmd_history,
        "report": cmd_report,
        "signatures": cmd_signatures,
        "feeds": cmd_feeds,
        "response": cmd_response,
        "rootkit": cmd_rootkit,
        "schedule": cmd_schedule,
        "network": cmd_network,
        "reputation": cmd_reputation,
        "doctor": cmd_doctor,
        "gui": cmd_gui,
    }
    if args.command == "version":
        print(f"{APP_NAME} {__version__} · {TAGLINE}")
        return 0
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return int(handler(args))
    except KeyboardInterrupt:
        print("\nПрервано.")
        return 130
    except Exception as exc:
        print(f"Ошибка: {exc}")
        return 1
