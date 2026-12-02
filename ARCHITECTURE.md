# Архитектура Aegis

## Обзор

```
run_gui.py ─┐
            ├─> aegis.gui.app.AegisApp ──> pages/* (Tkinter)
aegis CLI ──┘                                   │
                                                ▼
                                  Scanner / Guard / Monitor / Processes
                                                │
        ┌───────────────┬───────────────┬───────┴────────┬──────────────┐
        ▼               ▼               ▼                ▼              ▼
   SignatureStore   engine/rules    engine/pe      engine/archive   Quarantine
        │               │          engine/content       │              │
        └───────────────┴───────┬───┴──────────────────┴──────────────┘
                                ▼
                          Storage (SQLite)

Guard ──> RealtimeWatcher ──> Scanner
      ├─> BehaviorMonitor ──> engine/commandline
      ├─> CanaryManager
      └─> alerts ──> CLI / GUI journal
```

Единое ядро (`Scanner`) используется и GUI, и CLI — поведение одинаково.

## Пакеты

| Путь | Назначение |
| --- | --- |
| `aegis/paths.py` | Каталоги данных (`%LOCALAPPDATA%\Aegis`), ресурсы PyInstaller |
| `aegis/models.py` | `Finding`, `FileScan`, `ScanSummary` + сериализация |
| `aegis/config.py` | `Settings`, загрузка/сохранение/валидация `config.json` |
| `aegis/db.py` | Потокобезопасный SQLite: сканы, результаты, кэш, allowlist, события, карантин |
| `aegis/signatures.py` | Загрузка и слияние JSON-баз, статистика, перезагрузка |
| `aegis/scanner.py` | Оркестрация: хэши, правила, PE, архивы, контент, скоринг, карантин |
| `aegis/quarantine.py` | XOR-хранилище, restore/delete/verify/purge |
| `aegis/monitor.py` | Опрос каталогов, стабилизация событий, callback |
| `aegis/realtime.py` | Нативный watcher Windows + polling fallback + очередь событий |
| `aegis/behavior.py` | Сбор процессов, оценка команд и родительских цепочек |
| `aegis/engine/commandline.py` | Скоринг командных строк: PowerShell, LOLBins, AMSI, shadow copies |
| `aegis/engine/content.py` | PDF, OOXML, legacy OLE, EML, HTML/HTA |
| `aegis/canary.py` | Ransomware-приманки, манифест, проверка удаления/изменения |
| `aegis/web.py` | Офлайн- и онлайн-скоринг URL и фишинга |
| `aegis/selfcheck.py` | Манифест SHA-256 и проверка целостности установки |
| `aegis/guard.py` | Единый щит: watcher + поведение + canary + алерты |
| `aegis/processes.py` | Перечисление процессов и их образов |
| `aegis/report.py` | HTML/JSON-отчёты, форматирование |
| `aegis/system_audit.py` | Аудит автозапуска, служб, задач, hosts, прокси и защитных настроек |
| `aegis/cli.py` | 15 команд, коды возврата, JSON-вывод |
| `aegis/gui/` | Тёмная тема, виджеты, 10 страниц, диспетчер очереди |
| `aegis/engine/` | Чистые функции анализа (без БД и побочных эффектов) |

## Поток сканирования

1. **Сбор файлов** — `Scanner.iter_files()` обходит цель, пропускает исключённые
   каталоги/расширения, симлинки (по настройке), собственные пути Aegis и лимит файлов.
2. **Быстрый путь** — кэш по `(path, size, mtime, signatures_version)`; попадание
   возвращает `FileScan(cached=True)` без чтения содержимого.
3. **Чтение** — файл читается целиком только если он не больше `max_file_size_mb`;
   иначе `skipped=True` с причиной.
4. **Хэши** — SHA-256/1/MD5 за один проход.
5. **Проверки**:
   - allowlist по SHA-256 (даёт `Finding("ALLOWLIST")` и вердикт `clean`);
   - хэш-сигнатуры (`SIG-SHA256` / `SIG-SHA1` / `SIG-MD5`);
   - строковые/hex/regex правила (`engine/rules.py`);
   - PE: парсер + эвристики (`engine/pe.py`, `engine/heuristics.py`);
   - архивы: traversal, реальные бомбы (экстремальный ratio), агрегированные
     exe/скрипты, вложенные exe (`engine/archive.py`);
   - документы и письма: PDF, Office, EML, HTML (`engine/content.py`);
   - строки и IOC (`engine/strings.py`: `extract_strings`, `extract_iocs`).
6. **Скоринг** — `combine_score()`: сильнейшая находка + ограниченный бонус
   (не более 30), информационные находки не учитываются. Файлы из `System32`,
   `SysWOW64` и WinSxS получают доверенный контекст (каталожная подпись
   Windows): строковые и эвристические срабатывания понижаются до `info/0`,
   хэш-сигнатуры сохраняются. Порог `>= malicious_threshold` (70) и
   `>= suspicious_threshold` (40).
7. **Побочные эффекты** — запись результата, кэша, события; опционально карантин.
8. **Итог** — `ScanSummary` со статусом `done`/`cancelled`, счётчиками и путём отчёта.

## Правила

Правило — JSON-объект:

```json
{
  "id": "SCRIPT-PS-DOWNLOAD",
  "name": "PowerShell download cradle",
  "severity": "high",
  "score": 65,
  "scope": "strings",
  "all": ["powershell", "downloadstring"],
  "none": ["microsoft.com"],
  "technique": "T1059.001"
}
```

- `scope`: `strings` (по умолчанию) или `raw` (байты).
- `any` / `all` / `none`: подстроки, regex (`"re:..."`), hex (`"hex:..."`).
- `id` должен быть уникальным; ошибки загрузки собираются в `SignatureStore.errors`,
  битые файлы не ломают остальные.

Встроенная база — `signatures/core.json`. Пользовательские файлы кладутся в
`%LOCALAPPDATA%\Aegis\signatures\*.json` и переопределяют правила по `id`.

## Хранилище

SQLite в WAL-режиме, одно соединение на поток (`threading.local`). Таблицы:

- `scans` — метаданные прогонов;
- `results` — результаты по файлам (JSON-поля findings/iocs/pe/archive/process);
- `cache` — быстрый кэш с версией сигнатур;
- `allowlist` — доверенные SHA-256;
- `events` — журнал;
- `quarantine` — записи карантина;
- `meta` — ключ-значение (в т.ч. ключ карантина).

## Карантин

Файл копируется в `quarantine/<sha256>-<n>.qtn`, каждый байт XOR-ится с ключом
(32 байта, хранится в `meta.quarantine_key`, генерируется один раз). Оригинал
удаляется только после успешной записи и проверки. `verify()` пересчитывает хэш
после деобфускации.

## Аудит системы

`system_audit.py` — набор коллекторов только для чтения: реестр (`Run`,
`RunOnce`, AppInit, Winlogon), Startup-папки, авто-службы, XML-файлы
планировщика (с fallback на `Get-ScheduledTask`), `hosts`, прокси, Defender,
брандмауэр и UAC. `evaluate_entry()` оценивает команду и расположение файла,
`AuditItem` хранит баллы, риск и причины, `AuditReport` — сводку и JSON-экспорт.
Ничего не изменяется и не удаляется.

## Щит реального времени

`guard.py` — фасад без собственных потоков:

- `RealtimeWatcher` держит `ReadDirectoryChangesW` (overlapped I/O,
  `CancelIoEx`), разбирает `FILE_NOTIFY_INFORMATION` и дублирует наблюдение
  polling-ом. Файл попадает в очередь только после стабилизации размера/mtime,
  поэтому сканируется целиком, а не наполовину записанным.
- `BehaviorMonitor` раз в N секунд собирает процессы через PowerShell CIM,
  сравнивает с базовым снимком, оценивает командные строки и родительские
  цепочки (`Office → shell`, `browser → cmd`).
- `CanaryManager` создаёт приманки с случайными именами, хранит SHA-256 и размер
  в `canary.json`; проверка только читает метаданные.
- `Guard` превращает каждое срабатывание в `GuardAlert`, пишет событие в SQLite
  и вызывает callback. CLI и GUI получают одинаковые алерты.

Polling fallback работает на любой ОС; нативные вызовы импортируются только при
`os.name == "nt"`, поэтому CI на Linux остаётся зелёным.

## Веб-щит и контент

`web.py` не делает сетевых запросов без флага `--online`. Офлайн-часть
нормализует URL, проверяет punycode/IDN, IP-хосты, подозрительные TLD,
короткие ссылки, бренды и homoglyph-подмены, опасные расширения и userinfo.
Онлайн-часть загружает не больше заданного объёма HTML и ищет формы пароля,
редиректы, бинарный контент и заголовки.

`engine/content.py` работает по сигнатурам форматов и не запускает документы:
PDF ищет `JavaScript`, `Launch`, `OpenAction`, `AA`, `EmbeddedFile` и
инкрементальные обновления; OOXML — VBA, внешние шаблоны, DDE, OLE и
`AltChunk`; EML — опасные вложения и URL; HTML/HTA — ActiveX, `eval`,
`data:`-URI и meta-refresh.

## Самопроверка

`selfcheck.py` строит JSON-манифест SHA-256 для кода и сигнатур. Проверка
сравнивает хэши, ищет пропавшие и лишние файлы, вызывает `integrity_check()`
у SQLite, проверяет версию сигнатур, конфиг и canary. Манифест хранится в
`%LOCALAPPDATA%\Aegis\selfcheck.json`; отсутствие манифеста — предупреждение,
а не ошибка. Это детектор тихого изменения файлов, но не граница безопасности
против администратора.

## GUI

- `theme.py` — палитра, шрифты, стили ttk, `rowheight=27`.
- `widgets.py` — `BasePage`, `Card`, `DataTable`, `NavButton`, `CheckRow`,
  `SectionHeader`, `draw_shield`.
- `app.py` — окно, боковая навигация, очередь задач из рабочих потоков в Tk
  (`after`-поллинг), закрытие с подтверждением.
- `pages/*` — Dashboard, Protection, Scan, Processes, Audit, History,
  Quarantine, Monitor, Settings, About.

Долгие операции выполняются в потоках; UI обновляется только в главном потоке
через `app.post(...)`.

## Расширение

- Новое правило — добавьте объект в `signatures/core.json` или пользовательский файл.
- Новая эвристика — функция в `engine/heuristics.py`, вызов из `scanner.py`.
- Новая страница — наследник `BasePage` в `gui/pages/`, регистрация в `app.py`.
- Новая команда — подпарсер в `cli.py` и обработчик.
