# Aegis — Endpoint Guard

[![CI](https://github.com/vscode228/aegis-antivirus/actions/workflows/ci.yml/badge.svg)](https://github.com/vscode228/aegis-antivirus/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vscode228/aegis-antivirus)](https://github.com/vscode228/aegis-antivirus/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-22D3EE.svg)](pyproject.toml)

**Aegis** — десктопный антивирус и лёгкий EDR для Windows: статический анализ файлов,
эвристики PE, YAML-подобные JSON-правила, карантин, мониторинг папок, история
сканирований и отчёты. Написан на Python, работает без сторонних зависимостей,
имеет тёмный GUI на Tkinter и полноценный CLI.

![Dashboard](docs/screenshots/dashboard.png)

## Возможности

| Модуль | Что делает |
| --- | --- |
| **Сигнатуры** | SHA-256 / SHA-1 / MD5, 40+ встроенных правил (строки, regex, hex, все/любое/ничего) |
| **PE-анализ** | Собственный парсер PE: секции, энтропия, импорты, подозрительные API, оверлей, TLS-колбэки |
| **Эвристики** | Подозрительные имена, двойные расширения, маскировка, скрипты-обёртки, высокоэнтропийные секции |
| **Строки и IOC** | Извлечение ASCII/UTF-16 строк, URL, IP, домены, пути, bitcoin-кошельки |
| **Архивы** | ZIP, TAR, gzip, bzip2 и xz: traversal, бомбы, вложенные исполняемые файлы |
| **Контент** | PDF (JS/Launch/EmbeddedFile), Office (VBA, remote template, DDE, OLE), EML и HTML/HTA |
| **Защита в реальном времени** | `ReadDirectoryChangesW` + polling fallback, стабилизация записи, скан новых файлов |
| **Поведение** | Монитор процессов и командных строк, родительские цепочки, LOLBins, encoded PowerShell |
| **Ransomware** | Canary-файлы в пользовательских папках, алерты при удалении и изменении |
| **Веб-щит** | Офлайн-скоринг URL: punycode, IP, TLD, короткие ссылки, бренды, homoglyph, опасные загрузки |
| **Самопроверка** | Манифест SHA-256 кода и сигнатур, проверка БД, конфига и canary |
| **Карантин** | XOR-обфускация с ключом в БД, восстановление, проверка целостности, автоочистка |
| **Мониторинг** | Опрос папок, сканирование новых/изменённых файлов, события в реальном времени |
| **Процессы** | Список процессов Windows и скан их образов на диске |
| **Аудит системы** | Автозапуск, службы, планировщик, hosts, прокси, Defender, брандмауэр, UAC |
| **История** | SQLite: сканы, результаты, кэш, белый список, события, карантин |
| **Доверие файлу** | Кнопка в результатах скана добавляет SHA-256 в белый список и пишет событие |
| **PE-анализ** | Authenticode через WinVerifyTrust (встроенные и каталожные подписи Windows), imphash, импорты, секции, энтропия, упаковщики |
| **Архивы** | ZIP/TAR/gzip/bzip2/xz + опционально 7z и RAR (py7zr, rarfile) |
| **Базы** | Подписанные Ed25519-паки, IOC-фиды, NIST NSRL known-good и YARA |
| **Реагирование** | `aegis response`: завершение процесса, ручной карантин и восстановление |
| **Анти-rootkit** | `aegis rootkit`: скрытые процессы (native vs WMI) и подписи драйверов ядра |
| **Планировщик** | `aegis schedule`: ежедневный/еженедельный/ежечасный скан через schtasks или cron |
| **Сетевой щит** | `aegis network`: активные соединения и совпадения с IOC C2 (Feodo/ThreatFox/URLhaus) |
| **Репутация** | `aegis reputation`: VirusTotal по SHA-256, файл не загружается |
| **Отчёты** | HTML и JSON с экранированием, статистикой и IOC |
| **CLI + GUI** | 21 команда CLI и 11 страниц GUI с единым движком |

## Скриншоты

| Обзор | Защита |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Protection](docs/screenshots/protection.png) |

| Сканирование | Карантин |
| --- | --- |
| ![Scan](docs/screenshots/scan.png) | ![Quarantine](docs/screenshots/quarantine.png) |

| Процессы | Аудит системы |
| --- | --- |
| ![Processes](docs/screenshots/processes.png) | ![Audit](docs/screenshots/audit.png) |

| Мониторинг | История |
| --- | --- |
| ![Monitor](docs/screenshots/monitor.png) | ![History](docs/screenshots/history.png) |

| Настройки | О программе |
| --- | --- |
| ![Settings](docs/screenshots/settings.png) | ![About](docs/screenshots/about.png) |

## Скачать

Готовые сборки — на странице [Releases](https://github.com/vscode228/aegis-antivirus/releases/latest):

- **Aegis-windows.zip** — портативная GUI-версия (`Aegis.exe`) вместе с
  `aegis-cli.exe` для планировщика, распаковать и запустить;
- **aegis-cli.exe** — автономный CLI одним файлом.

Установка не требуется, права администратора не нужны.

## Быстрый старт

Требуется **Python 3.11+** (проверено на 3.14). Сторонние библиотеки не нужны.

```powershell
# из исходников
python run_gui.py

# CLI
python -m aegis version
python -m aegis scan "C:\Users\Public\Downloads"
python -m aegis guard "C:\Users\Public\Downloads"
python -m aegis web "https://example.com/login"
python -m aegis selfcheck
python -m aegis audit
python -m aegis rootkit
python -m aegis network
python -m aegis schedule list
python -m aegis doctor
```

### Установка как пакет

```powershell
python -m pip install -e .
aegis gui
```

## CLI

```
aegis scan <путь> [--json] [--quarantine] [--no-report]
aegis watch [--interval 2]
aegis guard [путь ...] [--once] [--interval S] [--quarantine] [--json]
aegis web <url> [--online] [--json]
aegis selfcheck [--init] [--paths ...] [--report PATH] [--json]
aegis processes [--scan]
aegis audit [--category ...] [--min-risk ...] [--fail-on ...] [--report PATH] [--json]
aegis quarantine list|restore <id>|delete <id>|purge|verify
aegis allow add <sha256>|list|remove <id>
aegis history [--json] [--limit N]
aegis report <scan_id> [--json]
aegis signatures [--json] [--reload]
aegis feeds update|status|import
aegis response kill <pid>|quarantine <path>|restore <id>
aegis rootkit [--no-processes] [--no-drivers] [--limit N] [--json]
aegis schedule add|list|remove
aegis network [--limit N] [--json]
aegis reputation <файл|sha256> [--vt-key KEY] [--json]
aegis doctor
aegis version
aegis gui
```

### Щит реального времени

`aegis guard` объединяет три компонента: слежение за файлами, монитор процессов
и canary-файлы. В режиме `--once` выполняется одна проверка (удобно для
планировщика и CI), без флага — фоновый цикл до `Ctrl+C`.

```powershell
aegis guard "$env:USERPROFILE\Downloads" "$env:USERPROFILE\Desktop" --quarantine
aegis guard "$env:USERPROFILE\Downloads" --once --json
aegis guard . --no-behavior --no-canary --interval 2
```

### Ссылки и самопроверка

```powershell
aegis web "http://micros0ft-login.top/verify/account?user=1"
aegis web "https://example.com" --online --json
aegis selfcheck --init --paths aegis signatures
aegis selfcheck --paths aegis signatures --report selfcheck.json
```

### Анти-rootkit и расписание

```powershell
# скрытые процессы и подписи драйверов (Windows)
aegis rootkit --json
aegis rootkit --no-drivers

# ежедневный быстрый скан в 03:00
aegis schedule add --schedule daily --at 03:00
aegis schedule list
aegis schedule remove --name scan
```

### Сеть и репутация

```powershell
# активные соединения против IOC Feodo/ThreatFox/URLhaus
aegis network --json
aegis guard "$env:USERPROFILE\Downloads" --network

# VirusTotal: передаётся только SHA-256
$env:VIRUSTOTAL_API_KEY = "..."
aegis reputation "C:\Users\Public\Downloads\setup.exe"
aegis reputation <sha256> --json
```

Подробное сравнение с массовыми антивирусами и список отложенных функций —
в [docs/ANTIVIRUS-FEATURES.md](docs/ANTIVIRUS-FEATURES.md).

### Аудит системы

`aegis audit` в режиме только-чтение проверяет автозапуск (`Run`/`RunOnce`,
Startup, AppInit, Winlogon), авто-службы, планировщик задач, `hosts`, прокси и
настройки защиты (Defender, брандмауэр, UAC). Каждый элемент получает оценку
риска и причины, отчёт выгружается в JSON:

```powershell
aegis audit --min-risk medium
aegis audit --category autorun --category task --report audit.json
aegis audit --fail-on high --json
```

Коды возврата: `0` — чисто, `1` — ошибка/угрозы найдены (зависит от команды),
`2` — подозрительные файлы или неверные аргументы.

## Как это работает

1. Файл читается с ограничением размера; считаются SHA-256, SHA-1 и MD5.
2. Хэш сверяется с базой сигнатур и белым списком.
3. Для PE-файлов запускается парсер и эвристики; для архивов — инспекция
   содержимого (до 5000 файлов и 512 МБ, исполняемые записи агрегируются, а
   `ARCH-BOMB` ставится только при экстремальном коэффициенте сжатия); для PDF,
   Office, EML и HTML — проверка опасных конструкций.
4. Из содержимого извлекаются строки и IOC, применяются правила.
5. Баллы объединяются: сильнейшая находка плюс ограниченный бонус за остальные,
   информационные сигналы не повышают вердикт. `>= 70` — **malicious**,
   `>= 40` — **suspicious**.
6. Компоненты из `System32`, `SysWOW64`, WinSxS и подписанные файлы из
   `Program Files` получают доверенный контекст: широкие строковые и
   API-проверки остаются справкой (`info/0`), а хэш-сигнатуры продолжают
   работать. Это убирает ложные срабатывания на системных DLL.
7. Результат кэшируется по (путь, размер, mtime, версия сигнатур).
8. При включённом авто-карантине файл перемещается в зашифрованное хранилище.

Щит `guard` работает поверх того же сканера: watcher передаёт появившиеся файлы,
монитор поведения оценивает процессы, canary-менеджер проверяет приманки.
Каждое обнаружение превращается в `GuardAlert` и попадает в журнал и GUI.

Подробнее — в [ARCHITECTURE.md](ARCHITECTURE.md).

## Сборка exe

```powershell
python -m pip install pyinstaller pillow
build-exe.cmd
```

Результат: `dist\Aegis\Aegis.exe`. Иконка и сигнатуры включаются в сборку.

## Тесты

```powershell
python -m unittest discover -s tests -t . -v
```

334 теста: движок, PE-парсер, правила, архивы, контент, БД, карантин, сканер,
монитор, реальное время, поведение, canary, веб-щит, самопроверка, аудит
системы, отчёты и CLI. Все фикстуры синтетические — реальный вредоносный код
не используется.

## Ограничения

Aegis — **сильный статический сканер и EDR-lite**, а не замена Microsoft Defender:

- нет драйвера и перехвата на уровне ядра; real-time работает в user-mode;
- нет облачных сигнатур, ML и автоматических обновлений баз;
- нет песочницы и распаковки упакованных/зашифрованных образов;
- поведенческий монитор обнаруживает и предупреждает, но не блокирует процесс;
- нет отката зашифрованных файлов, сетевого экрана и защиты от эксплойтов.

Он хорошо ловит известные хэши, типовые скрипты, подозрительные PE, фишинговые
ссылки и опасные документы, но не защитит от целевой атаки с нулевым днём.
Используйте его как второй эшелон и инструмент анализа.

## Лицензия

MIT — см. [LICENSE](LICENSE).

> Не добавляйте в репозиторий реальные образцы malware. Для проверки используйте
> синтетические фикстуры из `tests/`.
