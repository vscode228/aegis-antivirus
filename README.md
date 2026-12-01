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
| **Архивы** | Проверка ZIP: path traversal, zip-бомбы, вложенные исполняемые файлы |
| **Карантин** | XOR-обфускация с ключом в БД, восстановление, проверка целостности, автоочистка |
| **Мониторинг** | Опрос папок, сканирование новых/изменённых файлов, события в реальном времени |
| **Процессы** | Список процессов Windows и скан их образов на диске |
| **Аудит системы** | Автозапуск, службы, планировщик, hosts, прокси, Defender, брандмауэр, UAC |
| **История** | SQLite: сканы, результаты, кэш, белый список, события, карантин |
| **Отчёты** | HTML и JSON с экранированием, статистикой и IOC |
| **CLI + GUI** | 12 команд CLI и 9 страниц GUI с единым движком |

## Скриншоты

| Сканирование | Карантин |
| --- | --- |
| ![Scan](docs/screenshots/scan.png) | ![Quarantine](docs/screenshots/quarantine.png) |

| Процессы | Мониторинг |
| --- | --- |
| ![Processes](docs/screenshots/processes.png) | ![Monitor](docs/screenshots/monitor.png) |

| История | Настройки |
| --- | --- |
| ![History](docs/screenshots/history.png) | ![Settings](docs/screenshots/settings.png) |

## Скачать

Готовые сборки — на странице [Releases](https://github.com/vscode228/aegis-antivirus/releases/latest):

- **Aegis-windows.zip** — портативная GUI-версия (`Aegis.exe`), распаковать и запустить;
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
python -m aegis audit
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
aegis processes [--scan]
aegis audit [--category ...] [--min-risk ...] [--fail-on ...] [--report PATH] [--json]
aegis quarantine list|restore <id>|delete <id>|purge
aegis allow add <sha256>|list|remove <id>
aegis history [--json] [--limit N]
aegis report <scan_id> [--json]
aegis signatures [--json] [--reload]
aegis doctor
aegis version
aegis gui
```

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
3. Для PE-файлов запускается парсер и эвристики; для ZIP — инспекция содержимого.
4. Из содержимого извлекаются строки и IOC, применяются правила.
5. Баллы объединяются: сильнейшая находка плюс ограниченный бонус за остальные,
   информационные сигналы не повышают вердикт. `>= 70` — **malicious**,
   `>= 40` — **suspicious**.
6. Подписанные компоненты из `System32`, `SysWOW64`, WinSxS и `Program Files`
   сохраняют широкие API-проверки только как справку и не дают ложных вердиктов.
7. Результат кэшируется по (путь, размер, mtime, версия сигнатур).
8. При включённом авто-карантине файл перемещается в зашифрованное хранилище.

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

196 тестов: движок, PE-парсер, правила, архивы, БД, карантин, сканер, монитор,
аудит системы, отчёты и CLI. Все фикстуры синтетические — реальный вредоносный
код не используется.

## Ограничения

Aegis — **сильный статический сканер и EDR-lite**, а не замена Microsoft Defender:

- нет драйвера и перехвата в реальном времени на уровне ядра;
- нет облачных сигнатур и автоматических обновлений баз;
- нет песочницы и распаковки упакованных/зашифрованных образов;
- нет поведенческого блокирования процессов.

Он хорошо ловит известные хэши, типовые скрипты, подозрительные PE и IOC, но не
защитит от целевой атаки с нулевым днём. Используйте его как второй эшелон и
инструмент анализа.

## Лицензия

MIT — см. [LICENSE](LICENSE).

> Не добавляйте в репозиторий реальные образцы malware. Для проверки используйте
> синтетические фикстуры из `tests/`.
