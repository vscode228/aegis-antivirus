# Участие в разработке

Спасибо за интерес к Aegis!

## Требования

- Python 3.11+ (рекомендуется 3.14)
- Windows 10/11 для GUI и мониторинга процессов
- Сторонние зависимости для рантайма не нужны

## Настройка

```powershell
git clone https://github.com/vscode228/aegis-antivirus.git
cd aegis-antivirus
python -m unittest discover -s tests -t . -v
python run_gui.py
```

## Правила

1. **Стиль** — PEP 8, `from __future__ import annotations`, типизация,
   `snake_case`, докстринги у модулей и публичных функций.
2. **Зависимости** — только стандартная библиотека в рантайме. Инструменты
   разработки (`pyinstaller`, `pillow`) — опционально.
3. **Тесты** — любое изменение движка сопровождается тестом. Новые фикстуры —
   только синтетические, без реального malware.
4. **Совместимость** — GUI и CLI должны использовать общий `Scanner`, не
   дублировать логику.
5. **Безопасность** — не логируйте токены, пути с секретами и содержимое файлов
   целиком; экранируйте HTML.

## Процесс

```powershell
git checkout -b feature/my-change
# ... изменения ...
python -m compileall -q aegis tests
python -m unittest discover -s tests -t . -v
git commit -m "feat: short description"
git push -u origin feature/my-change
```

Откройте Pull Request с описанием: что изменено, зачем, как проверено.
CI должен быть зелёным.

## Сообщения коммитов

`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`.

## Новые правила

Добавляйте в `signatures/core.json` с уникальным `id`, осмысленным `name`,
`severity`, `score` и, по возможности, `technique` (MITRE ATT&CK). Проверьте,
что правило не срабатывает на легитимных файлах из `C:\Windows\System32`.

## Лицензия

Отправляя PR, вы соглашаетесь на распространение кода под MIT.
