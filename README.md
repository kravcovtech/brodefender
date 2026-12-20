# BroDefender — Аудит безопасности кода, серверов и сайтов

**BroDefender** — инструмент для автоматического аудита безопасности ваших проектов. Он проверяет **исходный код**, **Linux-сервер по SSH** и **сайт снаружи**, находит уязвимости, утечки паролей, опасные настройки и признаки взлома (веб-шеллы, майнеры, бэкдоры), а затем формирует понятный отчёт и пошаговое ТЗ на исправление.

Работает строго в режиме **read-only** (ничего не меняет и не ломает) как **MCP-сервер, Agent Skill и нативный плагин** для AI-агентов в **Antigravity**, **Claude Code**, **OpenAI Codex** и **Cursor / Windsurf**.

> [English documentation](https://github.com/kravcovtech/brodefender/blob/main/README.en.md) · Лицензия: [MIT](https://github.com/kravcovtech/brodefender/blob/main/LICENSE)

### Зачем нужен BroDefender

- **Быстро понять, защищён ли проект:** один запрос к AI-агенту в IDE заменяет десятки ручных проверок кода, зависимостей, Docker, ОС и веб-сервера.
- **Найти реальные риски, а не шум:** проверяет утечки секретов, известные CVE (включая активно эксплуатируемые KEV), устаревшие версии (EOL), CMS (WordPress, 1С-Битрикс и др.) и признаки уже случившегося взлома.
- **Получить готовый план действий:** на выходе — отчёт для владельца (`report.md`) с приоритетами `P0/P1/P2` и конкретное ТЗ для разработчика/админа (`tz.md`) с конфигами и командами проверки.
- **Безопасно и приватно:** только чтение (никаких изменений на сервере и агрессивного сканирования), исходный код и пароли никогда не покидают ваш компьютер.

---

## Что проверяет BroDefender

Один вызов `audit` проверяет три поверхности (и два специальных блока — **признаки взлома** и **готовность к обнаружению**):

1. **Код проекта и контейнеры (`scope="code"`):**
   - секреты в отслеживаемых файлах и истории `git`, доступы к серверам (`CODE-01`…`CODE-03`);
   - отладочные режимы и слабые настройки Laravel / Symfony / Django / Next.js (`CODE-04`…`CODE-07`, `CODE-12`);
   - CI/CD (GitHub Actions: `pull_request_target`, неподписанные actions, отсутствие lock-файлов, SRI — `CODE-08`…`CODE-11`);
   - **Docker (`CODE-13`):** EOL/уязвимые базовые образы `FROM`, `privileged: true`, зашитые секреты в `ENV`/`ARG`;
   - **зависимости (`VER-05`, `VER-06`):** `Packagist`, `npm`, `PyPI`, `Go` (`go.mod`), `crates.io` (`Cargo.lock`), `RubyGems` (`Gemfile.lock`), `GitHub Actions` через OSV + OpenSSF Malicious Packages (`MAL-*`);
   - **CMS (`VER-01`…`VER-04`):** WordPress (ядро, плагины и темы), 1С-Битрикс, Drupal, Joomla, Magento / Adobe Commerce, PrestaShop, OpenCart, MODX.
2. **Сервер по SSH (`scope="server"`, строго read-only):**
   - **ОС и пакеты (`SRV`, `PHP`, `WEB`, `DB`):** Ubuntu, Debian, AlmaLinux, Rocky Linux, **Alpine Linux (`apk`)**, **RHEL**, **Oracle Linux**, **Amazon Linux** — бэкпорты дистрибутивов, сторонние сборки (`sury`, `Remi`, `nginx.org`, `PGDG`, `MariaDB`, `MongoDB`), временные меры PHP (`PHP-05`), EOL для 25+ продуктов;
   - **панели хостинга (`PNL-01`…`PNL-03`):** phpMyAdmin, Adminer, Roundcube, Plesk, cPanel, Webmin, CyberPanel, DirectAdmin, HestiaCP, aaPanel;
   - **признаки взлома (`IOC`):** веб-шеллы, подмена ядра WordPress, закрепление в `cron` / `authorized_keys` / `.pth`, майнеры, новые админы CMS, живые индикаторы C2 (**Abuse.ch** ThreatFox + Feodo Tracker);
   - **готовность к обнаружению (`DET`):** журналы, WAF, `auditd`, контроль целостности — с готовыми сниппетами.
3. **Сайт снаружи (`scope="external"`):**
   - открытые `.git`, `.env`, дампы и бэкапы (подтверждаются содержимым), CORS, cookie, HTTPS/HSTS, TLS, обход CDN — не более 2 запросов/сек и 300 запросов на домен.

Результат сохраняется в `<проект>/.brodefender/reports/<ГГГГ-ММ-ДД_ЧЧММ>/` (и автоматически добавляется в `.git/info/exclude`):
- `report.md` — отчёт для владельца (сводка, инциденты, P0/P1/P2, динамика с прошлой проверки, честный «Охват»);
- `tz.md` — ТЗ на исправление (шаги, фрагменты конфигов, проверка, риски и откат);
- `findings.json` — структурированные данные по схеме [docs/findings.schema.json](https://github.com/kravcovtech/brodefender/blob/main/docs/findings.schema.json).

---

## Быстрая установка

Нужен [uv](https://docs.astral.sh/uv/) (Python 3.13+ он установит автоматически) и стандартный OpenSSH-клиент.

### Вариант 1: автоустановка в IDE одной командой

```bash
# Установить во все поддерживаемые IDE (Antigravity, Claude Code, Codex, Cursor)
uvx brodefender setup --ide all

# Или точечно:
uvx brodefender setup --ide antigravity
uvx brodefender setup --ide claude
uvx brodefender setup --ide codex
uvx brodefender setup --ide cursor
```

### Вариант 2: установка из локального клона

```bash
git clone https://github.com/kravcovtech/brodefender.git
cd brodefender
uv sync
uv run brodefender setup --ide all --command "uv --directory $(pwd) run brodefender-mcp"
```

### Готовые манифесты в репозитории

| IDE | Где лежат файлы |
|---|---|
| **Antigravity** | `plugins/antigravity/` (`plugin.json`, `mcp_config.json`, `skills/brodefender/SKILL.md`, `rules/AGENTS.md`, `assets/logo.svg`) |
| **Claude Code** | `.claude-plugin/plugin.json` + `.mcp.json` (также `plugins/claude-code/` с `/audit` и `/diff`) |
| **OpenAI Codex** | `plugins/codex/` (`skills/brodefender/SKILL.md` + сниппет `config.toml`) |
| **Cursor / Windsurf** | `plugins/cursor/` (`mcp.json` + `rules/brodefender.mdc`) |
| **Универсальный Skill** | `skills/brodefender/SKILL.md` |

---

## Использование

Откройте проект в своей IDE и напишите:

> «Проверь безопасность этого проекта через BroDefender»

Агент вызовет `audit(project_path=...)`. Поддерживается русский язык по умолчанию (`lang="ru"`) и английский (`lang="en"` или `BRODEFENDER_LANG=en`).

### Пароли и ключи (никогда не в чате!)

```bash
# Сохранить SSH-пароль в системный keyring (Windows Credential Manager / macOS Keychain / Secret Service)
brodefender set-password <цель>
brodefender delete-password <цель>

# Опционально: свой бесплатный ключ Wordfence Intelligence (если не используете централизованный фид)
brodefender set-secret wordfence
```

### MCP-инструменты

| Инструмент | Описание |
|---|---|
| `audit(project_path?, scope?, target?, lang?)` | Аудит (`scope`: `all`, `code`, `server`, `external`; `lang`: `ru` / `en`) |
| `audit_diff(project_path?, from_run?, to_run?)` | Сравнение двух проверок: исправлено, новое, осталось, принято |
| `accept_risk(finding_id, reason, review_date, project_path?)` | Принять риск до даты пересмотра (`.brodefender/accept.yml`) |
| `targets(action, name?, project_path?)` | Реестр серверов проекта (`~/.brodefender/targets.yaml`): `list`, `show`, `forget` |
| `update_data()` | Обновить локальный кэш баз уязвимостей перед работой офлайн |
| `selftest()` | Диагностика версии, протокола, поддержки форм и папки проекта |

---

## Источники данных и приватность

- **Код, git-история, SSH-ключи и пароли никогда не покидают ваш компьютер.**
- Все выходные отчёты и ответы MCP проходят через fail-closed `Masker` (при обнаружении немаскированного секрета запись прерывается).
- **Базы уязвимостей:**
  - **BroDefender Threat Feed** (автоматически собираемый открытый статический снапшот из официальных первичных источников: CVEListV5, GHSA, Apache HTTPd XML, Node.js security-wg, nginx advisories, БДУ ФСТЭК, Abuse.ch CC0, CISA KEV + VulnCheck KEV, Wordfence Intelligence с обязательной атрибуцией Defiant Inc.);
  - **OSV** (Google / OpenSSF) — пакеты дистрибутивов и lock-файлы;
  - **endoflife.date** (MIT) — сроки поддержки ОС, СУБД, рантаймов и фреймворков;
  - **FIRST EPSS** и **api.wordpress.org**.
- Переменные окружения:
  - `BRODEFENDER_FEED_URL` — адрес своего зеркала фидов (поддерживает `https://` и `file://`);
  - `BRODEFENDER_OFFLINE=1` — строго офлайн-режим (только локальный кэш и встроенные справочники);
  - `BRODEFENDER_SOURCE_MODE=standard|minimal` — детализация названий источников в отчётах (`standard` по умолчанию);
  - `BRODEFENDER_LANG=ru|en` — язык отчётов по умолчанию (`ru`).

---

## Разработка и тестирование

```bash
uv run ruff check .
uv run pytest -m "not ssh and not live"
uv run pytest                             # с Docker-стендом
uv run python -m feeds_builder.cli --out dist/feeds --offline
```
