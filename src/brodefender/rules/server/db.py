"""DB: databases and caches (catalog section 4, plan task 4.4)."""

from __future__ import annotations

import re
from collections.abc import Iterable

from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.base import Outcome, RuleMeta, register
from brodefender.rules.server.facts import ServerFacts, cmd, finding, need, not_checked
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.srv import SERVER, ServerRule

# port → (name, process prefixes, datastores key)
DATA_NOAUTH = {
    6379: ("Redis", ("redis-server", "redis"), "redis"),
    27017: ("MongoDB", ("mongod",), "mongodb"),
    9200: ("Elasticsearch", ("java", "elasticsearch"), "elasticsearch"),
    11211: ("Memcached", ("memcached",), "memcached"),
}
SQL = {3306: ("MySQL/MariaDB", ("mysqld", "mariadbd")), 5432: ("PostgreSQL", ("postgres",))}


def _datastores(sf: ServerFacts) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for line in sf.text("datastores").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        kv = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
        kv["file"] = parts[1]
        kv["unreadable"] = "1" if "unreadable" in parts[2:] else "0"
        out.setdefault(parts[0], kv)
    return out


def _es_major(sf: ServerFacts) -> int | None:
    for line in sf.text("packages").splitlines():
        cols = line.split("\t")
        if cols and cols[0] == "elasticsearch" and len(cols) > 1:
            m = re.match(r"^(?:\d+:)?(\d+)\.", cols[1])
            if m:
                return int(m.group(1))
    return None


def _auth(sf: ServerFacts, key: str) -> tuple[bool | None, str]:
    """(authenticates?, why) from the service config; None when it cannot be told."""
    d = _datastores(sf).get(key)
    if d is None:
        return None, tr("конфигурация службы не найдена", "service configuration not found")
    if d["unreadable"] == "1":
        return None, tr(f"{d['file']} не читается", f"{d['file']} is not readable")
    if key == "redis":
        if any(d.get(k, "0") != "0" for k in ("requirepass", "aclfile", "users")):
            return True, tr(f"{d['file']}: requirepass/ACL заданы", f"{d['file']}: requirepass/ACL configured")
        if d.get("protected_off", "0") == "0":
            return True, tr(
                f"{d['file']}: пароля нет, но protected-mode включён — внешние клиенты отклоняются",
                f"{d['file']}: no password, but protected-mode is enabled — external clients are rejected",
            )
        return False, tr(
            f"{d['file']}: нет requirepass/ACL, protected-mode no",
            f"{d['file']}: no requirepass/ACL, protected-mode no",
        )
    if key == "mongodb":
        return (d.get("authorization", "0") != "0"), f"{d['file']}: security.authorization " + (
            "enabled" if d.get("authorization", "0") != "0" else tr("не задан", "not set")
        )
    if key == "elasticsearch":
        if d.get("security_off", "0") != "0":
            return False, f"{d['file']}: xpack.security.enabled: false"
        major = _es_major(sf)
        if major is None:
            return None, tr(
                f"{d['file']}: security не задан явно, версия Elasticsearch не определена",
                f"{d['file']}: security not explicitly configured, Elasticsearch version unknown",
            )
        return (major >= 8), tr(
            f"{d['file']}: security не задан явно, Elasticsearch {major} ("
            + ("включён по умолчанию" if major >= 8 else "выключен по умолчанию")
            + ")",
            f"{d['file']}: security not explicitly configured, Elasticsearch {major} ("
            + ("enabled by default" if major >= 8 else "disabled by default")
            + ")",
        )
    if key == "memcached":
        return (d.get("sasl", "0") != "0"), f"{d['file']}: " + (
            tr("SASL включён", "SASL enabled")
            if d.get("sasl", "0") != "0"
            else tr("без SASL", "without SASL")
        )
    return None, tr("неизвестная служба", "unknown service")


def _matches(process: str | None, prefixes: tuple[str, ...]) -> bool:
    return process is None or any(process.startswith(p) for p in prefixes)


@register
class DataStoreNoAuth(ServerRule):
    meta = RuleMeta(
        id="DB-01", area=Area.DB, title="Redis/MongoDB/Elasticsearch/Memcached без аутентификации в интернете",
        priority=Priority.P0,
        fp_guards=("закрыт снаружи: TCP-connect не проходит или firewall ограничивает источники",
                   "Redis без пароля, но с protected-mode yes (внешние клиенты отклоняются)",
                   "Elasticsearch 8+ без явного `xpack.security.enabled: false`"),
        sources=("CIS Database Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "listen"):
            yield cov
            return
        seen = set()
        for lst in sf.public_listeners():
            svc = DATA_NOAUTH.get(lst.port)
            if svc is None or not _matches(lst.process, svc[1]) or lst.port in seen:
                continue
            seen.add(lst.port)
            name, _p, key = svc
            auth, why_auth = _auth(sf, key)
            if auth:
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        f"{name} на {lst.address}:{lst.port}: {why_auth}",
                        f"{name} on {lst.address}:{lst.port}: {why_auth}",
                    ),
                    component=name,
                )
                continue
            state, why = sf.exposure(lst.port)
            if state == "no":
                continue
            if state != "yes" or auth is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{name} слушает {lst.address}:{lst.port}; {why}; аутентификация: {why_auth}",
                        f"{name} listens on {lst.address}:{lst.port}; {why}; authentication: {why_auth}",
                    ),
                )
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{name} без аутентификации доступен из интернета (порт {lst.port})",
                    f"{name} without authentication is exposed to the internet (port {lst.port})",
                ),
                component=name,
                evidence=[cmd("ss -tulpn", f"{lst.proto} {lst.address}:{lst.port} {lst.process or ''}".strip()),
                          Evidence(kind="config", source=why_auth.split(":")[0], excerpt=why_auth),
                          cmd("TCP connect + firewall", why)],
                scenario=tr(
                    f"Любой из интернета читает и меняет данные {name}; для Redis — запись файлов и выполнение "
                    "кода на сервере (CONFIG SET dir / модули).",
                    f"Anyone on the internet can read and modify {name} data; for Redis, this allows arbitrary "
                    "file writes and remote code execution (CONFIG SET dir / modules).",
                ),
                fix=[
                    tr(
                        f"Привяжите {name} к 127.0.0.1 (`bind 127.0.0.1` / `net.bindIp` / `network.host`).",
                        f"Bind {name} to 127.0.0.1 (`bind 127.0.0.1` / `net.bindIp` / `network.host`).",
                    ),
                    tr(
                        "Включите аутентификацию (Redis: `requirepass` или ACL; MongoDB: `security.authorization: enabled`; "
                        "Elasticsearch: `xpack.security.enabled: true`).",
                        "Enable authentication (Redis: `requirepass` or ACL; MongoDB: `security.authorization: enabled`; "
                        "Elasticsearch: `xpack.security.enabled: true`).",
                    ),
                    tr(
                        f"Закройте порт {lst.port} в firewall; после закрытия смените данные, которые могли утечь.",
                        f"Block port {lst.port} in the firewall; after locking it down, rotate any credentials or data that may have leaked.",
                    ),
                ],
                risks=tr(
                    "Клиенты на других серверах потеряют доступ — разрешите их адреса явно.",
                    "Clients on other servers will lose access — allowlist their IP addresses explicitly.",
                ),
                verify=tr(
                    f"С внешнего адреса `nc -vz <ip> {lst.port}` не соединяется.",
                    f"From an external host `nc -vz <ip> {lst.port}` fails to connect.",
                ),
            )  # fmt: skip


@register
class SqlExposed(ServerRule):
    meta = RuleMeta(
        id="DB-02", area=Area.DB, title="MySQL/PostgreSQL открыт снаружи", priority=Priority.P1,
        fp_guards=("закрыт снаружи; разрешён только с IP из allow-list firewall",
                   "firewall не прочитан — «Охват» с пометкой о доступности с IP владельца"),
        sources=("CIS Database Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "listen"):
            yield cov
            return
        seen = set()
        for lst in sf.public_listeners():
            svc = SQL.get(lst.port)
            if svc is None or not _matches(lst.process, svc[1]) or lst.port in seen:
                continue
            seen.add(lst.port)
            name = svc[0]
            state, why = sf.exposure(lst.port)
            if state == "no":
                continue
            if state != "yes":
                yield not_checked(
                    self.meta,
                    tr(
                        f"{name} слушает {lst.address}:{lst.port}; {why}",
                        f"{name} listens on {lst.address}:{lst.port}; {why}",
                    ),
                )
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{name} принимает соединения из интернета (порт {lst.port})",
                    f"{name} accepts connections from the internet (port {lst.port})",
                ),
                component=name,
                evidence=[cmd("ss -tulpn", f"{lst.proto} {lst.address}:{lst.port} {lst.process or ''}".strip()),
                          cmd("TCP connect + firewall", why)],
                scenario=tr(
                    "Перебор паролей учёток БД и эксплуатация уязвимостей сервера БД напрямую из интернета; "
                    "удачный вход — вся база сайта.",
                    "Brute-forcing database credentials and exploiting DB server vulnerabilities directly from the "
                    "internet; a single compromised login exposes the entire site database.",
                ),
                fix=[
                    tr(
                        "Если внешние клиенты не нужны — `bind-address = 127.0.0.1` (MySQL) / `listen_addresses = "
                        "'localhost'` (PostgreSQL) и перезапуск.",
                        "If external clients are not needed, set `bind-address = 127.0.0.1` (MySQL) / `listen_addresses = "
                        "'localhost'` (PostgreSQL) and restart.",
                    ),
                    tr(
                        f"Иначе — разрешите порт {lst.port} в firewall только для адресов клиентов.",
                        f"Otherwise, allow port {lst.port} in the firewall for authorized client IP addresses only.",
                    ),
                ],
                risks=tr(
                    "Приложения на других серверах потеряют доступ — перечислите их адреса.",
                    "Applications on other servers will lose access — allowlist their IP addresses.",
                ),
                verify=tr(
                    f"С внешнего адреса `nc -vz <ip> {lst.port}` не соединяется.",
                    f"From an external host `nc -vz <ip> {lst.port}` fails to connect.",
                ),
            )  # fmt: skip


_GRANT = re.compile(r"^GRANT (?P<privs>.+?) ON (?P<scope>\S+) TO ", re.I)


def mysql_danger(row: str) -> bool:
    """A grant line with FILE/SUPER/ALL on every database, or the right to grant."""
    if "WITH GRANT OPTION" in row.upper():
        return True
    m = _GRANT.match(row.strip())
    if not m or m.group("scope").strip("`'\"") != "*.*":
        return False
    privs = {x.strip().upper() for x in m.group("privs").split(",")}
    return bool(privs & {"ALL PRIVILEGES", "ALL", "FILE", "SUPER"})


@register
class AppDbPrivileges(ServerRule):
    meta = RuleMeta(
        id="DB-03", area=Area.DB, title="Учётка БД приложения с избыточными привилегиями", priority=Priority.P2,
        fp_guards=("не удалось подключиться учёткой приложения — «Охват», не находка",),
        sources=("CIS Database Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        p = sf.db_probe
        if p is None:
            return
        if p.status == "no_creds":
            return  # no database account in the application's files: nothing to check
        if p.status != "ok":
            yield not_checked(
                self.meta, f"{p.account or tr('учётка приложения', 'application account')}: {p.reason}"
            )
            return
        if p.engine == "mysql":
            danger = [r for r in p.rows if mysql_danger(r)]
            root = any(re.search(r"TO [`']?root[`']?@", r) for r in p.rows)
        else:
            cols = [r.split("|") for r in p.rows]
            danger = [r for r, c in zip(p.rows, cols, strict=False) if any(x == "t" for x in c[1:])]
            root = any(c and c[0] in ("postgres",) for c in cols)
        if not danger and not root:
            return
        yield finding(
            self.meta, sf,
            title=tr(
                f"Приложение подключается к БД с правами администратора ({p.account})",
                f"Application connects to the database with administrative privileges ({p.account})",
            ),
            component=p.engine,
            evidence=[cmd(p.query or "SHOW GRANTS", "\n".join((danger or p.rows)[:10]))],
            scenario=tr(
                "SQL-инъекция в коде сайта даёт не только данные сайта: чтение и запись файлов сервера "
                "(FILE), доступ ко всем базам и создание пользователей (GRANT, SUPER).",
                "A SQL injection in the site code grants more than site data: reading and writing server files "
                "(FILE), accessing all databases, and creating users (GRANT, SUPER).",
            ),
            fix=[
                tr(
                    "Создайте отдельную учётку с правами только на базу сайта: `GRANT SELECT, INSERT, UPDATE, DELETE, "
                    "CREATE, ALTER, INDEX, DROP ON <база>.* TO ...`.",
                    "Create a dedicated account scoped only to the site database: `GRANT SELECT, INSERT, UPDATE, DELETE, "
                    "CREATE, ALTER, INDEX, DROP ON <db>.* TO ...`.",
                ),
                tr(
                    "Пропишите её в конфиге приложения, отзовите лишние права у старой: `REVOKE ALL PRIVILEGES, "
                    "GRANT OPTION FROM ...`.",
                    "Update the application config to use it, and revoke excessive privileges from the old account: "
                    "`REVOKE ALL PRIVILEGES, GRANT OPTION FROM ...`.",
                ),
            ],
            risks=tr(
                "Миграции, которым нужны права выше, запускайте отдельной учёткой при деплое.",
                "Run migrations requiring elevated privileges using a separate deployment account.",
            ),
            verify=tr(
                "`SHOW GRANTS` учёткой приложения показывает права только на `<база>.*`, без GRANT OPTION.",
                "`SHOW GRANTS` for the application account shows privileges only on `<db>.*`, without GRANT OPTION.",
            ),
        )  # fmt: skip


_DB_EOL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("postgresql", "PostgreSQL", re.compile(r"^postgresql(?:-\d+)?$")),
    ("mysql", "MySQL", re.compile(r"^mysql-(?:community-)?server$")),
    ("mariadb", "MariaDB", re.compile(r"^mariadb-server(?:-\d[\d.]*)?$")),
    ("redis", "Redis", re.compile(r"^redis-(?:server|stack-server)$")),
    ("mongodb", "MongoDB", re.compile(r"^mongodb-org-server$")),
)


@register
class DbEngineEol(ServerRule):
    meta = RuleMeta(
        id="DB-04", area=Area.DB, title="СУБД или кэш стороннего репозитория вне поддержки (EOL)",
        priority=Priority.P1,
        fp_guards=("пакет из стандартного репозитория дистрибутива: безопасность и бэкпорты поддерживаются сроком ОС (SRV-05)",
                   "ветка СУБД/кэша поддерживается по данным endoflife.date"),
        sources=("CIS Database Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        from brodefender.rules.server import vulns
        from brodefender.vulndata import upstream

        if sf.bundle is None or not sf.ok("packages"):
            return
        seen: set[str] = set()
        for line in sf.text("packages").splitlines():
            cols = line.split("\t")
            if len(cols) < 2:
                continue
            pkg, ver = cols[0].strip(), cols[1].strip()
            if len(cols) >= 3 and "not-installed" in cols[2]:
                continue
            for slug, label, rx in _DB_EOL_PATTERNS:
                if not rx.match(pkg.lower()) or slug in seen:
                    continue
                seen.add(slug)
                if not vulns.third_party(pkg, ver):
                    yield supp(
                        self.meta,
                        sf,
                        "fp_guard",
                        tr(
                            f"{label} ({pkg} {ver}): пакет дистрибутива",
                            f"{label} ({pkg} {ver}): distribution package",
                        ),
                        component=slug,
                    )
                    continue
                up = upstream.upstream_version(ver)
                if not up:
                    continue
                eol = (sf.bundle.eol or {}).get(slug)
                if eol is None and hasattr(sf.bundle, "eol_for"):
                    eol = sf.bundle.eol_for(slug)
                if eol is None:
                    continue
                cycle = eol.cycle_for(up)
                if cycle is None or not cycle.is_eol:
                    continue
                yield finding(
                    self.meta, sf,
                    title=tr(
                        f"{label} {up} ({pkg}) вне поддержки безопасности с {cycle.eol_from or 'даты в фиде'}",
                        f"{label} {up} ({pkg}) reached security EOL on {cycle.eol_from or 'feed date'}",
                    ),
                    component=slug,
                    evidence=[
                        cmd(
                            "dpkg-query -W / rpm -qa",
                            tr(
                                f"{pkg} {ver} (сторонняя сборка, upstream {up})",
                                f"{pkg} {ver} (third-party build, upstream {up})",
                            ),
                        ),
                        Evidence(
                            kind="feed",
                            source="endoflife.date",
                            excerpt=tr(
                                f"{label} {cycle.name}: EOL с {cycle.eol_from or '—'}, актуальная ветка {cycle.latest or '—'}",
                                f"{label} {cycle.name}: EOL since {cycle.eol_from or '—'}, latest branch {cycle.latest or '—'}",
                            ),
                        ),
                    ],
                    scenario=tr(
                        f"Ветка {label} {cycle.name} больше не получает исправлений безопасности от вендора.",
                        f"The {label} {cycle.name} branch no longer receives security patches from the vendor.",
                    ),
                    fix=[
                        tr(
                            f"Спланируйте миграцию {label} на поддерживаемую LTS/актуальную ветку с предварительным бэкапом и проверкой на staging.",
                            f"Plan a migration of {label} to a supported LTS/current branch with a full backup and staging verification.",
                        )
                    ],
                    risks=tr(
                        "Мажорное обновление СУБД может требовать перестройки индексов или проверки совместимости SQL-запросов.",
                        "A major DBMS upgrade may require reindexing or checking SQL query compatibility.",
                    ),
                    verify=tr(
                        f"Повторный аудит: ветка {label} поддерживается по данным endoflife.date (DB-04 молчит).",
                        f"Re-run audit: {label} branch is supported per endoflife.date (DB-04 is silent).",
                    ),
                    refs=[f"https://endoflife.date/{slug}"],
                )  # fmt: skip

