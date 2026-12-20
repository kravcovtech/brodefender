"""Read-only database queries with the application's own account (owner decision В-5, spec С7 п. 13).

* Only one ``SELECT``/``SHOW`` statement; anything else is rejected **before** a byte is sent.
* The password never appears on a command line: it is written to the remote command's stdin, read into
  ``MYSQL_PWD``/``PGPASSWORD`` of that single command and registered in the masker.
* ``--no-defaults``/``-X``: the client ignores ``~/.my.cnf``/``~/.psqlrc`` of the SSH user, so the
  query runs with the application's account and nothing else.
* Credentials come only from the application's config files fetched by the collector.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

from brodefender import ssh
from brodefender.collector import Collected
from brodefender.i18n import tr
from brodefender.masking import Masker

QUERY_TIMEOUT = 30
_SAFE = re.compile(r"^\s*(?:SELECT|SHOW)\b[^;]*;?\s*$", re.I | re.S)
_FORBIDDEN = re.compile(r"\bINTO\s+(?:OUT|DUMP)FILE\b|\bLOAD_FILE\s*\(|\bSLEEP\s*\(|\bBENCHMARK\s*\(|\bGET_LOCK\s*\(|"
                        r"\bpg_(?:read|ls)_|\blo_(?:import|export)\b|\bdblink|\bset_config\s*\(", re.I)  # fmt: skip


class UnsafeQuery(ValueError):
    """The statement is not a single read-only SELECT/SHOW: it was not sent."""


def check_query(query: str) -> str:
    if "--" in query or "/*" in query or "#" in query or "\\" in query:
        raise UnsafeQuery(
            tr(
                "комментарии и экранирование в запросе запрещены",
                "comments and escape characters are forbidden in queries",
            )
        )
    if not _SAFE.match(query) or _FORBIDDEN.search(query):
        raise UnsafeQuery(
            tr(
                "разрешён только один запрос SELECT или SHOW без побочных эффектов",
                "only a single side-effect-free SELECT or SHOW query is allowed",
            )
        )
    return query.strip().rstrip(";")


@dataclass
class DbCreds:
    engine: str  # "mysql" | "pgsql"
    host: str
    port: str | None
    user: str
    password: str = field(repr=False)
    database: str | None
    source: str

    def label(self) -> str:
        return f"{self.user}@{self.host}{':' + self.port if self.port else ''} ({self.engine}, {tr('из', 'from')} {self.source})"


def _env(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$", line)
        if m:
            v = m.group(2).strip()
            quoted = v[:1] in "\"'" and v.endswith(v[:1]) and len(v) > 1
            v = v[1:-1] if quoted else v.split(" #")[0].strip()
            out[m.group(1)] = v
    return out


def _from_env(text: str, path: str) -> DbCreds | None:
    e = _env(text)
    url = e.get("DATABASE_URL")
    if url and "://" in url:
        u = urlparse(url)
        engine = (
            "pgsql" if u.scheme.startswith("postgres") else "mysql" if u.scheme.startswith(("mysql", "maria")) else ""
        )
        if engine and u.username:
            return DbCreds(engine, u.hostname or "localhost", str(u.port) if u.port else None, unquote(u.username),
                           unquote(u.password or ""), u.path.lstrip("/") or None, path)  # fmt: skip
    if "DB_USERNAME" in e or "DB_USER" in e:
        conn = e.get("DB_CONNECTION", "mysql").lower()
        engine = "pgsql" if conn.startswith("pg") or conn.startswith("postgres") else "mysql"
        if conn not in ("mysql", "mariadb", "pgsql", "postgres", "postgresql"):
            return None  # sqlite, sqlsrv: nothing to ask
        return DbCreds(engine, e.get("DB_HOST", "localhost"), e.get("DB_PORT") or None,
                       e.get("DB_USERNAME") or e.get("DB_USER", ""), e.get("DB_PASSWORD", ""),
                       e.get("DB_DATABASE") or e.get("DB_NAME"), path)  # fmt: skip
    return None


def _php_define(text: str, name: str) -> str | None:
    m = re.search(rf"define\s*\(\s*['\"]{name}['\"]\s*,\s*(['\"])(.*?)\1\s*\)", text, re.S)
    return m.group(2) if m else None


def _from_wp(text: str, path: str) -> DbCreds | None:
    user = _php_define(text, "DB_USER")
    if user is None:
        return None
    host = _php_define(text, "DB_HOST") or "localhost"
    port = None
    if ":" in host and not host.startswith("/"):
        host, port = host.split(":", 1)
    return DbCreds("mysql", host, port, user, _php_define(text, "DB_PASSWORD") or "", _php_define(text, "DB_NAME"),
                   path)  # fmt: skip


def _php_item(text: str, key: str) -> str | None:
    m = re.search(rf"['\"]{key}['\"]\s*=>\s*(['\"])(.*?)\1", text, re.S)
    return m.group(2) if m else None


def _from_bitrix(text: str, path: str) -> DbCreds | None:
    if path.endswith(".settings.php"):
        user = _php_item(text, "login")
        if user is None:
            return None
        return DbCreds("mysql", _php_item(text, "host") or "localhost", None, user, _php_item(text, "password") or "",
                       _php_item(text, "database"), path)  # fmt: skip
    vals = {k: m.group(2) for k in ("DBHost", "DBLogin", "DBPassword", "DBName")
            if (m := re.search(rf"\${k}\s*=\s*(['\"])(.*?)\1", text))}  # fmt: skip
    if "DBLogin" not in vals:
        return None
    return DbCreds("mysql", vals.get("DBHost", "localhost"), None, vals["DBLogin"], vals.get("DBPassword", ""),
                   vals.get("DBName"), path)  # fmt: skip


def find_creds(c: Collected, web_root: str | None) -> list[DbCreds]:
    """Database accounts from the application's config files under the web root (fetched by the collector)."""
    out: list[DbCreds] = []
    root = (web_root or c.web_root or "").rstrip("/")
    for path, f in sorted(c.files.items(), key=lambda kv: kv[0].count("/")):
        if root and not path.startswith(root + "/"):
            continue
        text = f.data.decode("utf-8", "replace")
        name = path.rsplit("/", 1)[-1]
        got = None
        if name == ".env":
            got = _from_env(text, path)
        elif name == "wp-config.php":
            got = _from_wp(text, path)
        elif name in (".settings.php", "dbconn.php"):
            got = _from_bitrix(text, path)
        if got and got.user:
            out.append(got)
    return out


def command(creds: DbCreds, query: str) -> str:
    """Remote command line for one query. The password is read from stdin, never part of this string."""
    q = check_query(query)
    if creds.engine == "mysql":
        argv = ["mysql", "--no-defaults", "-N", "-B", "-h", creds.host, "-u", creds.user]
        if creds.port:
            argv += ["-P", creds.port]
        argv += ["-e", q]
        script = "IFS= read -r MYSQL_PWD; export MYSQL_PWD; exec " + " ".join(shlex.quote(a) for a in argv)
    else:
        argv = ["psql", "-X", "-A", "-t", "-w", "-h", creds.host, "-U", creds.user, "-d", creds.database or "postgres"]
        if creds.port:
            argv += ["-p", creds.port]
        argv += ["-c", q]
        script = "IFS= read -r PGPASSWORD; export PGPASSWORD; exec " + " ".join(shlex.quote(a) for a in argv)
    return "sh -c " + shlex.quote(script)


@dataclass
class DbProbe:
    status: str  # "ok" | "failed" | "no_creds" | "no_client"
    account: str | None = None
    engine: str | None = None
    rows: list[str] = field(default_factory=list)
    reason: str | None = None
    query: str | None = None


GRANTS_QUERY = {
    "mysql": "SHOW GRANTS",
    "pgsql": "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles "
             "WHERE rolname = current_user",
}  # fmt: skip


async def run_query(conn: ssh.Connection, creds: DbCreds, query: str, masker: Masker) -> tuple[int, str, str]:
    masker.add_secret(creds.password, "db_password")
    r = await conn.run(command(creds, query), stdin=(creds.password + "\n").encode(), timeout=QUERY_TIMEOUT)
    out = masker.mask_text(r.stdout.decode("utf-8", "replace"))
    err = masker.mask_text(r.stderr.decode("utf-8", "replace"))
    return r.rc, out, err


_IDENT = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
_PREFIX = re.compile(r"""^\s*\$table_prefix\s*=\s*['"]([A-Za-z0-9_]+)['"]""", re.M)
_MULTISITE = re.compile(r"""define\s*\(\s*['"]MULTISITE['"]\s*,\s*true\s*\)""", re.I)
_SERIAL_STR = re.compile(r's:\d+:"([^"]*)"')
WP_OPTIONS = ("active_plugins", "template", "stylesheet", "users_can_register")


@dataclass
class CmsState:
    """What only the application's database knows (plan 5.1): active plugins and theme, open registration,
    installed Bitrix modules. ``None`` in a field means "not determined" — rules then say so in evidence."""

    wp_root: str | None = None  # directory of the WordPress install the state belongs to
    wp_active: set[str] | None = None  # active_plugins keys: "akismet/akismet.php"
    wp_themes: set[str] | None = None  # stylesheet and template slugs
    wp_registration: bool | None = None
    bx_installed: set[str] | None = None
    wp_admins: list[tuple[str, str]] | None = None  # (login, registered) — IOC-10
    bx_admins: list[tuple[str, str]] | None = None
    notes: list[str] = field(default_factory=list)
    queries: list[str] = field(default_factory=list)


def wp_options_query(database: str, prefix: str) -> str:
    if not _IDENT.match(database) or not _IDENT.match(prefix + "options"):
        raise UnsafeQuery(
            tr(
                "имя базы или префикс таблиц WordPress не прошли проверку",
                "WordPress database name or table prefix failed validation",
            )
        )
    names = ", ".join(f"'{n}'" for n in WP_OPTIONS)
    return f"SELECT option_name, option_value FROM `{database}`.`{prefix}options` WHERE option_name IN ({names})"  # noqa: S608 — identifiers checked by _IDENT, values are constants


def wp_admins_query(database: str, prefix: str) -> str:
    if not _IDENT.match(database) or not _IDENT.match(prefix + "usermeta"):
        raise UnsafeQuery(
            tr(
                "имя базы или префикс таблиц WordPress не прошли проверку",
                "WordPress database name or table prefix failed validation",
            )
        )
    return (
        f"SELECT u.user_login, u.user_registered FROM `{database}`.`{prefix}users` u "  # noqa: S608 — identifiers checked by _IDENT
        f"JOIN `{database}`.`{prefix}usermeta` m ON m.user_id = u.ID "
        f"WHERE m.meta_key = '{prefix}capabilities' AND m.meta_value LIKE '%administrator%'"
    )


def bx_admins_query(database: str) -> str:
    if not _IDENT.match(database):
        raise UnsafeQuery(tr("имя базы Битрикс не прошло проверку", "Bitrix database name failed validation"))
    return (
        f"SELECT u.LOGIN, u.DATE_REGISTER FROM `{database}`.`b_user` u "  # noqa: S608 — identifier checked by _IDENT
        f"JOIN `{database}`.`b_user_group` g ON g.USER_ID = u.ID WHERE g.GROUP_ID = 1"
    )


def parse_pairs(out: str) -> list[tuple[str, str]]:
    return [(a.strip(), b.strip()) for a, _, b in (line.partition("\t") for line in out.splitlines()) if a.strip()]


def bx_modules_query(database: str) -> str:
    if not _IDENT.match(database):
        raise UnsafeQuery(tr("имя базы Битрикс не прошло проверку", "Bitrix database name failed validation"))
    return f"SELECT ID FROM `{database}`.`b_module`"  # noqa: S608 — identifier checked by _IDENT


def parse_wp_options(out: str) -> tuple[set[str], set[str], bool | None]:
    vals: dict[str, str] = {}
    for line in out.splitlines():
        name, _, value = line.partition("\t")
        vals[name.strip()] = value
    active = set(_SERIAL_STR.findall(vals.get("active_plugins", "")))
    themes = {v.strip() for k in ("stylesheet", "template") if (v := vals.get(k, "")).strip()}
    reg = vals.get("users_can_register")
    return active, themes, (None if reg is None else reg.strip() not in ("", "0"))


async def _state_query(conn: ssh.Connection, cr: DbCreds, q: str, masker: Masker, what: str,
                       st: CmsState) -> str | None:  # fmt: skip
    st.queries.append(q)
    try:
        rc, out, err = await run_query(conn, cr, q, masker)
    except ssh.SshFailure as e:
        st.notes.append(f"{what}: {e.reason()}")
        return None
    if rc != 0:
        first = next((x for x in err.splitlines() if x.strip()), tr(f"код {rc}", f"exit code {rc}"))
        st.notes.append(tr(f"{what}: запрос не выполнен ({first[:200]})", f"{what}: query failed ({first[:200]})"))
        return None
    return out


async def cms_state(conn: ssh.Connection, c: Collected, web_root: str | None, masker: Masker) -> CmsState:
    """Active plugins/theme and registration of WordPress, installed modules of Bitrix (SELECT only)."""
    st = CmsState()
    root = (web_root or c.web_root or "").rstrip("/")
    configs = sorted((p for p in c.files if root and p.startswith(root + "/")), key=lambda p: p.count("/"))
    wp_cfg = next((p for p in configs if p.endswith("/wp-config.php")), None)
    if wp_cfg:
        text = c.files[wp_cfg].data.decode("utf-8", "replace")
        cr = _from_wp(text, wp_cfg)
        m = _PREFIX.search(text)
        st.wp_root = wp_cfg.rsplit("/", 1)[0]
        if _MULTISITE.search(text):
            st.notes.append(
                tr(
                    "WordPress multisite: активность плагинов по сайтам сети не определялась",
                    "WordPress multisite: per-site plugin activation was not determined",
                )
            )
        elif cr is None or not cr.database or m is None:
            st.notes.append(
                tr(
                    f"{wp_cfg}: имя базы или $table_prefix не найдены — активность плагинов не определена",
                    f"{wp_cfg}: database name or $table_prefix not found — active plugins not determined",
                )
            )
        else:
            try:
                q_opts = wp_options_query(cr.database, m.group(1))
                q_admins = wp_admins_query(cr.database, m.group(1))
            except UnsafeQuery as e:
                st.notes.append(str(e))
            else:
                out = await _state_query(conn, cr, q_opts, masker, "WordPress", st)
                if out is not None:
                    st.wp_active, st.wp_themes, st.wp_registration = parse_wp_options(out)
                out = await _state_query(conn, cr, q_admins, masker, "WordPress", st)
                if out is not None:
                    st.wp_admins = parse_pairs(out)
    bx_cfg = next((p for p in configs if p.endswith(("/bitrix/.settings.php", "/bitrix/php_interface/dbconn.php"))),
                  None)  # fmt: skip
    if bx_cfg:
        cr = _from_bitrix(c.files[bx_cfg].data.decode("utf-8", "replace"), bx_cfg)
        if cr is None or not cr.database:
            st.notes.append(
                tr(
                    f"{bx_cfg}: имя базы не найдено — установленные модули не определены",
                    f"{bx_cfg}: database name not found — installed modules not determined",
                )
            )
        else:
            try:
                q = bx_modules_query(cr.database)
            except UnsafeQuery as e:
                st.notes.append(str(e))
            else:
                bitrix_label = tr("Битрикс", "Bitrix")
                out = await _state_query(conn, cr, q, masker, bitrix_label, st)
                if out is not None:
                    st.bx_installed = {x.strip() for x in out.splitlines() if x.strip()}
                out = await _state_query(conn, cr, bx_admins_query(cr.database), masker, bitrix_label, st)
                if out is not None:
                    st.bx_admins = parse_pairs(out)
    return st


async def probe_grants(conn: ssh.Connection, c: Collected, web_root: str | None, masker: Masker) -> DbProbe:
    creds = find_creds(c, web_root)
    if not creds:
        return DbProbe(
            "no_creds",
            reason=tr(
                "учётные данные БД в файлах приложения не найдены",
                "database credentials not found in application files",
            ),
        )
    cr = creds[0]
    q = GRANTS_QUERY[cr.engine]
    try:
        rc, out, err = await run_query(conn, cr, q, masker)
    except ssh.SshFailure as e:
        return DbProbe("failed", cr.label(), cr.engine, reason=e.reason(), query=q)
    if rc == 127:
        return DbProbe(
            "no_client",
            cr.label(),
            cr.engine,
            reason=tr(f"клиента {cr.engine} нет на сервере", f"{cr.engine} client is not installed on the server"),
            query=q,
        )
    if rc != 0:
        first = next((x for x in err.splitlines() if x.strip()), tr(f"код {rc}", f"exit code {rc}"))
        return DbProbe("failed", cr.label(), cr.engine, reason=first[:300], query=q)
    return DbProbe("ok", cr.label(), cr.engine, [x for x in out.splitlines() if x.strip()], query=q)
