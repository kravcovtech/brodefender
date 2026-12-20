"""Parsed server facts for the stage-4 rules (SRV, PHP, WEB, DB, PNL, FS).

Built lazily from :class:`brodefender.collector.Collected` and cached in ``ctx.facts`` so that every rule
reads the same parsed view. Extra facts put into ``ctx.facts`` by ``server.audit`` before the rules run:

* ``target`` — :class:`brodefender.registry.TargetRecord` of the audited server;
* ``reach`` — :class:`Reach`: TCP-connect results from the owner's machine to the target's public IP;
* ``db_probe`` — :class:`brodefender.dbclient.DbProbe`: ``SHOW GRANTS`` with the application's account.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from brodefender.collector import Collected, Section
from brodefender.i18n import tr
from brodefender.models import Area, Confidence, CoverageItem, Evidence, Finding, Fix, Location, Priority, Suppressed
from brodefender.rules.base import AuditContext, RuleMeta
from brodefender.rules.server import firewall
from brodefender.rules.server.nginx import Config, Directive, server_root

SERVER_AREAS = frozenset({Area.SRV, Area.PHP, Area.WEB, Area.DB, Area.PNL, Area.FS, Area.IOC, Area.DET})
NO_LOGIN = ("nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/sbin/shutdown", "/sbin/halt")


# ------------------------------------------------------------------ small parsers


def sshd_map(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        k, _, v = line.strip().partition(" ")
        if k and k not in out:
            out[k.lower()] = v.strip()
    return out


@dataclass(frozen=True)
class Listener:
    proto: str
    address: str
    port: int
    process: str | None

    @property
    def public(self) -> bool:
        """Bound to something other than loopback (and not Docker's embedded DNS 127.0.0.11)."""
        a = self.address.strip("[]")
        if a in ("*", "0.0.0.0", "::"):
            return True
        a = a.split("%")[0]
        try:
            return not ipaddress.ip_address(a).is_loopback
        except ValueError:
            return True


DOMAIN_NAME = re.compile(r"^(?!localhost$)(?=.*[a-z])[a-z0-9*.-]+\.[a-z0-9-]+$", re.I)  # not localhost, _ or an IP


def domain_names(server: Directive) -> list[str]:
    """Domain names of an nginx server block. Panel and status blocks (localhost, _, an IP) have none (pilot 9.2)."""
    sn = server.first("server_name")
    return [n for n in (sn.args if sn else []) if DOMAIN_NAME.match(n)]


_SS = re.compile(r"^(\S+)\s+\S+\s+\d+\s+\d+\s+(\S+):(\d+|\*)\s+\S+(?:\s+users:\(\(\"([^\"]+)\")?")


def listeners(text: str) -> list[Listener]:
    out = []
    for line in text.splitlines():
        m = _SS.match(line.strip())
        if m and m.group(3) != "*":
            out.append(Listener(m.group(1), m.group(2), int(m.group(3)), m.group(4)))
    return out


@dataclass(frozen=True)
class User:
    name: str
    uid: int
    home: str
    shell: str

    @property
    def can_login(self) -> bool:
        return bool(self.shell) and not any(self.shell.endswith(x) or x in self.shell for x in NO_LOGIN)


def passwd_users(text: str) -> list[User]:
    out = []
    for line in text.splitlines():
        p = line.split(":")
        if len(p) >= 7 and p[2].lstrip("-").isdigit():
            out.append(User(p[0], int(p[2]), p[5], p[6].strip()))
    return out


def php_info(text: str) -> dict[str, str]:
    """``php -i`` lines ``name => local => master`` → name → local value (the effective one)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = [x.strip() for x in line.split("=>")]
        if len(parts) >= 2 and parts[0] not in out:
            out[parts[0]] = parts[1]
    return out


@dataclass
class FpmBinary:
    path: str
    info: dict[str, str]
    modules: set[str] | None = None  # `php-fpm -m`, lower case; None when not collected

    @property
    def version(self) -> str | None:
        return self.info.get("PHP Version")


def fpm_binaries(text: str) -> list[FpmBinary]:
    out: list[FpmBinary] = []
    in_mods = False
    for line in text.splitlines():
        if line.startswith("@@bin "):
            out.append(FpmBinary(line[6:].strip(), {}))
            in_mods = False
        elif line.startswith("@@mods") and out:
            out[-1].modules, in_mods = set(), True
        elif in_mods and out and out[-1].modules is not None:
            if line.strip() and not line.startswith("["):
                out[-1].modules.add(line.strip().lower())
        elif out:
            k, sep, v = (x.strip() for x in line.partition("=>"))
            if sep and k not in out[-1].info:
                out[-1].info[k] = v.split("=>")[0].strip()
    return out


@dataclass
class Pool:
    file: str
    name: str
    settings: dict[str, str] = field(default_factory=dict)  # user, group, listen, php_admin_flag[...]...

    @property
    def user(self) -> str | None:
        return self.settings.get("user")

    @property
    def listen(self) -> str | None:
        return self.settings.get("listen")

    def ini(self, key: str) -> tuple[str, str] | None:
        """Pool override of a php.ini key: (directive, value); admin_* wins over value/flag."""
        found = None
        for d in ("php_value", "php_flag", "php_admin_value", "php_admin_flag"):
            v = self.settings.get(f"{d}[{key}]")
            if v is not None:
                found = (f"{d}[{key}]", v)
        return found


def fpm_pools(text: str) -> list[Pool]:
    pools: list[Pool] = []
    file = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("@@file "):
            file = line[7:].strip()
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            if m.group(1) != "global":
                pools.append(Pool(file, m.group(1)))
            continue
        k, sep, v = (x.strip() for x in line.partition("="))
        if sep and pools and pools[-1].file == file:
            pools[-1].settings[k] = v.split(";")[0].strip().strip('"')
    return pools


# Panel components that ISPmanager and others add to every vhost (nginx include) or to Apache (conf.d): their
# locations and users say nothing about how the site itself runs PHP (pilot 10).
PANEL_LOCATION = re.compile(r"phpmyadmin|roundcube|webmail|squirrelmail|rainloop|awstats", re.I)
PANEL_COMPONENT = re.compile(r"(?:phpmyadmin|roundcube|webmail|squirrelmail|rainloop|awstats|ispmgr|mgr5)[^/]*$", re.I)
SHARED_WEB_USERS = {"www-data", "apache", "httpd", "nobody", "daemon"}


def site_directives(items: list | None) -> list:
    """Directives of a server block, depth first, without the locations of panel components."""
    out = []
    for d in items or []:
        if d.name == "location" and PANEL_LOCATION.search(" ".join(d.args)):
            continue
        out.append(d)
        out += site_directives(d.block)
    return out


def truthy(v: str | None) -> bool:
    return (v or "").strip().strip('"').lower() in ("1", "on", "yes", "true", "stdout", "stderr")


def cron_jobs(text: str) -> list[tuple[str, str]]:
    """(source file, command line) for every non-comment, non-variable line."""
    out = []
    src = ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("# /") or line.startswith("# user "):
            src = line[2:]
            continue
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            continue
        out.append((src, line))
    return out


@dataclass(frozen=True)
class Reach:
    """TCP connects from the owner's machine (spec С7 п. 4). ``host`` None: no public address to probe."""

    host: str | None
    results: dict[int, bool] = field(default_factory=dict)
    note: str | None = None

    def get(self, port: int) -> bool | None:
        return self.results.get(port)


def is_public_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_global


# ------------------------------------------------------------------ the parsed view


class ServerFacts:
    def __init__(self, c: Collected, extra: dict[str, Any]) -> None:
        self.c = c
        self.target = extra.get("target")
        self.reach: Reach = extra.get("reach") or Reach(
            None,
            note=tr("проверка доступности снаружи не выполнялась", "external reachability check was not run"),
        )
        self.db_probe = extra.get("db_probe")
        self.bundle = extra.get("vulndata")
        self.stack = extra.get("server_stack") or []
        self.external = extra.get("external")  # web.site.External when external checks ran

    # sections
    def sec(self, name: str) -> Section | None:
        return self.c.sections.get(name)

    def ok(self, name: str) -> bool:
        s = self.sec(name)
        return s is not None and s.status in ("ok", "truncated")

    def text(self, name: str) -> str:
        s = self.sec(name)
        return s.text if s is not None and s.status in ("ok", "truncated") else ""

    def status(self, name: str) -> str:
        s = self.sec(name)
        return s.status if s is not None else "absent"

    @property
    def as_root(self) -> bool:
        return self.c.uid == 0

    @property
    def env(self) -> str:
        return getattr(self.target, "env", "prod") or "prod"

    @property
    def host_label(self) -> str | None:
        return self.target.ssh.label() if self.target is not None else None

    @property
    def web_root(self) -> str | None:
        root = getattr(self.target, "web_root", None) or self.c.web_root
        return root.rstrip("/") if root else None

    @cached_property
    def os_release(self) -> dict[str, str]:
        from brodefender.vulndata.osv import parse_os_release

        return parse_os_release(self.text("os"))

    @cached_property
    def users(self) -> list[User]:
        return passwd_users(self.text("passwd"))

    @cached_property
    def listeners(self) -> list[Listener]:
        return listeners(self.text("listen"))

    def public_listeners(self, port: int | None = None) -> list[Listener]:
        return [x for x in self.listeners if x.public and x.proto == "tcp" and (port is None or x.port == port)]

    @cached_property
    def nginx(self) -> Config | None:
        return Config.from_dump(self.text("nginx")) if self.ok("nginx") else None

    @cached_property
    def fpm(self) -> list[FpmBinary]:
        return fpm_binaries(self.text("php_fpm"))

    @cached_property
    def pools(self) -> list[Pool]:
        return fpm_pools(self.text("php_pools"))

    @cached_property
    def tree(self) -> list[tuple[str, str, str, int, str]]:
        return self.c.tree()

    def code_owner(self) -> str | None:
        """Most common owner of regular files in the web root listing."""
        counts: dict[str, int] = {}
        for kind, _mode, owner, _size, _rel in self.tree:
            if kind == "f":
                u = owner.split(":")[0]
                counts[u] = counts.get(u, 0) + 1
        return max(counts, key=lambda k: counts[k]) if counts else None

    def site_servers(self) -> list[tuple[Directive, str]]:
        """nginx server blocks whose document root is inside the web root, with that document root."""
        if self.nginx is None or not self.web_root:
            return []
        out = []
        for s in self.nginx.servers():
            r = server_root(s)
            if r and (r == self.web_root or r.startswith(self.web_root + "/")):
                out.append((s, r))
        return out

    def pools_for_site(self) -> list[Pool]:
        """Pools whose ``listen`` is the ``fastcgi_pass`` target of the site's server blocks; all pools if the
        site's blocks are unknown; none when the site does not pass PHP to FPM (pilot 10: Apache mod_php behind
        nginx — the phpMyAdmin pool of the panel include and a neighbour's pool are not the site's)."""
        servers = self.site_servers()
        if not servers:
            return self.pools
        targets = set()
        for s, _root in servers:
            for d in site_directives(s.block):
                if d.name == "fastcgi_pass" and d.args:
                    targets.add(d.args[0].removeprefix("unix:"))
        if not targets:
            return []
        matched = [p for p in self.pools if p.listen and (p.listen in targets or f"127.0.0.1:{p.listen}" in targets)]
        return matched or self.pools

    def itk_users(self) -> list[str]:
        """Users of AssignUserID when Apache runs mpm-itk and no site's virtual host runs as the shared web
        server user; empty otherwise. Collector lines after ``@@itk``: ``<config file> <user>``."""
        text = self.text("apache")
        if not re.search(r"^\s*mpm_itk_module\b", text, re.M) or "@@itk" not in text:
            return []
        pairs = [line.split() for line in text.split("@@itk", 1)[1].splitlines() if len(line.split()) == 2]
        users = [u for path, u in pairs if not PANEL_COMPONENT.search(path)]
        return [] if not users or any(u in SHARED_WEB_USERS for u in users) else sorted(set(users))

    def binary_for_pool(self, pool: Pool) -> FpmBinary | None:
        m = re.search(r"/etc/php/([\d.]+)/fpm/", pool.file)
        for b in self.fpm:
            if m and b.path.endswith(f"php-fpm{m.group(1)}"):
                return b
            r = re.match(r"^/opt/remi/([^/]+)/", pool.file)
            if r and b.path.startswith(f"/opt/remi/{r.group(1)}/"):
                return b
        if pool.file.startswith("/etc/php-fpm.d/"):
            return next((b for b in self.fpm if b.path == "/usr/sbin/php-fpm"), None)
        return self.fpm[0] if len(self.fpm) == 1 else None

    def firewall_verdict(self, port: int) -> tuple[str, list[str]]:
        st = self.status("firewall")
        if st == "missing" and self.as_root:
            return "open", []  # root sees no nft/iptables tools: nothing filters on the host
        if st == "missing":
            return "unknown", [
                tr(
                    "инструменты firewall не найдены у пользователя без root",
                    "firewall tools not found for non-root user",
                )
            ]
        if st not in ("ok", "truncated"):
            return "unknown", [tr(f"правила firewall не прочитаны ({st})", f"firewall rules could not be read ({st})")]
        return firewall.verdict(self.text("firewall"), port)

    def exposure(self, port: int) -> tuple[str, str]:
        """Is the port reachable from the internet? ('yes' | 'likely' | 'no' | 'unknown', explanation)."""
        got = self.reach.get(port)
        if got is False:
            return "no", tr(
                f"TCP {self.reach.host}:{port} с машины владельца не открывается",
                f"TCP {self.reach.host}:{port} is not reachable from the auditor host",
            )
        fw, why = self.firewall_verdict(port)
        if got is None:
            note = self.reach.note or tr("внешний адрес не проверялся", "external address was not probed")
            return "unknown", tr(
                f"доступность снаружи не проверена: {note}; firewall: {fw}",
                f"external reachability not checked: {note}; firewall: {fw}",
            )
        if fw == "open":
            return "yes", tr(
                f"TCP {self.reach.host}:{port} открыт с машины владельца; firewall пропускает всех",
                f"TCP {self.reach.host}:{port} is reachable from the auditor host; firewall allows all sources",
            )
        if fw in ("restricted", "closed"):
            return "no", tr(
                f"TCP {self.reach.host}:{port} открыт с машины владельца, firewall ограничивает источники",
                f"TCP {self.reach.host}:{port} is reachable from the auditor host, firewall restricts sources",
            )
        suffix = f": {'; '.join(why)}" if why else ""
        return "likely", tr(
            f"доступен как минимум с IP владельца ({self.reach.host}:{port}), правила firewall не прочитаны{suffix}",
            f"reachable at least from the auditor IP ({self.reach.host}:{port}), firewall rules could not be read{suffix}",
        )


def server_facts(ctx: AuditContext) -> ServerFacts | None:
    c = ctx.facts.get("server")
    if not isinstance(c, Collected):
        return None
    sf = ctx.facts.get("_server_facts")
    if not isinstance(sf, ServerFacts):
        sf = ServerFacts(c, ctx.facts)
        ctx.facts["_server_facts"] = sf
    return sf


# ------------------------------------------------------------------ outcome helpers


def need(meta: RuleMeta, sf: ServerFacts, *sections: str) -> CoverageItem | None:
    """Coverage entry if a section the rule needs was not read; None when all are fine."""
    for name in sections:
        st = sf.status(name)
        if st in ("ok", "truncated"):
            continue
        reason = {
            "denied": tr(
                "нет прав: нужен root или sudo без пароля", "permission denied: root or passwordless sudo required"
            ),
            "timeout": tr("таймаут команды", "command timed out"),
            "missing": tr("команды нет на сервере", "command not found on server"),
            "absent": tr("сборщик не вернул секцию", "collector did not return section"),
        }.get(st, tr("команда завершилась с ошибкой", "command exited with an error"))
        return CoverageItem(subject=meta.id, status="not_checked", reason=f"{name}: {reason}")
    return None


def not_checked(meta: RuleMeta, reason: str) -> CoverageItem:
    return CoverageItem(subject=meta.id, status="not_checked", reason=reason)


def finding(
    meta: RuleMeta,
    sf: ServerFacts,
    *,
    title: str,
    evidence: list[Evidence],
    scenario: str,
    fix: list[str],
    verify: str,
    priority: Priority | None = None,
    path: str | None = None,
    component: str | None = None,
    snippet: str | None = None,
    risks: str,  # С13: every task names its risks and rollback
    refs: list[str] | None = None,
) -> Finding:
    return Finding(
        rule_id=meta.id,
        area=meta.area,
        title=title,
        priority=priority or meta.priority,
        confidence=Confidence.CONFIRMED,
        location=Location(host=sf.host_label, path=path, component=component),
        evidence=evidence,
        scenario=scenario,
        fix=Fix(steps=fix, snippet=snippet, risks=risks),
        verify=verify,
        refs=list(refs or meta.sources),
    )


def suppressed(meta: RuleMeta, sf: ServerFacts, reason: str, note: str, path: str | None = None,
               component: str | None = None) -> Suppressed:  # fmt: skip
    return Suppressed(rule_id=meta.id, reason=reason,  # type: ignore[arg-type]
                      location=Location(host=sf.host_label, path=path, component=component), note=note)  # fmt: skip


def cmd(source: str, excerpt: str) -> Evidence:
    return Evidence(kind="command", source=source, excerpt=excerpt[:1500])


def conf(source: str, excerpt: str) -> Evidence:
    return Evidence(kind="config", source=source, excerpt=excerpt[:1500])
