"""Stage 4: server rules (SRV, PHP, WEB, DB, PNL, FS).

Fixture tests run on raw collector output recorded from the test containers (``tests/data/servers``,
re-record with ``tests/servers/record_fixtures.py``) with sections replaced where a case needs it.
``pytest -m server`` runs the same audit live against the containers (DoD of stage 4).
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from brodefender import collector
from brodefender.collector import Collected, Section
from brodefender.dbclient import DbProbe
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Confidence, Priority
from brodefender.registry import SshTarget, TargetRecord
from brodefender.rules.server.facts import Reach

FIX = Path(__file__).parent / "data" / "servers"

# What the dirty profile plants (tests/servers/common/profile.sh); DB-03 needs the database query.
PLANTED = {"SRV-01", "PHP-04", "PHP-06", "WEB-03", "WEB-07", "FS-01", "FS-03", "FS-06"}
PLANTED_DB = PLANTED | {"DB-03"}
# Checks the site user cannot make: they must be listed in coverage, not silently skipped.
ROOT_ONLY = {"SRV-01", "SRV-02", "WEB-03", "WEB-07", "PHP-03", "FS-03", "FS-06"}

GRANTS_DIRTY = DbProbe("ok", "site@127.0.0.1 (mysql, из /var/www/site/.env)", "mysql", [
    "GRANT ALL PRIVILEGES ON *.* TO `site`@`127.0.0.1` IDENTIFIED BY PASSWORD '*0000' WITH GRANT OPTION"],
    query="SHOW GRANTS")  # fmt: skip
GRANTS_CLEAN = DbProbe("ok", "site@127.0.0.1 (mysql, из /var/www/site/.env)", "mysql", [
    "GRANT USAGE ON *.* TO `site`@`127.0.0.1` IDENTIFIED BY PASSWORD '*0000'",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON `site`.* TO `site`@`127.0.0.1`"], query="SHOW GRANTS")  # fmt: skip


def load(name: str) -> Collected:
    return collector.parse((FIX / f"{name}.raw").read_bytes())


def patched(c: Collected, **sections: str | int | None) -> Collected:
    """Copy with sections replaced: a string is stdout of a successful run, an int is a failing exit code."""
    c = copy.deepcopy(c)
    for name, value in sections.items():
        if value is None:
            c.sections.pop(name, None)
        elif isinstance(value, int):
            c.sections[name] = Section(name, rc=value, as_root=c.uid == 0)
        else:
            c.sections[name] = Section(name, rc=0, out=value.encode(), as_root=c.uid == 0)
    return c


def target(env: str = "prod", host: str = "203.0.113.20") -> TargetRecord:
    return TargetRecord(project="p", name="srv", env=env, ssh=SshTarget(host=host, user="root"), kind="ssh",
                        basis="тест", web_root="/var/www/site")  # fmt: skip


def audit(tmp_path: Path, c: Collected, env: str = "prod", **facts) -> AuditRun:
    return run_audit(tmp_path, "server", target=target(env), facts={"server": c, **facts}).run


def ids(run: AuditRun) -> set[str]:
    """Rule ids of the findings outside detection readiness (DET is checked by tests/test_det.py)."""
    return {f.rule_id for f in tasks(run)}


def tasks(run: AuditRun) -> list:
    from brodefender.rules.det import is_readiness

    return [f for f in run.findings if not is_readiness(f)]


def coverage(run: AuditRun, subject: str) -> list[str]:
    return [c.reason or "" for c in run.coverage if c.subject == subject and c.status == "not_checked"]


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


# ------------------------------------------------------------------ DoD on recorded container output


@pytest.mark.parametrize("os_name", ["ubuntu", "alma"])
def test_dirty_finds_every_planted_problem(tmp_path: Path, os_name: str) -> None:
    run = audit(tmp_path, load(f"{os_name}-dirty-root"), db_probe=GRANTS_DIRTY)
    no_rule_errors(run)
    assert ids(run) == PLANTED_DB
    for f in run.findings:
        assert f.confidence is Confidence.CONFIRMED and f.evidence and f.fix and f.verify
    by = {f.rule_id: f for f in run.findings}
    assert by["SRV-01"].priority is Priority.P1 and by["WEB-03"].priority is Priority.P1
    assert by["PHP-04"].priority is Priority.P1 and "allow_url_include" in by["PHP-04"].title
    assert "php-fpm" in by["PHP-04"].evidence[0].excerpt  # FPM binary, not the CLI
    assert by["FS-03"].priority is Priority.P2 and "backup.sql" in by["FS-03"].evidence[0].excerpt
    assert "/uploads/brodefender-probe.php" in by["WEB-03"].evidence[0].excerpt


@pytest.mark.parametrize("os_name", ["ubuntu", "alma"])
def test_clean_has_zero_findings(tmp_path: Path, os_name: str) -> None:
    run = audit(tmp_path, load(f"{os_name}-clean-root"), db_probe=GRANTS_CLEAN)
    no_rule_errors(run)
    assert tasks(run) == []


@pytest.mark.parametrize("profile", ["dirty", "clean"])
def test_site_user_lists_what_it_could_not_check(tmp_path: Path, profile: str) -> None:
    run = audit(tmp_path, load(f"ubuntu-{profile}-siteuser"))
    no_rule_errors(run)
    # clean: no dumps in the site (FS-03 has nothing to check) and a backup job is found (FS-06 is satisfied)
    for rule in ROOT_ONLY if profile == "dirty" else ROOT_ONLY - {"FS-03", "FS-06"}:
        reasons = coverage(run, rule)
        assert reasons and any("прав" in r or "root" in r or "не всё" in r for r in reasons), (rule, reasons)
    if profile == "clean":
        assert tasks(run) == []


def test_without_server_data_rules_do_not_run(tmp_path: Path) -> None:
    run = run_audit(tmp_path, "all").run
    assert not [f for f in run.findings if f.area.value in ("SRV", "PHP", "WEB", "DB", "PNL", "FS")]
    assert any(c.subject == "server" and "не выполнялись" in (c.reason or "") for c in run.coverage)
    code = run_audit(tmp_path, "code").run
    assert not any(c.subject == "server" for c in code.coverage)


def test_deferred_rules_are_reported_not_hidden(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-clean-root"))
    for rule in ("WEB-02", "WEB-04", "WEB-08",
                 "FS-02", "FS-04", "FS-05"):  # fmt: skip
        assert coverage(run, rule), rule


# ------------------------------------------------------------------ SRV


def test_srv01_match_block_and_locked_root(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    matched = patched(dirty, sshd_public_root="permitrootlogin no\npasswordauthentication yes\n")
    assert "SRV-01" not in ids(audit(tmp_path, matched))  # Match for private networks: public address gets "no"
    locked = patched(dirty, root_pw="locked\n")
    run = audit(tmp_path, locked)
    assert "SRV-01" not in ids(run) and any(s.rule_id == "SRV-01" for s in run.suppressed)


IPT_CLOSED = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 2375 -j ACCEPT
COMMIT
"""
REDIS_PUBLIC = 'tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=60,fd=6))\n'
REDIS_NOAUTH = "redis /etc/redis/redis.conf requirepass=0 aclfile=0 users=0 protected_off=1\n"


def test_redis_behind_firewall_is_silent(tmp_path: Path) -> None:
    c = patched(load("ubuntu-clean-root"), listen=REDIS_PUBLIC, datastores=REDIS_NOAUTH, firewall=IPT_CLOSED)
    run = audit(tmp_path, c, reach=Reach("203.0.113.20", {6379: True}))
    assert "DB-01" not in ids(run) and not coverage(run, "DB-01")


def test_redis_without_password_open_is_p0(tmp_path: Path) -> None:
    c = patched(load("ubuntu-clean-root"), listen=REDIS_PUBLIC, datastores=REDIS_NOAUTH, firewall=127)
    run = audit(tmp_path, c, reach=Reach("203.0.113.20", {6379: True}))
    f = next(f for f in run.findings if f.rule_id == "DB-01")
    assert f.priority is Priority.P0 and "Redis" in f.title
    assert tasks(run) == [f]


def test_redis_guards(tmp_path: Path) -> None:
    base = load("ubuntu-clean-root")
    protected = patched(base, listen=REDIS_PUBLIC, datastores=REDIS_NOAUTH.replace("protected_off=1", "protected_off=0"),
                        firewall=127)  # fmt: skip
    run = audit(tmp_path, protected, reach=Reach("203.0.113.20", {6379: True}))
    assert "DB-01" not in ids(run) and any(s.rule_id == "DB-01" for s in run.suppressed)
    closed = patched(base, listen=REDIS_PUBLIC, datastores=REDIS_NOAUTH, firewall=127)
    assert "DB-01" not in ids(audit(tmp_path, closed, reach=Reach("203.0.113.20", {6379: False})))
    # firewall not readable (no root) and the port answers: "likely" → coverage, never a task (С7 п. 12)
    unread = patched(load("ubuntu-clean-siteuser"), listen=REDIS_PUBLIC, datastores=REDIS_NOAUTH, firewall=1)
    run = audit(tmp_path, unread, reach=Reach("203.0.113.20", {6379: True}))
    assert "DB-01" not in ids(run) and any("как минимум с IP владельца" in r for r in coverage(run, "DB-01"))
    # no public address to probe (target on a private network): coverage
    run = audit(tmp_path, closed, reach=Reach(None, note="адрес 10.0.0.5 не публичный"))
    assert "DB-01" not in ids(run) and coverage(run, "DB-01")


def test_srv07_docker_api_open(tmp_path: Path) -> None:
    listen = 'tcp LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:* users:(("dockerd",pid=900,fd=8))\n'
    run = audit(tmp_path, patched(load("ubuntu-clean-root"), listen=listen, firewall=127),
                reach=Reach("203.0.113.20", {2375: True}))  # fmt: skip
    f = next(f for f in run.findings if f.rule_id == "SRV-07")
    assert f.priority is Priority.P0 and "Docker" in f.title
    fenced = patched(load("ubuntu-clean-root"), listen=listen, firewall=IPT_CLOSED)
    assert "SRV-07" not in ids(audit(tmp_path, fenced, reach=Reach("203.0.113.20", {2375: True})))


def test_srv02_needs_proof_from_outside(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    run = audit(tmp_path, dirty)
    assert "SRV-02" not in ids(run) and coverage(run, "SRV-02")
    run = audit(tmp_path, patched(dirty, firewall=127), reach=Reach("203.0.113.20", {22: True}))
    assert next(f for f in run.findings if f.rule_id == "SRV-02").priority is Priority.P2


# ------------------------------------------------------------------ packages (recorded OSV feed)

UBUNTU_2204 = 'NAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\n'
ALMA_9 = 'NAME="AlmaLinux"\nVERSION_ID="9.4"\nID="almalinux"\n'


@pytest.fixture
def bundle():
    from brodefender.vulndata.bundle import load_bundle
    from brodefender.vulndata.fetch import Fetcher
    from tests.test_vulndata import recorded_transport

    return load_bundle(Fetcher(recorded_transport()), wordpress_needed=False)


def _pkg_server(os_text: str, packages: str, procs: str = "") -> Collected:
    return patched(load("ubuntu-clean-root"), os=os_text, packages=packages, procs=procs, autoupdate="")


@pytest.mark.data
def test_backported_package_is_silent(tmp_path: Path, bundle) -> None:
    pkgs = "nginx\t1.18.0-6ubuntu14.99\tinstall ok installed\tnginx\t1.18.0-6ubuntu14.99\n"
    run = audit(tmp_path, _pkg_server(UBUNTU_2204, pkgs), vulndata=bundle)
    assert "WEB-01" not in ids(run) and not coverage(run, "WEB-01")


@pytest.mark.data
def test_vulnerable_packages_by_distribution_data(tmp_path: Path, bundle) -> None:
    pkgs = "openssh-server\t8.7p1-38.el9\tx86_64\n"
    run = audit(tmp_path, _pkg_server(ALMA_9, pkgs, procs="1 0 root sshd\n"), vulndata=bundle)
    f = next(f for f in run.findings if f.rule_id == "SRV-03")
    assert f.priority is Priority.P1 and "openssh" in f.title and "ALSA-2024:4312" in f.evidence[1].excerpt
    assert "dnf upgrade openssh-server" in (f.fix.snippet or "")
    # nginx 1.18.0-6ubuntu14.4: the recorded Ubuntu records are below CVSS 7 and not in KEV — no task
    pkgs = "nginx\t1.18.0-6ubuntu14.4\tinstall ok installed\tnginx\t1.18.0-6ubuntu14.4\n"
    run = audit(tmp_path, _pkg_server(UBUNTU_2204, pkgs), vulndata=bundle)
    assert "WEB-01" not in ids(run)


@pytest.mark.data
def test_third_party_builds_go_to_coverage(tmp_path: Path, bundle) -> None:
    pkgs = "php8.3-fpm\t8.3.14-1+ubuntu22.04.1+deb.sury.org+1\tinstall ok installed\tphp8.3\t8.3.14-1+ubuntu22.04.1+deb.sury.org+1\n"
    run = audit(tmp_path, _pkg_server(UBUNTU_2204, pkgs), vulndata=bundle)
    assert any("не из дистрибутива" in r for r in coverage(run, "PHP-01"))


def test_packages_without_feed_go_to_coverage(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-clean-root"))
    for rule in ("SRV-03", "PHP-01", "WEB-01"):
        assert coverage(run, rule), rule


# ------------------------------------------------------------------ PHP


def test_php04_cli_only_is_silent(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    fpm = clean.sections["php_fpm"].text
    cli = clean.sections["php_cli"].text.replace("allow_url_include => Off => Off", "allow_url_include => On => On")
    assert "allow_url_include => Off" in fpm
    run = audit(tmp_path, patched(clean, php_cli=cli))
    assert "PHP-04" not in ids(run)
    assert any(s.rule_id == "PHP-04" and "CLI" in (s.note or "") for s in run.suppressed)


def test_php04_pool_override_and_display_errors(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    pools = (
        clean.sections["php_pools"].text
        + "php_admin_flag[allow_url_include] = on\nphp_admin_flag[display_errors] = on\n"
    )
    run = audit(tmp_path, patched(clean, php_pools=pools))
    got = sorted(f.priority.value for f in run.findings if f.rule_id == "PHP-04")
    assert got == ["P1", "P2"]
    staging = audit(tmp_path, patched(clean, php_pools=pools.replace("allow_url_include] = on", "allow_url_include] = off")),
                    env="staging")  # fmt: skip
    assert "PHP-04" not in ids(staging)


def test_php07_mod_php(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    run = audit(tmp_path, patched(clean, apache=" php_module (shared)\n", procs="1 0 root apache2\n"))
    assert next(f for f in run.findings if f.rule_id == "PHP-07").priority is Priority.P2
    assert "PHP-07" not in ids(audit(tmp_path, patched(clean, apache=" php_module (shared)\n")))


def test_php03_deleted_fpm_binary(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    run = audit(tmp_path, patched(clean, procs_deleted="9 /usr/sbin/php-fpm8.3 (deleted)\n"))
    assert next(f for f in run.findings if f.rule_id == "PHP-03").priority is Priority.P1


# ------------------------------------------------------------------ WEB


SITE = """# configuration file /etc/nginx/nginx.conf:
http {{
    include /etc/nginx/sites-enabled/*;
}}
# configuration file /etc/nginx/sites-enabled/site.conf:
server {{
    listen 80;
    server_name site.test;
    root /var/www/site/public;
{extra}
    location ~ \\.php$ {{
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
{nested}
    }}
}}
"""


@pytest.mark.parametrize(
    ("extra", "nested", "found"),
    [
        ("", "", True),
        ("    location ~* ^/uploads/.*\\.php$ { deny all; }", "", False),
        ("    location ^~ /uploads/ { }", "", False),
        ("    location /uploads/ { return 403; }", "", True),  # plain prefix: the PHP regex still wins
        ("    location ^~ /uploads/ { return 404; }", "", False),
        ("", "        location ~ ^/uploads/ { deny all; }", False),
        ("    location ~ ^/(uploads|files)/ { deny all; }", "", False),
    ],
)
def test_web03_forms_of_the_guard(tmp_path: Path, extra: str, nested: str, found: bool) -> None:
    c = patched(
        load("ubuntu-clean-root"), nginx=SITE.format(extra=extra, nested=nested), webroot_dirs="public/uploads\n"
    )
    assert ("WEB-03" in ids(audit(tmp_path, c))) is found


def test_web03_apache_htaccess(tmp_path: Path) -> None:
    from brodefender.collector import RemoteFile

    c = patched(load("ubuntu-clean-root"), nginx=127, apache=" rewrite_module (shared)\n")
    run = audit(tmp_path, c)
    assert "WEB-03" not in ids(run) and any("Apache" in r for r in coverage(run, "WEB-03"))
    body = b'<FilesMatch "\\.php$">\n    Require all denied\n</FilesMatch>\n'
    c.files["/var/www/site/public/uploads/.htaccess"] = RemoteFile(
        "/var/www/site/public/uploads/.htaccess", len(body), body
    )
    assert not coverage(audit(tmp_path, c), "WEB-03")


def test_web07_unused_format_is_silent(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    unused = dirty.sections["nginx"].text.replace("access_log /var/log/nginx/guard.log guardleak;", "")
    run = audit(tmp_path, patched(dirty, nginx=unused))
    assert "WEB-07" not in ids(run) and any(s.rule_id == "WEB-07" for s in run.suppressed)


# ------------------------------------------------------------------ DB-03


def test_db03_grants(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    assert "DB-03" in ids(audit(tmp_path, clean, db_probe=GRANTS_DIRTY))
    assert "DB-03" not in ids(audit(tmp_path, clean, db_probe=GRANTS_CLEAN))
    failed = DbProbe("failed", "site@127.0.0.1", "mysql", reason="Access denied for user")
    run = audit(tmp_path, clean, db_probe=failed)
    assert "DB-03" not in ids(run) and coverage(run, "DB-03")


# ------------------------------------------------------------------ PNL


PANELS = {
    "ispmanager": "@@detect ispmanager /usr/local/mgr5\n",
    "aapanel": "@@detect aapanel /www/server/panel\n@@version aapanel /www/server/panel/class/common.py\n"
               "    g.version = '7.0.11'\n",
    "plesk": "@@detect plesk /usr/local/psa\n@@version plesk /usr/local/psa/version\n18.0.61 Ubuntu 22.04 1800240613.10\n",
}  # fmt: skip


@pytest.mark.parametrize("panel", sorted(PANELS))
def test_panels_detected_and_reported_as_coverage(tmp_path: Path, panel: str) -> None:
    run = audit(tmp_path, patched(load("ubuntu-clean-root"), panels=PANELS[panel]))
    assert not [f for f in run.findings if f.rule_id.startswith("PNL")]
    assert coverage(run, "PNL-01") and coverage(run, "PNL-02")
    if panel == "aapanel":
        assert any("7.0.11" in r for r in coverage(run, "PNL-02"))
    if panel == "plesk":
        assert any("18.0.61" in r for r in coverage(run, "PNL-02"))


def test_unconfirmed_panels_by_port_only_as_hint(tmp_path: Path) -> None:
    listen = 'tcp LISTEN 0 128 0.0.0.0:2087 0.0.0.0:* users:(("cpsrvd",pid=5,fd=3))\n'
    run = audit(tmp_path, patched(load("ubuntu-clean-root"), listen=listen))
    assert any("cPanel" in r for r in coverage(run, "PNL"))
    assert not coverage(run, "PNL-01")  # not detected: the install path is unconfirmed


def test_panel_counts_as_backup_sign(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    run = audit(tmp_path, patched(dirty, panels=PANELS["ispmanager"]))
    assert "FS-06" not in ids(run) and any("ISPmanager" in r for r in coverage(run, "FS-07"))


# ------------------------------------------------------------------ FS


def test_fs01_single_user_server_is_silent(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    users = "root:x:0:0:root:/root:/bin/bash\nsiteuser:x:1002:1002::/home/siteuser:/bin/bash\n"
    run = audit(tmp_path, patched(dirty, passwd=users))
    assert "FS-01" not in ids(run) and any(s.rule_id == "FS-01" for s in run.suppressed)


def test_fs03_closed_by_config_and_served(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    nginx = dirty.sections["nginx"].text.replace(
        "    index index.php;", "    index index.php;\n    location ~* \\.sql$ { deny all; }"
    )
    closed = next(f for f in audit(tmp_path, patched(dirty, nginx=nginx)).findings if f.rule_id == "FS-03")
    assert closed.priority is Priority.P2 and "закрыт конфигурацией" in closed.evidence[0].excerpt
    served = next(f for f in audit(tmp_path, dirty).findings if f.rule_id == "FS-03")
    assert served.priority is Priority.P2 and "отдаёт статически" in served.evidence[0].excerpt
    outside = patched(dirty, webroot_dumps="backup.sql\t46\tsiteuser\n")  # /var/www/site, outside public/
    assert "FS-03" not in ids(audit(tmp_path, outside))


def test_fs06_fs07_backups(tmp_path: Path) -> None:
    dirty = load("ubuntu-dirty-root")
    local = dirty.sections["cron"].text + "# /etc/cron.d/db\n0 2 * * * root mysqldump site > /var/backups/site.sql\n"
    run = audit(tmp_path, patched(dirty, cron=local))
    assert "FS-06" not in ids(run) and next(f for f in run.findings if f.rule_id == "FS-07").priority is Priority.P2
    remote = local.replace("site.sql\n", "site.sql && rclone copy /var/backups s3:bk\n")
    assert not {"FS-06", "FS-07"} & ids(audit(tmp_path, patched(dirty, cron=remote)))
    script = patched(
        dirty, cron_scripts="# /etc/cron.daily/site-backup\nrestic -r sftp:bk@10.0.0.9:/r backup /var/www\n"
    )
    assert not {"FS-06", "FS-07"} & ids(audit(tmp_path, script))
    os_only = patched(
        dirty, timers="Mon 2026-11-09 00:00:00 UTC 3 days left - - dpkg-db-backup.timer dpkg-db-backup.service\n"
    )
    assert "FS-06" in ids(audit(tmp_path, os_only))  # the dpkg database backup is not a site backup


# ------------------------------------------------------------------ live: the containers (DoD)


@pytest.mark.ssh
@pytest.mark.server
@pytest.mark.anyio
@pytest.mark.parametrize("name", ["ubuntu-dirty", "alma-dirty", "ubuntu-clean", "alma-clean"])
@pytest.mark.parametrize("user", ["root", "siteuser"])
async def test_containers(test_servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, user: str) -> None:
    from brodefender import dbclient, ssh
    from brodefender.masking import Masker

    cfg = tmp_path / "ssh_config"
    cfg.write_text(f"Host *\n    UserKnownHostsFile {(tmp_path / 'kh').as_posix()}\n"
                   f"    IdentityFile {test_servers.KEY.as_posix()}\n    IdentitiesOnly yes\n", encoding="utf-8")  # fmt: skip
    monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))
    server = test_servers.SERVERS[name]
    t = SshTarget(host="127.0.0.1", port=server.port, user=user)
    try:
        await ssh.check_host_key(t)
    except ssh.HostKeyUnknown as e:
        ssh.trust_host_keys(e.keys)
    conn = await ssh.connect(t)
    masker = Masker()
    try:
        priv = await ssh.privilege(conn)
        c = await collector.collect(conn, priv, "/var/www/site")
        probe = await dbclient.probe_grants(conn, c, "/var/www/site", masker)
    finally:
        await conn.close()
    assert probe.status == "ok", probe
    assert "Guard-Test-Db-Pass-2026" not in " ".join(probe.rows)
    rec = TargetRecord(project="p", name=name, env="prod", ssh=t, kind="ssh", basis="тест", web_root="/var/www/site")
    result = run_audit(tmp_path, "server", masker, target=rec, privilege=priv,
                       facts={"server": c, "db_probe": probe, "reach": Reach(None, note="стенд на 127.0.0.1")})  # fmt: skip
    run = result.run
    no_rule_errors(run)
    found = ids(run)
    if server.profile == "clean":
        assert found == set(), [(f.rule_id, f.title) for f in run.findings]
    elif user == "root":
        assert found == PLANTED_DB
    else:
        assert {"FS-01", "PHP-04", "PHP-06", "DB-03"} <= found <= PLANTED_DB
        for rule in ROOT_ONLY:
            assert coverage(run, rule), rule
    report = (result.report_dir / "report.md").read_text(encoding="utf-8")
    assert "Guard-Test-Db-Pass-2026" not in report and "Guard-Test-Root-2026" not in report


def test_kernel_packages_go_to_coverage_not_to_osv(tmp_path: Path) -> None:
    """Pilot 9.2: kernel packages are not paged through OSV (they go to «Охват»); other linux-* packages are."""
    from brodefender.rules.server.vulns import _KERNEL

    assert all(_KERNEL.match(n) for n in ("linux", "linux-signed-hwe-6.8", "linux-meta", "kernel", "kernel-core"))
    assert not any(_KERNEL.match(n) for n in ("linux-firmware", "linux-base", "util-linux", "nginx"))

