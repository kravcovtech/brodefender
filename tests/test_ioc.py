"""Stage 7, tasks 7.1–7.3: signs of compromise (IOC) on recorded container output and patched sections.

Every web-shell-like line is assembled at runtime from pieces (``_j``): a literal one in this file is
quarantined by Windows Defender (Backdoor:PHP/Chopper, Remoteshell).
"""

from __future__ import annotations

import copy
from pathlib import Path

import httpx
import pytest

from brodefender.collector import Collected, Section
from brodefender.dbclient import CmsState
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Confidence
from brodefender.vulndata.bundle import VulnBundle
from brodefender.vulndata.fetch import Fetcher
from tests.test_server_rules import load, target

pytestmark = pytest.mark.ioc


def _j(*parts: str) -> str:
    return "".join(parts)


EV = _j("ev", "al")
B64 = _j("base64", "_decode")
SG = {k: _j("$", "_", k) for k in ("POST", "GET", "REQUEST")}
SYS = _j("sys", "tem")
# what the "hacked" profile plants (tests/servers/common/profile.sh)
PLANTED_IOC = {"IOC-01", "IOC-04", "IOC-05", "IOC-06", "IOC-09", "IOC-12"}


def with_sections(name: str, **sections: str) -> Collected:
    c = copy.deepcopy(load(name))
    for k, v in sections.items():
        c.sections[k] = Section(k, rc=0, out=v.encode(), as_root=True)
    return c


def audit(tmp_path: Path, c: Collected, **facts) -> AuditRun:
    return run_audit(tmp_path, "server", target=target(), facts={"server": c, **facts}).run


def iocs(run: AuditRun, rid: str | None = None) -> list:
    return [f for f in run.findings if f.area.value == "IOC" and (rid is None or f.rule_id == rid)]


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


def test_hacked_container_everything_found(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-hacked-root"))
    no_rule_errors(run)
    got = {f.rule_id for f in iocs(run)}
    assert got == PLANTED_IOC, got
    assert all(f.incident and f.fix is None for f in iocs(run))
    (shell,) = iocs(run, "IOC-01")
    assert shell.confidence is Confidence.CONFIRMED and shell.location.path.endswith("uploads/2026/11/thumb.php")
    assert not iocs(run, "IOC-03")  # encoded module without request input: allowed
    assert any(s.rule_id == "IOC-01" and "заглушка" in (s.note or "") for s in run.suppressed)
    assert all("certbot" not in e.excerpt for f in iocs(run, "IOC-05") for e in f.evidence)
    assert {f.location.component for f in iocs(run, "IOC-06")} == {"www-data"}
    titles = {f.title.split(":")[0] for f in iocs(run, "IOC-09")}
    assert {"Второй пользователь с UID 0", "Непустой /etc/ld.so.preload"} <= titles
    text = next((Path(run.project_path) / ".brodefender" / "reports").rglob("report.md")).read_text(encoding="utf-8")
    assert EV + "(" not in text and B64 not in text  # never the code itself, only "line N: kind"


@pytest.mark.parametrize("name", ["ubuntu-clean-root", "alma-clean-root", "ubuntu-dirty-root", "ubuntu-web-root",
                                  "ubuntu-clean-siteuser"])  # fmt: skip
def test_no_iocs_on_servers_without_plants(tmp_path: Path, name: str) -> None:
    run = audit(tmp_path, load(name))
    no_rule_errors(run)
    assert not iocs(run), [(f.rule_id, f.title) for f in iocs(run)]


# ------------------------------------------------------------------ signatures


def test_shell_signatures_need_request_input(tmp_path: Path) -> None:
    p, g, r = SG["POST"], SG["GET"], SG["REQUEST"]
    lines = "\n".join([
        _j("/var/www/site/public/a.php:3:<?php ", EV, "(", B64, "(", p, "['x']));"),
        _j("/var/www/site/public/b.php:9:", g, "['f'](", g, "['a']);"),
        _j("/var/www/site/public/c.php:5:", SYS, "(", r, "['cmd']);"),
        _j("/var/www/site/public/vendor/lib.php:1:", EV, "(", B64, "('ZWNobyAxOw=='));"),  # obfuscated, no input
        _j("/var/www/site/public/d.php:2:$x = preg_replace('/a/', '', ", p, "['q']);"),  # no /e modifier
    ])  # fmt: skip
    run = audit(tmp_path, with_sections("ubuntu-clean-root", webroot_shells=lines))
    assert {f.location.path.rsplit("/", 1)[-1] for f in iocs(run, "IOC-03")} == {"a.php", "b.php", "c.php"}


def test_upload_without_signature_is_likely(tmp_path: Path) -> None:
    c = with_sections("ubuntu-clean-root", uploads_exec="public/uploads/x/cache.php\t5120\t1.0\n", webroot_shells="")
    (f,) = iocs(audit(tmp_path, c), "IOC-01")
    assert f.confidence is Confidence.LIKELY and "ручной проверки" in f.title


# ------------------------------------------------------------------ IOC-02 WordPress core


def wp_bundle(sums: dict[str, str]) -> VulnBundle:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/core/checksums/1.0/":
            return httpx.Response(200, json={"checksums": sums if r.url.params["locale"] == "en_US" else {}})
        return httpx.Response(404)

    return VulnBundle(fetcher=Fetcher(httpx.MockTransport(h)))


def test_ioc02_wp_core_checksums(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BRODEFENDER_HOME", str(tmp_path / "home"))
    ref = {"wp-includes/version.php": "a" * 32, "wp-admin/index.php": "b" * 32, "index.php": "c" * 32}
    hashes = (f"@@wp /var/www/site/public\n{'a' * 32}  wp-includes/version.php\n{'f' * 32}  wp-admin/index.php\n"
              f"{'e' * 32}  wp-includes/class-wp-cache.php\n{'c' * 32}  ./index.php\n{'d' * 32}  ./wp-config.php\n")  # fmt: skip
    cms = "@@wp public\n$wp_version = '6.8.1';\n"
    run = audit(tmp_path, with_sections("ubuntu-clean-root", wp_core_hashes=hashes, cms_components=cms),
                vulndata=wp_bundle(ref))  # fmt: skip
    no_rule_errors(run)
    (f,) = iocs(run, "IOC-02")
    text = f.evidence[0].excerpt
    assert "wp-admin/index.php: изменён" in text and "class-wp-cache.php: добавлен" in text
    assert "wp-config.php" not in text and "version.php" not in text
    same = f"@@wp /var/www/site/public\n{'a' * 32}  wp-includes/version.php\n"
    clean = with_sections("ubuntu-clean-root", wp_core_hashes=same, cms_components=cms)
    assert not iocs(audit(tmp_path, clean, vulndata=wp_bundle(ref)), "IOC-02")


# ------------------------------------------------------------------ processes, network, privileges


def test_ioc07_shell_child_of_php_fpm(tmp_path: Path) -> None:
    procs = ("1 0 root init\n100 1 root php-fpm8.3\n101 100 www-data php-fpm8.3\n202 101 www-data sh\n"
             "203 202 www-data nc\n300 101 www-data sh\n301 300 www-data convert\n")  # fmt: skip
    run = audit(tmp_path, with_sections("ubuntu-clean-root", procs=procs))
    (f,) = iocs(run, "IOC-07")
    assert "pid 202" in f.title  # sh → convert is the allow-listed case
    assert any(s.rule_id == "IOC-07" for s in run.suppressed)


def test_ioc08_miner_signs(tmp_path: Path) -> None:
    c = with_sections(
        "ubuntu-clean-root",
        procs="1 0 root init\n500 1 www-data kworkerds\n",
        procs_exe="500 www-data /tmp/.x/kworkerds\n",
        conns='0 0 10.0.0.5:51000 198.51.100.9:3333 users:(("kworkerds",pid=500,fd=3))\n',
        procs_cpu="500 1 www-data 99.0 7200 kworkerds\n600 1 www-data 98.0 7200 php-fpm8.3\n",
    )
    titles = [f.title for f in iocs(audit(tmp_path, c), "IOC-08")]
    assert any("временного каталога" in t for t in titles) and any("3333" in t for t in titles)
    assert any("kworkerds" in t and "CPU" in t for t in titles) and not any("php-fpm" in t for t in titles)


def test_ioc12_agent_stopped_and_ioc13_crashes(tmp_path: Path) -> None:
    crashes = ("WARNING: [pool www] child 123 exited on signal 11 (SIGSEGV)\n"
               "WARNING: [pool www] child 124 exited on signal 11 (SIGSEGV)\n")  # fmt: skip
    c = with_sections(
        "ubuntu-clean-root", agents="auditd enabled inactive\nfail2ban disabled inactive\n", crashes=crashes
    )
    run = audit(tmp_path, c)
    assert [f.location.component for f in iocs(run, "IOC-12")] == ["auditd"]
    (crash,) = iocs(run, "IOC-13")
    assert crash.confidence is Confidence.LIKELY
    single = with_sections("ubuntu-clean-root", crashes="child 1 exited on signal 11 (SIGSEGV)\n")
    assert not iocs(audit(tmp_path, single), "IOC-13")


def test_ioc10_new_admin_is_likely(tmp_path: Path) -> None:
    st = CmsState(wp_admins=[("admin", "2020-01-01 10:00:00"), ("wpsupport", "2099-01-01 10:00:00")])
    (f,) = iocs(audit(tmp_path, load("ubuntu-clean-root"), cms_state=st), "IOC-10")
    assert "wpsupport" in f.title and f.confidence is Confidence.LIKELY


def test_ioc11_python_autostart(tmp_path: Path) -> None:
    sp = "/srv/app/.venv/lib/python3.12/site-packages/"
    pth = _j("@@pth ", sp, "distutils-precedence.pth\nimport os; var = 'x'\n",
             "@@pth ", sp, "zz_helper.pth\nimport base64; ", "ex", "ec(base64.b64decode('eA=='))\n",
             "@@pth ", sp, "paths.pth\n")  # fmt: skip
    (f,) = iocs(audit(tmp_path, with_sections("ubuntu-clean-root", py_autostart=pth)), "IOC-11")
    assert "zz_helper.pth" in f.title and f.confidence is Confidence.LIKELY


def test_ioc14_ioc_ip_in_access_log(tmp_path: Path) -> None:
    (f,) = iocs(audit(tmp_path, with_sections("ubuntu-clean-root", ioc_hits="     12 103.216.220.92\n")), "IOC-14")
    assert "12 раз" in f.evidence[0].excerpt and f.confidence is Confidence.LIKELY


def test_srv08_only_with_an_incident(tmp_path: Path) -> None:
    mounts = "/tmp rw,relatime\n"
    quiet = audit(tmp_path, with_sections("ubuntu-clean-root", mounts=mounts))
    assert not [f for f in quiet.findings if f.rule_id == "SRV-08"]
    loud = audit(tmp_path, with_sections("ubuntu-clean-root", mounts=mounts, ld_preload="/usr/lib/libx.so\n"))
    assert [f for f in loud.findings if f.rule_id == "SRV-08"]


def test_cms_admin_queries_are_select_only() -> None:
    from brodefender.dbclient import bx_admins_query, wp_admins_query

    for q in (wp_admins_query("wpsite", "wp_"), bx_admins_query("bitrix")):
        assert q.startswith("SELECT ") and not any(w in q.upper() for w in ("INSERT", "UPDATE", "DELETE", "DROP"))
