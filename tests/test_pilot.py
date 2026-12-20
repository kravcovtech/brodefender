"""Stage 9.2: false positives and gaps found by the pilot on the owner's project (Django behind nginx, ISPmanager).

Each test reproduces the pilot server's shape on a recorded fixture and checks both sides: the pilot case is
silent, the real problem next to it is still found.
"""

from __future__ import annotations

import re
from pathlib import Path

from brodefender.access import _site_dir
from brodefender.apps import leaks
from brodefender.collector import Collected
from brodefender.web.prepare import server_names
from tests.test_server_rules import audit, load, patched, target

APACHE_LISTEN = 'tcp LISTEN 0      511     127.0.0.1:8080  0.0.0.0:* users:(("apache2",pid=7,fd=4))\n'
PANEL = """    server {
        listen 80;
        server_name localhost;
        error_log /dev/null crit;
        location / { proxy_pass http://127.0.0.1:8080; }
    }
    server {
        listen 1501 ssl;
        server_name 203.0.113.20;
        location /phpmyadmin { proxy_pass http://127.0.0.1:8080; }
    }
"""
DJANGO = """    server {
        listen 443 ssl;
        server_name app.example.ru www.app.example.ru;
        error_log /var/log/nginx/app.error.log notice;
        location / { proxy_pass http://127.0.0.1:8000; }
        location @fallback { error_log /dev/null crit; proxy_pass http://127.0.0.1:8080; }
    }
"""


def with_nginx(c: Collected, blocks: str) -> Collected:
    nginx = re.sub(r"http \{", "http {\n" + blocks, c.sections["nginx"].text, count=1)
    return patched(c, nginx=nginx)


# ------------------------------------------------------------------ CODE-01: CI database container


CI = """jobs:
  test:
    services:
      postgres:
        image: pgvector/pgvector:pg16
        env:
          POSTGRES_USER: app
          POSTGRES_PASSWORD: appci2026
    env:
      DATABASE_URL: postgres://app:appci2026@localhost:5432/app
    steps:
      - run: psql
        env:
          PGPASSWORD: appci2026
"""


def test_ci_service_database_password_is_not_a_leak() -> None:
    hits, guarded = leaks.scan_text(".github/workflows/ci.yml", CI)
    assert hits == [] and len(guarded) == 3 and all("CI-сервиса" in why for _p, why in guarded)
    prod = (
        CI
        + "  deploy:\n    env:\n      PGPASSWORD: Zq8vR2pLm4wX\n      DB_URL: postgres://app:Zq8vR2pLm4wX@db.prod.example.com/app\n"
    )
    assert {h.line for h in leaks.scan_text(".github/workflows/ci.yml", prod)[0]} == {17, 18}  # a real DB in CI
    assert leaks.scan_text("deploy/settings.yml", CI)[0]  # not a CI file: the same lines are findings


# ------------------------------------------------------------------ PHP-04, PHP-07, DET-03 on an ISPmanager server


def test_display_errors_stderr_is_not_shown_to_visitors(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    pools = clean.sections["php_pools"].text + "php_value[display_errors] = stderr\n"
    run = audit(tmp_path, patched(clean, php_pools=pools))
    assert "PHP-04" not in {f.rule_id for f in run.findings}
    assert any(s.rule_id == "PHP-04" and "stderr" in (s.note or "") for s in run.suppressed)


def test_mod_php_behind_nginx_for_the_panel_only(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    base = patched(clean, apache=" php_module (shared)\n", procs="1 0 root apache2\n",
                   listen=clean.sections["listen"].text + APACHE_LISTEN)  # fmt: skip
    run = audit(tmp_path, with_nginx(base, PANEL))
    assert "PHP-07" not in {f.rule_id for f in run.findings}
    assert any(s.rule_id == "PHP-07" and "loopback" in (s.note or "") for s in run.suppressed)
    two = PANEL + DJANGO.replace("8000", "8080") + DJANGO.replace("app.example", "shop.example").replace("8000", "8080")
    assert "PHP-07" in {f.rule_id for f in audit(tmp_path, with_nginx(base, two)).findings}  # two sites in one Apache


def test_det03_ignores_panel_blocks(tmp_path: Path) -> None:
    run = audit(tmp_path, with_nginx(load("ubuntu-clean-root"), PANEL + DJANGO))
    det03 = [f for f in run.findings if f.rule_id == "DET-03"]
    assert not any("/dev/null" in e.excerpt for f in det03 for e in f.evidence)


# ------------------------------------------------------------------ web root and target domains


def test_scp_destination_is_not_the_site_directory() -> None:
    assert (
        _site_dir("/opt/app/bin/") is None and _site_dir("/etc/nginx") is None and _site_dir("/var/backups/x") is None
    )
    assert _site_dir("/opt/app/current") == "/opt/app/current" and _site_dir("/var/www/site") == "/var/www/site"


def test_domains_of_an_app_behind_nginx() -> None:
    c = with_nginx(load("ubuntu-clean-root"), PANEL + DJANGO)
    app = target().model_copy(update={"web_root": "/opt/app/current"})  # Django: no nginx root points here
    names, others = server_names({"server": c, "target": app})
    assert names == [["app.example.ru", "www.app.example.ru"]], names
    assert "localhost" in others and "site.test" in others  # panel and static blocks are not this site
    assert server_names({"server": c, "target": target()})[0] == [["site.test", "www.site.test"]]  # root wins


def test_ispmanager_root_variable_and_certificate_paths() -> None:
    from brodefender.access import _web_root_hint
    from brodefender.rules.server.nginx import Config, server_root

    cfg = Config.from_dump("# configuration file /etc/nginx/nginx.conf:\nhttp {\n    server {\n"
                           "        set $root_path /var/www/www-root/data/www/app.example.ru;\n"
                           "        root $root_path;\n    }\n}\n")  # fmt: skip
    assert server_root(cfg.servers()[0]) == "/var/www/www-root/data/www/app.example.ru"
    docs = "ssl_certificate /var/www/httpd-cert/www-root/app.example.ru_le1.crtca; site: /var/www/www-root/data/www/app"
    assert _web_root_hint(docs) == "/var/www/www-root/data/www/app"
    assert _web_root_hint("cert /var/www/httpd-cert/x.crt and logs /var/www/httpd-logs/x.log") is None
