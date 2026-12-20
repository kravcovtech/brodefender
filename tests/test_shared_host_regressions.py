"""Pilot of stage 10 on shop.example.org: vanilla PHP behind nginx → Apache (mpm-itk), ISPmanager, a neighbour site.

The project files name no server (credentials per session), the target is given by hand; the docs name the
site directory next to data directories; a panel include proxies every vhost to Apache.
"""

from __future__ import annotations

from pathlib import Path

from brodefender.access import Discovery, parse_docs
from brodefender.registry import Registry
from brodefender.sshconfig import SshConfig
from brodefender.targeting import plan_target
from brodefender.web.prepare import server_names
from tests.test_pilot import APACHE_LISTEN, PANEL, with_nginx
from tests.test_server_rules import audit, load, patched, target

DOCS = """Prod is ISPmanager at `/var/www/www-root/data/www/shop.example.org/` (files owned `www-root`).
Credentials live outside docroot (`/var/www/www-root/data/config/site-admin.php`).
Attachments live outside docroot (`data/timer-files/`): `/var/www/www-root/data/timer-files`.
"""


def _site(name: str, root: str | None, upstream: str) -> str:
    """An ISPmanager vhost: `set $root_path`, the panel include that proxies /phpmyadmin to Apache."""
    root_lines = f"        set $root_path {root};\n        root $root_path;\n" if root else ""
    return (f"    server {{\n        listen 443 ssl;\n        server_name {name} www.{name};\n{root_lines}"
            f"        location / {{ proxy_pass {upstream}; }}\n"
            "        location /phpmyadmin { proxy_pass http://127.0.0.1:8080; }\n    }\n")  # fmt: skip


SHARED = (_site("shop.example.org", "/var/www/www-root/data/www/shop.example.org", "http://127.0.0.1:8080")
          + _site("neighbor.example.net", "/var/www/neighbor/data/www/neighbor.example.net", "http://127.0.0.1:8001"))  # fmt: skip


def test_docs_name_the_site_directory_among_data_directories(tmp_path: Path) -> None:
    d = Discovery()
    from brodefender.access import _web_root_hint

    for line in DOCS.splitlines():
        if (root := _web_root_hint(line)) is not None:
            d.web_root_hints.append(root)
    assert "/var/www/www-root/data/config/site-admin.php" not in d.web_root_hints  # a file, not a directory
    assert d.web_root_hint("C:\\claude\\shop.example.org") == "/var/www/www-root/data/www/shop.example.org"
    assert d.web_root_hint("C:\\claude\\other") is None  # two directories, none named after the project: no guess
    assert parse_docs(DOCS, "CLAUDE.md") == []  # no server in the docs


def test_target_given_by_hand_gets_the_docs_directory(tmp_path: Path) -> None:
    d = Discovery(web_root_hints=["/var/www/www-root/data/www/shop.example.org", "/var/www/www-root/data/timer-files"])
    project = tmp_path / "shop.example.org"
    project.mkdir()
    plan = plan_target(str(project), d, Registry(), "root@203.0.113.20", SshConfig())
    assert plan.status == "manual" and plan.chosen is not None
    assert plan.chosen.web_root == "/var/www/www-root/data/www/shop.example.org" and not plan.chosen.web_root_by_user


# as the collector prints it on the pilot server: panel components on www-data, the site on its owner
ITK = ("@@itk\n/etc/apache2/conf.d/phpmyadmin-apache.conf www-data\n/etc/apache2/conf.d/roundcube-apache.conf www-data\n"
       "/etc/apache2/vhosts/www-root/shop.example.org.conf www-root\n")  # fmt: skip


def test_mod_php_under_mpm_itk_is_isolated(tmp_path: Path) -> None:
    clean = load("ubuntu-clean-root")
    modules = " mpm_itk_module (shared)\n mpm_prefork_module (shared)\n php_module (shared)\n"
    base = dict(procs="1 0 root apache2\n", listen=clean.sections["listen"].text + APACHE_LISTEN)
    two = PANEL + SHARED.replace("127.0.0.1:8001", "127.0.0.1:8080")  # both sites in one Apache
    neighbor = "/etc/apache2/vhosts/neighbor/neighbor.example.net.conf"
    run = audit(tmp_path, with_nginx(patched(clean, apache=modules + ITK + f"{neighbor} neighbor\n", **base), two))
    assert "PHP-07" not in {f.rule_id for f in run.findings}
    assert any(s.rule_id == "PHP-07" and "mpm-itk" in (s.note or "") for s in run.suppressed)
    shared = patched(clean, apache=modules + ITK + f"{neighbor} www-data\n", **base)
    assert "PHP-07" in {f.rule_id for f in audit(tmp_path, with_nginx(shared, two)).findings}  # one site on www-data
    no_itk = patched(clean, apache=" php_module (shared)\n@@itk\n", **base)
    assert "PHP-07" in {f.rule_id for f in audit(tmp_path, with_nginx(no_itk, two)).findings}


def test_panel_location_does_not_make_the_site_an_fpm_site() -> None:
    from brodefender.rules.server.facts import site_directives as _site_directives
    from brodefender.rules.server.nginx import Config

    dump = ("# configuration file /etc/nginx/nginx.conf:\nhttp {\n    server {\n        server_name shop.example.org;\n"
            "        location / { proxy_pass http://127.0.0.1:8080; }\n"
            "        location /phpmyadmin { location ~ \\.php$ { fastcgi_pass unix:/var/run/php-fpm.www-data.sock; } }\n"
            "    }\n}\n")  # fmt: skip
    (s,) = Config.from_dump(dump).servers()
    assert not any(d.name == "fastcgi_pass" for d in _site_directives(s.block))
    php = Config.from_dump(dump.replace("location /phpmyadmin", "location /app")).servers()[0]
    assert any(d.name == "fastcgi_pass" for d in _site_directives(php.block))  # the site's own PHP location


def test_site_under_apache_itk_runs_as_its_owner(tmp_path: Path) -> None:
    from brodefender.engine import run_audit
    from brodefender.rules.det import pool_user
    from brodefender.rules.server.facts import ServerFacts

    clean = load("ubuntu-clean-root")
    kt = SHARED.replace("location /phpmyadmin { proxy_pass http://127.0.0.1:8080; }",
                        "location /phpmyadmin { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }")  # fmt: skip
    c = with_nginx(patched(clean, apache=" mpm_itk_module (shared)\n php_module (shared)\n" + ITK), kt)
    rec = target().model_copy(update={"web_root": "/var/www/www-root/data/www/shop.example.org"})
    sf = ServerFacts(c, {"server": c, "target": rec})
    assert sf.web_root == rec.web_root and sf.site_servers()
    assert sf.pools_for_site() == []  # the www pool serves phpMyAdmin of the panel, not the site
    assert pool_user(sf)[0] == "www-root"
    run = run_audit(tmp_path, "server", target=rec, facts={"server": c}).run
    named = [f for f in run.findings if f.rule_id in ("SRV-09", "DET-07")]
    assert named and all("www-root" in f.title + " ".join(e.excerpt for e in f.evidence) for f in named)


def test_a_neighbour_site_is_not_a_project_domain() -> None:
    c = with_nginx(load("ubuntu-clean-root"), PANEL + SHARED)
    c.web_root = None  # the collector could not choose between the nginx roots
    names, others = server_names({"server": c, "target": target().model_copy(update={"web_root": None})})
    assert (
        names == [] and "neighbor.example.net" in others
    )  # two sites proxy locally: none is taken without the project
    kt = target().model_copy(update={"web_root": "/var/www/www-root/data/www/shop.example.org"})
    assert server_names({"server": c, "target": kt})[0] == [["shop.example.org", "www.shop.example.org"]]
