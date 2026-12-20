"""Stage 5, task 5.4: framework configuration on the server (CODE-04…CODE-07)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from brodefender.collector import Collected, RemoteFile, Section
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority
from brodefender.stack import Stack
from tests.test_server_rules import load, target

pytestmark = pytest.mark.code

ROOT = "/var/www/site"
SITE = "/etc/nginx/sites-enabled/site.conf"


def server(files: dict[str, str], nginx_site: str | None = None, pools: str | None = None) -> Collected:
    c = copy.deepcopy(load("ubuntu-clean-root"))
    c.files = {p: f for p, f in c.files.items() if not p.endswith(".env")}
    for rel, text in files.items():
        data = text.encode()
        c.files[f"{ROOT}/{rel}"] = RemoteFile(f"{ROOT}/{rel}", len(data), data)
    if nginx_site is not None:
        t = c.sections["nginx"].text
        i = t.index(f"# configuration file {SITE}:")
        j = t.index("# configuration file", i + 10)
        c.sections["nginx"] = Section("nginx", rc=0, out=(t[:i] + f"# configuration file {SITE}:\n" + nginx_site
                                                          + "\n" + t[j:]).encode(), as_root=True)  # fmt: skip
    if pools is not None:
        c.sections["php_pools"] = Section("php_pools", rc=0, out=pools.encode(), as_root=True)
    return c


def audit(tmp_path: Path, c: Collected, stack: str, env: str = "prod") -> AuditRun:
    facts = {"server": c, "server_stack": [Stack(stack, "", "test")]}
    return run_audit(tmp_path, "all", target=target(env), facts=facts).run


def code(run: AuditRun, rule: str) -> list:
    return [f for f in run.findings if f.rule_id == rule]


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


LARAVEL_ENV = "APP_ENV=production\nAPP_DEBUG=true\nAPP_KEY=base64:{key}\n"
KEY = "c3Ryb25nLXJhbmRvbS1rZXktZm9yLWd1YXJkLXRlc3RzLTE="
OPEN_SITE = "server {\n    listen 80;\n    server_name stage.site.test;\n    root /var/www/site/public;\n}\n"
CLOSED_SITE = ("server {\n    listen 80;\n    server_name stage.site.test;\n    root /var/www/site/public;\n"
               '    auth_basic "staging";\n    auth_basic_user_file /etc/nginx/.htpasswd;\n}\n')  # fmt: skip


# ------------------------------------------------------------------ CODE-04


def test_clean_stand_has_no_code_findings(tmp_path: Path) -> None:
    run = run_audit(tmp_path, "all", target=target(), facts={"server": load("ubuntu-clean-root"),
                                                              "server_stack": [Stack("laravel", "", "t")]}).run  # fmt: skip
    no_rule_errors(run)
    assert not [f for f in run.findings if f.rule_id.startswith("CODE")]


def test_laravel_debug_on_server(tmp_path: Path) -> None:
    run = audit(tmp_path, server({".env": LARAVEL_ENV.format(key=KEY)}), "laravel")
    no_rule_errors(run)
    (f,) = code(run, "CODE-04")
    assert f.priority is Priority.P1 and "APP_DEBUG" in f.title and f.location.path == f"{ROOT}/.env"
    assert "config:cache" in f.fix.steps[0]


def test_laravel_config_cache_wins_over_env(tmp_path: Path) -> None:
    cached = "<?php return array (\n  'app' => array (\n    'name' => 'Site',\n    'debug' => false,\n  ),\n);\n"
    run = audit(tmp_path, server({".env": LARAVEL_ENV.format(key=KEY), "bootstrap/cache/config.php": cached}),
                "laravel")  # fmt: skip
    assert not code(run, "CODE-04")


def test_local_copy_only_is_coverage_not_finding(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("<?php\n", encoding="utf-8")
    (tmp_path / ".env").write_text(LARAVEL_ENV.format(key=""), encoding="utf-8")
    run = run_audit(tmp_path, "code").run
    assert not [f for f in run.findings if f.rule_id in ("CODE-04", "CODE-06", "CODE-07")]
    assert {"CODE-04", "CODE-06", "CODE-07"} <= {c.subject for c in run.coverage if c.status == "not_checked"}


def test_staging_behind_basic_auth_is_silent_open_staging_is_not(tmp_path: Path) -> None:
    files = {".env": LARAVEL_ENV.format(key=KEY)}
    closed = audit(tmp_path, server(files, CLOSED_SITE), "laravel", env="staging")
    assert not code(closed, "CODE-04")
    assert any(s.rule_id == "CODE-04" and "auth_basic" in (s.note or "") for s in closed.suppressed)
    (f,) = code(audit(tmp_path, server(files, OPEN_SITE), "laravel", env="staging"), "CODE-04")
    assert "staging без ограничения" in f.title


def test_symfony_env_and_overrides(tmp_path: Path) -> None:
    dev = {".env": "APP_ENV=dev\nAPP_SECRET=0f3c1e8a9b2d4c6e8f0a1b3c5d7e9f11\n"}
    (f,) = code(audit(tmp_path, server(dev), "symfony"), "CODE-04")
    assert "APP_ENV=dev" in f.title
    pool = "@@file /etc/php/8.3/fpm/pool.d/www.conf\n[www]\nuser = www-data\nenv[APP_ENV] = prod\n"
    assert not code(audit(tmp_path, server(dev, pools=pool), "symfony"), "CODE-04")  # FPM environment wins
    dumped = {**dev, ".env.local.php": "<?php return array ('APP_ENV' => 'prod', 'APP_DEBUG' => '0');\n"}
    assert not code(audit(tmp_path, server(dumped), "symfony"), "CODE-04")  # composer dump-env wins


def test_yii_entry_script(tmp_path: Path) -> None:
    index = (
        "<?php\ndefined('YII_DEBUG') or define('YII_DEBUG', true);\ndefined('YII_ENV') or define('YII_ENV', 'dev');\n"
    )
    (f,) = code(audit(tmp_path, server({"web/index.php": index}), "yii"), "CODE-04")
    assert f.location.path == f"{ROOT}/web/index.php"


def test_django_settings_resolution(tmp_path: Path) -> None:
    manage = "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings.production')\n"
    base = "DEBUG = True\nSECRET_KEY = 'k3y-0f-ten-chars-and-more-entropy-9x'\nALLOWED_HOSTS = ['*']\n"
    prod_off = "from .base import *\n\nDEBUG = False\n"
    files = {"manage.py": manage, "proj/settings/base.py": base, "proj/settings/production.py": prod_off}
    run = audit(tmp_path, server(files), "django")
    no_rule_errors(run)
    assert not code(run, "CODE-04")  # production.py turns DEBUG off after the star import
    (hosts,) = code(run, "CODE-07")  # DEBUG False + '*', and the site is nginx's default_server
    assert hosts.priority is Priority.P2
    on = {**files, "proj/settings/production.py": "from .base import *\n"}
    (f,) = code(audit(tmp_path, server(on), "django"), "CODE-04")
    assert f.location.path == f"{ROOT}/proj/settings/base.py"
    env = {**files, "proj/settings/production.py": "from .base import *\nDEBUG = os.environ.get('DEBUG') == '1'\n"}
    assert not code(audit(tmp_path, server(env), "django"), "CODE-04")  # not statically known: silent


def test_django_allowed_hosts_guarded_by_default_server(tmp_path: Path) -> None:
    files = {
        "proj/settings.py": "DEBUG = False\nALLOWED_HOSTS = ['*']\nSECRET_KEY = 'a-long-random-value-1234567890'\n"
    }
    site = ("server {\n    listen 80;\n    server_name site.test;\n    root /var/www/site/public;\n}\n"
            "server {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}\n")  # fmt: skip
    run = audit(tmp_path, server(files, site), "django")
    assert not code(run, "CODE-07")
    assert any(s.rule_id == "CODE-07" and "default_server" in (s.note or "") for s in run.suppressed)


def test_wordpress_debug_display_and_bitrix(tmp_path: Path) -> None:
    logged = (
        "<?php\ndefine( 'WP_DEBUG', true );\ndefine( 'WP_DEBUG_DISPLAY', false );\ndefine( 'WP_DEBUG_LOG', true );\n"
    )
    assert not code(audit(tmp_path, server({"wp-config.php": logged}), "wordpress"), "CODE-04")
    shown = "<?php\ndefine( 'WP_DEBUG', true );\n"
    assert code(audit(tmp_path, server({"wp-config.php": shown}), "wordpress"), "CODE-04")
    bx = "<?php return array('exception_handling' => array('value' => array('debug' => true, 'log' => null)));\n"
    assert code(audit(tmp_path, server({"bitrix/.settings.php": bx}), "bitrix"), "CODE-04")


# ------------------------------------------------------------------ CODE-06


def test_weak_framework_secrets(tmp_path: Path) -> None:
    (f,) = code(audit(tmp_path, server({".env": "APP_DEBUG=false\nAPP_KEY=\n"}), "laravel"), "CODE-06")
    assert "APP_KEY" in f.title and "пусто" in f.evidence[0].excerpt
    salts = "<?php\n" + "".join(
        f"define( '{k}', 'put your unique phrase here' );\n" for k in ("AUTH_KEY", "NONCE_SALT")
    )
    (wp,) = code(audit(tmp_path, server({"wp-config.php": salts}), "wordpress"), "CODE-06")
    assert "AUTH_KEY" in wp.title and "put your unique" not in json.dumps(wp.model_dump(mode="json"))
    sf = {".env": "APP_ENV=prod\nAPP_SECRET=ThisTokenIsNotSoSecretChangeIt\n"}
    assert code(audit(tmp_path, server(sf), "symfony"), "CODE-06")
    dj = {"proj/settings.py": "DEBUG = False\nSECRET_KEY = 'changeme'\n"}
    assert code(audit(tmp_path, server(dj), "django"), "CODE-06")
    strong = {".env": "APP_DEBUG=false\nAPP_KEY=base64:" + KEY + "\n"}
    assert not code(audit(tmp_path, server(strong), "laravel"), "CODE-06")


# ------------------------------------------------------------------ CODE-05


def test_debug_tool_in_prod_dependencies_waits_for_external_check(tmp_path: Path) -> None:
    (tmp_path / "composer.lock").write_text(json.dumps({"packages": [{"name": "laravel/telescope", "version": "v5.0.0"}],
                                                        "packages-dev": [{"name": "barryvdh/laravel-debugbar",
                                                                          "version": "v3.9.0"}]}), encoding="utf-8")  # fmt: skip
    run = run_audit(tmp_path, "code").run
    assert not code(run, "CODE-05")
    (cov,) = [c for c in run.coverage if c.subject == "CODE-05"]
    assert "Telescope" in cov.reason and "Debugbar" not in cov.reason and "EXT-06" in cov.reason
