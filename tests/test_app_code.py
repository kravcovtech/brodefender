"""Stage 5, task 5.3: secrets in tracked files (CODE-01), in git history (CODE-02), server access (CODE-03).

Secret-shaped values are generated at test time (seeded, assembled from parts) so that no real-looking key is
committed to this repository; the test project is a throw-away git repository in ``tmp_path``.
"""

from __future__ import annotations

import json
import os
import random
import string
import subprocess
from pathlib import Path

import pytest

from brodefender.apps import leaks
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority

pytestmark = pytest.mark.code

R = random.Random(20261105)  # noqa: S311 — reproducible test data, not cryptography
ALNUM = string.ascii_letters + string.digits


def rnd(n: int, alphabet: str = ALNUM) -> str:
    return "".join(R.choice(alphabet) for _ in range(n))


UP = string.ascii_uppercase + string.digits
B64 = ALNUM + "+/"
# kind → value; each is planted once in a tracked file below
S = {
    "aws_access_key": "AK" + "IA" + rnd(16, UP),
    "aws_secret_key": rnd(40, B64),
    "gcp_service_account": rnd(40, "0123456789abcdef"),
    "stripe_secret": "sk_" + "live_" + rnd(24),
    "yookassa_secret": "live_" + rnd(44),
    "google_api_key": "AI" + "za" + rnd(35),
    "github_token": "gh" + "p_" + rnd(36),
    "gitlab_token": "gl" + "pat-" + rnd(20),
    "slack_token": "xo" + "xb-" + rnd(12, string.digits) + "-" + rnd(24),
    "anthropic_key": "sk-" + "ant-api03-" + rnd(40),
    "openai_key": "sk-" + "proj-" + rnd(40),
    "sendgrid_key": "SG" + "." + rnd(22) + "." + rnd(43),
    "telegram_bot_token": rnd(9, string.digits) + ":AA" + rnd(33),
    "yandex_oauth": "y0" + "_" + rnd(40),
    "laravel_app_key": "base64:" + rnd(43, B64) + "=",
    "dsn_password": "Pg" + rnd(14),
    "jwt_secret": rnd(32),
    "password_assignment": "Db" + rnd(14),
    "php_password": "Wp" + rnd(14),
    "private_key": "\n".join(rnd(64, B64) for _ in range(6)),
}
HISTORY_TOKEN = "gh" + "p_" + rnd(36)
SFTP_PASSWORD = "Sf" + rnd(14)


def _files() -> dict[str, str]:
    pem = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + S["private_key"] + "\n-----END OPENSSH PRIVATE KEY-----\n"
    return {
        ".env": (
            f"APP_KEY={S['laravel_app_key']}\nAWS_SECRET_ACCESS_KEY={S['aws_secret_key']}\n"
            f"JWT_SECRET={S['jwt_secret']}\nDB_PASSWORD={S['password_assignment']}\n"
            "REDIS_PASSWORD=${REDIS_PASSWORD}\nMAIL_PASSWORD=changeme\nAPI_KEY=xxxxxxxxxxxx\n"
        ),
        "config/services.php": (
            f"<?php return ['aws' => ['key' => '{S['aws_access_key']}'],\n"
            f"  'stripe' => ['secret' => '{S['stripe_secret']}', 'test' => 'sk_test_{rnd(24)}'],\n"
            f"  'yookassa' => '{S['yookassa_secret']}', 'maps' => '{S['google_api_key']}',\n"
            "  'docs_key' => 'AKIAIOSFODNN7EXAMPLE'];\n"
        ),
        "gcp-key.json": json.dumps(
            {"type": "service_account", "project_id": "p", "private_key_id": S["gcp_service_account"]}
        ),
        "scripts/notify.py": (
            f'GITHUB = "{S["github_token"]}"\nGITLAB = "{S["gitlab_token"]}"\n'
            f'SLACK = "{S["slack_token"]}"\nBOT = "{S["telegram_bot_token"]}"\n'
            f'password = "hunter2hunter2"  # not a config file: generic assignment ignored\n'
        ),
        "app/ai.ts": (
            f'export const anthropic = "{S["anthropic_key"]}";\nexport const openai = "{S["openai_key"]}";\n'
            f'export const sendgrid = "{S["sendgrid_key"]}";\nexport const ya = "{S["yandex_oauth"]}";\n'
        ),
        "config/database.yml": f"production:\n  url: postgres://app:{S['dsn_password']}@db.internal:5432/app\n"
        "  password: !vault |\n    $ANSIBLE_VAULT\n",
        "wp-config.php": f"<?php\ndefine( 'DB_PASSWORD', '{S['php_password']}' );\n",
        "deploy/id_deploy": pem,
        # guards: example/template files with real-looking values, placeholders
        ".env.example": f"AWS_SECRET_ACCESS_KEY={rnd(40, B64)}\nDB_PASSWORD=secret\n",
        "config.sample.php": f"<?php $k = 'sk_live_{rnd(24)}';\n",
        "docs/setup.md": "Set `DB_PASSWORD=<your-password>` and `postgres://user:password@localhost/db`.\n",
        ".vscode/sftp.json": json.dumps(
            {
                "host": "203.0.113.50",
                "protocol": "sftp",
                "username": "deploy",
                "password": SFTP_PASSWORD,
                "remotePath": "/var/www/site",
            }
        ),
    }


def git(repo: Path, *args: str) -> None:
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}  # fmt: skip
    subprocess.run(["git", "-c", "core.autocrlf=false", "-C", str(repo), *args], check=True, capture_output=True,
                   env=env)  # fmt: skip


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    git(root, "init", "-q")
    (root / "old.env").write_text(f"GH_TOKEN={HISTORY_TOKEN}\n", encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first")
    (root / "old.env").unlink()
    for rel, text in _files().items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "second")
    (root / ".env.local").write_text(f"STRIPE={'sk_' + 'live_' + rnd(24)}\n", encoding="utf-8")  # untracked
    return root


def audit(root: Path) -> AuditRun:
    return run_audit(root, "code").run


def kinds(run: AuditRun, rule: str = "CODE-01") -> dict[str, list]:
    out: dict[str, list] = {}
    for f in run.findings:
        if f.rule_id == rule:
            out.setdefault(f.location.component, []).append(f)
    return out


def test_every_planted_secret_found_and_nothing_else(repo: Path) -> None:
    run = audit(repo)
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")]
    found = kinds(run)
    assert set(found) == set(S), set(S) ^ set(found)
    paths = {f.location.path for fs in found.values() for f in fs}
    assert not paths & {".env.example", "config.sample.php", "docs/setup.md", ".env.local", ".vscode/sftp.json"}
    assert found["aws_access_key"][0].priority is Priority.P0 and found["stripe_secret"][0].priority is Priority.P0
    assert found["private_key"][0].priority is Priority.P0 and found["github_token"][0].priority is Priority.P1
    assert all(len(fs) == 1 for fs in found.values())  # placeholders and the test key did not add more


def test_values_masked_everywhere(repo: Path) -> None:
    result = run_audit(repo, "code")
    written = "".join((result.report_dir / n).read_text(encoding="utf-8") for n in ("report.md", "tz.md",
                                                                                     "findings.json"))  # fmt: skip
    for kind, value in [*S.items(), ("history", HISTORY_TOKEN), ("sftp", SFTP_PASSWORD)]:
        first = value.split("\n")[0]
        assert first not in written, kind
    ev = kinds(result.run)["stripe_secret"][0].evidence[0]
    assert ev.source.startswith("config/services.php:2") and "stripe_secret" in ev.excerpt


def test_history_secret_removed_from_tree(repo: Path) -> None:
    run = audit(repo)
    hist = [f for f in run.findings if f.rule_id == "CODE-02"]
    assert len(hist) == 1 and hist[0].location.path == "old.env" and hist[0].priority is Priority.P1
    assert "коммит" in hist[0].title
    assert any(c.subject == "CODE-02" and c.status == "checked" and "500" in (c.reason or "") for c in run.coverage)


def test_access_in_project_tracked_p1_untracked_p2(repo: Path, tmp_path: Path) -> None:
    run = audit(repo)
    (acc,) = [f for f in run.findings if f.rule_id == "CODE-03"]
    assert acc.priority is Priority.P1 and "deploy@203.0.113.50" in acc.title and "в git" in acc.title
    other = tmp_path / "plain"
    (other / ".vscode").mkdir(parents=True)
    (other / ".vscode" / "sftp.json").write_text(_files()[".vscode/sftp.json"], encoding="utf-8")
    run2 = audit(other)
    (acc2,) = [f for f in run2.findings if f.rule_id == "CODE-03"]
    assert acc2.priority is Priority.P2
    assert any(c.subject == "CODE-01" and "не в git" in (c.reason or "") for c in run2.coverage)


def test_git_cannot_run_repository_code(repo: Path) -> None:
    """A hostile .git/config (fsmonitor, external diff, textconv) must not execute during the scan."""
    script = repo.parent / "evil.sh"
    script.write_text('#!/bin/sh\ntouch "$(dirname "$0")/pwned.$1"\n', encoding="utf-8", newline="\n")
    script.chmod(0o755)
    evil = script.as_posix()
    (repo / "a.env").write_text("A=1\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "third")
    (repo / ".gitattributes").write_text("*.env diff=evil\n", encoding="utf-8")
    for key, tag in (("diff.external", "ext"), ("diff.evil.textconv", "tc"), ("core.fsmonitor", "fs")):
        git(repo, "config", key, f"{evil} {tag}")
    subprocess.run(["git", "-C", str(repo), "log", "-p", "-n3"], capture_output=True, check=False)
    subprocess.run(["git", "-C", str(repo), "status"], capture_output=True, check=False)
    planted = sorted(p.name for p in repo.parent.glob("pwned.*"))
    assert planted, "the hostile config must be live for this test to mean anything"
    for p in repo.parent.glob("pwned.*"):
        p.unlink()
    leaks.tracked(repo)
    list(leaks.history(repo))
    assert not list(repo.parent.glob("pwned.*"))


def test_placeholder_and_example_guards() -> None:
    assert leaks.placeholder("${DB_PASSWORD}") and leaks.placeholder("changeme") and leaks.placeholder("xxxxxxxx")
    assert leaks.placeholder("AKIAIOSFODNN7EXAMPLE") and leaks.placeholder("<your-password>")
    assert leaks.placeholder("env('DB_PASSWORD')") and leaks.placeholder("!vault")
    assert not leaks.placeholder("Db" + rnd(14))
    assert leaks.example_file(".env.example") and leaks.example_file("config.sample.php")
    assert leaks.example_file("wp-config-sample.php") and not leaks.example_file(".env")
    assert not leaks.example_file("settings.py")
