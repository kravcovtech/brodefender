"""Stage 2.3: access discovery in project files and ~/.ssh/config."""

from __future__ import annotations

import json
from pathlib import Path

from brodefender.access import discover
from brodefender.masking import Masker
from brodefender.sshconfig import SshConfig
from brodefender.stack import LocalSource

SSH_CONFIG = """
Host prod-shop
    HostName 203.0.113.10
    User deploy
    IdentityFile ~/.ssh/shop_ed25519
Host staging-shop stage
    HostName stage.shop.test
    User deploy
Host *.internal
    User admin
Include conf.d/*
"""


def make(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def run(root: Path, ssh_config: str = SSH_CONFIG, masker: Masker | None = None):
    cfg_path = root.parent / f"{root.name}-ssh_config"
    cfg_path.write_text(ssh_config, encoding="utf-8")
    return discover(LocalSource(root), SshConfig.load(cfg_path), masker or Masker())


def test_claude_md_ssh_command_and_web_root(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "CLAUDE.md": "Деплой:\n\n```\nssh -p 2222 -i ~/.ssh/site_key web@shop.test\n```\nСайт в /var/www/shop/public\n"
        },
    )
    (c,) = run(tmp_path).candidates
    assert (c.host, c.port, c.user, c.identity_file, c.web_root) == (
        "shop.test",
        2222,
        "web",
        "~/.ssh/site_key",
        "/var/www/shop/public",
    )
    assert c.sources[0].startswith("CLAUDE.md:4")


def test_alias_in_docs_resolved_through_ssh_config(tmp_path: Path) -> None:
    make(tmp_path, {"README.md": "Подключение: `ssh prod-shop`, каталог /home/deploy/www\n"})
    (c,) = run(tmp_path).candidates
    assert c.host == "prod-shop" and c.via_alias and c.env == "prod" and c.web_root == "/home/deploy/www"


def test_unknown_alias_reported_not_used(tmp_path: Path) -> None:
    make(tmp_path, {"CLAUDE.md": "Сервер: `ssh mybox`\n"})
    d = run(tmp_path)
    assert d.candidates == []
    assert any("mybox" in n for n in d.notes)


def test_sftp_json_profiles_and_password_masked(tmp_path: Path) -> None:
    sftp = {
        "name": "shop",
        "protocol": "sftp",
        "host": "198.51.100.7",
        "port": 22,
        "username": "shop",
        "password": "Sftp-Pass-For-Test-01",
        "remotePath": "/var/www/shop",
        "profiles": {"staging": {"host": "198.51.100.8", "remotePath": "/var/www/shop-stage"}},
    }
    make(tmp_path, {".vscode/sftp.json": json.dumps(sftp)})
    m = Masker()
    cands = {c.host: c for c in run(tmp_path, masker=m).candidates}
    assert set(cands) == {"198.51.100.7", "198.51.100.8"}
    assert cands["198.51.100.8"].env == "staging"
    assert cands["198.51.100.7"].password.get_secret_value() == "Sftp-Pass-For-Test-01"
    assert "Sftp-Pass-For-Test-01" not in json.dumps(cands["198.51.100.7"].public())
    assert "Sftp-Pass-For-Test-01" not in repr(cands["198.51.100.7"])
    assert "Sftp-Pass-For-Test-01" not in m.mask_text("log: password Sftp-Pass-For-Test-01")


def test_deployer_hosts(tmp_path: Path) -> None:
    php = """<?php
host('production')
    ->setHostname('203.0.113.10')
    ->setRemoteUser('deploy')
    ->setPort(2200)
    ->setDeployPath('/var/www/app');
host('stage.app.test')
    ->set('remote_user', 'deploy')
    ->set('deploy_path', '/var/www/app-stage');
"""
    make(tmp_path, {"deploy.php": php})
    cands = {c.web_root: c for c in run(tmp_path, ssh_config="").candidates}
    prod, stage = cands["/var/www/app"], cands["/var/www/app-stage"]
    assert (prod.host, prod.port, prod.user, prod.env) == ("203.0.113.10", 2200, "deploy", "prod")
    assert (stage.host, stage.user, stage.env) == ("stage.app.test", "deploy", "staging")


def test_scripts_and_ci(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "deploy.sh": "rsync -az -e 'ssh -p 2022' ./ deploy@203.0.113.20:/var/www/site/\n",
            ".github/workflows/deploy.yml": "      - run: ssh ci@ci.target.test 'cd /srv/app && git pull'\n",
        },
    )
    cands = {c.host: c for c in run(tmp_path, ssh_config="").candidates}
    assert cands["203.0.113.20"].port == 2022 and cands["203.0.113.20"].web_root == "/var/www/site/"
    assert cands["ci.target.test"].user == "ci"


def test_env_groups_by_prefix_and_ignores_db_host(tmp_path: Path) -> None:
    env = (
        "DB_HOST=10.0.0.5\nREDIS_HOST=127.0.0.1\nDEPLOY_HOST=203.0.113.30\nDEPLOY_USER=web\n"
        "DEPLOY_PORT=2223\nDEPLOY_PATH=/var/www/web\nDEPLOY_PASSWORD='Env-Deploy-Pass-02'\n"
    )
    make(tmp_path, {".env": env, ".env.example": "DEPLOY_HOST=your-server.com\n"})
    (c,) = run(tmp_path, ssh_config="").candidates
    assert (c.host, c.user, c.port, c.web_root) == ("203.0.113.30", "web", 2223, "/var/www/web")
    assert c.password is not None


def test_placeholders_ignored(tmp_path: Path) -> None:
    make(
        tmp_path,
        {"README.md": "ssh user@example.com\nssh root@your-server.ru\nssh deploy@${HOST}\nssh -p 22 user@<host>\n"},
    )
    assert run(tmp_path).candidates == []


def test_domain_mapped_to_alias_and_sources_merged(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "CLAUDE.md": "ssh deploy@stage.shop.test\n",
            "deploy.sh": "scp build.tgz deploy@stage.shop.test:/var/www/shop-stage\n",
        },
    )
    (c,) = run(tmp_path).candidates
    assert c.host == "staging-shop" and c.via_alias
    assert c.web_root == "/var/www/shop-stage"
    assert len(c.sources) == 2


def test_ssh_config_include_and_wildcards(tmp_path: Path) -> None:
    inc = tmp_path / "conf.d"
    inc.mkdir()
    (inc / "extra").write_text("Host extra-box\n    HostName 192.0.2.9\n", encoding="utf-8")
    cfg_path = tmp_path / "config"
    cfg_path.write_text(
        f"Host a b\n  User x\nHost *.internal\n  User y\nInclude {inc.as_posix()}/*\n", encoding="utf-8"
    )
    cfg = SshConfig.load(cfg_path)
    assert cfg.has_alias("a") and cfg.has_alias("extra-box")
    assert not cfg.has_alias("*.internal")
    assert cfg.alias_for("192.0.2.9") == "extra-box"


def test_command_edge_cases(tmp_path: Path) -> None:
    make(
        tmp_path,
        {
            "docs/servers.md": (
                "Подключайтесь по ssh к серверу, ключ выдаёт админ.\n"
                "ssh -o Port=2201 -l deployer box1.site.test\n"
                "sftp -P 2300 files@box2.site.test\n"
                "scp ./dump.sql ./backup.tgz\n"
                "`ssh -t admin@box3.site.test 'sudo -i'`\n"
            )
        },
    )
    cands = {c.host: c for c in run(tmp_path, ssh_config="").candidates}
    assert set(cands) == {"box1.site.test", "box2.site.test", "box3.site.test"}
    assert (cands["box1.site.test"].port, cands["box1.site.test"].user) == (2201, "deployer")
    assert (cands["box2.site.test"].port, cands["box2.site.test"].user) == (2300, "files")
    assert cands["box3.site.test"].user == "admin"
