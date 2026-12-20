"""Stage 2 DoD: audit() with no arguments finds the server in project files, connects, collects (-m ssh)."""

from __future__ import annotations

import json
from pathlib import Path

import mcp_types as types
import pytest
from mcp import Client

from brodefender.registry import Registry
from brodefender.server import mcp

pytestmark = [pytest.mark.ssh, pytest.mark.anyio]


@pytest.fixture
def project(test_servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        f"Host *\n    UserKnownHostsFile {(tmp_path / 'kh').as_posix()}\n"
        f"    IdentityFile {test_servers.KEY.as_posix()}\n    IdentitiesOnly yes\n"
        "Host shop-prod\n    HostName 127.0.0.1\n    Port 2203\n    User deployer\n"
        "Host shop-stage\n    HostName 127.0.0.1\n    Port 2201\n    User deployer\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))
    p = tmp_path / "shop"
    (p / ".vscode").mkdir(parents=True)
    (p / ".vscode" / "sftp.json").write_text(
        json.dumps({"name": "prod", "host": "shop-prod", "protocol": "sftp", "remotePath": "/var/www/site"}),
        encoding="utf-8",
    )
    (p / ".env").write_text("APP_ENV=local\nSTAGING_SSH_HOST=shop-stage\n", encoding="utf-8")
    (p / "CLAUDE.md").write_text("Деплой: `ssh shop-prod`, тест: `ssh shop-stage`\n", encoding="utf-8")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(p))
    return p


def answers(log: list):
    async def cb(context, params):
        log.append(params.message)
        props = params.requested_schema["properties"]
        if "server" in props:
            return types.ElicitResult(action="accept", content={"server": "shop-prod"})
        if "fingerprint" in props:
            return types.ElicitResult(
                action="accept", content={"trust": True, "fingerprint": props["fingerprint"]["default"]}
            )
        return types.ElicitResult(action="cancel")

    return cb


async def test_audit_without_arguments(project: Path, test_servers) -> None:
    alma, ubuntu = test_servers.SERVERS["alma-clean"], test_servers.SERVERS["ubuntu-clean"]
    before = {s.service: test_servers.snapshot(s) for s in (alma, ubuntu)}
    log: list = []
    async with Client(mcp, elicitation_callback=answers(log)) as c:
        r = (await c.call_tool("audit", {})).structured_content
        assert r["status"] == "ok", r
        assert len(log) == 2 and "несколько серверов" in log[0] and "SHA256:" in log[1]
        assert r["data"]["connection"] == "подключение по ключу, права: sudo"
        assert r["data"]["server"]["stack"] == ["php"] and r["data"]["server"]["sections"]["os"] == "ok"
        assert "shop-prod (prod" in r["data"]["target"]

        r2 = (await c.call_tool("audit", {})).structured_content
        assert r2["status"] == "ok" and len(log) == 2  # nothing asked the second time
        assert r2["data"]["connection"] == "подключение по ключу, права: sudo"

        r3 = (await c.call_tool("audit", {"target": "shop-stage"})).structured_content
        assert r3["status"] == "ok" and len(log) == 3 and "SHA256:" in log[2]  # new host: key confirmation only
        assert "shop-stage (staging" in r3["data"]["target"]
        assert r3["data"]["server"]["stack"] == ["php"]

    report = json.loads((Path(r["data"]["report_dir"]) / "findings.json").read_text(encoding="utf-8"))
    assert report["target"]["privilege"] == "sudo" and report["target"]["environment"] == "prod"
    # stage 4 through the tool: the clean server gives no findings; MariaDB on *:3306 cannot be proven
    # reachable (the test target is 127.0.0.1) and goes to coverage with the reason
    # stage 7: detection readiness (DET, SRV-09, WEB-06) is P2 by design on a bare server
    tasks = [f for f in report["findings"] if f["area"] != "DET" and f["rule_id"] not in ("SRV-09", "WEB-06")]
    assert tasks == [] and r["data"]["counts"]["P0"] == r["data"]["counts"]["P1"] == 0, tasks
    db02 = [c["reason"] for c in report["coverage"] if c["subject"] == "DB-02"]
    assert db02 and "не публичный" in db02[0], db02
    assert Registry.load().default_for(project).name == "shop-prod"
    for s in (alma, ubuntu):
        assert test_servers.snapshot_diff(before[s.service], test_servers.snapshot(s)) == []
