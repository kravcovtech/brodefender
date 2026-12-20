"""Stage 2.4: registry of targets, environment detection and choosing the server."""

from __future__ import annotations

import json
from pathlib import Path

import mcp_types as types
import pytest
from mcp import Client

from brodefender.access import Candidate
from brodefender.registry import Registry, SshTarget, TargetRecord, infer_env, record_from_candidate
from brodefender.server import mcp

TWO_SERVERS = "Прод: `ssh deploy@shop.example.org`\nТест: `ssh deploy@stage.shop.example.org`\n"


def project(tmp_path: Path, claude_md: str) -> Path:
    (tmp_path / "CLAUDE.md").write_text(claude_md, encoding="utf-8")
    return tmp_path


def asked_forms() -> tuple[list, object]:
    seen: list = []

    async def never(context, params):
        seen.append(params)
        return types.ElicitResult(action="cancel")

    return seen, never


def answer(content: dict | None = None, action: str = "accept", log: list | None = None):
    async def cb(context, params):
        if log is not None:
            log.append(params)
        assert "password" not in json.dumps(params.requested_schema).lower()
        return types.ElicitResult(action=action, content=content)

    return cb


async def call(args: dict, cb=None) -> dict:
    async with Client(mcp, elicitation_callback=cb) as c:
        r = await c.call_tool("audit", args)
    return r.structured_content


@pytest.mark.anyio
async def test_single_server_registered_and_second_call_asks_nothing(tmp_path: Path) -> None:
    p = project(tmp_path, "Деплой: `ssh -p 2222 web@shop.example.org`, сайт /var/www/shop\n")
    seen, cb = asked_forms()
    r = await call({"project_path": str(p), "scope": "server"}, cb)
    assert r["status"] == "ok" and seen == []
    (rec,) = Registry.load().for_project(p)
    assert rec.default and rec.env == "prod" and rec.ssh.port == 2222 and rec.web_root == "/var/www/shop"
    assert rec.basis.startswith("доступ из проекта") and "CLAUDE.md:1" in rec.basis
    r2 = await call({"project_path": str(p), "scope": "server"}, cb)
    assert r2["status"] == "ok" and seen == [] and "web@shop.example.org:2222" in r2["data"]["target"]
    assert len(Registry.load().targets) == 1


@pytest.mark.anyio
async def test_choice_between_prod_and_staging_is_remembered(tmp_path: Path) -> None:
    p = project(tmp_path, TWO_SERVERS)
    log: list = []
    r = await call({"project_path": str(p)}, answer({"server": "deploy@stage.shop.example.org"}, log=log))
    assert r["status"] == "ok" and len(log) == 1
    enum = log[0].requested_schema["properties"]["server"]["enum"]
    assert enum == ["deploy@shop.example.org", "deploy@stage.shop.example.org"]  # prod first
    recs = {t.name: t for t in Registry.load().for_project(p)}
    assert recs["deploy@stage.shop.example.org"].default and recs["deploy@stage.shop.example.org"].env == "staging"
    assert not recs["deploy@shop.example.org"].default
    seen, cb = asked_forms()
    r2 = await call({"project_path": str(p)}, cb)
    assert r2["status"] == "ok" and seen == [] and "stage.shop" in r2["data"]["target"]
    # explicit target overrides for one run without moving the default
    r3 = await call({"project_path": str(p), "target": "deploy@shop.example.org"}, cb)
    assert "deploy@shop.example.org (prod" in r3["data"]["target"] and seen == []
    assert Registry.load().default_for(p).name == "deploy@stage.shop.example.org"


@pytest.mark.anyio
async def test_choice_without_forms_returns_need_input_then_target_works(tmp_path: Path) -> None:
    p = project(tmp_path, TWO_SERVERS)
    r = await call({"project_path": str(p)})
    assert r["status"] == "need_input" and "target" in r["data"]["fields"]
    assert "stage.shop.example.org" in r["data"]["fields"]["target"]
    assert not Registry.path().exists()
    r2 = await call({"project_path": str(p), "target": "deploy@shop.example.org"})
    assert r2["status"] == "ok"
    r3 = await call({"project_path": str(p)})
    assert r3["status"] == "ok" and "deploy@shop.example.org (prod" in r3["data"]["target"]


@pytest.mark.anyio
async def test_choice_declined_stops_and_cancel_falls_back(tmp_path: Path) -> None:
    p = project(tmp_path, TWO_SERVERS)
    r = await call({"project_path": str(p)}, answer(action="decline"))
    assert r["status"] == "error" and "не выбран" in r["message"]
    r2 = await call({"project_path": str(p)}, answer(action="cancel"))
    assert r2["status"] == "need_input" and "target" in r2["data"]["fields"]


@pytest.mark.anyio
async def test_manual_target_requires_confirmation(tmp_path: Path) -> None:
    p = project(tmp_path, "Без сервера.\n")
    r = await call({"project_path": str(p), "target": "admin@198.51.100.50:2200"}, answer(action="decline"))
    assert r["status"] == "error" and not Registry.path().exists()
    r = await call({"project_path": str(p), "target": "admin@198.51.100.50:2200"}, answer({"allowed": False}))
    assert r["status"] == "error" and not Registry.path().exists()
    log: list = []
    r = await call(
        {"project_path": str(p), "target": "admin@198.51.100.50:2200"},
        answer({"allowed": True, "owner": "ООО Клиент"}, log=log),
    )
    assert r["status"] == "ok" and len(log) == 1
    (rec,) = Registry.load().for_project(p)
    assert (rec.ssh.user, rec.ssh.host, rec.ssh.port, rec.owner) == ("admin", "198.51.100.50", 2200, "ООО Клиент")
    assert rec.basis.startswith("указано вручную") and rec.default
    seen, cb = asked_forms()
    assert (await call({"project_path": str(p)}, cb))["status"] == "ok" and seen == []


@pytest.mark.anyio
async def test_manual_target_without_forms_needs_confirm_flag(tmp_path: Path) -> None:
    p = project(tmp_path, "Без сервера.\n")
    r = await call({"project_path": str(p), "target": "203.0.113.77"})
    assert r["status"] == "need_input" and "confirm_target" in r["data"]["fields"]
    r2 = await call({"project_path": str(p), "target": "203.0.113.77", "confirm_target": True})
    assert r2["status"] == "ok" and Registry.load().default_for(p).ssh.host == "203.0.113.77"


@pytest.mark.anyio
async def test_code_scope_and_no_server_ask_nothing(tmp_path: Path) -> None:
    seen, cb = asked_forms()
    p = project(tmp_path, TWO_SERVERS)
    assert (await call({"project_path": str(p), "scope": "code"}, cb))["status"] == "ok"
    assert seen == []
    empty = tmp_path / "empty"
    empty.mkdir()
    r = await call({"project_path": str(empty)})  # client without forms: a code audit is never blocked
    assert r["status"] == "ok" and r["data"]["target"] is None
    report = (Path(r["data"]["report_dir"]) / "report.md").read_text(encoding="utf-8")
    assert "сервер не найден в файлах проекта" in report and "target=user@host:port" in report
    assert not Registry.path().exists()


@pytest.mark.anyio
async def test_new_server_after_registration_goes_to_coverage(tmp_path: Path) -> None:
    p = project(tmp_path, "`ssh deploy@shop.example.org`\n")
    assert (await call({"project_path": str(p), "scope": "server"}))["status"] == "ok"
    (p / "deploy.sh").write_text("rsync -az ./ deploy@203.0.113.90:/var/www/new/\n", encoding="utf-8")
    r = await call({"project_path": str(p), "scope": "server"})
    findings = json.loads((Path(r["data"]["report_dir"]) / "findings.json").read_text(encoding="utf-8"))
    reasons = [c["reason"] for c in findings["coverage"] if c["subject"] == "server:access"]
    assert any("203.0.113.90" in x for x in reasons)


def test_env_inference() -> None:
    assert infer_env(Candidate(host="stage.shop.example.org")) == "staging"
    assert infer_env(Candidate(host="dev-api.example.org")) == "staging"
    assert infer_env(Candidate(host="shop.test")) == "prod"  # .test TLD is not an environment
    assert infer_env(Candidate(host="developer.example.org")) == "prod"
    assert infer_env(Candidate(host="x", env="staging")) == "staging"


def test_registry_upsert_keeps_owner_data_and_never_stores_passwords(tmp_path: Path) -> None:
    from pydantic import SecretStr

    c = Candidate(host="198.51.100.7", user="shop", password=SecretStr("Reg-Pass-Never-Stored-1"), sources=("a:1",))
    reg = Registry()
    first = reg.upsert(
        record_from_candidate(str(tmp_path), c).model_copy(update={"owner": "свой", "host_key": "SHA256:x"})
    )
    reg.upsert(record_from_candidate(str(tmp_path), c).model_copy(update={"web_root": "/srv/new"}))
    (rec,) = reg.for_project(tmp_path)
    assert (rec.owner, rec.host_key, rec.web_root, rec.added) == ("свой", "SHA256:x", "/srv/new", first.added)
    path = reg.save()
    text = path.read_text(encoding="utf-8")
    assert "Reg-Pass-Never-Stored-1" not in text and "password_source: a:1" in text
    assert Registry.load().for_project(tmp_path)[0].name == "shop@198.51.100.7"


def test_name_collision_gets_env_suffix(tmp_path: Path) -> None:
    reg = Registry()
    base = {"project": str(tmp_path), "basis": "t"}
    reg.upsert(TargetRecord(name="box", ssh=SshTarget(host="box", via_alias=True), **base))
    rec = reg.upsert(TargetRecord(name="box", env="staging", ssh=SshTarget(host="box", port=2222), **base))
    assert rec.name == "box-staging" and len(reg.for_project(tmp_path)) == 2
