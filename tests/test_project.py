"""Stage 1.6: project folder detection and asking for missing input."""

from __future__ import annotations

from pathlib import Path

import mcp_types as types
import pytest
from mcp import Client

from brodefender.server import mcp


def form_answer(path: Path):
    async def cb(context, params):
        assert "password" not in str(params.requested_schema).lower()  # never ask secrets via form
        return types.ElicitResult(action="accept", content={"path": str(path)})

    return cb


async def decline(context, params):
    return types.ElicitResult(action="decline")


@pytest.fixture
def no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "BRODEFENDER_PROJECT_DIR",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "ANTIGRAVITY_WORKSPACE_DIR",
        "WORKSPACE_FOLDER",
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "env_var",
    [
        "BRODEFENDER_PROJECT_DIR",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "ANTIGRAVITY_WORKSPACE_DIR",
        "WORKSPACE_FOLDER",
    ],
)
async def test_env_project_dir_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env_var: str) -> None:
    for var in (
        "BRODEFENDER_PROJECT_DIR",
        "CLAUDE_PROJECT_DIR",
        "CODEX_PROJECT_DIR",
        "ANTIGRAVITY_WORKSPACE_DIR",
        "WORKSPACE_FOLDER",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv(env_var, str(tmp_path))
    async with Client(mcp) as c:
        r = await c.call_tool("audit", {"scope": "code"})
    assert r.structured_content["status"] == "ok"
    assert Path(r.structured_content["data"]["report_dir"]).parent.parent.parent == tmp_path.resolve()


@pytest.mark.anyio
@pytest.mark.usefixtures("no_env")
async def test_cwd_is_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    async with Client(mcp) as c:  # client without form support
        r = await c.call_tool("audit", {})
    assert r.structured_content["status"] == "need_input"
    assert "path" in r.structured_content["data"]["fields"]
    assert not (tmp_path / ".brodefender").exists()


@pytest.mark.anyio
@pytest.mark.usefixtures("no_env")
async def test_form_asks_for_project(tmp_path: Path) -> None:
    async with Client(mcp, elicitation_callback=form_answer(tmp_path)) as c:
        r = await c.call_tool("audit", {"scope": "code"})
    assert r.structured_content["status"] == "ok"
    assert (tmp_path / ".brodefender" / "reports").is_dir()


@pytest.mark.anyio
@pytest.mark.usefixtures("no_env")
async def test_form_declined(tmp_path: Path) -> None:
    async with Client(mcp, elicitation_callback=decline) as c:
        r = await c.call_tool("audit", {})
    assert r.structured_content["status"] == "error"
    assert "отменена" in r.structured_content["message"]


@pytest.mark.anyio
@pytest.mark.usefixtures("no_env")
async def test_wrong_explicit_path_then_form(tmp_path: Path) -> None:
    async with Client(mcp, elicitation_callback=form_answer(tmp_path)) as c:
        r = await c.call_tool("audit", {"project_path": str(tmp_path / "missing"), "scope": "code"})
    assert r.structured_content["status"] == "ok"


@pytest.mark.anyio
async def test_selftest_reports_capabilities(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))

    async def tick(context, params):
        return types.ElicitResult(action="accept", content={"works": True})

    async with Client(mcp) as c:
        plain = (await c.call_tool("selftest", {})).structured_content
    async with Client(mcp, elicitation_callback=tick) as c:
        with_form = (await c.call_tool("selftest", {})).structured_content
    assert plain["data"]["form_check"] == "формы не поддерживаются клиентом"
    assert with_form["data"]["form_check"] == "форма показана и подтверждена"
    assert with_form["data"]["client_elicitation"]["declared"] is True
    assert with_form["data"]["project_dir"]["source"] == "CLAUDE_PROJECT_DIR"


@pytest.mark.anyio
async def test_selftest_can_skip_form() -> None:
    async def must_not_ask(context, params):
        raise AssertionError("form must not be shown")

    async with Client(mcp, elicitation_callback=must_not_ask) as c:
        r = (await c.call_tool("selftest", {"ask_form": False})).structured_content
    assert r["data"]["form_check"] == "форма не запрашивалась (ask_form=false)"
    assert r["data"]["client_elicitation"]["declared"] is True


@pytest.mark.anyio
@pytest.mark.parametrize(("action", "expected"), [("decline", "«Отклонить»"), ("cancel", "отменена")])
async def test_selftest_distinguishes_decline_and_cancel(action: str, expected: str) -> None:
    async def answer(context, params):
        return types.ElicitResult(action=action)

    async with Client(mcp, elicitation_callback=answer) as c:
        r = (await c.call_tool("selftest", {})).structured_content
    assert expected in r["data"]["form_check"]


@pytest.mark.anyio
@pytest.mark.usefixtures("no_env")
async def test_cancelled_form_falls_back_to_chat() -> None:
    async def cancel(context, params):
        return types.ElicitResult(action="cancel")

    async with Client(mcp, elicitation_callback=cancel) as c:
        r = (await c.call_tool("audit", {})).structured_content
    assert r["status"] == "need_input"
    assert "path" in r["data"]["fields"]
