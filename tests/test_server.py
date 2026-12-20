"""Stage 1.1: the server starts, exposes the five tools and answers stub calls."""

from __future__ import annotations

import pytest
from mcp import Client

from brodefender.server import mcp

EXPECTED_TOOLS = {"audit", "audit_diff", "accept_risk", "targets", "update_data", "selftest"}


@pytest.mark.anyio
async def test_tools_registered() -> None:
    async with Client(mcp) as client:
        tools = await client.list_tools()
    assert {t.name for t in tools.tools} == EXPECTED_TOOLS


@pytest.mark.anyio
async def test_audit_writes_report_for_project(tmp_path) -> None:
    async with Client(mcp) as client:
        result = await client.call_tool("audit", {"scope": "code", "project_path": str(tmp_path)})
    assert not result.is_error
    payload = result.structured_content
    assert payload["status"] == "ok"
    assert (tmp_path / ".brodefender" / "reports" / payload["data"]["run_id"] / "tz.md").is_file()


@pytest.mark.anyio
async def test_audit_missing_folder_asks_for_input(tmp_path) -> None:
    async with Client(mcp) as client:
        result = await client.call_tool("audit", {"project_path": str(tmp_path / "nope")})
    assert result.structured_content["status"] == "need_input"
    assert "не найдена" in result.structured_content["message"]


@pytest.mark.anyio
async def test_accept_risk_requires_arguments() -> None:
    async with Client(mcp) as client:
        result = await client.call_tool("accept_risk", {"finding_id": "x"})
    assert result.is_error
