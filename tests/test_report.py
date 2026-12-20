"""Stage 8: significance policy (С8), full ТЗ (С13), run comparison and accepted risks (С7 п. 14, С12)."""

from __future__ import annotations

import os
import re
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml
from mcp import Client

from brodefender import history, significance
from brodefender.engine import AuditResult, run_audit
from brodefender.models import Area, Confidence, Evidence, Finding, Fix, Location, Priority
from brodefender.registry import Registry
from brodefender.reports import render_report, render_tz, tz_findings
from brodefender.server import mcp
from tests.test_server_rules import load, target

pytestmark = pytest.mark.report

SNAPSHOTS = Path(__file__).parent / "data" / "snapshots"
DIRTY = ["ubuntu-dirty-root", "alma-dirty-root", "ubuntu-web-root", "ubuntu-hacked-root"]


def server_audit(project: Path, fixture: str) -> AuditResult:
    return run_audit(project, "server", target=target(), facts={"server": load(fixture)})


def fake(title: str, component: str | None = None) -> Finding:
    return Finding(rule_id="EXT-10", area=Area.EXT, title=title, priority=Priority.P2, confidence=Confidence.CONFIRMED,
                   location=Location(url=f"https://site.test/{abs(hash(title))}", component=component),
                   evidence=[Evidence(kind="http", source="GET /")], scenario="—",
                   fix=Fix(steps=["—"], risks="—"), verify="—")  # fmt: skip


# ------------------------------------------------------------------ 8.1 significance

NEVER = {  # one finding per item of the spec 8 list, worded the way a rule would word it
    "headers": ["Нет заголовка X-XSS-Protection", "Нет Referrer-Policy", "Нет Permissions-Policy",
                "X-Powered-By раскрывает PHP", "Версия в заголовке Server: nginx/1.24"],
    "dns-meta": ["Нет security.txt", "Домен без DNSSEC", "Нет записи CAA"],
    "tls-ciphers": ["Слабые шифры CBC в TLS 1.2", "Нет TLS 1.3"],
    "cert-lifetime": ["Срок сертификата больше 90 дней"],
    "cookie-flags": ["Несессионные cookie без флага Secure"],
    "csp": ["Нет заголовка CSP"],
    "clickjacking": ["Страница допускает clickjacking (нет X-Frame-Options)"],
    "outdated": ["Устаревшая версия nginx 1.24 (доступна 1.26)"],
    "checklist": ["Включите 2FA для всех пользователей"],
}  # fmt: skip
KEEP = ["Сертификат истекает через 10 дней, автопродление не работает", "Нет CSP на странице входа и оплаты",
        "Устаревшая версия PHP 7.4 без поддержки (EOL)", "Панель управления доступна из интернета без 2FA",
        "Сессионная cookie без флага Secure"]  # fmt: skip


def test_never_list_is_suppressed_and_counted(tmp_path: Path) -> None:
    trivia = [fake(t) for titles in NEVER.values() for t in titles]
    kept, dropped = significance.apply(trivia + [fake(t) for t in KEEP])
    assert [f.title for f in kept] == KEEP
    assert len(dropped) == len(trivia) and all(s.reason == "trivia" and s.note.startswith("С8:") for s in dropped)
    assert {item.key for item in significance.NEVER} == set(NEVER)  # every spec item has a test line
    for key, titles in NEVER.items():
        assert all(significance.trivial(fake(t)).key == key for t in titles), key


def test_trivia_never_reaches_report_but_is_counted(tmp_path: Path) -> None:
    res = server_audit(tmp_path, "ubuntu-dirty-root")
    before = sum(1 for s in res.run.suppressed if s.reason == "trivia")
    _, dropped = significance.apply([fake(t) for titles in NEVER.values() for t in titles])
    run = res.run.model_copy(update={"suppressed": res.run.suppressed + dropped})
    report, tz = render_report(run), render_tz(run)
    assert f"Отсечено как незначимое: {before + len(dropped)}." in report
    assert not any(t in report or t in tz for titles in NEVER.values() for t in titles)


@pytest.mark.parametrize("fixture", DIRTY)
def test_real_rules_never_hit_the_never_list(tmp_path: Path, fixture: str) -> None:
    """The filter is a safety net: on the recorded servers no real finding is dropped by it, no rule fails."""
    run = server_audit(tmp_path, fixture).run
    assert not [s for s in run.suppressed if (s.note or "").startswith("С8:")]
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")]


# ------------------------------------------------------------------ 8.2 full ТЗ


@pytest.mark.parametrize("fixture", DIRTY)
def test_every_task_is_complete(tmp_path: Path, fixture: str) -> None:
    run = server_audit(tmp_path, fixture).run
    tasks = tz_findings(run)
    assert tasks
    for f in tasks:
        assert f.fix and f.fix.steps and f.verify and f.fix.risks and f.refs, f.id
    tz = render_tz(run)
    blocks = re.split(r"\n(?=### BDF-)", tz)[1:]
    assert len(blocks) == len(tasks)
    for b in blocks:
        for field in ("**Где:**", "**Что не так:**", "**Что сделать:**", "**Как проверить:**", "**Риски и откат:**",
                      "**Источники:**"):  # fmt: skip
            assert field in b, (field, b[:80])
    order = [h for h in tz.splitlines() if h.startswith("## ")]
    pri = [h[3:5] for h in order if h[3:5] in ("P0", "P1", "P2")]
    assert pri == sorted(pri), order


def test_tz_snapshot(tmp_path: Path) -> None:
    """Task list of the dirty Ubuntu server: ids, titles and group order. UPDATE_SNAPSHOTS=1 rewrites it."""
    tz = render_tz(server_audit(tmp_path, "ubuntu-dirty-root").run)
    got = "\n".join(ln for ln in tz.splitlines() if ln.startswith(("## ", "### "))) + "\n"
    snap = SNAPSHOTS / "tz-ubuntu-dirty-root.txt"
    if os.environ.get("UPDATE_SNAPSHOTS") or not snap.exists():
        snap.parent.mkdir(parents=True, exist_ok=True)
        snap.write_text(got, encoding="utf-8", newline="\n")
    assert got == snap.read_text(encoding="utf-8")


# ------------------------------------------------------------------ 8.3 comparison


def test_diff_fixed_new_remaining(tmp_path: Path) -> None:
    first = server_audit(tmp_path, "ubuntu-dirty-root")
    assert first.changes is None and "Первая проверка" in (first.report_dir / "report.md").read_text(encoding="utf-8")
    second = server_audit(tmp_path, "ubuntu-clean-root")  # the owner fixed the server
    ch = second.changes
    assert ch is not None and ch.fixed and ch.remaining  # readiness gaps stay on both
    old = {f.fingerprint for f in first.run.findings}
    assert {f.fingerprint for f in ch.fixed} <= old and not {f.fingerprint for f in ch.new} & old
    report = (second.report_dir / "report.md").read_text(encoding="utf-8")
    assert f"Сравнение с проверкой `{first.run.run_id}`: исправлено — {len(ch.fixed)}" in report
    assert second.summary()["changes"]["fixed"] == len(ch.fixed)


def test_narrower_run_does_not_claim_fixed(tmp_path: Path) -> None:
    server_audit(tmp_path, "ubuntu-dirty-root")
    code_only = run_audit(tmp_path, "code")  # server not looked at: nothing of it is «fixed»
    assert code_only.changes and not code_only.changes.fixed and code_only.changes.not_rechecked
    other = run_audit(
        tmp_path, "server", target=target(host="203.0.113.99"), facts={"server": load("ubuntu-clean-root")}
    )
    assert other.changes and not other.changes.fixed  # another server is not the same place


# ------------------------------------------------------------------ 8.3 accepted risks


def future(days: int = 90) -> str:
    return (date.today() + timedelta(days=days)).isoformat()


def test_accepted_risk_leaves_the_tz(tmp_path: Path) -> None:
    first = server_audit(tmp_path, "ubuntu-dirty-root").run
    f = tz_findings(first)[0]
    rec = history.accept(tmp_path, f.id, "Порт нужен подрядчику до конца квартала", future())
    assert rec.fingerprint == f.fingerprint
    second = server_audit(tmp_path, "ubuntu-dirty-root")
    run = second.run
    assert f.fingerprint not in {x.fingerprint for x in run.findings}
    assert any(s.reason == "accepted" and s.rule_id == f.rule_id for s in run.suppressed)
    tz = (second.report_dir / "tz.md").read_text(encoding="utf-8")
    report = (second.report_dir / "report.md").read_text(encoding="utf-8")
    assert f.id not in tz and "## Принято владельцем" in report and "Порт нужен подрядчику" in report
    assert second.changes and [x.fingerprint for x in second.changes.accepted] == [f.fingerprint]


def test_expired_acceptance_brings_the_finding_back(tmp_path: Path) -> None:
    first = server_audit(tmp_path, "ubuntu-dirty-root").run
    f = tz_findings(first)[0]
    history.accept(tmp_path, f.id, "Временно, до переезда", future())
    data = yaml.safe_load(history.accept_path(tmp_path).read_text(encoding="utf-8"))
    data["accepted"][0]["review_date"] = (date.today() - timedelta(days=1)).isoformat()
    history.accept_path(tmp_path).write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    res = server_audit(tmp_path, "ubuntu-dirty-root")
    assert f.id in (res.report_dir / "tz.md").read_text(encoding="utf-8")
    assert "срок пересмотра прошёл" in (res.report_dir / "report.md").read_text(encoding="utf-8")


def test_accept_refuses_bad_input(tmp_path: Path) -> None:
    with pytest.raises(history.AcceptError, match="Проверок"):
        history.accept(tmp_path, "BDF-X", "причина есть", future())
    run = server_audit(tmp_path, "ubuntu-hacked-root").run
    task = tz_findings(run)[0]
    incident = next(f for f in run.findings if f.incident)
    for fid, reason, when, msg in [(task.id, "причина есть", date.today().isoformat(), "в будущем"),
                                   (task.id, "причина есть", "31.12.2027", "ГГГГ-ММ-ДД"),
                                   (task.id, "", future(), "причину"),
                                   ("BDF-SRV-01-zzzzzz", "причина есть", future(), "нет в последней"),
                                   (incident.id, "причина есть", future(), "взлома")]:  # fmt: skip
        with pytest.raises(history.AcceptError, match=msg):
            history.accept(tmp_path, fid, reason, when)
    assert not history.accept_path(tmp_path).exists()


# ------------------------------------------------------------------ tools


@pytest.mark.anyio
async def test_tools_diff_accept_targets(tmp_path: Path) -> None:
    server_audit(tmp_path, "ubuntu-dirty-root")
    second = server_audit(tmp_path, "ubuntu-clean-root")
    reg = Registry.load()
    reg.upsert(target().model_copy(update={"project": str(tmp_path), "default": True}))
    reg.save()
    async with Client(mcp) as c:
        d = (await c.call_tool("audit_diff", {"project_path": str(tmp_path)})).structured_content
        assert d["status"] == "ok" and d["data"]["to"] == second.report_dir.name, d
        assert d["data"]["counts"]["fixed"] == len(second.changes.fixed)
        fid = tz_findings(second.run)[0].id
        a = (await c.call_tool("accept_risk", {"finding_id": fid, "reason": "Принято на квартал", "review_date": future(),
                                               "project_path": str(tmp_path)})).structured_content  # fmt: skip
        assert a["status"] == "ok" and history.load_accepted(tmp_path)[0].reason == "Принято на квартал", a
        bad = (await c.call_tool("accept_risk", {"finding_id": fid, "reason": "x", "review_date": future(),
                                                 "project_path": str(tmp_path)})).structured_content  # fmt: skip
        assert bad["status"] == "error"
        t = (await c.call_tool("targets", {"project_path": str(tmp_path)})).structured_content
        assert t["status"] == "ok" and [x["name"] for x in t["data"]["targets"]] == ["srv"], t
        s = (
            await c.call_tool("targets", {"action": "show", "name": "srv", "project_path": str(tmp_path)})
        ).structured_content
        assert s["data"]["target"]["ssh"]["host"] == "203.0.113.20"
        f = (
            await c.call_tool("targets", {"action": "forget", "name": "srv", "project_path": str(tmp_path)})
        ).structured_content
        assert f["status"] == "ok" and Registry.load().for_project(tmp_path) == []
        none = (await c.call_tool("audit_diff", {"project_path": str(tmp_path / "missing")})).structured_content
        assert none["status"] == "need_input"
