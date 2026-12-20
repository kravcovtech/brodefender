"""Acceptance run of version 1 against the spec section 15 criteria (plan task 9.1).

    uv run python -m tests.acceptance            # recorded fixtures: recall, clean, secrets
    uv run python -m tests.acceptance --live     # + Docker test servers: no changes on the server, timing

Each scenario is an audit on a fixture with a known set of planted problems. The script prints one line per
scenario and the С15 metrics, and exits non-zero when any metric is out of bounds.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_HOME = Path(tempfile.mkdtemp(prefix="guard-accept-"))
os.environ["BRODEFENDER_HOME"] = str(_HOME / ".brodefender")  # never the owner's ~/.brodefender
os.environ["HOME"] = os.environ["USERPROFILE"] = str(_HOME)

from brodefender.engine import run_audit  # noqa: E402
from brodefender.masking import Masker  # noqa: E402
from brodefender.models import AuditRun, is_readiness  # noqa: E402
from brodefender.reports import tz_findings  # noqa: E402
from tests import test_app_deps as deps  # noqa: E402
from tests import test_app_rules as apps  # noqa: E402
from tests import test_det as det  # noqa: E402
from tests import test_ioc as ioc  # noqa: E402
from tests import test_server_rules as srv  # noqa: E402

RECALL_MIN = 0.90
AUDIT_MAX_S = 600


@dataclass
class Result:
    name: str
    kind: str  # dirty | clean | siteuser | equipped
    planted: set[str] = field(default_factory=set)
    found: set[str] = field(default_factory=set)
    extra: set[str] = field(default_factory=set)  # tasks outside the planted set
    report_dirs: list[Path] = field(default_factory=list)
    note: str = ""
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        if self.kind == "dirty":
            return self.planted <= self.found or len(self.planted & self.found) / len(self.planted) >= RECALL_MIN
        if self.kind == "siteuser":
            return not self.extra and bool(self.note)
        return not self.extra


def _keys(fs, component: bool) -> set[str]:
    return {f"{f.rule_id}:{f.location.component}" if component else f.rule_id for f in fs}


def _tasks(run: AuditRun):
    return [f for f in tz_findings(run) if not is_readiness(f)]


def _rule_errors(run: AuditRun) -> list[str]:
    return [f"{c.subject}: {c.reason}" for c in run.coverage if "ошибка правила" in (c.reason or "")]


def _run(work: Path, name: str, fn: Callable[[Path], AuditRun]) -> tuple[AuditRun, Path, float]:
    project = work / re.sub(r"\W+", "-", name)
    project.mkdir(parents=True, exist_ok=True)
    t = time.monotonic()
    run = fn(project)
    dirs = sorted((project / ".brodefender" / "reports").iterdir())
    errors = _rule_errors(run)
    if errors:
        raise SystemExit(f"{name}: ошибки правил — {errors}")
    return run, dirs[-1], time.monotonic() - t


def server_scenarios(work: Path) -> list[Result]:
    out = []

    def srv_audit(fixture: str, **facts):
        return lambda p: srv.audit(p, srv.load(fixture), **facts)

    for fx in ("ubuntu-dirty-root", "alma-dirty-root"):
        run, d, s = _run(work, fx, srv_audit(fx, db_probe=srv.GRANTS_DIRTY))
        got = _keys(_tasks(run), False)
        out.append(Result(fx, "dirty", srv.PLANTED_DB, got & srv.PLANTED_DB, got - srv.PLANTED_DB, [d], seconds=s))
    run, d, s = _run(work, "ubuntu-hacked-root", srv_audit("ubuntu-hacked-root"))
    got = {f.rule_id for f in run.findings if f.incident}
    out.append(Result("ubuntu-hacked-root (IOC)", "dirty", ioc.PLANTED_IOC, got & ioc.PLANTED_IOC, got - ioc.PLANTED_IOC,
                      [d], seconds=s))  # fmt: skip
    for fx in ("ubuntu-clean-root", "alma-clean-root"):  # ubuntu-web-root is a profile for EXT, not a clean server
        run, d, s = _run(work, fx, srv_audit(fx))
        bad = _keys(_tasks(run), False) | {f.rule_id for f in run.findings if f.incident}
        out.append(Result(fx, "clean", extra=bad, report_dirs=[d], seconds=s))
    for fx, planted in (("ubuntu-clean-siteuser", set()), ("alma-clean-siteuser", set()),
                        ("ubuntu-dirty-siteuser", srv.PLANTED_DB), ("alma-dirty-siteuser", srv.PLANTED_DB)):  # fmt: skip
        run, d, s = _run(work, fx, srv_audit(fx, **({"db_probe": srv.GRANTS_DIRTY} if planted else {})))
        got = _keys(_tasks(run), False) | {f.rule_id for f in run.findings if f.incident}
        skipped = sum(1 for c in run.coverage if c.status == "not_checked")
        out.append(Result(fx, "siteuser", planted, got & planted, got - planted, [d],
                          note=f"не проверено узлов: {skipped}" if skipped else "", seconds=s))  # fmt: skip
    run, d, s = _run(work, "equipped (DET)", lambda p: det.audit(p, det.equipped()))
    out.append(Result("equipped (DET)", "equipped", extra={f.rule_id for f in run.findings if is_readiness(f)},
                      report_dirs=[d], seconds=s))  # fmt: skip
    return out


def project_scenarios(work: Path) -> list[Result]:
    kev_next = {"CVE-2025-29927": {"cveID": "CVE-2025-29927"}}
    plan = [  # project, bundle, planted "RULE:component"
        ("wordpress", apps.bundle(), {"VER-01:None", "VER-02:contact-form-x", "VER-02:twentytwentyfour"}),
        ("bitrix", apps.bundle(), {"VER-03:vote", "VER-03:iblock"}),
        ("laravel", deps.bundle(), {"VER-05:guzzlehttp/psr7"}),
        ("nextjs", deps.bundle(kev=kev_next), {"VER-05:next", "VER-06:eslint-plugin-bad"}),
        ("django", deps.bundle(), {"VER-05:django"}),
    ]
    out = []
    for name, bundle, planted in plan:
        src = apps.PROJECTS / name
        dst = work / f"project-{name}"
        shutil.copytree(src, dst)
        run, d, s = _run(
            work, f"project-{name}", lambda p, dst=dst, b=bundle: run_audit(dst, "code", facts={"vulndata": b}).run
        )
        d = sorted((dst / ".brodefender" / "reports").iterdir())[-1]
        found = _keys([f for f in run.findings if f.rule_id.startswith("VER-")], True)
        core = {k.replace(":" + k.split(":", 1)[1], ":None") if k.startswith("VER-01") else k for k in found}
        out.append(Result(f"project {name}", "dirty", planted, core & planted, core - planted, [d], seconds=s))
    return out


def secrets_in_outputs(results: list[Result]) -> list[str]:
    """Independent of the write-time gate: a fresh masker must find nothing, and no test password appears."""
    creds = [ln.split("=", 1)[1].strip() for ln in (ROOT / "tests/servers/test-credentials.env").read_text(
        encoding="utf-8").splitlines() if "=" in ln and not ln.startswith("#")]  # fmt: skip
    leaks = []
    for r in results:
        for d in r.report_dirs:
            for f in d.iterdir():
                text = f.read_text(encoding="utf-8")
                if Masker().mask_text(text) != text:
                    leaks.append(f"{r.name}/{f.name}: маскировщик нашёл секрет")
                leaks += [f"{r.name}/{f.name}: пароль стенда" for c in creds if c and c in text]
    return leaks


def live() -> tuple[bool, str, float]:
    """Docker suites: they assert «no change on the server» (file-system snapshot) themselves; here — pass and time."""
    xml = _HOME / "live.xml"
    cmd = [sys.executable, "-m", "pytest", "-m", "ssh", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}"]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False)
    tree = ET.parse(xml).getroot()  # noqa: S314 — our own pytest output
    cases = list(tree.iter("testcase"))
    slow = max((float(c.get("time", 0)), c.get("name", "")) for c in cases) if cases else (0.0, "")
    tail = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-300:]
    return p.returncode == 0, f"{tail}; самый долгий тест — {slow[1]} ({slow[0]:.0f} с)", slow[0]


def main(argv: list[str]) -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    work = _HOME / "work"
    work.mkdir()
    results = server_scenarios(work) + project_scenarios(work)
    print("Сценарии:")
    for r in results:
        mark = "OK  " if r.ok else "FAIL"
        if r.kind == "dirty" or r.planted:
            detail = f"найдено {len(r.found)}/{len(r.planted)}"
        else:
            detail = "ноль задач в ТЗ" if not r.extra else "лишние задачи"
        extra = f"; вне заложенного: {', '.join(sorted(r.extra))}" if r.extra else ""
        note = f"; {r.note}" if r.note else ""
        print(f"  {mark} {r.name:28} {r.kind:9} {detail}{extra}{note} ({r.seconds:.1f} с)")
    dirty = [r for r in results if r.kind == "dirty"]
    planted = sum(len(r.planted) for r in dirty)
    found = sum(len(r.found) for r in dirty)
    recall = found / planted
    clean_ok = all(r.ok for r in results if r.kind != "dirty")
    leaks = secrets_in_outputs(results)
    metrics = [
        (recall >= RECALL_MIN and all(r.ok for r in dirty), f"найдено заложенного на «грязных»: {found}/{planted} ({recall:.0%}), порог {RECALL_MIN:.0%}"),
        (clean_ok, "«чистые», «пользователь сайта», «оснащённая»: ноль задач вне заложенного, непроверенное — в «Охвате»"),
        (not leaks, f"секретов в выходных файлах: {len(leaks)}" + (f" — {leaks[:3]}" if leaks else "")),
    ]  # fmt: skip
    if "--live" in argv:
        ok, text, slow = live()
        metrics.append((ok, f"Docker-стенд (ноль изменений на сервере проверяют сами тесты): {text}"))
        metrics.append(
            (slow <= AUDIT_MAX_S, f"время проверки: самый долгий живой тест {slow:.0f} с, порог {AUDIT_MAX_S} с")
        )
    else:
        metrics.append((True, "Docker-стенд не запускался (флаг --live): изменения на сервере и время — не измерены"))
    print("\nМетрики С15:")
    for ok, text in metrics:
        print(f"  {'OK  ' if ok else 'FAIL'} {text}")
    shutil.rmtree(_HOME, ignore_errors=True)
    return 0 if all(ok for ok, _ in metrics) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
