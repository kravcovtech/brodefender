"""Stage 5, task 5.5: lock files, CI, third-party scripts, Next.js (CODE-08…CODE-12, WEB-05)."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import httpx
import pytest

from brodefender.collector import Section
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority
from brodefender.rules.app.nextjs import protected_prefixes
from brodefender.vulndata.bundle import VulnBundle
from brodefender.vulndata.feeds import Kev
from brodefender.vulndata.fetch import Fetcher
from tests.test_server_rules import load, target

pytestmark = pytest.mark.code

PROJECTS = Path(__file__).parent / "data" / "projects"


@pytest.fixture(autouse=True)
def _projects_out_of_tree(project_copies: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(__import__(__name__, fromlist=["PROJECTS"]), "PROJECTS", project_copies)


SECRET_WF = """name: deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: appleboy/ssh-action@v1.0.3
        with:
          key: ${{ secrets.DEPLOY_KEY }}
      - uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567
"""


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    return root


def audit(root: Path, **facts) -> AuditRun:
    return run_audit(root, "code", facts=facts).run


def rule(run: AuditRun, rid: str) -> list:
    return [f for f in run.findings if f.rule_id == rid]


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


# ------------------------------------------------------------------ CODE-08


def test_code08_missing_lock_with_install_in_deploy(tmp_path: Path) -> None:
    pkg = json.dumps({"dependencies": {"express": "^4.18.0"}})
    write(tmp_path, {"package.json": pkg, "deploy.sh": "#!/bin/sh\ncd /srv/app && npm install && pm2 restart app\n"})
    run = audit(tmp_path)
    no_rule_errors(run)
    (f,) = rule(run, "CODE-08")
    assert f.priority is Priority.P2 and f.evidence[1].source == "deploy.sh:2"
    write(tmp_path, {"package-lock.json": "{}"})
    assert not rule(audit(tmp_path), "CODE-08")


def test_code08_no_install_in_deploy_is_silent(tmp_path: Path) -> None:
    write(tmp_path, {"composer.json": json.dumps({"require": {"php": "^8.2", "monolog/monolog": "^3"}})})
    run = audit(tmp_path)
    assert not rule(run, "CODE-08") and any(s.rule_id == "CODE-08" for s in run.suppressed)
    write(tmp_path / "only-php", {"composer.json": json.dumps({"require": {"php": "^8.2", "ext-json": "*"}}),
                                  "Dockerfile": "RUN composer install\n"})  # fmt: skip
    assert not rule(audit(tmp_path / "only-php"), "CODE-08")  # no real dependencies


# ------------------------------------------------------------------ CODE-09, CODE-10


def test_code09_unpinned_third_party_action_with_secrets(tmp_path: Path) -> None:
    write(tmp_path, {".github/workflows/deploy.yml": SECRET_WF})
    run = audit(tmp_path)
    no_rule_errors(run)
    (f,) = rule(run, "CODE-09")
    assert "appleboy/ssh-action@v1.0.3" in f.evidence[0].excerpt
    assert "actions/checkout" not in f.evidence[0].excerpt and "tj-actions" not in f.evidence[0].excerpt  # SHA-pinned
    plain = SECRET_WF.replace("          key: ${{ secrets.DEPLOY_KEY }}\n", "          key: none\n")
    write(tmp_path, {".github/workflows/deploy.yml": plain})
    run = audit(tmp_path)
    assert not rule(run, "CODE-09") and any(s.rule_id == "CODE-09" for s in run.suppressed)
    write(tmp_path, {".github/workflows/deploy.yml": "permissions: write-all\n" + plain})
    assert rule(audit(tmp_path), "CODE-09")


def test_code10_pull_request_target_checkout_of_pr(tmp_path: Path) -> None:
    wf = ("on:\n  pull_request_target:\n    types: [opened]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
          "    steps:\n      - uses: actions/checkout@v4\n        with:\n"
          "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n")  # fmt: skip
    write(tmp_path, {".github/workflows/pr.yml": wf})
    (f,) = rule(audit(tmp_path), "CODE-10")
    assert f.priority is Priority.P1
    safe = wf.replace("        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", "")
    write(tmp_path, {".github/workflows/pr.yml": safe})
    assert not rule(audit(tmp_path), "CODE-10")  # base branch checkout


# ------------------------------------------------------------------ CODE-11


def test_code11_scripts_on_checkout_page() -> None:
    run = audit(PROJECTS / "nextjs")
    no_rule_errors(run)
    (f,) = rule(run, "CODE-11")
    assert f.location.path == "app/(shop)/checkout/page.tsx"
    assert "card-widget" in f.evidence[0].excerpt and len(f.evidence) == 1  # imask has integrity
    assert any(s.rule_id == "CODE-11" and "js.stripe.com" in (s.note or "") for s in run.suppressed)


def test_code11_ignores_non_sensitive_pages_and_own_domain(tmp_path: Path) -> None:
    tag = '<script src="https://cdn.example.net/lib.js"></script>'
    write(tmp_path, {"wp-content/themes/t/author.php": tag, "templates/border.html": tag,
                     "templates/login.html": '<script src="https://static.site.test/app.js"></script>'})  # fmt: skip
    t = target()
    t = t.model_copy(update={"domains": ["site.test"]})
    run = run_audit(tmp_path, "code", target=t).run
    assert not rule(run, "CODE-11")


# ------------------------------------------------------------------ CODE-12, WEB-05

BYPASS = {
    "id": "GHSA-test-mw01", "summary": "Authorization Bypass in Next.js Middleware", "modified": "2026-01-01T00:00:00Z",
    "aliases": ["CVE-2025-29927"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
    "affected": [{"package": {"ecosystem": "npm", "name": "next"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "14.0.0"}, {"fixed": "14.2.25"}]}]}],
}  # fmt: skip


def bypass_bundle(kev: bool = False) -> VulnBundle:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            qs = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": BYPASS["id"]}]} if q["package"]["name"] == "next" else {} for q in qs]})  # fmt: skip
        if request.url.path == f"/v1/vulns/{BYPASS['id']}":
            return httpx.Response(200, json=BYPASS)
        if request.url.host == "api.first.org":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(404, json={})

    entries = {"CVE-2025-29927": {"cveID": "CVE-2025-29927"}} if kev else {}
    return VulnBundle(
        fetcher=Fetcher(httpx.MockTransport(handler)),
        kev=Kev(entries=entries, catalog_version="t", released=None, loaded=None),
    )  # type: ignore[arg-type]


def test_protected_prefixes() -> None:
    assert protected_prefixes('export const config = { matcher: ["/dashboard/:path*", "/api/admin/(.*)"] }') == (
        ["/api/admin", "/dashboard"], [])  # fmt: skip
    prefixes, excluded = protected_prefixes("matcher: ['/((?!api|_next/static|favicon.ico).*)']")
    assert prefixes == ["/"] and "api" in excluded


def test_code12_handlers_behind_middleware_only() -> None:
    run = audit(PROJECTS / "nextjs")
    (f,) = rule(run, "CODE-12")
    assert f.priority is Priority.P2  # no vulnerability data: no bypass advisory known
    listed = f.evidence[1].excerpt
    assert "app/api/admin/users/route.ts" in listed and "app/dashboard/actions.ts" in listed
    assert "stats" not in listed and "public" not in listed  # own auth() / not protected
    (f1,) = rule(audit(PROJECTS / "nextjs", vulndata=bypass_bundle()), "CODE-12")
    assert f1.priority is Priority.P1 and "обходу middleware" in f1.title


def _next_on_server(tmp_path: Path, clears: bool):
    proj = tmp_path / "proj"
    shutil.copytree(PROJECTS / "nextjs", proj)
    c = copy.deepcopy(load("ubuntu-clean-root"))
    t = c.sections["nginx"].text
    extra = ("server {\n    listen 80;\n    server_name app.site.test;\n    location / {\n"
             "        proxy_pass http://127.0.0.1:3000;\n"
             + ('        proxy_set_header x-middleware-subrequest "";\n' if clears else "") + "    }\n}\n")  # fmt: skip
    c.sections["nginx"] = Section("nginx", rc=0, out=(t + "\n# configuration file /etc/nginx/sites-enabled/app.conf:\n"
                                                      + extra).encode(), as_root=True)  # fmt: skip
    del c.sections["webroot_tree"]  # app files from the local copy: the server has no web root for it
    return proj, c


@pytest.mark.parametrize("kev", [False, True])
def test_web05_proxy_passes_bypass_header(tmp_path: Path, kev: bool) -> None:
    proj, c = _next_on_server(tmp_path, clears=False)
    run = run_audit(proj, "all", target=target(), facts={"server": c, "vulndata": bypass_bundle(kev)}).run
    no_rule_errors(run)
    (f,) = rule(run, "WEB-05")
    assert f.priority is (Priority.P0 if kev else Priority.P1)
    assert 'proxy_set_header x-middleware-subrequest ""' in (f.fix.snippet or "")


def test_web05_silent_when_nginx_clears_header(tmp_path: Path) -> None:
    proj, c = _next_on_server(tmp_path, clears=True)
    run = run_audit(proj, "all", target=target(), facts={"server": c, "vulndata": bypass_bundle()}).run
    assert not rule(run, "WEB-05") and any(s.rule_id == "WEB-05" for s in run.suppressed)
