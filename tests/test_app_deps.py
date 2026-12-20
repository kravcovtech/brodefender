"""Stage 5, task 5.2: dependencies by lock files (VER-05, VER-06), runtimes (VER-07), file libraries (VER-08)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import httpx
import pytest

from brodefender.apps import locks
from brodefender.collector import RemoteFile, Section
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority
from brodefender.rules.app.deps import Runtime, distro_build, library_usage, runtimes
from brodefender.vulndata.bundle import VulnBundle
from brodefender.vulndata.feeds import Cycle, EolProduct, Kev
from brodefender.vulndata.fetch import Fetcher
from tests.test_server_rules import load, patched, target

pytestmark = pytest.mark.code

PROJECTS = Path(__file__).parent / "data" / "projects"


@pytest.fixture(autouse=True)
def _projects_out_of_tree(project_copies: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(__import__(__name__, fromlist=["PROJECTS"]), "PROJECTS", project_copies)


V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
V75 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
V53 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


def _rec(vid: str, eco: str, name: str, fixed: str | None, vector: str | None, cve: str | None = None,
         introduced: str = "0") -> dict:  # fmt: skip
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": vid, "summary": f"{name}: synthetic advisory", "modified": "2026-10-01T00:00:00Z",
        "aliases": [cve] if cve else [],
        "severity": [{"type": "CVSS_V3", "score": vector}] if vector else [],
        "affected": [{"package": {"ecosystem": eco, "name": name},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
    }  # fmt: skip


# Synthetic OSV records in the shape of the OSV schema; versions in the fixtures are below each fix.
RECORDS = {r["id"]: r for r in [
    _rec("GHSA-psr7-0001", "Packagist", "guzzlehttp/psr7", "1.8.4", V75, "CVE-2022-24775"),
    _rec("GHSA-kern-0001", "Packagist", "symfony/http-kernel", "6.4.1", V53, "CVE-2023-0101"),
    _rec("GHSA-unit-0001", "Packagist", "phpunit/phpunit", "9.5.1", V98, "CVE-2023-0102"),
    _rec("GHSA-next-0001", "npm", "next", "14.1.1", V91, "CVE-2025-29927"),
    _rec("GHSA-lodash-0001", "npm", "lodash", None, V75, "CVE-2023-0103"),
    _rec("MAL-2026-0001", "npm", "eslint-plugin-bad", None, None),
    _rec("PYSEC-django-0001", "PyPI", "Django", "4.2.8", V98, "CVE-2023-0104"),
    _rec("PYSEC-pytest-0001", "PyPI", "pytest", "7.2.0", V98, "CVE-2023-0105"),
]}  # fmt: skip


def _norm(eco: str, name: str) -> str:
    return locks.canonical(eco, name).lower()


def _affected(q: dict) -> list[dict]:
    from brodefender.vulndata.versions import comparator, osv_affected

    eco, name, ver = q["package"]["ecosystem"], q["package"]["name"], q["version"]
    out = []
    for r in RECORDS.values():
        for a in r["affected"]:
            if a["package"]["ecosystem"] == eco and _norm(eco, a["package"]["name"]) == _norm(eco, name) and \
                    osv_affected(ver, a["ranges"], [], comparator(eco)):  # fmt: skip
                out.append({"id": r["id"]})
    return out


def transport(seen: list | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.host == "api.osv.dev" and url.path == "/v1/querybatch":
            qs = json.loads(request.content)["queries"]
            if seen is not None:
                seen.extend((q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in qs)
            return httpx.Response(200, json={"results": [{"vulns": _affected(q)} for q in qs]})
        if url.host == "api.osv.dev" and url.path.startswith("/v1/vulns/"):
            vid = url.path.rsplit("/", 1)[1]
            return httpx.Response(200, json=RECORDS[vid]) if vid in RECORDS else httpx.Response(404, json={})
        if url.host == "api.first.org":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(599)

    return httpx.MockTransport(handler)


def bundle(kev: dict | None = None, seen: list | None = None, eol: dict | None = None) -> VulnBundle:
    return VulnBundle(fetcher=Fetcher(transport(seen)),
                      kev=Kev(entries=kev or {}, catalog_version="t", released=None, loaded=None),  # type: ignore[arg-type]
                      eol=eol or {})  # fmt: skip


def local(project: str, b: VulnBundle | None = None) -> AuditRun:
    return run_audit(PROJECTS / project, "code", facts={"vulndata": b or bundle()}).run


def by(run: AuditRun, rule: str) -> dict:
    return {f.location.component: f for f in run.findings if f.rule_id == rule}


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


# ------------------------------------------------------------------ VER-05 / VER-06 on local copies


def test_laravel_prod_dependency_found_dev_and_low_silent() -> None:
    run = local("laravel")
    no_rule_errors(run)
    deps = by(run, "VER-05")
    assert set(deps) == {"guzzlehttp/psr7"}  # phpunit is dev, http-kernel below the threshold
    f = deps["guzzlehttp/psr7"]
    assert f.priority is Priority.P1 and "1.8.4" in f.fix.steps[0] and "composer update" in f.fix.steps[0]
    assert "по локальной копии" in f.evidence[0].source and f.location.path == "composer.lock"
    assert any(s.rule_id == "VER-05" and "http-kernel" in (s.note or "") for s in run.suppressed)
    assert any(c.subject == "VER-05" and "без версии релиза" in (c.reason or "") for c in run.coverage)  # dev-main


def test_nextjs_malicious_dev_package_is_p0_and_unfixed_is_silent() -> None:
    run = local("nextjs", bundle(kev={"CVE-2025-29927": {"cveID": "CVE-2025-29927"}}))
    no_rule_errors(run)
    deps = by(run, "VER-05")
    assert set(deps) == {"next"}  # lodash: no fix, CVSS 7.5 < 9 → not included (С7 п. 6)
    assert deps["next"].priority is Priority.P0 and "KEV" in deps["next"].title
    mal = by(run, "VER-06")
    assert set(mal) == {"eslint-plugin-bad"} and mal["eslint-plugin-bad"].priority is Priority.P0
    assert "dev" in mal["eslint-plugin-bad"].title  # a malicious dev dependency is still an incident


def test_django_poetry_graph_excludes_dev_group() -> None:
    seen: list = []
    run = local("django", bundle(seen=seen))
    no_rule_errors(run)
    assert set(by(run, "VER-05")) == {"django"}  # pytest (dev group) has a 9.8 too, but it is dev
    assert ("PyPI", "pytest", "7.0.0") in seen  # queried for MAL-*, not reported as a vulnerability


def test_osv_unavailable_goes_to_coverage() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    b = VulnBundle(fetcher=Fetcher(httpx.MockTransport(down)))
    run = local("laravel", b)
    assert not by(run, "VER-05")
    assert any(c.subject == "VER-05" and "OSV" in (c.reason or "") for c in run.coverage)


# ------------------------------------------------------------------ server lock first, installed dev


def _server_with(project: str, installed: str | None, extra: dict | None = None):
    c = copy.deepcopy(load("ubuntu-clean-root"))
    c.files = {p: f for p, f in c.files.items() if not p.endswith((".lock", "package-lock.json", "composer.json"))}
    for name in ("composer.json", "composer.lock"):
        data = (PROJECTS / project / name).read_bytes()
        c.files[f"/var/www/site/{name}"] = RemoteFile(f"/var/www/site/{name}", len(data), data)
    for path, data in (extra or {}).items():
        c.files[path] = RemoteFile(path, len(data), data)
    if installed is not None:
        c.sections["installed_deps"] = Section("installed_deps", rc=0, out=installed.encode(), as_root=True)
    return c


def test_server_lock_wins_and_installed_dev_counts(tmp_path: Path) -> None:
    c = _server_with("laravel", "@@dir vendor\nphpunit/phpunit\nguzzlehttp/psr7\n")
    run = run_audit(tmp_path, "all", target=target(), facts={"server": c, "vulndata": bundle()}).run
    no_rule_errors(run)
    deps = by(run, "VER-05")
    assert set(deps) == {"guzzlehttp/psr7", "phpunit/phpunit"}
    assert "установлена на сервере" in deps["phpunit/phpunit"].title
    assert any("--no-dev" in s for s in deps["phpunit/phpunit"].fix.steps)
    assert deps["guzzlehttp/psr7"].location.path == "/var/www/site/composer.lock"
    assert "по локальной копии" not in deps["guzzlehttp/psr7"].evidence[0].source


def test_truncated_server_lock_is_coverage_not_clean(tmp_path: Path) -> None:
    c = _server_with("laravel", None)
    f = c.files["/var/www/site/composer.lock"]
    c.files["/var/www/site/composer.lock"] = RemoteFile(f.path, f.size * 100, f.data[:50])
    run = run_audit(tmp_path, "all", target=target(), facts={"server": c, "vulndata": bundle()}).run
    assert not by(run, "VER-05")
    assert any(c.subject == "VER-05" and "не прочитан" in (c.reason or "") for c in run.coverage)


# ------------------------------------------------------------------ lock formats


def test_yarn_v1_and_berry_graph() -> None:
    manifest = json.dumps({"dependencies": {"a": "^1.0.0"}, "devDependencies": {"d": "^2.0.0"}})
    v1 = ('# yarn lockfile v1\n\n"a@^1.0.0":\n  version "1.2.0"\n  dependencies:\n    b "^3.0.0"\n\n'
          'b@^3.0.0:\n  version "3.1.0"\n\n"d@^2.0.0":\n  version "2.5.0"\n  dependencies:\n    b "^3.0.0"\n'
          '    e "1.0.0"\n\ne@1.0.0:\n  version "1.0.0"\n')  # fmt: skip
    deps = {(d.name, d.dev) for d in locks.yarn_lock(v1, manifest)[0]}
    assert deps == {("a", False), ("b", False), ("d", True), ("e", True)}
    berry = ('__metadata:\n  version: 6\n\n"a@npm:^1.0.0":\n  version: 1.2.0\n  dependencies:\n    b: ^3.0.0\n\n'
             '"b@npm:^3.0.0":\n  version: 3.1.0\n\n"d@npm:^2.0.0":\n  version: 2.5.0\n\n'
             '"app@workspace:.":\n  version: 0.0.0-use.local\n')  # fmt: skip
    deps = {(d.name, d.dev) for d in locks.yarn_lock(berry, manifest)[0]}
    assert deps == {("a", False), ("b", False), ("d", True)}
    assert locks.parse("yarn.lock", v1, None).error and "package.json" in locks.parse("yarn.lock", v1, None).error


def test_pnpm_v6_flags_and_v9_graph() -> None:
    v6 = "lockfileVersion: '6.0'\npackages:\n  /a@1.0.0:\n    dev: false\n  /@s/d@2.0.0:\n    dev: true\n"
    assert {(d.name, d.dev) for d in locks.pnpm_lock(v6, None)[0]} == {("a", False), ("@s/d", True)}
    v9 = ("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n"
          "        version: 1.0.0(react@18.0.0)\n    devDependencies:\n      d:\n        specifier: ^2\n"
          "        version: 2.0.0\npackages:\n  a@1.0.0: {}\n  b@3.0.0: {}\n  d@2.0.0: {}\nsnapshots:\n"
          "  a@1.0.0(react@18.0.0):\n    dependencies:\n      b: 3.0.0\n  b@3.0.0: {}\n  d@2.0.0: {}\n")  # fmt: skip
    assert {(d.name, d.dev) for d in locks.pnpm_lock(v9, None)[0]} == {("a", False), ("b", False), ("d", True)}


def test_pipfile_uv_requirements_and_composer_versions() -> None:
    pip = json.dumps({"default": {"django": {"version": "==4.2.0"}}, "develop": {"pytest": {"version": "==7.0.0"}}})
    assert {(d.name, d.version, d.dev) for d in locks.pipfile_lock(pip, None)[0]} == {
        ("django", "4.2.0", False), ("pytest", "7.0.0", True)}  # fmt: skip
    uv = ('version = 1\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { virtual = "." }\n'
          'dependencies = [{ name = "django" }]\n[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n'
          '[[package]]\nname = "django"\nversion = "4.2.0"\nsource = { registry = "https://pypi.org/simple" }\n'
          '[[package]]\nname = "pytest"\nversion = "7.0.0"\nsource = { registry = "https://pypi.org/simple" }\n')  # fmt: skip
    assert {(d.name, d.dev) for d in locks.uv_lock(uv, None)[0]} == {("django", False), ("pytest", True)}
    deps, skipped = locks.requirements("Django==4.2.0\nrequests>=2\n# c\n-r base.txt\ncelery[redis]==5.3.0\n", None)
    assert [(d.name, d.version) for d in deps] == [("Django", "4.2.0"), ("celery", "5.3.0")] and skipped == 1


# ------------------------------------------------------------------ VER-07 runtimes


def _eol(product: str, cycles: list[tuple[str, bool]]) -> EolProduct:
    return EolProduct(product, [Cycle(product, n, e, None, None, False, None) for n, e in cycles], None)  # type: ignore[arg-type]


EOL = {"nodejs": _eol("nodejs", [("16", True), ("20", False)]), "python": _eol("python", [("3.8", True),
                                                                                         ("3.12", False)])}  # fmt: skip


def test_runtime_parsing_and_distro_detection() -> None:
    rts = runtimes("@@rt /usr/local/bin/node\nv16.20.2\n@@rt /usr/bin/python3.12\n@@rt /opt/py/bin/python3\n")
    assert rts == [Runtime("/usr/local/bin/node", "nodejs", "16.20.2"), Runtime("/usr/bin/python3.12", "python", "3.12"),
                   Runtime("/opt/py/bin/python3", "python", None)]  # fmt: skip
    pkgs = {"python3.12": "3.12.3-1ubuntu0.1", "nodejs": "20.11.1-1nodesource1"}
    assert distro_build(rts[1], pkgs) == "python3.12 3.12.3-1ubuntu0.1"
    assert distro_build(Runtime("/usr/bin/node", "nodejs", "20.11.1"), pkgs) is None  # NodeSource: not distro
    assert distro_build(rts[0], pkgs) is None


def test_ver07_eol_runtime_outside_distro(tmp_path: Path) -> None:
    c = patched(load("ubuntu-clean-root"),
                runtimes="@@rt /usr/local/bin/node\nv16.20.2\n@@rt /usr/bin/python3.12\n")  # fmt: skip
    c.sections["packages"] = Section("packages", rc=0, out=c.sections["packages"].out
                                     + b"python3.12\t3.12.3-1ubuntu0.1\tinstall ok installed\tpython3.12\t3.12.3\n",
                                     as_root=True)  # fmt: skip
    run = run_audit(tmp_path, "all", target=target(), facts={"server": c, "vulndata": bundle(eol=EOL)}).run
    no_rule_errors(run)
    f = by(run, "VER-07")
    assert set(f) == {"nodejs 16"} and f["nodejs 16"].priority is Priority.P1
    assert any(s.rule_id == "VER-07" and "python3.12" in (s.note or "") for s in run.suppressed)


# ------------------------------------------------------------------ VER-08 file libraries


def test_library_usage() -> None:
    assert library_usage("imagemagick", {"imagick", "curl"}, set())[0] is True
    assert library_usage("ghostscript", {"curl"}, set())[0] is False
    assert library_usage("ghostscript", None, {("PyPI", "Wand")})[0] is True
    assert library_usage("libxml2", {"dom"}, set())[0] is True
    assert library_usage("libxml2", None, set())[0] is None
