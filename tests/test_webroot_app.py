"""Stage 9.2: the directory of an app behind nginx (Django, Node) — by the process on the proxy_pass port.

On the pilot server the project docs named /opt/aitracer/litellm (another component) and the site is a Django
process on 127.0.0.1:8000 in /opt/aitracer/releases/<id> behind a `current` symlink.
"""

from __future__ import annotations

import base64
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from brodefender import collector
from brodefender.apps import leaks
from brodefender.registry import Registry
from brodefender.targeting import Overrides
from tests.test_pilot import CI
from tests.test_server_rules import target


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def test_parse_app_dirs_and_replaced_root() -> None:
    out = (f"@@GUARD v=1 uid=0\n@@APP 8000 {_b64('/opt/app/current')}\n@@WRX {_b64('/opt/app/litellm')}\n"
           f"@@WR app {_b64('/opt/app/current')}\n@@END\n").encode()  # fmt: skip
    c = collector.parse(out)
    assert c.app_dirs == {8000: "/opt/app/current"} and c.web_root == "/opt/app/current"
    assert c.web_root_source == "app" and c.web_root_replaced == "/opt/app/litellm"
    (cov,) = [i for i in collector.coverage(c, "/opt/app/litellm") if i.subject == "server:webroot"]
    assert "/opt/app/litellm" in cov.reason and "проксирует сайт — /opt/app/current" in cov.reason


def test_owner_web_root_is_strict_and_survives_rediscovery() -> None:
    rec = Overrides(web_root="/srv/site").apply(target())
    assert rec.web_root == "/srv/site" and rec.web_root_by_user
    assert "__STRICT__" not in collector.build_script("/srv/site", strict=True).decode()
    assert '[ "1" != 1 ]' in collector.build_script("/srv/site", strict=True).decode()
    reg = Registry()
    reg.upsert(rec)
    found = reg.upsert(target().model_copy(update={"web_root": "/opt/docs/path"}))  # discovery from docs again
    assert found.web_root == "/srv/site" and found.web_root_by_user


SETUP = """set -e
mkdir -p /opt/app/releases/1 /opt/app/litellm
ln -sfn /opt/app/releases/1 /opt/app/current
cd /opt/app/releases/1 && (php -S 127.0.0.1:8000 >/dev/null 2>&1 &); cd /
echo 'server { listen 8081; server_name app.example.ru; location / { proxy_pass http://127.0.0.1:8000; } }' \
  > /etc/nginx/sites-enabled/app
sleep 1
sh /wr.sh
"""


def _block(web_root: str, strict: bool) -> str:
    s = collector.build_script(web_root, strict=strict).decode()
    i = s.index("WEBROOT_FROM=given")
    j = s.index("printf '@@WR ", i)
    head = f"WEBROOT={shlex.quote(web_root)}\n"  # set at the top of the full script
    return head + s[i:j] + 'printf "RESULT %s %s\\n" "$WEBROOT_FROM" "$WEBROOT"\n'


@pytest.mark.ssh
@pytest.mark.parametrize(("given", "strict", "expect"), [
    ("/opt/app/litellm", False, "app /opt/app/current"),  # docs root confirmed by nothing: the app wins
    ("/var/www/site", False, "given /var/www/site"),  # confirmed by an nginx root: kept
    ("/opt/app/litellm", True, "given /opt/app/litellm"),  # named by the owner: never replaced
    ("", False, "nginx /var/www/site"),  # nothing given: nginx as before
])  # fmt: skip
def test_web_root_block_in_a_container(tmp_path: Path, given: str, strict: bool, expect: str) -> None:
    if not shutil.which("docker"):
        pytest.skip("docker unavailable")
    (tmp_path / "wr.sh").write_text(_block(given, strict), encoding="utf-8", newline="\n")
    (tmp_path / "setup.sh").write_text(SETUP, encoding="utf-8", newline="\n")
    r = subprocess.run(  # throwaway container from the stand image: the stand itself is not touched
        ["docker", "run", "--rm", "-v", f"{tmp_path / 'wr.sh'}:/wr.sh:ro", "-v", f"{tmp_path / 'setup.sh'}:/setup.sh:ro",
         "--entrypoint", "sh", "guard-test-ubuntu-clean:latest", "-c", "sh /setup.sh"],
        capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    if r.returncode != 0 and "Unable to find image" in r.stderr:
        pytest.skip("stand image not built")
    assert f"RESULT {expect}" in r.stdout, r.stdout + r.stderr
    assert f"@@APP 8000 {_b64('/opt/app/current')}" in r.stdout  # release behind `current` reported as current


def test_guard_texts_are_not_masked_as_passwords() -> None:
    """Pilot 9.2: «proxy_pass: /opt/…» and «dsn_password: …» in guard's own notes were masked as secrets."""
    from brodefender.masking import Masker

    c = collector.parse(
        f"@@GUARD v=1 uid=0\n@@WRX {_b64('/opt/app/x')}\n@@WR app {_b64('/opt/app/current')}\n@@END\n".encode()
    )
    texts = [i.reason for i in collector.coverage(c, None) if i.subject == "server:webroot"]
    texts += [why for _p, why in leaks.scan_text(".github/workflows/ci.yml", CI)[1]]
    texts += [why for _p, why in leaks.scan_text("config/app.yml", "password: changeme\n")[1]]
    assert texts and all(Masker().mask_text(t) == t for t in texts), texts
