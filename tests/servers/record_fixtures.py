"""Record raw collector output from the test containers into ``tests/data/servers`` (stage 4 fixtures).

Run after changing the collector or the container profiles::

    uv run python tests/servers/record_fixtures.py

The fixtures let rule tests run without Docker; ``pytest -m server`` checks the same rules live.
Uses its own known_hosts and BRODEFENDER_HOME in a temporary directory — never the owner's ``~/.ssh`` or ``~/.brodefender``.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import anyio

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "data" / "servers"


async def main() -> None:
    sys.path.insert(0, str(HERE.parent))
    from servers import harness

    tmp = Path(tempfile.mkdtemp(prefix="guard-rec-"))
    cfg = tmp / "ssh_config"
    cfg.write_text(
        f"Host *\n    UserKnownHostsFile {(tmp / 'kh').as_posix()}\n"
        f"    IdentityFile {harness.KEY.as_posix()}\n    IdentitiesOnly yes\n",
        encoding="utf-8",
    )
    os.environ["GUARD_SSH_CONFIG"] = str(cfg)
    os.environ["BRODEFENDER_HOME"] = str(tmp / "home")

    from brodefender import collector, ssh
    from brodefender.registry import SshTarget

    harness.ensure_key()
    harness.ensure_up()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, server in harness.SERVERS.items():
        for user in ("root", "siteuser"):
            t = SshTarget(host="127.0.0.1", port=server.port, user=user)
            try:
                await ssh.check_host_key(t)
            except ssh.HostKeyUnknown as e:
                ssh.trust_host_keys(e.keys)
            conn = await ssh.connect(t)
            priv = await ssh.privilege(conn)
            r = await conn.run(collector.remote_command(priv), stdin=collector.build_script("/var/www/site"),
                               timeout=collector.TOTAL_TIMEOUT)  # fmt: skip
            await conn.close()
            c = collector.parse(r.stdout)
            assert c.complete, f"{name}/{user}: collector incomplete"
            (OUT / f"{name}-{user}.raw").write_bytes(r.stdout)
            print(name, user, len(r.stdout), "bytes")


if __name__ == "__main__":
    anyio.run(main)
