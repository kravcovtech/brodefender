"""Stage 7, tasks 7.4–7.5: detection readiness (DET, SRV-09, WEB-06) and the incident block of the report."""

from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest

from brodefender.collector import Collected, Section
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority, is_readiness
from brodefender.reports import render_report, render_tz
from tests.test_server_rules import load, target

pytestmark = pytest.mark.det

# auditd rules as `auditctl -l` prints them (no auditd in the containers: recorded sample, spec С15)
AUDITCTL = ("-a always,exit -F arch=b64 -S execve -F uid=33 -F key=web_exec\n-w /tmp -p x -k tmp_exec\n"
            "-w /etc/crontab -p wa -k persist\n-w /var/spool/cron -p wa -k persist\n-w /etc/sudoers -p wa -k persist\n")  # fmt: skip
SEC_LOG = ("log_format sec_json escape=json '{\"req_id\":\"$request_id\",\"rt\":$request_time,"
           "\"urt\":\"$upstream_response_time\",\"ustatus\":\"$upstream_status\",\"ctype\":\"$content_type\","
           "\"clen\":\"$content_length\",\"cenc\":\"$http_content_encoding\",\"te\":\"$http_transfer_encoding\"}';\n"
           "    access_log /var/log/nginx/access.json sec_json;\n")  # fmt: skip


def sec(c: Collected, name: str, text: str) -> None:
    c.sections[name] = Section(name, rc=0, out=text.encode(), as_root=True)


def equipped() -> Collected:
    c = copy.deepcopy(load("ubuntu-clean-root"))
    nginx = c.sections["nginx"].text
    nginx = re.sub(
        r"http \{",
        "http {\n    "
        + SEC_LOG.replace("\\", "\\\\")
        + "    limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;",
        nginx,
        count=1,
    )
    nginx = nginx.replace("server_name site.test www.site.test;", "server_name site.test www.site.test;\n"
                          "    fastcgi_param HTTP_X_REQUEST_ID $request_id;\n    limit_req zone=login burst=5;")  # fmt: skip
    sec(c, "nginx", nginx)
    sec(c, "fpm_logging", "/etc/php/8.3/fpm/pool.d/www.conf:catch_workers_output = yes\n")
    sec(c, "agents", "auditd enabled active\ncrowdsec enabled active\nwazuh-agent enabled active\n")
    sec(c, "det_conf", f"@@auditctl\n{AUDITCTL}@@f2b\n@@rsyslog\n*.* @@logs.example.com:514\n@@modsec\n"
                       '@@syscheck\n<directories realtime="yes">/var/www</directories>\n@@aide\n@@shippers\n/var/ossec\n')  # fmt: skip
    fw = NFT + "\ntable inet web_egress {\n  chain out {\n    meta skuid 33 ct state new log\n  }\n}\n"
    sec(c, "firewall", fw)
    return c


def audit(tmp_path: Path, c: Collected, **facts) -> AuditRun:
    return run_audit(tmp_path, "server", target=target(), facts={"server": c, **facts}).run


def readiness(run: AuditRun) -> dict[str, object]:
    return {f.rule_id: f for f in run.findings if is_readiness(f)}


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


NFT = "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    tcp dport { 22, 80, 443 } accept\n  }\n}\n"


def test_bare_server_lacks_detection(tmp_path: Path) -> None:
    c = copy.deepcopy(load("ubuntu-clean-root"))
    sec(c, "firewall", NFT)  # the container has no nft: recorded ruleset without egress rules
    run = audit(tmp_path, c)
    no_rule_errors(run)
    got = readiness(run)
    assert set(got) == {"DET-01", "DET-02", "DET-03", "DET-04", "DET-06", "DET-07", "DET-08", "SRV-09"}, set(got)
    assert all(f.priority is Priority.P2 and f.fix and f.fix.snippet for f in got.values())
    assert "-F uid=33 -k web_exec" in got["DET-07"].fix.snippet  # www-data uid of this Ubuntu server
    assert "meta skuid 33" in got["SRV-09"].fix.snippet
    assert "/var/www/site</directories>" in got["DET-06"].fix.snippet  # the site's web root
    assert "apt install" in got["DET-04"].fix.snippet


def test_equipped_server_has_no_det_findings(tmp_path: Path) -> None:
    run = audit(tmp_path, equipped())
    no_rule_errors(run)
    assert not readiness(run), {k: f.title for k, f in readiness(run).items()}


def test_det09_login_limits_for_cms(tmp_path: Path) -> None:
    c = copy.deepcopy(load("ubuntu-clean-root"))
    sec(c, "cms_components", "@@wp public\n$wp_version = '6.8.1';\n")
    assert "DET-09" in readiness(audit(tmp_path, c))
    sec(c, "cms_components", "@@wp public\n$wp_version = '6.8.1';\n@@file wp-content/plugins/wordfence/wordfence.php\n"
                             "Plugin Name: Wordfence Security\nVersion: 8.0\n")  # fmt: skip
    run = audit(tmp_path, c)
    assert "DET-09" not in readiness(run) and any(s.rule_id == "DET-09" for s in run.suppressed)


def test_det05_detection_only_for_weeks(tmp_path: Path) -> None:
    c = equipped()
    sec(c, "det_conf", c.sections["det_conf"].text.replace(
        "@@modsec\n", "@@modsec\n/etc/nginx/modsec/main.conf 1700000000 SecRuleEngine DetectionOnly\n"))  # fmt: skip
    (f,) = [x for x in audit(tmp_path, c).findings if x.rule_id == "DET-05"]
    assert "дней" in f.title


def test_site_user_reports_det_coverage(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-clean-siteuser"))
    no_rule_errors(run)
    cov = {c.subject for c in run.coverage if c.status == "not_checked"}
    assert {"DET-07"} <= cov  # auditctl needs root: never a finding from a guess


# ------------------------------------------------------------------ 7.4: the report


def test_report_incident_block_first_and_no_incident_tasks(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-hacked-root"))
    report, tz = render_report(run), render_tz(run)
    heads = [ln for ln in report.splitlines() if ln.startswith("## ")]
    assert heads[:4] == ["## Сводка", "## Признаки взлома", "## Находки", "## Готовность к обнаружению (P2)"], heads
    assert "### Порядок реагирования" in report and "карантин" in report and "переустановите сервер" in report
    assert "BDF-IOC" not in tz and "Сначала инцидент" in tz
    assert "## Готовность к обнаружению (P2)" in tz
    order = report.index("## Признаки взлома") < report.index("## Находки")
    assert order
