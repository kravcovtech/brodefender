"""Stage 3.4-3.5: reference files are valid, sourced and dated; the validators reject bad rows."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from brodefender.vulndata import bundle, refdata

GOOD_BX = {
    "id": "BDU:2022-01141", "aliases": [], "module": "vote", "affected": "<21.0.100", "fixed": "21.0.100",
    "severity": "critical", "cvss": 9.8, "summary": "Удалённое выполнение кода в модуле vote",
    "source": "https://bdu.fstec.ru/vul/2022-01141", "source_date": "2022-03-04", "checked": "2026-11-05",
}  # fmt: skip


def test_shipped_reference_files_are_valid() -> None:
    assert refdata.validate_all() == {
        "bitrix-advisories.yaml": None,
        "iocs.yaml": None,
        "panels.yaml": None,
        "php-mitigations.yaml": None,
    }
    bx = refdata.bitrix()
    assert bx.advisories and all(a.source and a.checked for a in bx.advisories)
    assert bx.match("vote", "21.0.0") and not bx.match("vote", "21.0.100")
    assert any(a.id == "BDU:2026-04276" for a in bx.match("main", "25.100.400")) and not bx.match("main", "26.150.100")
    assert any(a.id == "BDU:2025-15620" for a in bx.match("crm", "25.700.0")) and not bx.match("crm", "25.700.100")
    io = refdata.iocs()
    assert io.iocs and not any(i.verified for i in io.iocs)  # materials are unverified → findings stay "likely"
    assert io.allowed_pth("distutils-precedence.pth") and not io.allowed_pth("x.pth")
    assert io.allowed_cron("wget -q -O - https://site.test/wp-cron.php")
    assert refdata.panels().panels


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"source": "https://habr.com/post/1"}, "не первичный"),
        ({"fixed": "21.0.0"}, "попадает в уязвимый диапазон"),
        ({"affected": "before 21"}, "не разобран"),
        ({"module": "Vote Module"}, "pattern"),
        ({"extra": 1}, "Extra inputs"),
    ],
)
def test_bitrix_validator_rejects(change: dict, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        refdata.BitrixAdvisory.model_validate({**GOOD_BX, **change})


def test_ioc_and_panel_validators_reject() -> None:
    ioc = {"type": "domain", "value": "evil.test", "context": "c", "source": "brodefender-intel:campaign", "verified": False,
           "added": "2026-11-05"}  # fmt: skip
    refdata.Ioc.model_validate(ioc)
    with pytest.raises(ValidationError, match="источник IoC"):
        refdata.Ioc.model_validate({**ioc, "source": "какой-то блог"})
    panel = {"id": "x", "name": "X", "kind": "panel", "source": "https://vendor.test/docs", "checked": "2026-11-05"}
    with pytest.raises(ValidationError, match="нечем определить"):
        refdata.Panel.model_validate(panel)
    with pytest.raises(ValidationError, match="группы с версией"):
        refdata.Panel.model_validate({**panel, "detect": ["/x"], "version_files": [{"path": "/v", "regex": "\\d+"}]})
    with pytest.raises(ValidationError, match="не URL"):
        refdata.Panel.model_validate({**panel, "detect": ["/x"], "source": "из головы"})


@pytest.mark.live
def test_live_update_data() -> None:
    """One real run against the internet feeds (DoD of stage 3): run with `pytest -m live`."""
    r = bundle.update_all()
    names = " ".join(s["name"] for s in r["sources"])
    assert "CISA KEV" in names and "endoflife.date" in names and "wordpress.org" in names, r
    assert r["kev_entries"] > 1000
