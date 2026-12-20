"""Hand-maintained reference files in ``brodefender/data`` (plan tasks 3.4-3.5).

* ``bitrix-advisories.yaml`` — 1C-Bitrix module vulnerabilities (decision В-2), each row verified
  against a primary source (BDU FSTEC, 1C-Bitrix, NVD/CVE).
* ``iocs.yaml`` — indicators from the materials, all ``verified: false`` → findings are ``likely``;
  plus allow-lists of legitimate ``*.pth``, prepend files and cron commands.
* ``panels.yaml`` — hosting panels: detection paths, version files, ports, from vendor docs.
* ``php-mitigations.yaml`` — ini measures from php-src security advisories (PHP-05), each row checked
  against the advisory text.

Every row carries a source and a date; :func:`validate_all` is run by the tests.
"""

from __future__ import annotations

import fnmatch
import re
from datetime import date
from functools import cache
from importlib import resources
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from brodefender.i18n import tr
from brodefender.vulndata.versions import satisfies

_PRIMARY = re.compile(r"^https://(?:bdu\.fstec\.ru|(?:www\.)?(?:dev\.)?1c-bitrix\.ru|helpdesk\.bitrix24\.ru|"
                      r"nvd\.nist\.gov|(?:www\.)?cve\.org|cve\.mitre\.org)/", re.I)  # fmt: skip
_RANGE = re.compile(
    r"^\s*(?:(?:<=|>=|<|>|==|=)?\s*[0-9][0-9A-Za-z.\-]*\s*)(?:,\s*(?:<=|>=|<|>|==|=)?\s*[0-9][0-9A-Za-z.\-]*\s*)*$"
)
_IOC_SOURCE = re.compile(
    r"^(?:brodefender-intel|abuse\.ch|threatfox|urlhaus|malwarebazaar|feodo|openssf|cisa|advisory)(?::[\w.-]+)?$",
    re.I,
)


class _Strict(BaseModel):
    model_config = {"extra": "forbid"}


# ------------------------------------------------------------------ Bitrix


class BitrixAdvisory(_Strict):
    id: str
    aliases: list[str] = Field(default_factory=list)
    module: str = Field(pattern=r"^[a-z0-9_.]+$")
    affected: str
    fixed: str | None
    severity: Literal["critical", "high", "medium", "low"]
    cvss: float | None = None
    summary: str = Field(min_length=10)
    summary_en: str | None = None
    source: str
    source_date: date
    checked: date

    @field_validator("source")
    @classmethod
    def _primary(cls, v: str) -> str:
        if not _PRIMARY.match(v):
            raise ValueError(tr(f"источник не первичный: {v}", f"source is not a primary advisory: {v}"))
        return v

    @field_validator("affected")
    @classmethod
    def _range(cls, v: str) -> str:
        if not _RANGE.match(v):
            raise ValueError(tr(f"диапазон не разобран: {v}", f"version range could not be parsed: {v}"))
        return v

    @model_validator(mode="after")
    def _fixed_outside(self) -> BitrixAdvisory:
        if self.fixed and satisfies(self.fixed, self.affected):
            raise ValueError(
                tr(
                    f"{self.id}: версия с исправлением {self.fixed} попадает в уязвимый диапазон",
                    f"{self.id}: fixed version {self.fixed} falls within the affected range",
                )
            )
        return self


class BitrixFile(_Strict):
    version: Literal[1]
    updated: date
    advisories: list[BitrixAdvisory]

    def match(self, module: str, version: str) -> list[BitrixAdvisory]:
        return [a for a in self.advisories if a.module == module and satisfies(version, a.affected)]


# ------------------------------------------------------------------ IoC


class Ioc(_Strict):
    type: Literal["domain", "ip", "cidr", "url", "sha256", "md5", "filename", "path", "process", "string", "package"]
    value: str = Field(min_length=3)
    context: str
    context_en: str | None = None
    source: str
    source_date: date | None = None
    verified: bool
    added: date

    @field_validator("source")
    @classmethod
    def _ioc_source(cls, v: str) -> str:
        if not (_IOC_SOURCE.match(v.strip()) or v.startswith(("http://", "https://"))):
            raise ValueError(
                tr(
                    f"источник IoC не указан как доверенный канал или URL: {v}",
                    f"IoC source is not a trusted feed or URL: {v}",
                )
            )
        return v


class AllowPth(_Strict):
    name: str
    reason: str
    reason_en: str | None = None
    source: str


class AllowPrepend(_Strict):
    pattern: str
    product: str
    source: str


class AllowCron(_Strict):
    pattern: str
    reason: str
    reason_en: str | None = None
    source: str


class Allow(_Strict):
    pth: list[AllowPth] = Field(default_factory=list)
    prepend: list[AllowPrepend] = Field(default_factory=list)
    cron: list[AllowCron] = Field(default_factory=list)

    @model_validator(mode="after")
    def _regexes(self) -> Allow:
        for r in [*self.prepend, *self.cron]:
            re.compile(r.pattern)
        return self


class IocFile(_Strict):
    version: Literal[1]
    updated: date
    iocs: list[Ioc]
    allow: Allow

    def allowed_pth(self, name: str) -> bool:
        return any(fnmatch.fnmatch(name, a.name) for a in self.allow.pth)

    def allowed_prepend(self, path: str) -> bool:
        return any(re.search(a.pattern, path) for a in self.allow.prepend)

    def allowed_cron(self, command: str) -> bool:
        return any(re.search(a.pattern, command) for a in self.allow.cron)

    def of_type(self, *types: str) -> list[Ioc]:
        return [i for i in self.iocs if i.type in types]


# ------------------------------------------------------------------ panels


class VersionFile(_Strict):
    path: str
    regex: str | None = None

    @field_validator("regex")
    @classmethod
    def _compiles(cls, v: str | None) -> str | None:
        if v is not None and re.compile(v).groups < 1:
            raise ValueError(tr(f"в regex нет группы с версией: {v}", f"regex has no version capture group: {v}"))
        return v


class Panel(_Strict):
    id: str = Field(pattern=r"^[a-z0-9_-]+$")
    name: str
    kind: Literal["panel", "tool"]
    detect: list[str] = Field(default_factory=list)
    version_files: list[VersionFile] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    url_paths: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    source: str | list[str]
    checked: date

    @field_validator("source")
    @classmethod
    def _urls(cls, v: str | list[str]) -> str | list[str]:
        for u in [v] if isinstance(v, str) else v:
            if not u.startswith("https://"):
                raise ValueError(tr(f"источник панели — не URL: {u}", f"panel source is not a URL: {u}"))
        return v

    @model_validator(mode="after")
    def _something(self) -> Panel:
        if not (self.detect or self.url_paths):
            raise ValueError(
                tr(
                    f"{self.id}: нечем определить установку (detect или url_paths)",
                    f"{self.id}: no detection criteria specified (detect or url_paths)",
                )
            )
        return self


class UnconfirmedPanel(_Strict):
    """Known panel whose install path no official source confirmed: listed so the gap is visible, never matched."""

    id: str
    name: str
    ports: list[int] = Field(default_factory=list)
    missing: str
    missing_en: str | None = None
    source: str | list[str] | None = None
    checked: date


class PanelsFile(_Strict):
    version: Literal[1]
    updated: date
    panels: list[Panel]
    unconfirmed: list[UnconfirmedPanel] = Field(default_factory=list)


# ------------------------------------------------------------------ PHP bulletin mitigations (PHP-05)

_PHP_SRC = re.compile(r"^https://github\.com/php/php-src/security/advisories/GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$")
_BRANCH = re.compile(r"^\d+\.\d+$")


def _upstream(version: str) -> tuple[int, ...] | None:
    """'8.3.12', '8.3.12-1+deb.sury.org+1', '8.3.12RC1' → (8, 3, 12); None if not an upstream x.y.z."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version.strip())
    return tuple(int(x) for x in m.groups()) if m else None


class PhpSetting(_Strict):
    key: str = Field(pattern=r"^[a-z0-9_.]+$")
    safe: str  # value that applies the measure, as php -i prints it after normalisation (0/1)
    module: str | None = None  # the measure matters only when this extension is loaded
    branches: list[str] = Field(default_factory=list)  # empty: every branch
    why: str = Field(min_length=10)
    why_en: str | None = None

    def applies_to(self, branch: str) -> bool:
        return not self.branches or branch in self.branches


class PhpMitigation(_Strict):
    id: str = Field(pattern=r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$")
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    severity: Literal["critical", "high", "medium", "low"]
    summary: str = Field(min_length=10)
    summary_en: str | None = None
    introduced: str | None = None  # first upstream version introducing the bug (older branches are unaffected)
    fixed: dict[str, str]  # supported branch → first upstream release with the fix
    sapis: list[Literal["fpm-fcgi", "apache2handler"]]
    settings: list[PhpSetting] = Field(min_length=1)
    partial: str | None = None
    partial_en: str | None = None
    source: str
    source_date: date
    checked: date

    @field_validator("source")
    @classmethod
    def _primary(cls, v: str) -> str:
        if not _PHP_SRC.match(v):
            raise ValueError(tr(f"источник не бюллетень php-src: {v}", f"source is not a php-src advisory: {v}"))
        return v

    @model_validator(mode="after")
    def _consistent(self) -> PhpMitigation:
        if not self.source.endswith(self.id):
            raise ValueError(
                tr(
                    f"{self.id}: ссылка ведёт на другой бюллетень",
                    f"{self.id}: source URL points to a different advisory",
                )
            )
        if self.introduced is not None and _upstream(self.introduced) is None:
            raise ValueError(
                tr(
                    f"{self.id}: неверная версия introduced {self.introduced}",
                    f"{self.id}: invalid introduced version {self.introduced}",
                )
            )
        for b, v in self.fixed.items():
            if not _BRANCH.match(b) or _upstream(v) is None or not v.startswith(b + "."):
                raise ValueError(tr(f"{self.id}: ветка {b} → {v}", f"{self.id}: branch {b} → {v}"))
        return self

    def upstream_affected(self, version: str) -> bool | None:
        """By the upstream version (sury, Remi, own build): True/False; None when the branch is not in the
        advisory and older than every listed one (end of life: the builder may have backported the fix)."""
        v = _upstream(version)
        if v is None:
            return None
        if self.introduced is not None:
            intro = _upstream(self.introduced)
            if intro is not None and v < intro:
                return False
        fix = self.fixed.get(f"{v[0]}.{v[1]}")
        if fix is not None:
            return v < (_upstream(fix) or v)
        listed = sorted(_upstream(f) or () for f in self.fixed.values())
        return None if listed and v < listed[0] else False


class PhpMitigationsFile(_Strict):
    version: Literal[1]
    updated: date
    mitigations: list[PhpMitigation]

    def by_cve(self, cve: str) -> PhpMitigation | None:
        return next((m for m in self.mitigations if m.cve == cve), None)


# ------------------------------------------------------------------ loading

FILES = {"bitrix-advisories.yaml": BitrixFile, "iocs.yaml": IocFile, "panels.yaml": PanelsFile,
         "php-mitigations.yaml": PhpMitigationsFile}  # fmt: skip


def _read(name: str) -> dict:
    text = resources.files("brodefender.data").joinpath(name).read_text(encoding="utf-8")
    return yaml.safe_load(text) or {}


@cache
def bitrix() -> BitrixFile:
    return BitrixFile.model_validate(_read("bitrix-advisories.yaml"))


@cache
def iocs() -> IocFile:
    return IocFile.model_validate(_read("iocs.yaml"))


@cache
def panels() -> PanelsFile:
    return PanelsFile.model_validate(_read("panels.yaml"))


@cache
def php_mitigations() -> PhpMitigationsFile:
    return PhpMitigationsFile.model_validate(_read("php-mitigations.yaml"))


def validate_all() -> dict[str, str | None]:
    """File name → None if valid, else the first error (short)."""
    out: dict[str, str | None] = {}
    for name, model in FILES.items():
        try:
            model.model_validate(_read(name))
            out[name] = None
        except (OSError, yaml.YAMLError, ValidationError) as e:
            out[name] = str(e).splitlines()[0] if not isinstance(e, ValidationError) else str(e)[:2000]
    return out
