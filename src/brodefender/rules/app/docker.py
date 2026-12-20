"""CODE-13: read-only Dockerfile and docker-compose.yml security checks (EOL base images, privileged, secrets)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath

from brodefender.apps import leaks
from brodefender.i18n import tr
from brodefender.models import Area, Priority
from brodefender.rules.app.view import AppView, app_view, feed_ev, file_ev, finding, suppressed
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.vulndata import upstream

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.I | re.M)
_IMAGE_RE = re.compile(r"^\s*image:\s*[\"']?([^\s\"'#]+)[\"']?", re.I | re.M)
_PRIVILEGED_RE = re.compile(r"^\s*privileged:\s*true\b", re.I | re.M)
_ENV_ARG_RE = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Z0-9_]+)\s*(?:=|\s+)\s*[\"']?([^\"'\s#]+)[\"']?", re.I | re.M)

_IMAGE_TO_EOL: dict[str, tuple[str, str]] = {
    "php": ("php", "PHP"),
    "node": ("nodejs", "Node.js"),
    "python": ("python", "Python"),
    "nginx": ("nginx", "nginx"),
    "httpd": ("apache", "Apache HTTPd"),
    "postgres": ("postgresql", "PostgreSQL"),
    "mysql": ("mysql", "MySQL"),
    "mariadb": ("mariadb", "MariaDB"),
    "redis": ("redis", "Redis"),
    "mongo": ("mongodb", "MongoDB"),
    "alpine": ("alpine", "Alpine Linux"),
    "ubuntu": ("ubuntu", "Ubuntu"),
    "debian": ("debian", "Debian"),
}

_SENSITIVE_VAR = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY)", re.I)
_PLACEHOLDER = re.compile(r"^(?:\$\{?|\<|changeme|example|placeholder|dummy|test|your[_-]|xxx|123456)", re.I)


def _docker_files(v: AppView) -> tuple[list[str], list[str]]:
    dockerfiles: list[str] = []
    compose: list[str] = []
    for rel in v.files():
        name = PurePosixPath(rel).name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            dockerfiles.append(rel)
        elif name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            compose.append(rel)
    return sorted(dockerfiles), sorted(compose)


def _parse_image_ref(raw: str) -> tuple[str, str] | None:
    if "$" in raw or raw.lower() == "scratch":
        return None
    ref = raw.split("@", 1)[0]
    if ":" not in ref:
        return None
    repo, tag = ref.rsplit(":", 1)
    base = repo.rsplit("/", 1)[-1].lower()
    m = re.match(r"^v?(\d+(?:\.\d+)*)", tag)
    if not m:
        return None
    return base, m.group(1)


@register
class DockerSecurity(Rule):
    meta = RuleMeta(
        id="CODE-13", area=Area.CODE, title="Опасная конфигурация или устаревший базовый образ Docker",
        priority=Priority.P1,
        fp_guards=("базовые образы поддерживаемых веток по endoflife.date и без privileged/секретов — молчит",
                   "значения-заглушки и ссылки на переменные ${...} в ENV/ARG игнорируются"),
        sources=("OWASP Container Security",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        dfs, comps = _docker_files(app_view(ctx))
        return bool(dfs or comps)

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        v = app_view(ctx)
        dfs, comps = _docker_files(v)
        for rel in dfs:
            text = v.read(rel) or ""
            yield from self._check_images(v, rel, _FROM_RE.findall(text))
            yield from self._check_env_secrets(v, rel, text)
        for rel in comps:
            text = v.read(rel) or ""
            yield from self._check_images(v, rel, _IMAGE_RE.findall(text))
            if _PRIVILEGED_RE.search(text):
                yield finding(
                    self.meta,
                    v,
                    title=tr(
                        f"Контейнер с privileged: true в {rel}",
                        f"Container running with privileged: true in {rel}",
                    ),
                    priority=Priority.P1,
                    path=rel,
                    component="docker-compose",
                    evidence=[file_ev(v, rel, "privileged: true")],
                    scenario=tr(
                        "Режим privileged отключает изоляцию контейнера и фактически даёт root-доступ к хосту.",
                        "Privileged mode disables container isolation and effectively grants root access to the host.",
                    ),
                    fix=[
                        tr(
                            f"Уберите `privileged: true` из {rel} и выдайте только минимально нужные Linux capabilities (`cap_add`).",
                            f"Remove `privileged: true` from {rel} and grant only the minimum required Linux capabilities (`cap_add`).",
                        )
                    ],
                    risks=tr(
                        "Если сервису требуется доступ к конкретному устройству, пробросьте его точечно через `devices:`.",
                        "If the service needs access to a specific device, mount it explicitly via `devices:`.",
                    ),
                    verify=tr(
                        f"В {rel} отсутствует `privileged: true`.",
                        f"`privileged: true` is absent from {rel}.",
                    ),
                )

    def _check_images(self, v: AppView, rel: str, refs: list[str]) -> Iterable[Outcome]:
        if v.bundle is None:
            return
        seen: set[tuple[str, str]] = set()
        for raw in refs:
            parsed = _parse_image_ref(raw)
            if parsed is None:
                continue
            img, ver = parsed
            mapped = _IMAGE_TO_EOL.get(img)
            if mapped is None or (img, ver) in seen:
                continue
            seen.add((img, ver))
            eol_slug, label = mapped
            eol = (getattr(v.bundle, "eol", None) or {}).get(eol_slug)
            if eol is None and hasattr(v.bundle, "eol_for"):
                eol = v.bundle.eol_for(eol_slug)
            if eol is None:
                continue
            cycle = eol.cycle_for(ver)
            if cycle is None or not cycle.is_eol:
                continue
            up = upstream.upstream_version(ver) or ver
            yield finding(
                self.meta,
                v,
                title=tr(
                    f"Устаревший базовый образ Docker {raw} ({label} {cycle.name} — EOL с {cycle.eol_from or '—'})",
                    f"End-of-life Docker base image {raw} ({label} {cycle.name} — EOL since {cycle.eol_from or '—'})",
                ),
                priority=Priority.P1,
                path=rel,
                component=f"docker:{img}",
                evidence=[
                    file_ev(v, rel, raw),
                    feed_ev(
                        "endoflife.date",
                        tr(
                            f"{label} {cycle.name}: поддержка закончилась {cycle.eol_from or '—'}; актуальная {cycle.latest or '—'}",
                            f"{label} {cycle.name}: end of life since {cycle.eol_from or '—'}; latest {cycle.latest or '—'}",
                        ),
                    ),
                ],
                scenario=tr(
                    f"Образ основан на снятой с поддержки ветке {label} {up}: в контейнер попадают неисправленные уязвимости.",
                    f"The image is based on an end-of-life {label} {up} branch: unpatched vulnerabilities are shipped inside the container.",
                ),
                fix=[
                    tr(
                        f"Обновите базовый образ `{raw}` в {rel} на поддерживаемую LTS/актуальную ветку {label}.",
                        f"Update base image `{raw}` in {rel} to a supported LTS/current {label} branch.",
                    )
                ],
                risks=tr(
                    "После смены базового образа проверьте сборку зависимостей и совместимость на staging.",
                    "After changing the base image, verify dependency builds and compatibility on staging.",
                ),
                verify=tr(
                    f"Повторный аудит: все образы в {rel} используют поддерживаемые ветки.",
                    f"Re-run audit: all images in {rel} use supported branches.",
                ),
                refs=[f"https://endoflife.date/{eol_slug}"],
            )

    def _check_env_secrets(self, v: AppView, rel: str, text: str) -> Iterable[Outcome]:
        hits: list[str] = []
        for m in _ENV_ARG_RE.finditer(text):
            key, val = m.group(1), m.group(2)
            if not _SENSITIVE_VAR.search(key):
                continue
            if len(val) < 8 or _PLACEHOLDER.match(val) or leaks.placeholder(val):
                yield suppressed(
                    self.meta,
                    v,
                    "fp_guard",
                    tr(f"{rel}: {key} — заглушка/переменная", f"{rel}: {key} — placeholder/variable"),
                    rel,
                    "docker",
                )
                continue
            hits.append(f"{key}=***")
        if hits:
            yield finding(
                self.meta,
                v,
                title=tr(
                    f"Секрет зашит в ENV/ARG в {rel} ({len(hits)})",
                    f"Hardcoded secret in ENV/ARG in {rel} ({len(hits)})",
                ),
                priority=Priority.P1,
                path=rel,
                component="dockerfile",
                evidence=[file_ev(v, rel, "\n".join(hits[:5]))],
                scenario=tr(
                    "Переменные ENV и ARG сохраняются в слоях Docker-образа (`docker history` / `docker inspect`) "
                    "и доступны любому, кто получил доступ к образу.",
                    "ENV and ARG variables are persisted in Docker image layers (`docker history` / `docker inspect`) "
                    "and exposed to anyone with access to the image.",
                ),
                fix=[
                    tr(
                        f"Удалите секреты из ENV/ARG в {rel}; передавайте их при запуске через Docker secrets или env-файл вне образа, "
                        "а для этапа сборки используйте `RUN --mount=type=secret,...`.",
                        f"Remove secrets from ENV/ARG in {rel}; inject them at runtime via Docker secrets or an external env file, "
                        "and use `RUN --mount=type=secret,...` during build.",
                    )
                ],
                risks=tr(
                    "Не забудьте ротировать уже попавшие в образ и историю git секреты.",
                    "Be sure to rotate any secrets already committed to the image or git history.",
                ),
                verify=tr(
                    f"В {rel} нет литеральных значений секретов в ENV/ARG.",
                    f"No literal secret values remain in ENV/ARG in {rel}.",
                ),
            )
