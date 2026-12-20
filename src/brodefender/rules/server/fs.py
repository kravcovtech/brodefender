"""FS: files, permissions, backups (catalog section 6, plan task 4.6)."""

from __future__ import annotations

import re
from collections.abc import Iterable

from brodefender.collector import BACKUP_TOOLS
from brodefender.i18n import tr
from brodefender.models import Area, Priority
from brodefender.rules.base import Outcome, RuleMeta, register
from brodefender.rules.server.facts import ServerFacts, cmd, cron_jobs, finding, need, not_checked
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.nginx import handling
from brodefender.rules.server.pnl import detected
from brodefender.rules.server.srv import SERVER, ServerRule

SECRET_FILES = re.compile(r"(?:^|/)(?:\.env(?:\.[\w.-]+)?|wp-config\.php|\.settings\.php|dbconn\.php|"
                          r"local_settings\.py)$")  # fmt: skip


def _mode(m: str) -> int:
    try:
        return int(m, 8)
    except ValueError:
        return 0


@register
class SecretsWorldReadable(ServerRule):
    meta = RuleMeta(
        id="FS-01", area=Area.FS, title="Файл с секретами читается всеми", priority=Priority.P1,
        fp_guards=("на сервере нет других пользователей с shell, кроме владельца и root",),
        sources=("Linux Filesystem Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "webroot_tree", "passwd"):
            yield cov
            return
        hits = [(rel, mode, owner) for kind, mode, owner, _s, rel in sf.tree
                if kind == "f" and SECRET_FILES.search(rel) and _mode(mode) & 0o004]  # fmt: skip
        if not hits:
            return
        owners = {o.split(":")[0] for _r, _m, o in hits}
        others = [u.name for u in sf.users if u.can_login and u.uid != 0 and u.name not in owners]
        if not others:
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr("других пользователей с shell нет", "no other users with a login shell"),
                path=hits[0][0],
            )
            return
        root = sf.web_root or ""
        yield finding(
            self.meta, sf,
            title=tr(
                "Файлы с паролями и ключами читаются любым пользователем сервера",
                "Files containing passwords and keys are world-readable by any server user",
            ),
            path=f"{root}/{hits[0][0]}",
            evidence=[
                cmd(f"find {root} -printf '%m %u:%g %P'", "\n".join(f"{m} {o} {r}" for r, m, o in hits[:10])),
                cmd(
                    "/etc/passwd",
                    tr("пользователи с shell: ", "users with login shell: ") + ", ".join(others[:10]),
                ),
            ],
            scenario=tr(
                "Любой другой пользователь сервера (или взломанный сайт соседа) читает пароль БД и ключи "
                "приложения и получает доступ к данным сайта.",
                "Any other local server user (or a compromised neighbouring site) can read the DB password and "
                "application keys and gain access to the site's data.",
            ),
            fix=[
                tr(
                    "Закройте файлы от остальных: `chmod 640 <файл>` и группа — группа пула FPM (или `chmod 600`, "
                    "если PHP работает от владельца).",
                    "Restrict file permissions from other users: `chmod 640 <file>` with the FPM pool's group "
                    "(or `chmod 600` if PHP runs as the file owner).",
                ),
                tr(
                    "Проверьте, что сайт после смены прав открывается.",
                    "Verify that the site still opens properly after changing permissions.",
                ),
            ],
            snippet="chmod 640 " + " ".join(f"{root}/{r}" for r, _m, _o in hits[:5]),
            risks=tr(
                "Если пул FPM не в группе файла, сайт не прочитает конфиг — проверьте группу до смены прав.",
                "If the FPM pool is not in the file's group, the site will fail to read its config — verify group ownership first.",
            ),
            verify=tr(
                "`stat -c '%a %U:%G' <файл>` → 640 (или 600).",
                "`stat -c '%a %U:%G' <file>` → 640 (or 600).",
            ),
        )  # fmt: skip


@register
class DumpsInDocroot(ServerRule):
    meta = RuleMeta(
        id="FS-03", area=Area.FS, title="Бэкапы, дампы, архивы в document root", priority=Priority.P2,
        fp_guards=("файл вне document root",
                   "снаружи 403/404 (один GET на каждый сайт цели); отдаётся снаружи — это EXT-03 (P0), не FS-03",
                   "без внешней проверки файл, закрытый конфигурацией, — P2 с пометкой «закрыт конфигурацией»"),
        sources=("Linux Filesystem Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "webroot_dumps"):
            yield cov
            return
        rows = [r.split("\t") for r in sf.text("webroot_dumps").splitlines() if r.strip()]
        if not rows:
            return
        root = sf.web_root or ""
        files = [(f"{root}/{r[0]}", r[1] if len(r) > 1 else "?") for r in rows]
        if sf.status("nginx") == "missing":
            servers = []
        elif cov := need(self.meta, sf, "nginx"):
            yield not_checked(
                self.meta,
                tr(
                    f"найдены архивы в каталоге сайта ({len(files)}); document root не определён: {cov.reason}",
                    f"archives found in the site directory ({len(files)}); document root undetermined: {cov.reason}",
                ),
            )
            return
        else:
            servers = sf.site_servers()
        if not servers:
            yield not_checked(
                self.meta,
                tr(
                    f"найдены архивы в каталоге сайта ({len(files)}); document root по nginx "
                    "не определён (Apache не читается)",
                    f"archives found in the site directory ({len(files)}); document root undetermined from nginx "
                    "(Apache config not readable)",
                ),
            )
            return
        served = []
        for path, size in files:
            for server, docroot in servers:
                if not path.startswith(docroot + "/"):
                    continue
                uri = path[len(docroot) :]
                h = handling(server, uri)
                if h.kind in ("static", "unknown", "denied"):
                    # a config deny silences the rule only after the external GET of stage 6 (catalog FS-03)
                    how = {
                        "static": tr("nginx отдаёт статически", "served statically by nginx"),
                        "unknown": tr("обработка не определена", "request handling undetermined"),
                        "denied": tr(
                            f"закрыт конфигурацией ({h.where.split(': ')[-1]}), снаружи не проверено",
                            f"blocked by config ({h.where.split(': ')[-1]}), not verified externally",
                        ),
                    }[h.kind]
                    served.append((path, size, uri, how))
                break
        if not served:
            return
        ext = sf.external
        if ext is not None and ext.probe_sites():
            left = []
            for item in served:
                state = external_state(ext, item[2])
                if state == "served":
                    continue  # EXT-03 reports it as P0 with this server path
                if state == "closed":
                    yield supp(
                        self.meta,
                        sf,
                        "fp_guard",
                        tr(f"{item[2]}: снаружи 403/404 — закрыт", f"{item[2]}: 403/404 externally — blocked"),
                        path=item[0],
                    )
                    continue
                left.append(item)
            served = left
            if not served:
                return
        yield finding(
            self.meta, sf,
            title=tr(
                f"В document root лежат дампы и архивы ({len(served)})",
                f"Dumps and archives present in document root ({len(served)})",
            ),
            path=served[0][0],
            evidence=[
                cmd(
                    f"find {root} -type f -name '*.sql' …",
                    "\n".join(
                        tr(f"{p} ({s} байт) → {u}: {how}", f"{p} ({s} bytes) → {u}: {how}")
                        for p, s, u, how in served[:10]
                    ),
                )
            ],
            scenario=tr(
                "Архив или дамп в каталоге сайта скачивается по прямой ссылке: база с пользователями, пароли "
                "из конфигов, исходники. Снаружи отдача не подтверждена — иначе это EXT-03 (P0).",
                "An archive or database dump inside the site directory can be downloaded by direct URL: user "
                "databases, config passwords, source code. External download was not confirmed — otherwise EXT-03 (P0).",
            ),
            fix=[
                tr(
                    "Перенесите файлы за пределы document root (например, в /var/backups с правами 600) или удалите.",
                    "Move the files outside the document root (e.g. to /var/backups with mode 600) or delete them.",
                ),
                tr(
                    "Настройте бэкапы так, чтобы они писали вне каталога сайта.",
                    "Configure backups to write outside the web root directory.",
                ),
            ],
            risks=tr(
                "Убедитесь, что файл не нужен сайту (например, импорт), прежде чем удалять.",
                "Verify that the file is not needed by the site (e.g. an import file) before deleting it.",
            ),
            verify=tr(
                f"`curl -I https://<сайт>{served[0][2]}` → 404; `find {root} -name '*.sql'` пусто.",
                f"`curl -I https://<site>{served[0][2]}` → 404; `find {root} -name '*.sql'` returns nothing.",
            ),
        )  # fmt: skip


_TOOL = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(t).replace(r"\ ", r"\s+") for t in BACKUP_TOOLS)
                   + r")(?![\w-])|\btar\s+-?[a-zA-Z]*c", re.I)  # fmt: skip
_REMOTE = re.compile(r"\brclone\s+(?:copy|sync|move|copyto)\b|\baws\s+s3\b|\bs3cmd\b|\bgsutil\b|\bazcopy\b|\bb2\s|"
                     r"\bscp\s|\bsftp\b|\blftp\b|\bcurl\b[^|;]*(?:-T|--upload-file)|\|\s*ssh\b|"
                     r"\brsync\b[^|;]*\s[\w.-]+@?[\w.-]+:|\brsync\b[^|;]*rsync://|"
                     r"\brestic\b[^|;]*(?:-r|--repo)\s+(?:s3|sftp|rest|b2|azure|gs|swift|rclone):|"
                     r"\bborg\b[^|;]*(?:ssh://|\s[\w.-]+@[\w.-]+:)|\bduplicity\b[^|;]*\w+://", re.I)  # fmt: skip
_TIMER = re.compile(r"backup|restic|borg|duplicity|rsnapshot|bacula|bareos|urbackup|snapshot", re.I)
_AGENTS = ("acronis", "cdp-agent", "r1soft", "veeamagent", "veeam", "jetbackup", "bacula-fd", "bareos-fd", "urbackupclientbackend")  # fmt: skip
_OS_INTERNAL = ("dpkg-db-backup",)


def external_state(ext, uri: str) -> str:
    """'served' (EXT-03 signature), 'closed' (403/404 or soft-404 on every probed site) or 'unknown'."""
    from brodefender.rules.ext.files import RANGE, signature

    states = []
    for site in ext.probe_sites():
        r = site.get(uri, RANGE)
        if r.status in (200, 206) and signature(r.body) and not site.soft404(r, uri):
            return "served"
        states.append(r.status in (401, 403, 404, 410) or (r.ok and site.soft404(r, uri)))
    return "closed" if states and all(states) else "unknown"


def backup_signs(sf: ServerFacts) -> tuple[list[str], list[str], list[str]]:
    """(job commands with backup tools, other signs without a known destination, notes on what was not read)."""
    jobs, other, unread = [], [], []
    for name in ("cron", "user_crontabs"):
        if sf.ok(name):
            jobs += [f"{src}: {line}" for src, line in cron_jobs(sf.text(name)) if _TOOL.search(line)]
        else:
            unread.append(f"{name}: {sf.status(name)}")
    src = "/etc/cron.*"
    for line in sf.text("cron_scripts").splitlines():
        if line.startswith("# "):
            src = line[2:]
        elif _TOOL.search(line):
            jobs.append(f"{src}: {line.strip()}")
    for line in sf.text("timers").splitlines():
        unit = next((w for w in line.split() if w.endswith(".timer")), "")
        if unit and _TIMER.search(unit) and not any(x in unit for x in _OS_INTERNAL):
            other.append(tr(f"таймер {unit}", f"timer {unit}"))
    for line in sf.text("backups_found").splitlines():
        if line.strip():
            other.append(tr("свежий архив ", "recent archive ") + line.split("\t")[0])
    procs = {p.split()[-1].lower() for p in sf.text("procs").splitlines() if p.split()}
    other += [tr(f"агент {a}", f"agent {a}") for a in _AGENTS if any(p.startswith(a) for p in procs)]
    other += [
        tr(
            f"панель {p.name} (настройки бэкапа панели не читаются)",
            f"panel {p.name} (panel backup settings are not read)",
        )
        for p in detected(sf)
        if p.kind == "panel"
    ]
    return jobs, other, unread


@register
class NoBackups(ServerRule):
    meta = RuleMeta(
        id="FS-06", area=Area.FS, title="Бэкапов нет", priority=Priority.P1,
        fp_guards=("найден признак бэкапа: cron/таймер с утилитой бэкапа, свежий архив вне docroot, агент хостера, "
                   "панель с бэкапами",
                   "без root crontab пользователей не читаются — «Охват»"),
        sources=("Linux Filesystem Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        jobs, other, unread = backup_signs(sf)
        if jobs or other:
            return
        if unread or not sf.as_root:
            yield not_checked(
                self.meta,
                tr(
                    "признаков бэкапа не найдено, но прочитано не всё: ",
                    "no backup signs found, but not all sources were read: ",
                )
                + "; ".join(
                    unread
                    or [
                        tr(
                            "нет root: /root и чужие каталоги не просмотрены",
                            "no root: /root and other users' directories were not inspected",
                        )
                    ]
                ),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr("На сервере нет признаков резервного копирования", "No signs of backups found on the server"),
            evidence=[
                cmd(
                    "cat /etc/crontab /etc/cron.d/* /var/spool/cron/*; systemctl list-timers",
                    tr("нет заданий с ", "no jobs using ") + ", ".join(BACKUP_TOOLS[:8]) + " …",
                ),
                cmd(
                    "find /var/backups /backup /root /home /srv -mtime -14",
                    tr("свежих архивов и дампов нет", "no recent archives or dumps"),
                ),
            ],
            scenario=tr(
                "Шифровальщик, ошибка деплоя или удаление базы — и восстановить сайт не из чего.",
                "Ransomware, a bad deploy, or an accidental database drop leaves nothing to restore the site from.",
            ),
            fix=[
                tr(
                    "Настройте ежедневный бэкап файлов сайта и дампа БД (restic, borg, панель хостинга или бэкапы "
                    "провайдера).",
                    "Configure daily backups of site files and database dumps (restic, borg, hosting panel, or "
                    "provider backups).",
                ),
                tr(
                    "Храните копии вне сервера и проверьте восстановление на тестовой машине.",
                    "Store backups off-server and verify restoration on a test machine.",
                ),
                tr(
                    "Если хостер уже делает снапшоты сервера — примите риск через accept_risk с указанием этого.",
                    "If the hosting provider already takes server snapshots, record this via accept_risk.",
                ),
            ],
            risks=tr(
                "Бэкап с паролями БД — секрет: шифруйте и ограничьте доступ.",
                "A backup containing DB passwords is a secret: encrypt it and restrict access.",
            ),
            verify=tr(
                "Повторный аудит находит задание бэкапа; пробное восстановление прошло.",
                "Re-run audit detects the backup job; a test restore succeeds.",
            ),
        )  # fmt: skip


@register
class LocalOnlyBackups(ServerRule):
    meta = RuleMeta(
        id="FS-07", area=Area.FS, title="Бэкапы только на том же сервере", priority=Priority.P2,
        fp_guards=("в заданиях есть выгрузка (rclone, s3, rsync/scp на другой хост, restic/borg на удалённый "
                   "репозиторий)",
                   "назначение бэкапа неизвестно (таймер, агент, панель) — «Охват»"),
        sources=("Linux Filesystem Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        jobs, other, _unread = backup_signs(sf)
        if not jobs and not other:
            return
        if any(_REMOTE.search(j) for j in jobs):
            return
        if other:
            yield not_checked(
                self.meta,
                tr("назначение бэкапа не определено: ", "backup destination undetermined: ") + "; ".join(other[:5]),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr("Резервные копии остаются на том же сервере", "Backups are stored only on the same server"),
            evidence=[cmd("cron", "\n".join(jobs[:10]))],
            scenario=tr(
                "Взлом с удалением данных, шифровальщик или отказ диска уничтожает и сайт, и его бэкапы.",
                "A destructive compromise, ransomware, or disk failure destroys both the site and its backups.",
            ),
            fix=[
                tr(
                    "Добавьте выгрузку копий во внешнее хранилище (rclone/restic в S3-совместимое, rsync на другой "
                    "сервер) с отдельными учётными данными только на запись.",
                    "Add off-server upload (rclone/restic to S3-compatible storage, or rsync to another server) "
                    "using dedicated write-only/append-only credentials.",
                ),
                tr(
                    "Проверьте восстановление из внешней копии.",
                    "Test restoring from the external backup copy.",
                ),
            ],
            risks=tr(
                "Ключ доступа к хранилищу на сервере не должен позволять удалять старые копии.",
                "The storage key on the server should not permit deleting older backups.",
            ),
            verify=tr(
                "В задании бэкапа есть шаг выгрузки; копия видна во внешнем хранилище.",
                "The backup job includes an upload step; the backup appears in external storage.",
            ),
        )  # fmt: skip


DEFERRED: dict[str, str] = {}  # FS-02, FS-04, FS-05 are confirmed by the EXT rules (rules/ext/__init__.py)
DEFERRED_EN: dict[str, str] = {}
