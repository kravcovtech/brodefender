"""IOC-05…IOC-10, IOC-12…IOC-14 and SRV-08: persistence, processes, privileges, traces (plan tasks 7.2, 7.3)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime

from brodefender.i18n import tr, tr_field
from brodefender.models import Area, Priority
from brodefender.rules.base import AuditContext, Outcome, RuleMeta, register
from brodefender.rules.ioc.common import IOC_FLAG, ev, incident, service_accounts, web_users
from brodefender.rules.ioc.files import IocRule
from brodefender.rules.server.facts import ServerFacts, cmd, cron_jobs, finding, need, not_checked
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.srv import SERVER
from brodefender.vulndata.refdata import iocs

# ------------------------------------------------------------------ IOC-05 cron

_CRON_BAD = (
    ("загрузка из сети в интерпретатор", "remote download piped to interpreter",
     re.compile(r"\b(?:curl|wget|fetch)\b[^;&]*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|"
                r"\b(?:curl|wget)\b[^;&]*\|\s*(?:python\d?|perl|php|ruby)\b", re.I)),
    ("декодирование base64 в команду", "base64-decoded payload execution",
     re.compile(r"\bbase64\s+(?:-d|--decode)\b", re.I)),
    ("код в командной строке интерпретатора", "inline code passed to interpreter",
     re.compile(r"\b(?:python\d?(?:\.\d+)?\s+-c|perl\s+-e|php\s+-r)\s", re.I)),
    ("запуск из временного каталога", "execution from temporary directory",
     re.compile(r"(?:^|[\s;&|(])(?:/tmp|/dev/shm|/var/tmp)/\S+", re.I)),
)  # fmt: skip
_CRON_LIKELY = re.compile(r"\b(?:curl|wget)\b[^;|]*\s(?:-o|-O|--output)\s*\S*(?:/tmp|/dev/shm|/var/tmp)", re.I)


def cron_lines(sf: ServerFacts) -> list[tuple[str, str]]:
    lines = []
    for name in ("cron", "user_crontabs"):
        lines += cron_jobs(sf.text(name))
    src = "/etc/cron.*"
    for line in sf.text("cron_scripts").splitlines():
        if line.startswith("# "):
            src = line[2:]
        elif line.strip():
            lines.append((src, line.strip()))
    return lines


@register
class CronPersistence(IocRule):
    meta = RuleMeta(
        id="IOC-05", area=Area.IOC, title="Закрепление в cron", priority=Priority.P0,
        fp_guards=("команда из allow-list (wp-cron, агенты Битрикс, artisan schedule, certbot, logrotate)",
                   "обычный curl/wget без запуска загруженного (пинги мониторинга) — молчит"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        ref = iocs()
        for src, line in cron_lines(sf):
            if ref.allowed_cron(line):
                continue
            why = next((tr(k_ru, k_en) for k_ru, k_en, rx in _CRON_BAD if rx.search(line)), None)
            likely = why is None and bool(_CRON_LIKELY.search(line))
            if why is None and not likely:
                continue
            yield incident(
                self.meta, sf, ctx, path=src, likely=likely,
                title=tr(f"Подозрительное задание cron ({src})", f"Suspicious cron job ({src})"),
                evidence=[ev(
                    f"cat {src}",
                    f"{why or tr('загрузка во временный каталог', 'download into temporary directory')}:\n{line[:300]}",
                )],
                scenario=tr(
                    "Задание cron регулярно скачивает и запускает код: так взломщик возвращает доступ "
                    "после удаления веб-шелла и обновления сайта.",
                    "A cron job periodically fetches and executes code — attackers use this persistence mechanism "
                    "to regain access after web shells are deleted and the site is patched.",
                ),
            )  # fmt: skip
        if not sf.ok("user_crontabs"):
            yield not_checked(
                self.meta,
                tr(
                    f"crontab пользователей не прочитаны ({sf.status('user_crontabs')})",
                    f"user crontabs were not read ({sf.status('user_crontabs')})",
                ),
            )


# ------------------------------------------------------------------ IOC-06 SSH keys


@register
class ForeignSshKeys(IocRule):
    meta = RuleMeta(
        id="IOC-06", area=Area.IOC, title="Посторонние SSH-ключи", priority=Priority.P0,
        fp_guards=("ключи у пользователя, под которым владелец входит по SSH, и у обычных пользователей — не "
                   "сверяются (владельческих ключей BroDefender не знает) — «Охват»",),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "ssh_keys"):
            yield cov
            return
        service = service_accounts(sf)
        cur = None
        keys: dict[tuple[str, str], list[str]] = {}
        for line in sf.text("ssh_keys").splitlines():
            if line.startswith("@@keys "):
                _tag, user, mtime, path = line.split(" ", 3)
                cur = (user, path) if user in service else None
                if cur:
                    keys[cur] = [
                        f"mtime {datetime.fromtimestamp(int(mtime), UTC):%Y-%m-%d %H:%M}" if mtime.isdigit() else ""
                    ]
            elif cur and line.strip():
                keys[cur].append(line.strip()[:160])
        for (user, path), lines in keys.items():
            if len(lines) < 2:
                continue
            yield incident(
                self.meta, sf, ctx, path=path, component=user,
                title=tr(f"SSH-ключи у служебного пользователя {user}", f"SSH keys found for service account {user}"),
                evidence=[ev(f"cat {path}", "\n".join(lines[:8]))],
                scenario=tr(
                    f"У {user} (под ним работает веб-сервер) не должно быть входа по SSH: ключ, добавленный "
                    "через веб-шелл, даёт взломщику постоянный доступ к серверу.",
                    f"Service account {user} (used by the web server) should not have SSH access: an authorized key "
                    "planted via a web shell gives an attacker persistent remote access.",
                ),
            )  # fmt: skip
        if not sf.as_root:
            yield not_checked(
                self.meta,
                tr(
                    "без root домашние каталоги других пользователей не читаются",
                    "other users' home directories cannot be read without root",
                ),
            )


# ------------------------------------------------------------------ IOC-07 children of the web server

_WEB_PARENTS = re.compile(r"^(?:php-fpm\S*|php\d*-fpm\S*|apache2|httpd|nginx|node|uwsgi|gunicorn)$")
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat", "perl", "python", "python2",
                     "python3", "ruby", "telnet"})  # fmt: skip
_ALLOWED_CHILD = frozenset({"convert", "magick", "ffmpeg", "sendmail", "wkhtmltopdf", "git", "gs", "pdftotext",
                            "msmtp", "exim", "exim4", "postdrop", "unzip", "zip", "tar", "gzip", "identify", "optipng",
                            "jpegoptim", "cwebp", "mysqldump", "composer", "php"})  # fmt: skip


def procs(sf: ServerFacts) -> dict[int, tuple[int, str, str]]:
    out = {}
    for line in sf.text("procs").splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit():
            out[int(parts[0])] = (int(parts[1]), parts[2], parts[3].strip())
    return out


@register
class WebServerChildren(IocRule):
    meta = RuleMeta(
        id="IOC-07", area=Area.IOC, title="Процессы-потомки веб-сервера", priority=Priority.P0,
        fp_guards=("оболочка запускает известную утилиту (convert, ffmpeg, sendmail, wkhtmltopdf, git…)",),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "procs"):
            yield cov
            return
        table = procs(sf)
        children: dict[int, list[int]] = {}
        for pid, (ppid, _u, _c) in table.items():
            children.setdefault(ppid, []).append(pid)
        for pid, (ppid, user, comm) in sorted(table.items()):
            parent = table.get(ppid)
            if comm not in _SHELLS or parent is None or not _WEB_PARENTS.match(parent[2]):
                continue
            kids = [table[k][2] for k in children.get(pid, [])]
            if kids and all(k in _ALLOWED_CHILD for k in kids):
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(f"{comm} запускает {', '.join(kids)}", f"{comm} spawns {', '.join(kids)}"),
                    component=comm,
                )
                continue
            yield incident(
                self.meta, sf, ctx, component=comm,
                title=tr(
                    f"{parent[2]} запустил {comm} (pid {pid}, пользователь {user})",
                    f"{parent[2]} spawned {comm} (pid {pid}, user {user})",
                ),
                evidence=[ev("ps -eo pid,ppid,user,comm", f"{ppid} {parent[1]} {parent[2]}\n└ {pid} {user} {comm}"
                             + (f"\n  └ {', '.join(kids)}" if kids else ""))],
                scenario=tr(
                    "Веб-сервер или PHP запускает оболочку или сетевую утилиту — так работает веб-шелл "
                    "или обратное подключение после эксплуатации уязвимости.",
                    "The web server or PHP spawned a shell or networking utility — typical behavior of a web shell "
                    "or reverse shell following vulnerability exploitation.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ IOC-08 miners and C2

_KNOWN_RUNTIMES = re.compile(r"^(?:php|php-fpm|php\d|node|nginx|apache2|httpd|python|gunicorn|uwsgi|ruby|java|"
                             r"convert|magick|ffmpeg|wkhtmltopdf|mysqld|mariadbd|redis|memcached|postgres)", re.I)  # fmt: skip
MINER_PORTS = frozenset({3333, 4444, 5555, 7777, 14444, 14433, 45700})


@register
class MinerOrC2(IocRule):
    meta = RuleMeta(
        id="IOC-08", area=Area.IOC, title="Майнер или C2", priority=Priority.P0,
        fp_guards=("бинарь (deleted) у системных служб после обновления пакетов — не находка",
                   "высокая загрузка CPU у известного рантайма (php-fpm, node…) — не находка; у неизвестного — likely"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        webu = web_users(sf)
        table = procs(sf)
        for line in sf.text("procs_exe").splitlines():
            parts = line.split(" ", 2)
            if len(parts) < 3:
                continue
            pid, user, what = parts
            stratum = what == "@@stratum"
            yield incident(
                self.meta, sf, ctx, component=table.get(int(pid), (0, "", what))[2] if pid.isdigit() else what,
                title=(
                    tr("Процесс майнера (stratum+tcp в командной строке)", "Crypto-miner process (stratum+tcp in command line)")
                    if stratum
                    else tr(f"Процесс запущен из временного каталога: {what}", f"Process launched from temporary directory: {what}")
                ) + tr(f", пользователь {user}", f", user {user}"),
                evidence=[ev("readlink /proc/<pid>/exe; /proc/<pid>/cmdline", f"pid {pid} {user} {what}")],
                scenario=tr(
                    "Программы не запускают из /tmp и /dev/shm: это загруженный взломщиком бинарь — "
                    "майнер, бот или туннель управления.",
                    "Legitimate services are not executed from /tmp or /dev/shm: this is typically an attacker-dropped "
                    "binary such as a crypto-miner, bot, or command-and-control tunnel.",
                ),
            )  # fmt: skip
        for line in sf.text("procs_deleted").splitlines():
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[1].startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
                yield incident(
                    self.meta, sf, ctx, component=parts[1],
                    title=tr(
                        f"Процесс из удалённого файла во временном каталоге: {parts[1]}",
                        f"Process running from deleted file in temporary directory: {parts[1]}",
                    ),
                    evidence=[ev("readlink /proc/<pid>/exe", line)],
                    scenario=tr(
                        "Бинарь запущен и удалён, чтобы его не нашли на диске — приём вредоносных программ.",
                        "The executable was launched and unlinked from disk to evade inspection — a common malware technique.",
                    ),
                )  # fmt: skip
        pid_user = {pid: u for pid, (_pp, u, _c) in table.items()}
        for line in sf.text("conns").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            peer = parts[3]
            port = peer.rsplit(":", 1)[-1]
            m = re.search(r"pid=(\d+)", line)
            user = pid_user.get(int(m.group(1))) if m else None
            if port.isdigit() and int(port) in MINER_PORTS and (user in webu or user is None):
                yield incident(
                    self.meta, sf, ctx, component=peer,
                    title=tr(
                        f"Соединение на порт майнинг-пула или C2 ({peer})",
                        f"Connection to mining pool or C2 port ({peer})",
                    ),
                    evidence=[ev("ss -tnp state established", line.strip()[:200])],
                    likely=user is None,
                    scenario=tr(
                        "Соединение веб-процесса на порт пулов майнинга или панелей управления ботами.",
                        "A web process holds an established connection to a known mining-pool or botnet C2 port.",
                    ),
                )  # fmt: skip
        for line in sf.text("procs_cpu").splitlines():
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            _pid, _ppid, user, pcpu, etimes, comm = parts
            try:
                hot = float(pcpu) > 90 and int(etimes) > 300
            except ValueError:
                continue
            if hot and user in webu and not _KNOWN_RUNTIMES.match(comm):
                yield incident(
                    self.meta, sf, ctx, likely=True, component=comm,
                    title=tr(
                        f"Неизвестный процесс {comm} пользователя {user} занимает CPU {pcpu}%",
                        f"Unknown process {comm} owned by {user} is consuming {pcpu}% CPU",
                    ),
                    evidence=[ev("ps -eo pid,ppid,user,pcpu,etimes,comm --sort=-pcpu", line.strip())],
                    scenario=tr(
                        "Постоянная загрузка процессора неизвестным процессом веб-пользователя — типичный признак майнера.",
                        "Sustained high CPU usage by an unrecognized web-user process is a classic indicator of a crypto-miner.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ IOC-09 OS privileges


@register
class OsPrivileges(IocRule):
    meta = RuleMeta(
        id="IOC-09", area=Area.IOC, title="Привилегии ОС", priority=Priority.P0,
        fp_guards=("второй UID 0, непустой /etc/ld.so.preload и sudo для веб-пользователя не бывают штатными",),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        for u in sf.users:
            if u.uid == 0 and u.name != "root":
                yield incident(
                    self.meta, sf, ctx, component=u.name,
                    title=tr(f"Второй пользователь с UID 0: {u.name}", f"Additional UID 0 account: {u.name}"),
                    evidence=[ev("/etc/passwd", f"{u.name}: uid 0")],
                    scenario=tr(
                        "Учётная запись с правами root под другим именем — закладка для возврата.",
                        "An account with root privileges under another username is a classic persistence backdoor.",
                    ),
                )  # fmt: skip
        pre = [
            ln.strip() for ln in sf.text("ld_preload").splitlines() if ln.strip() and not ln.lstrip().startswith("#")
        ]
        if pre:
            yield incident(
                self.meta, sf, ctx, path="/etc/ld.so.preload",
                title=tr("Непустой /etc/ld.so.preload", "Non-empty /etc/ld.so.preload"),
                evidence=[ev("cat /etc/ld.so.preload", "\n".join(pre[:5]))],
                scenario=tr(
                    "Библиотека из ld.so.preload загружается в каждый процесс: так руткиты прячут "
                    "файлы и процессы и перехватывают пароли.",
                    "Libraries listed in /etc/ld.so.preload are injected into every process — userland rootkits "
                    "use this to hide files/processes and intercept credentials.",
                ),
            )  # fmt: skip
        webu = web_users(sf)
        for line in sf.text("sudoers").splitlines():
            s = line.strip()
            if not s or s.startswith(("#", "Defaults")):
                continue
            who = s.split()[0]
            if who in webu:
                yield incident(
                    self.meta, sf, ctx, component=who, path="/etc/sudoers",
                    title=tr(f"sudo для веб-пользователя {who}", f"sudo privileges granted to web user {who}"),
                    evidence=[ev("cat /etc/sudoers /etc/sudoers.d/*", s[:200])],
                    scenario=tr(
                        "Веб-шелл от имени этого пользователя сразу получает права root.",
                        "A web shell running as this user can immediately escalate to root.",
                    ),
                )  # fmt: skip
        if not sf.ok("sudoers"):
            yield not_checked(
                self.meta,
                tr(f"sudoers не прочитан ({sf.status('sudoers')})", f"sudoers was not read ({sf.status('sudoers')})"),
            )


# ------------------------------------------------------------------ IOC-10 CMS administrators


def newest_code_mtime(sf: ServerFacts) -> float | None:
    sec = sf.sec("webroot_tree")
    if sec is None:
        return None
    best = None
    for rec in sec.out.split(b"\0"):
        parts = rec.decode("utf-8", "replace").split(" ", 5)
        if len(parts) == 6 and parts[0] == "f" and parts[5].endswith((".php", ".py", ".js")):
            try:
                t = float(parts[4])
            except ValueError:
                continue
            best = t if best is None or t > best else best
    return best


@register
class NewCmsAdmins(IocRule):
    meta = RuleMeta(
        id="IOC-10", area=Area.IOC, title="Посторонние администраторы CMS", priority=Priority.P0,
        fp_guards=("администратор создан до последнего изменения кода сайта",
                   "это всегда likely: создать администратора может и владелец"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        st = ctx.facts.get("cms_state")
        admins = [("WordPress", "WordPress", "WordPress", a) for a in (getattr(st, "wp_admins", None) or [])]
        admins += [("Bitrix", "Битрикс", "Bitrix", a) for a in (getattr(st, "bx_admins", None) or [])]
        if not admins:
            return
        deploy = newest_code_mtime(sf)
        if deploy is None:
            yield not_checked(
                self.meta,
                tr(
                    "время последнего изменения кода неизвестно — администраторы не сверялись",
                    "last code modification time is unknown — CMS administrators were not checked",
                ),
            )
            return
        cutoff = datetime.fromtimestamp(deploy, UTC)
        for cms_id, cms_ru, cms_en, (login, registered) in admins:
            try:
                when = datetime.fromisoformat(registered.replace(" ", "T")).replace(tzinfo=UTC)
            except ValueError:
                continue
            if when <= cutoff:
                continue
            yield incident(
                self.meta, sf, ctx, likely=True, component=f"{cms_id}: {login}",
                title=tr(
                    f"Администратор {cms_ru} «{login}» создан после последнего изменения кода",
                    f"{cms_en} administrator '{login}' was created after the last code change",
                ),
                evidence=[ev(
                    tr(
                        "SELECT login, registered FROM users JOIN usermeta/b_user_group (только чтение)",
                        "SELECT login, registered FROM users JOIN usermeta/b_user_group (read-only)",
                    ),
                    tr(
                        f"{login}: зарегистрирован {when:%Y-%m-%d %H:%M}, код изменён последний раз {cutoff:%Y-%m-%d %H:%M}",
                        f"{login}: registered {when:%Y-%m-%d %H:%M}, code last modified {cutoff:%Y-%m-%d %H:%M}",
                    ),
                    kind="derived",
                )],
                scenario=tr(
                    "Взломщики создают себе администратора CMS, чтобы вернуться через обычный вход даже после "
                    "удаления веб-шелла.",
                    "Attackers create a rogue CMS administrator account to maintain access through the normal login "
                    "page even after web shells are removed.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ IOC-12 hiding traces


@register
class HiddenTraces(IocRule):
    meta = RuleMeta(
        id="IOC-12", area=Area.IOC, title="Сокрытие следов", priority=Priority.P0,
        fp_guards=("служба отключена и не включена — это отсутствие средства (DET), а не остановка",
                   "без systemd (контейнер) состояние служб не определяется — молчит"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        for line in sf.text("history").splitlines():
            if line.rstrip().endswith("/dev/null"):
                yield incident(
                    self.meta, sf, ctx, path=line.split(" -> ")[0],
                    title=tr("История команд перенаправлена в /dev/null", "Shell command history is redirected to /dev/null"),
                    evidence=[ev("readlink ~/.bash_history", line.strip())],
                    scenario=tr(
                        "История команд оболочки уничтожается — так скрывают действия на сервере.",
                        "Shell command history is being discarded — a common anti-forensics step to hide attacker activity.",
                    ),
                )  # fmt: skip
        for line in sf.text("agents").splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[0] in ("auditd", "wazuh-agent", "ossec") and parts[1] == "enabled" \
                    and parts[2] in ("inactive", "failed"):  # fmt: skip
                yield incident(
                    self.meta, sf, ctx, component=parts[0],
                    title=tr(
                        f"Агент журналирования {parts[0]} включён, но остановлен",
                        f"Logging agent {parts[0]} is enabled but stopped",
                    ),
                    evidence=[ev(f"systemctl is-enabled/is-active {parts[0]}", line.strip())],
                    scenario=tr(
                        "Остановка auditd или агента Wazuh — частый шаг взломщика перед действиями, "
                        "которые не должны попасть в журнал.",
                        "Stopping auditd or the Wazuh agent is a frequent attacker step before performing actions "
                        "they want to keep out of audit logs.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ IOC-13 crashes, IOC-14 IoC matches


@register
class RuntimeCrashes(IocRule):
    meta = RuleMeta(
        id="IOC-13", area=Area.IOC, title="Следы эксплуатации в логах рантайма", priority=Priority.P1,
        fp_guards=("единичное падение — молчит", "это всегда likely: падения бывают из-за ошибок расширений"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        lines = [ln.strip() for ln in sf.text("crashes").splitlines() if ln.strip()]
        if len(lines) < 2:
            return
        yield incident(
            self.meta, sf, ctx, likely=True,
            title=tr(
                f"Падения php-fpm/nginx с повреждением памяти ({len(lines)})",
                f"Memory-corruption crashes in php-fpm/nginx ({len(lines)})",
            ),
            evidence=[ev(
                tr(
                    "grep 'exited on signal 11|SIGSEGV|zend_mm_heap' логов php-fpm и nginx",
                    "grep 'exited on signal 11|SIGSEGV|zend_mm_heap' in php-fpm and nginx logs",
                ),
                "\n".join(ln[:200] for ln in lines[-5:]),
            )],
            scenario=tr(
                "Повторяющиеся SIGSEGV и «zend_mm_heap corrupted» сопровождают эксплуатацию "
                "уязвимостей повреждения памяти в PHP: сверьте время падений с запросами в логе.",
                "Repeated SIGSEGV and 'zend_mm_heap corrupted' errors often accompany exploitation of memory "
                "corruption bugs in PHP: correlate crash timestamps with web access logs.",
            ),
        )  # fmt: skip


_CONN_IP_RE = re.compile(r"(?:\[([0-9a-fA-F:]+)\]|(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})):\d+")


@register
class IocMatches(IocRule):
    meta = RuleMeta(
        id="IOC-14", area=Area.IOC, title="Совпадение с индикаторами компрометации (IoC)", priority=Priority.P0,
        fp_guards=("неверифицированные IoC из базового списка дают только likely",
                   "верифицированные C2-индикаторы Abuse.ch (CC0) подтверждаются при активном соединении"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        all_iocs = list(iocs().iocs)
        if sf.bundle is not None and hasattr(sf.bundle, "live_iocs"):
            all_iocs.extend(sf.bundle.live_iocs())
        ref = {i.value: i for i in all_iocs if i.type in ("ip", "domain")}
        ip_ref = {i.value.lower(): i for i in all_iocs if i.type == "ip"}
        hits: list[str] = []
        confirmed_c2 = False
        for line in sf.text("ioc_hits").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[1].strip() in ref:
                item = ref[parts[1].strip()]
                ctx_text = tr_field(item, "context")
                hits.append(
                    tr(
                        f"{parts[1].strip()}: {parts[0]} раз в access-логе — {ctx_text}",
                        f"{parts[1].strip()}: {parts[0]} hits in access log — {ctx_text}",
                    )
                )
        for line in sf.text("conns").splitlines():
            seen_line: set[str] = set()
            for m in _CONN_IP_RE.finditer(line):
                ip = (m.group(1) or m.group(2) or "").lower()
                if not ip or ip in seen_line:
                    continue
                item = ip_ref.get(ip)
                if item is None:
                    continue
                seen_line.add(ip)
                ctx_text = tr_field(item, "context")
                hits.append(
                    tr(
                        f"{item.value}: открытое соединение — {ctx_text}",
                        f"{item.value}: active connection — {ctx_text}",
                    )
                )
                if item.verified:
                    confirmed_c2 = True
        if hits:
            yield incident(
                self.meta, sf, ctx, likely=not confirmed_c2,
                title=tr(
                    f"Обращения или соединения с адресами из списка IoC ({len(hits)})",
                    f"Requests or connections involving known IoC addresses ({len(hits)})",
                ),
                evidence=[ev("grep -F <IoC> access.log; ss -tn", "\n".join(hits[:10]))],
                scenario=tr(
                    "Адреса и домены из базы индикаторов компрометации (включая Abuse.ch) обращались к сайту "
                    "или держат активное соединение с сервером: проверьте процессы и ответы на эти запросы.",
                    "IPs or domains from threat-intelligence feeds (including Abuse.ch) contacted the site or hold "
                    "an active connection to the server: inspect running processes and HTTP responses for these requests.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ SRV-08: noexec only together with IOC


@register
class TmpNoexec(IocRule):
    meta = RuleMeta(
        id="SRV-08", area=Area.SRV, title="/tmp, /dev/shm без noexec", priority=Priority.P2,
        fp_guards=("находка только вместе с признаком взлома (IOC): сама по себе — укрепление без сценария",),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if not ctx.facts.get(IOC_FLAG):
            return
        bad = [ln.split()[0] for ln in sf.text("mounts").splitlines() if ln.split() and "noexec" not in ln]
        if not bad:
            return
        yield finding(
            self.meta, sf,
            title=tr(
                f"{', '.join(bad)} без noexec при найденных признаках взлома",
                f"{', '.join(bad)} mounted without noexec alongside signs of compromise",
            ),
            evidence=[cmd("findmnt -no TARGET,OPTIONS /tmp /dev/shm", sf.text("mounts").strip())],
            scenario=tr(
                "Взломщик загружает бинарь во временный каталог и запускает его; noexec ломает этот шаг.",
                "Attackers frequently drop and execute binaries inside temporary directories; mounting with noexec blocks this step.",
            ),
            fix=[tr(
                "Смонтируйте /tmp и /dev/shm с `noexec,nosuid,nodev` (fstab или systemd tmp.mount).",
                "Mount /tmp and /dev/shm with `noexec,nosuid,nodev` (via /etc/fstab or systemd tmp.mount).",
            )],
            snippet="tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0",
            risks=tr(
                "Установщики, распаковывающие скрипты в /tmp, перестанут работать — задайте им TMPDIR.",
                "Installers that unpack and execute scripts in /tmp will fail — set a custom TMPDIR when running them.",
            ),
            verify=tr(
                "`findmnt -no OPTIONS /tmp` содержит noexec.",
                "`findmnt -no OPTIONS /tmp` includes noexec.",
            ),
        )  # fmt: skip
