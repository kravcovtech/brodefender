"""IOC-01…IOC-04, IOC-11: file signs of compromise (catalog section 11, plan tasks 7.1, 7.3).

Nothing is executed on the server: shells are found by ``grep`` lines, WordPress core by ``md5sum`` compared
with api.wordpress.org (spec С7 п. 13). Suspicious files are never changed or removed (spec С11).
"""

from __future__ import annotations

import contextlib
import posixpath
import re
from collections.abc import Iterable

from brodefender.apps import cms
from brodefender.i18n import tr
from brodefender.models import Area, Priority
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.rules.ioc.common import ev, incident
from brodefender.rules.server.facts import ServerFacts, need, not_checked, server_facts
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.srv import SERVER
from brodefender.vulndata.refdata import iocs


class IocRule(Rule):
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return [not_checked(self.meta, tr("данные сервера не собраны", "server data was not collected"))]
        return list(self.check(ctx, sf))

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:  # pragma: no cover
        raise NotImplementedError


# ------------------------------------------------------------------ web shell signatures

_INPUT = r"\$_(?:REQUEST|POST|GET|COOKIE)\b|\$_SERVER\[\s*['\"]HTTP_"
_SIGNS = (
    ("eval/assert над вводом", "eval/assert on user input", re.compile(r"\b(?:eval|assert|create_function)\s*\((?=.*(?:" + _INPUT + "))", re.I)),
    ("запуск команды из ввода", "OS command execution from user input", re.compile(r"\b(?:system|passthru|shell_exec|popen|proc_open)\s*\(\s*@?\$_(?:REQUEST|POST|GET|COOKIE)\b", re.I)),
    ("функция из ввода", "dynamic function call from user input", re.compile(r"\bcall_user_func(?:_array)?\s*\(\s*@?\$_(?:REQUEST|POST|GET|COOKIE)\b|\$_(?:REQUEST|POST|GET|COOKIE)\s*\[[^\]]*\]\s*\(", re.I)),
    ("preg_replace /e над вводом", "preg_replace /e on user input", re.compile(r"\bpreg_replace\s*\(\s*['\"](.).*\1[imsxu]*e[imsxu]*['\"](?=.*(?:" + _INPUT + "))", re.I)),
)  # fmt: skip


def shell_hits(sf: ServerFacts) -> dict[str, list[tuple[int, str, str]]]:
    """Server path → [(line, kind, masked-length excerpt)] for lines with a web shell signature."""
    out: dict[str, list[tuple[int, str, str]]] = {}
    for row in sf.text("webroot_shells").splitlines():
        m = re.match(r"^(.*?):(\d+):(.*)$", row)
        if not m:
            continue
        path, line, code = m.group(1), int(m.group(2)), m.group(3)
        for kind_ru, kind_en, rx in _SIGNS:
            if rx.search(code):
                out.setdefault(path, []).append((line, tr(kind_ru, kind_en), code.strip()[:160]))
                break
    return out


@register
class ExecInUploads(IocRule):
    meta = RuleMeta(
        id="IOC-01", area=Area.IOC, title="Исполняемые PHP-файлы в каталогах загрузок", priority=Priority.P0,
        fp_guards=("index.php-заглушка меньше 100 байт («Silence is golden»)",
                   "без сигнатуры — только likely, с пометкой «требует ручной проверки»"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "uploads_exec"):
            yield cov
            return
        root = sf.web_root or ""
        hits = shell_hits(sf)
        for row in sf.text("uploads_exec").splitlines():
            rel, _, rest = row.partition("\t")
            size = int(rest.split("\t")[0]) if rest.split("\t")[0].isdigit() else -1
            path = f"{root}/{rel}"
            sig = hits.get(path)
            if not sig and posixpath.basename(rel) == "index.php" and 0 <= size < 100:
                yield supp(self.meta, sf, "fp_guard", tr("index.php-заглушка", "index.php stub"), path=path)
                continue
            yield incident(
                self.meta, sf, ctx, path=path, likely=not sig,
                title=tr(f"PHP-файл в каталоге загрузок: {rel}", f"PHP file in uploads directory: {rel}")
                      + (tr(" с сигнатурой веб-шелла", " with web shell signature") if sig else ""),
                evidence=[ev("find <webroot> -path '*/uploads/*' -name '*.php*'",
                             tr(f"{rel} ({size} байт)", f"{rel} ({size} bytes)"))]
                + ([ev(f"grep {path}", "\n".join(tr(f"строка {n}: {k}", f"line {n}: {k}") for n, k, _c in sig[:5]))] if sig else []),
                scenario=tr(
                    "В загрузки сайта попадают файлы посетителей; исполняемый PHP там — типичный веб-шелл "
                    "после уязвимой формы загрузки или плагина: полный доступ к сайту от имени веб-сервера.",
                    "Upload directories store user-supplied files; an executable PHP file there is a classic "
                    "web shell dropped via a vulnerable upload form or plugin, granting full web-server access.",
                ),
            )  # fmt: skip


@register
class WebShellSignature(IocRule):
    meta = RuleMeta(
        id="IOC-03", area=Area.IOC, title="Сигнатуры веб-шеллов", priority=Priority.P0,
        fp_guards=("обфускация без связи с вводом (закодированные лицензионные модули) — молчит",
                   "файл в каталоге загрузок — его сообщает IOC-01",
                   "файл совпадает с эталоном ядра WordPress"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "webroot_shells"):
            yield cov
            return
        uploads = {f"{sf.web_root}/{r.split(chr(9))[0]}" for r in sf.text("uploads_exec").splitlines() if r}
        for path, sig in sorted(shell_hits(sf).items()):
            if path in uploads:
                continue
            yield incident(
                self.meta, sf, ctx, path=path,
                title=tr(f"Код веб-шелла в {path}", f"Web shell code in {path}"),
                evidence=[ev(
                    tr(f"grep -nE <сигнатуры> {path}", f"grep -nE <signatures> {path}"),
                    "\n".join(tr(f"строка {n}: {k}", f"line {n}: {k}") for n, k, _c in sig[:5]),
                )],
                scenario=tr(
                    "Код выполняет то, что пришло в запросе: любой, кто знает адрес файла, выполняет "
                    "команды на сервере от имени сайта.",
                    "This code executes attacker-controlled input from HTTP requests: anyone who knows the URL "
                    "can run arbitrary commands on the server as the web user.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ IOC-02 WordPress core

LOCALES = ("en_US", "ru_RU")


def wp_hashes(sf: ServerFacts) -> dict[str, dict[str, str]]:
    """WordPress root (server path) → {relative path: md5}."""
    out: dict[str, dict[str, str]] = {}
    cur: dict[str, str] | None = None
    for line in sf.text("wp_core_hashes").splitlines():
        if line.startswith("@@wp "):
            cur = out.setdefault(line[5:].strip(), {})
        elif cur is not None and len(line) > 34 and line[32:34] == "  ":
            cur[line[34:].removeprefix("./")] = line[:32]
    return out


@register
class WpCoreModified(IocRule):
    meta = RuleMeta(
        id="IOC-02", area=Area.IOC, title="Изменённые файлы ядра CMS", priority=Priority.P0,
        fp_guards=("файл совпадает с эталоном en_US или локализованной сборки (ru_RU)",
                   "файлы вне wp-admin/wp-includes, которых нет в эталоне (wp-config.php и т. п.)",
                   "Битрикс не сверяется: публичного эталона хэшей нет — «Охват»"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        inv = cms.parse(sf.text("cms_components"))
        if inv.bitrix:
            yield not_checked(
                self.meta,
                tr(
                    "Битрикс: публичного эталона хэшей ядра нет, «Монитор качества» требует запуска CMS — не сверялось",
                    "1C-Bitrix: no public core checksum baseline exists, and Site Checker requires running the CMS — not verified",
                ),
            )  # fmt: skip
        sites = wp_hashes(sf)
        if not sites:
            return
        if cov := need(self.meta, sf, "wp_core_hashes"):
            yield cov
            return
        if sf.bundle is None:
            yield not_checked(
                self.meta,
                tr(
                    "данные об уязвимостях не загружены — эталон хэшей WordPress недоступен",
                    "vulnerability data is not loaded — WordPress core checksums unavailable",
                ),
            )
            return
        from brodefender.vulndata.fetch import DataUnavailable
        from brodefender.vulndata.wpcore import checksums

        versions = {(sf.web_root + ("/" + w.root if w.root else "")).rstrip("/"): w.version for w in inv.wp}
        for root, files in sites.items():
            version = versions.get(root.rstrip("/"))
            if not version:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{root}: версия WordPress не определена — ядро не сверялось",
                        f"{root}: WordPress version not detected — core checksums not verified",
                    ),
                )
                continue
            try:
                refs = [checksums(sf.bundle.fetcher, version, LOCALES[0])]
            except DataUnavailable as e:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{root}: эталон WordPress {version} недоступен ({e.reason})",
                        f"{root}: WordPress {version} checksum baseline unavailable ({e.reason})",
                    ),
                )
                continue
            if not refs[0]:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{root}: api.wordpress.org не знает версию {version}",
                        f"{root}: api.wordpress.org has no checksums for version {version}",
                    ),
                )
                continue
            bad = []
            for rel, md5 in sorted(files.items()):
                in_core_dir = rel.startswith(("wp-admin/", "wp-includes/"))
                if rel not in refs[0] and not in_core_dir:
                    continue
                if refs[0].get(rel) == md5:
                    continue
                if len(refs) == 1:
                    with contextlib.suppress(DataUnavailable):
                        refs += [checksums(sf.bundle.fetcher, version, loc) for loc in LOCALES[1:]]
                if any(r.get(rel) == md5 for r in refs[1:]):
                    continue
                if rel not in refs[0] and not any(rel in r for r in refs[1:]):
                    bad.append((rel, tr("добавлен", "added")))
                else:
                    bad.append((rel, tr("изменён", "modified")))
            if not bad:
                continue
            yield incident(
                self.meta, sf, ctx, path=f"{root}/{bad[0][0]}", component=f"WordPress {version}",
                title=tr(
                    f"Файлы ядра WordPress {version} не совпадают с эталоном ({len(bad)})",
                    f"WordPress {version} core files do not match official checksums ({len(bad)})",
                ),
                evidence=[ev(f"md5sum {root}/wp-admin {root}/wp-includes … ↔ api.wordpress.org/core/checksums "
                             f"({', '.join(LOCALES[: len(refs)])})", "\n".join(f"{r}: {k}" for r, k in bad[:15]))],
                scenario=tr(
                    "Ядро CMS не меняют при нормальной работе: изменённый или лишний PHP-файл в wp-admin/"
                    "wp-includes — внедрённый бэкдор, который переживает обновление плагинов.",
                    "CMS core files are not modified during normal operation: an altered or unexpected PHP file "
                    "in wp-admin/ or wp-includes indicates an injected backdoor that survives plugin updates.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ IOC-04 PHP configuration

_PREPEND = re.compile(r"auto_(?:prepend|append)_file\]?\s*[=\s]\s*[\"']?([^\"'\s;]+)", re.I)
_ADDTYPE = re.compile(
    r"\b(?:AddType|AddHandler)\s+(?:application/x-httpd-php\S*|php\S*-script|\S*php\S*)\s+(.+)$", re.I
)
_SETHANDLER = re.compile(r"\bSetHandler\s+\S*php", re.I)
_TMP = ("/tmp/", "/dev/shm/", "/var/tmp/")


@register
class PhpConfigHijack(IocRule):
    meta = RuleMeta(
        id="IOC-04", area=Area.IOC, title="Подмена конфигурации PHP", priority=Priority.P0,
        fp_guards=("prepend-файл из allow-list (Wordfence wordfence-waf.php, NinjaFirewall)",
                   "prepend вне webroot и временных каталогов", "AddType/AddHandler только для .php*"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        root = (sf.web_root or "/nonexistent").rstrip("/")
        ref = iocs()
        for row in [*sf.text("prepend_files").splitlines(), *sf.text("fpm_logging").splitlines()]:
            m = re.match(r"^(.*?):(?:(\d+):)?(.*)$", row)
            if not m:
                continue
            src, code = m.group(1), m.group(3)
            if code.lstrip().startswith(("#", ";")):
                continue
            why = None
            if p := _PREPEND.search(code):
                target = p.group(1)
                if ref.allowed_prepend(target):
                    yield supp(
                        self.meta,
                        sf,
                        "fp_guard",
                        tr(f"{src}: штатный prepend {target}", f"{src}: allowlisted prepend {target}"),
                        path=src,
                    )
                    continue
                if target.startswith(_TMP) or target.startswith(root + "/") or not target.startswith("/"):
                    why = f"auto_prepend/append_file → {target}"
            elif (a := _ADDTYPE.search(code)) and any(not e.lower().lstrip(".").startswith(("php", "phtml", "phar"))
                                                       for e in a.group(1).split()):  # fmt: skip
                why = tr(
                    f"PHP для расширений: {a.group(1).strip()[:80]}",
                    f"PHP enabled for extensions: {a.group(1).strip()[:80]}",
                )
            elif _SETHANDLER.search(code) and "upload" in src.lower():
                why = tr("SetHandler PHP в каталоге загрузок", "SetHandler PHP in uploads directory")
            if why:
                yield incident(
                    self.meta, sf, ctx, path=src,
                    title=tr(f"Подмена конфигурации PHP в {src}", f"PHP configuration hijacking in {src}"),
                    evidence=[ev(f"grep auto_prepend_file|AddType {src}", f"{why}\n{code.strip()[:200]}")],
                    scenario=tr(
                        "PHP подключает чужой файл к каждому запросу (или исполняет картинки как код): "
                        "бэкдор работает на всех страницах и крадёт пароли и платёжные данные из форм.",
                        "PHP automatically includes a rogue file on every request (or executes non-PHP files such as "
                        "images as code): the backdoor runs across all pages and can steal passwords and payment data.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ IOC-11 Python autostart


@register
class PythonAutostart(IocRule):
    meta = RuleMeta(
        id="IOC-11", area=Area.IOC, title="Вредоносный автозапуск Python", priority=Priority.P0,
        fp_guards=("*.pth известных пакетов из allow-list (distutils-precedence, _virtualenv, editable-установки)",
                   "*.pth без исполняемых строк (только пути)",
                   "неизвестный *.pth с кодом — только likely"),
        sources=("BroDefender Threat Intel",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        ref = iocs()
        bad_names = {i.value for i in ref.of_type("filename")}
        bad_strings = [i.value for i in ref.of_type("string")]
        cur, code = None, []
        entries: list[tuple[str, list[str]]] = []
        for line in [*sf.text("py_autostart").splitlines(), "@@pth "]:
            if line.startswith("@@pth "):
                if cur:
                    entries.append((cur, code))
                cur, code = line[6:].strip(), []
            else:
                code.append(line)
        for path, lines in entries:
            name = posixpath.basename(path)
            known = name in bad_names or any(s in ln for s in bad_strings for ln in lines)
            if not known and (not lines or ref.allowed_pth(name)):
                continue
            yield incident(
                self.meta, sf, ctx, path=path, likely=not known,
                title=tr(f"Код автозапуска Python в {path}", f"Python autostart code in {path}"),
                evidence=[ev(f"grep '^import' {path}", "\n".join(ln[:160] for ln in lines[:3]) or name)],
                scenario=tr(
                    "Python исполняет *.pth и sitecustomize.py при каждом запуске интерпретатора: код "
                    "в них работает в каждом процессе приложения и в каждой задаче — типичный приём "
                    "заражённых пакетов из PyPI.",
                    "Python executes *.pth and sitecustomize.py on every interpreter startup: code placed there "
                    "runs in every application process and cron job — a common persistence technique in poisoned PyPI packages.",
                ),
            )  # fmt: skip
