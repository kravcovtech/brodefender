"""Effective nginx configuration from ``nginx -T`` (spec С7 п. 3): includes expanded, locations selected
the way nginx selects them.

``nginx -T`` prints every configuration file after a ``# configuration file <path>:`` header but keeps
``include`` directives as they are, so includes are resolved here against the dumped files.

Location selection follows ``ngx_http_core_find_location``: exact ``=`` match wins; otherwise the longest
prefix is remembered, its nested locations are searched first; ``^~`` on the longest prefix stops regex
checks; regex locations of the level are tried in order of appearance; nested locations of the chosen one
are searched again.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass, field

from brodefender.i18n import tr

_HEADER = re.compile(r"^# configuration file (.+):$")
MAX_INCLUDE_DEPTH = 10


@dataclass
class Directive:
    name: str
    args: list[str]
    block: list[Directive] | None = None
    file: str = ""

    def find(self, name: str) -> list[Directive]:
        return [d for d in self.block or [] if d.name == name]

    def first(self, name: str) -> Directive | None:
        found = self.find(name)
        return found[0] if found else None


def split_files(dump: str) -> dict[str, str]:
    """``nginx -T`` stdout → {path: text}, in dump order (the first file is the main one)."""
    files: dict[str, str] = {}
    current: str | None = None
    buf: list[str] = []
    for line in dump.splitlines():
        m = _HEADER.match(line)
        if m:
            if current is not None:
                files[current] = "\n".join(buf)
            current, buf = m.group(1), []
        elif current is not None:
            buf.append(line)
    if current is not None:
        files[current] = "\n".join(buf)
    return files


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch in "{};":
            tokens.append(ch)
            i += 1
        elif ch in "\"'":
            j, out = i + 1, []
            while j < n and text[j] != ch:
                if text[j] == "\\" and j + 1 < n:
                    out.append(text[j + 1])
                    j += 2
                    continue
                out.append(text[j])
                j += 1
            tokens.append("".join(out))
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in "{};":
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            tokens.append(text[i:j])
            i = j
    return tokens


def _parse(tokens: list[str], pos: int, file: str) -> tuple[list[Directive], int]:
    out: list[Directive] = []
    words: list[str] = []
    while pos < len(tokens):
        t = tokens[pos]
        pos += 1
        if t == ";":
            if words:
                out.append(Directive(words[0], words[1:], None, file))
            words = []
        elif t == "{":
            block, pos = _parse(tokens, pos, file)
            out.append(Directive(words[0] if words else "", words[1:], block, file))
            words = []
        elif t == "}":
            return out, pos
        else:
            words.append(t)
    return out, pos


@dataclass
class Config:
    files: dict[str, str]
    root: list[Directive] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)  # include patterns that matched no dumped file
    prefix: str = "/etc/nginx"

    @classmethod
    def from_dump(cls, dump: str) -> Config:
        files = split_files(dump)
        cfg = cls(files)
        if files:
            main = next(iter(files))
            cfg.prefix = posixpath.dirname(main)
            cfg.root = cfg._load(main, 0)
        return cfg

    def _load(self, path: str, depth: int) -> list[Directive]:
        parsed, _ = _parse(tokenize(self.files.get(path, "")), 0, path)
        return self._expand(parsed, depth)

    def _expand(self, items: list[Directive], depth: int) -> list[Directive]:
        out: list[Directive] = []
        for d in items:
            if d.name == "include" and d.args and depth < MAX_INCLUDE_DEPTH:
                pattern = d.args[0] if d.args[0].startswith("/") else posixpath.join(self.prefix, d.args[0])
                matched = [p for p in self.files if fnmatch.fnmatchcase(p, pattern)]
                if not matched and not any(c in pattern for c in "*?["):
                    self.unresolved.append(pattern)
                for p in sorted(matched):
                    out.extend(self._load(p, depth + 1))
            else:
                if d.block is not None:
                    d.block = self._expand(d.block, depth)
                out.append(d)
        return out

    # ------------------------------------------------------------ queries

    def walk(self, items: list[Directive] | None = None) -> list[Directive]:
        res: list[Directive] = []
        for d in self.root if items is None else items:
            res.append(d)
            if d.block:
                res.extend(self.walk(d.block))
        return res

    def http(self) -> Directive | None:
        return next((d for d in self.root if d.name == "http"), None)

    def servers(self) -> list[Directive]:
        h = self.http()
        return h.find("server") if h else []

    def log_formats(self) -> dict[str, str]:
        return {d.args[0]: " ".join(d.args[1:]) for d in self.walk() if d.name == "log_format" and d.args}

    def access_logs(self) -> list[Directive]:
        return [d for d in self.walk() if d.name == "access_log" and d.args and d.args[0] != "off"]


def server_root(server: Directive) -> str | None:
    variables = {d.args[0]: d.args[1].strip("\"'") for d in server.find("set") if len(d.args) >= 2}

    def value(d: Directive) -> str:
        v = d.args[0].strip("\"'")
        return (variables.get(v, v)).rstrip("/") or "/"  # ISPmanager: `set $root_path …; root $root_path;`

    r = server.first("root")
    if r and r.args:
        return value(r)
    for loc in server.find("location"):
        if loc.args and loc.args[-1] == "/" and len(loc.args) == 1:
            lr = loc.first("root")
            if lr and lr.args:
                return value(lr)
    return None


def _loc(d: Directive) -> tuple[str, str]:
    """(modifier, argument) of a location: '' prefix, '=', '^~', '~', '~*'; named '@' locations excluded."""
    if len(d.args) >= 2:
        return d.args[0], d.args[1]
    return "", d.args[0] if d.args else ""


def _regex_match(mod: str, pattern: str, uri: str) -> bool | None:
    try:
        return re.search(pattern, uri, re.I if mod == "~*" else 0) is not None
    except re.error:
        return None  # PCRE construct Python does not understand


def find_location(block: list[Directive], uri: str, uncertain: list[str] | None = None) -> list[Directive]:
    """Chain of nested locations nginx uses for ``uri`` (outermost first); [] when none matches."""
    chain, _ = _find(block, uri, uncertain if uncertain is not None else [])
    return chain


def _find(block: list[Directive], uri: str, uncertain: list[str]) -> tuple[list[Directive], bool]:
    locs = [d for d in block if d.name == "location" and d.args and not _loc(d)[1].startswith("@")]
    for d in locs:
        mod, arg = _loc(d)
        if mod == "=" and arg == uri:
            return [d], True
    best: Directive | None = None
    for d in locs:
        mod, arg = _loc(d)
        if mod in ("", "^~") and uri.startswith(arg) and (best is None or len(arg) > len(_loc(best)[1])):
            best = d
    sub: list[Directive] = []
    if best is not None:
        sub, final = _find(best.block or [], uri, uncertain)
        if final:
            return [best, *sub], True
        if _loc(best)[0] == "^~":
            return [best, *sub], True
    for d in locs:
        mod, arg = _loc(d)
        if mod in ("~", "~*"):
            hit = _regex_match(mod, arg, uri)
            if hit is None:
                uncertain.append(f"location {mod} {arg}")
                continue
            if hit:
                inner, _ = _find(d.block or [], uri, uncertain)
                return [d, *inner], True
    if best is not None:
        return [best, *sub], False
    return [], False


@dataclass(frozen=True)
class Handling:
    kind: str  # "php" | "denied" | "static" | "proxy" | "unknown"
    where: str  # human-readable chain, for evidence


def handling(server: Directive, uri: str) -> Handling:
    """What nginx does with ``uri`` in ``server``: runs PHP, denies, serves the file statically or proxies."""
    uncertain: list[str] = []
    chain = find_location(server.block or [], uri, uncertain)
    where = " → ".join("location " + " ".join(d.args) for d in chain) or tr(
        "server (без location)", "server (no location)"
    )
    if uncertain and not chain:
        return Handling(
            "unknown",
            tr(
                f"регулярные выражения не разобраны: {', '.join(uncertain)}",
                f"unparsed regular expressions: {', '.join(uncertain)}",
            ),
        )
    scopes = [server, *chain]
    final = chain[-1] if chain else server
    for scope in reversed(scopes):
        if scope.first("return"):
            code = scope.first("return").args[0] if scope.first("return").args else ""  # type: ignore[union-attr]
            if code in ("403", "404", "444", "410"):
                return Handling("denied", f"{where}: return {code}")
            break
    deny = [d for s in scopes for d in s.find("deny") if d.args == ["all"]]
    allow = [d for s in scopes for d in s.find("allow")]
    if deny and not allow:
        return Handling("denied", f"{where}: deny all")
    if final.first("fastcgi_pass"):
        return Handling("php", f"{where}: fastcgi_pass {' '.join(final.first('fastcgi_pass').args)}")  # type: ignore[union-attr]
    if final.first("proxy_pass") or final.first("uwsgi_pass"):
        return Handling("proxy", where)
    if uncertain:
        return Handling(
            "unknown",
            tr(f"{where}; не разобраны: {', '.join(uncertain)}", f"{where}; unparsed: {', '.join(uncertain)}"),
        )
    return Handling("static", where)
