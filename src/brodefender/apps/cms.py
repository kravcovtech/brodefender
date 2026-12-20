"""CMS components by their installation files (plan task 5.1, spec С7 п. 7 and 11).

* WordPress: core version from ``wp-includes/version.php``; plugins, must-use plugins and themes from
  their file headers (``Plugin Name:``/``Theme Name:`` + ``Version:``).
* 1C-Bitrix: module versions from ``bitrix/modules/<module>/install/version.php``.

The server side is the collector section ``cms_components`` (:data:`SECTION`, plain POSIX sh, read
only). :func:`local_text` produces the same text from a local copy, so one parser serves both.
Nothing is executed: headers are read as text.

Format::

    @@wp <wp root relative to the web root, "" for the root itself>
    $wp_version = '6.4.1';
    @@file <path relative to the wp root>
    <header lines: Plugin Name / Theme Name / Version / Template>
    @@bx <module>
    <head of install/version.php on one line>
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

HEAD_BYTES = 8192
MAX_WP = 10
WP_DEPTH = 5
_HEADER = re.compile(r"^[\s/*#@]*(Plugin Name|Theme Name|Version|Template)\s*:\s*(.*?)\s*(?:\*/)?\s*$", re.I)
_WP_VERSION = re.compile(r"^\s*\$wp_version\s*=\s*['\"]([^'\"]+)['\"]", re.M)
_BX_VERSION = re.compile(r"[\"']VERSION[\"']\s*=>\s*[\"']([^\"']+)[\"']")
_SKIP = ("vendor", "node_modules", ".git", ".venv", "venv", "__pycache__", "cache", "upload", "uploads")

# Shell body of the collector section; __PRUNE__ is filled by the collector before quoting.
SECTION = r"""
find "$WEBROOT" -maxdepth __DEPTH__ \( __PRUNE__ \) -prune -o -type f -path '*/wp-includes/version.php' -print \
  2>/dev/null | head -n __MAXWP__ | while IFS= read -r v; do
  r=${v%/wp-includes/version.php}
  printf '@@wp %s\n' "${r#"$WEBROOT"}"
  grep -m1 -E '^[[:space:]]*[$]wp_version[[:space:]]*=' "$v"
  for f in "$r"/wp-content/plugins/*.php "$r"/wp-content/plugins/*/*.php "$r"/wp-content/mu-plugins/*.php \
           "$r"/wp-content/themes/*/style.css; do
    [ -f "$f" ] || continue
    h=$(head -c __HEAD__ "$f" | grep -i -m4 -E '^[[:space:]/*#@]*(Plugin Name|Theme Name|Version|Template)[[:space:]]*:')
    case "$h" in *[Nn][Aa][Mm][Ee]*) printf '@@file %s\n%s\n' "${f#"$r"/}" "$h";; esac
  done
done
for v in "$WEBROOT"/bitrix/modules/*/install/version.php; do
  [ -f "$v" ] || continue
  m=${v%/install/version.php}
  printf '@@bx %s\n' "${m##*/}"
  head -c 2048 "$v" | tr '\r\n' '  '
  echo
done
true
"""


def section_script(prune: str) -> str:
    return (SECTION.replace("__PRUNE__", prune).replace("__DEPTH__", str(WP_DEPTH))
            .replace("__MAXWP__", str(MAX_WP)).replace("__HEAD__", str(HEAD_BYTES)).strip())  # fmt: skip


@dataclass(frozen=True)
class WpComponent:
    kind: str  # plugin | mu-plugin | theme
    slug: str
    name: str
    version: str | None
    file: str  # relative to the WordPress root
    template: str | None = None  # parent theme of a child theme

    @property
    def plugin_file(self) -> str:
        """The ``active_plugins`` key: ``akismet/akismet.php`` or ``hello.php``."""
        return self.file.removeprefix("wp-content/plugins/")


@dataclass
class WpSite:
    root: str  # relative to the web root / project, "" = the root itself
    version: str | None
    components: list[WpComponent] = field(default_factory=list)


@dataclass(frozen=True)
class BxModule:
    module: str
    version: str | None
    raw: str


@dataclass
class Inventory:
    wp: list[WpSite] = field(default_factory=list)
    bitrix: list[BxModule] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.wp and not self.bitrix


def _component(path: str, header: list[str]) -> WpComponent | None:
    vals: dict[str, str] = {}
    for line in header:
        m = _HEADER.match(line)
        if m and m.group(1).lower() not in vals:
            vals[m.group(1).lower()] = m.group(2).strip()
    p = PurePosixPath(path)
    parts = p.parts
    version = (vals.get("version") or "").split()[0] if vals.get("version") else None
    if len(parts) >= 4 and parts[:2] == ("wp-content", "themes") and p.name == "style.css":
        if "theme name" not in vals:
            return None
        return WpComponent("theme", parts[2], vals["theme name"], version, path, vals.get("template") or None)
    if p.suffix != ".php" or "plugin name" not in vals:
        return None
    if parts[:2] == ("wp-content", "mu-plugins") and len(parts) == 3:
        return WpComponent("mu-plugin", p.stem, vals["plugin name"], version, path)
    if parts[:2] == ("wp-content", "plugins"):
        slug = parts[2] if len(parts) == 4 else p.stem
        return WpComponent("plugin", slug, vals["plugin name"], version, path)
    return None


def parse(text: str) -> Inventory:
    inv = Inventory()
    site: WpSite | None = None
    file: str | None = None
    header: list[str] = []
    seen: set[tuple[str, str]] = set()

    def flush() -> None:
        nonlocal file, header
        if site is not None and file is not None:
            c = _component(file, header)
            if c and (c.kind, c.slug) not in seen:
                seen.add((c.kind, c.slug))
                site.components.append(c)
        file, header = None, []

    lines = iter(text.splitlines())
    for line in lines:
        if line.startswith("@@wp "):
            flush()
            site = WpSite(root=line[5:].strip().strip("/"), version=None)
            seen = set()
            inv.wp.append(site)
        elif line.startswith("@@wp"):
            flush()
            site = WpSite(root="", version=None)
            seen = set()
            inv.wp.append(site)
        elif line.startswith("@@file "):
            flush()
            file = line[7:]
        elif line.startswith("@@bx "):
            flush()
            site = None
            raw = next(lines, "")
            m = _BX_VERSION.search(raw)
            inv.bitrix.append(BxModule(line[5:].strip(), m.group(1) if m else None, raw.strip()[:300]))
        elif file is not None:
            header.append(line)
        elif site is not None and site.version is None:
            m = _WP_VERSION.search(line)
            if m:
                site.version = m.group(1)
    flush()
    return inv


# ------------------------------------------------------------------ local copy


def _head(p: Path, n: int) -> str:
    try:
        with p.open("rb") as fh:
            return fh.read(n).decode("utf-8", "replace")
    except OSError:
        return ""


def _wp_roots(root: Path) -> list[Path]:
    found: list[Path] = []
    stack = [(root, 0)]
    while stack and len(found) < MAX_WP:
        d, depth = stack.pop()
        if (d / "wp-includes" / "version.php").is_file():
            found.append(d)
        if depth >= WP_DEPTH - 2:
            continue
        try:
            subs = sorted(e for e in d.iterdir() if e.is_dir() and not e.is_symlink() and e.name not in _SKIP)
        except OSError:
            continue
        stack.extend((s, depth + 1) for s in reversed(subs))
    return sorted(found)


def local_text(root: Path) -> str:
    """The section's output for a local copy of the project (same format, same limits)."""
    out: list[str] = []
    for r in _wp_roots(root):
        rel = r.relative_to(root).as_posix()
        out.append(f"@@wp {'' if rel == '.' else '/' + rel}")
        m = _WP_VERSION.search(_head(r / "wp-includes" / "version.php", 65536))
        if m:
            out.append(m.group(0).strip())
        wc = r / "wp-content"
        files = sorted(wc.glob("plugins/*.php")) + sorted(wc.glob("plugins/*/*.php"))
        files += sorted(wc.glob("mu-plugins/*.php")) + sorted(wc.glob("themes/*/style.css"))
        for f in files:
            if not f.is_file():
                continue
            hdr = [ln for ln in _head(f, HEAD_BYTES).splitlines() if _HEADER.match(ln)][:4]
            if any("name" in ln.lower() for ln in hdr):
                out.append(f"@@file {f.relative_to(r).as_posix()}")
                out.extend(hdr)
    for v in sorted((root / "bitrix" / "modules").glob("*/install/version.php")):
        out.append(f"@@bx {v.parent.parent.name}")
        out.append(_head(v, 2048).replace("\r", " ").replace("\n", " "))
    return "\n".join(out) + ("\n" if out else "")
