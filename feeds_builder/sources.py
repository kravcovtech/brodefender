"""Parsers and normalizers for primary official vulnerability and IoC sources.

Supported primary sources:
* CVEListV5 (CVEProject/cvelistV5) — CNA records for 30+ web/infra/DB/panel/CMS products
* GitHub Advisory Database (GHSA)
* Apache HTTPd official XML (httpd.apache.org/security/vulnerabilities-httpd.xml)
* Node.js Security Working Group JSON (nodejs/security-wg)
* nginx official security advisories HTML (nginx.org/en/security_advisories.html)
* CISA KEV + VulnCheck KEV Community API
* Wordfence Intelligence v3 (with mandatory Defiant Inc. attribution)
* BDU FSTEC (bdu.fstec.ru) export for 1C-Bitrix modules
* Abuse.ch ThreatFox & Feodo Tracker (CC0)
"""

from __future__ import annotations

import io
import re
from datetime import UTC, date, datetime
from typing import Any

from defusedxml import ElementTree as ET

from brodefender.vulndata.wordpress import index_feed as index_wordfence_feed

# (vendor_substring, product_substring) -> BroDefender canonical slug
PRODUCT_MAP: tuple[tuple[str, str, str], ...] = (
    ("php", "php", "php"),
    ("f5", "nginx", "nginx"),
    ("nginx", "nginx", "nginx"),
    ("apache", "http server", "apache-httpd"),
    ("apache", "httpd", "apache-httpd"),
    ("caddy", "caddy", "caddy"),
    ("haproxy", "haproxy", "haproxy"),
    ("traefik", "traefik", "traefik"),
    ("litespeed", "openlitespeed", "openlitespeed"),
    ("nodejs", "node.js", "nodejs"),
    ("node.js", "node.js", "nodejs"),
    ("python", "python", "python"),
    ("openbsd", "openssh", "openssh"),
    ("postgresql", "postgresql", "postgresql"),
    ("oracle", "mysql", "mysql"),
    ("mariadb", "mariadb", "mariadb"),
    ("redis", "redis", "redis"),
    ("valkey", "valkey", "valkey"),
    ("mongodb", "mongodb", "mongodb"),
    ("memcached", "memcached", "memcached"),
    ("phpmyadmin", "phpmyadmin", "phpmyadmin"),
    ("adminer", "adminer", "adminer"),
    ("roundcube", "roundcube", "roundcube"),
    ("plesk", "plesk", "plesk"),
    ("cpanel", "cpanel", "cpanel"),
    ("webmin", "webmin", "webmin"),
    ("cyberpanel", "cyberpanel", "cyberpanel"),
    ("directadmin", "directadmin", "directadmin"),
    ("hestia", "hestiacp", "hestiacp"),
    ("aapanel", "aapanel", "aapanel"),
    ("wordpress", "wordpress", "wordpress"),
    ("drupal", "drupal", "drupal"),
    ("joomla", "joomla", "joomla"),
    ("adobe", "magento", "magento"),
    ("magento", "magento", "magento"),
    ("prestashop", "prestashop", "prestashop"),
    ("opencart", "opencart", "opencart"),
    ("modx", "modx", "modx"),
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_VER_TOKEN = re.compile(r"\d+(?:\.\d+)+")


def match_product_slug(vendor: str, product: str) -> str | None:
    v = vendor.strip().lower()
    p = product.strip().lower()
    if "nginx" in p and "plus" in p:
        return None  # exclude commercial NGINX Plus
    for mv, mp, slug in PRODUCT_MAP:
        if mp in p and (not mv or mv in v or mv in p):
            return slug
    return None


def _extract_cvss(metrics: list[dict[str, Any]]) -> float | None:
    best: float | None = None
    for m in metrics:
        if not isinstance(m, dict):
            continue
        for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            obj = m.get(key)
            if isinstance(obj, dict) and obj.get("baseScore") is not None:
                sc = float(obj["baseScore"])
                if best is None or sc > best:
                    best = sc
    return best


def parse_cvelist_record(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize one CVEListV5 JSON record into BroDefender upstream items (one per matched product)."""
    meta = record.get("cveMetadata") or {}
    if meta.get("state") == "REJECTED":
        return []
    cve_id = str(meta.get("cveId") or "").strip().upper()
    if not cve_id:
        return []
    cna = (record.get("containers") or {}).get("cna") or {}
    descs = cna.get("descriptions") or []
    title = str(cna.get("title") or "").strip()
    if not title:
        for d in descs:
            if isinstance(d, dict) and d.get("value"):
                title = str(d["value"]).strip()[:200]
                break
    cvss = _extract_cvss(cna.get("metrics") or [])
    if cvss is None:
        for adp in (record.get("containers") or {}).get("adp") or []:
            if isinstance(adp, dict):
                cvss = _extract_cvss(adp.get("metrics") or [])
                if cvss is not None:
                    break
    refs = [r.get("url") for r in (cna.get("references") or []) if isinstance(r, dict) and r.get("url")]
    url = str(refs[0]) if refs else f"https://www.cve.org/CVERecord?id={cve_id}"

    by_slug: dict[str, tuple[list[str], list[str]]] = {}
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        slug = match_product_slug(str(aff.get("vendor") or ""), str(aff.get("product") or ""))
        if slug is None:
            continue
        ranges, fixed = by_slug.setdefault(slug, ([], []))
        for ver in aff.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            status = str(ver.get("status") or "").lower()
            base = str(ver.get("version") or "").strip()
            lt = str(ver.get("lessThan") or "").strip()
            lte = str(ver.get("lessThanOrEqual") or "").strip()
            if status == "affected":
                if lt and lt != "*":
                    expr = f">={base}, <{lt}" if base and base not in ("0", "*") else f"<{lt}"
                    if expr not in ranges:
                        ranges.append(expr)
                    if lt not in fixed and _VER_TOKEN.match(lt):
                        fixed.append(lt)
                elif lte and lte != "*":
                    expr = f">={base}, <={lte}" if base and base not in ("0", "*") else f"<={lte}"
                    if expr not in ranges:
                        ranges.append(expr)
                elif base and base not in ("0", "*", "unspecified", "n/a") and base not in ranges:
                    ranges.append(base)
            elif status == "unaffected" and base and _VER_TOKEN.match(base) and base not in fixed:
                fixed.append(base)

    out: list[dict[str, Any]] = []
    for slug, (ranges, fixed) in by_slug.items():
        if not ranges:
            continue
        out.append(
            {
                "id": cve_id,
                "aliases": [],
                "title": title or cve_id,
                "product": slug,
                "exploited": False,
                "cvss": cvss,
                "epss": None,
                "ranges": ranges,
                "fixed": fixed,
                "url": url,
                "action": None,
            }
        )
    return out


def match_ghsa_product(record: dict[str, Any]) -> str | None:
    """Map a GitHub Security Advisory REST record to a BroDefender product slug."""
    for vuln in record.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        name = str(pkg.get("name") or "")
        eco = str(pkg.get("ecosystem") or "")
        if not name:
            continue
        # Vendor/package pair match (e.g. "drupal/core", "phpmyadmin/phpmyadmin", "magento/community-edition")
        parts = name.split("/", 1)
        vendor = parts[0] if len(parts) == 2 else eco
        product = parts[1] if len(parts) == 2 else name
        slug = match_product_slug(vendor, product) or match_product_slug("", name)
        if slug:
            return slug
    return None


def parse_ghsa_record(record: dict[str, Any], product: str) -> dict[str, Any] | None:
    """Normalize a GitHub Security Advisory (OSV or REST schema) for a target *product*."""
    vid = str(record.get("ghsa_id") or record.get("id") or "").strip()
    if not vid:
        return None
    aliases = [str(a) for a in (record.get("aliases") or []) if a]
    cve = str(record.get("cve_id") or "").strip().upper()
    if cve and cve not in aliases:
        aliases.insert(0, cve)
    primary_id = cve or vid
    ranges: list[str] = []
    fixed: list[str] = []

    for vuln in record.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        rng = str(vuln.get("vulnerable_version_range") or "").strip()
        if rng and rng not in ranges:
            ranges.append(rng)
        patched = str(vuln.get("patched_versions") or vuln.get("first_patched_version") or "").strip()
        for tok in _VER_TOKEN.findall(patched):
            if tok not in fixed:
                fixed.append(tok)

    for aff in record.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        for r in aff.get("ranges") or []:
            intro = None
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                if "fixed" in ev:
                    fx = str(ev["fixed"])
                    expr = f">={intro}, <{fx}" if intro and intro != "0" else f"<{fx}"
                    if expr not in ranges:
                        ranges.append(expr)
                    if fx not in fixed:
                        fixed.append(fx)
                    intro = None
                if "last_affected" in ev:
                    la = str(ev["last_affected"])
                    expr = f">={intro}, <={la}" if intro and intro != "0" else f"<={la}"
                    if expr not in ranges:
                        ranges.append(expr)
                    intro = None

    if not ranges:
        return None
    cvss_obj = record.get("cvss")
    score = float(cvss_obj["score"]) if isinstance(cvss_obj, dict) and cvss_obj.get("score") is not None else None
    url = str(record.get("html_url") or f"https://github.com/advisories/{vid}")
    return {
        "id": primary_id,
        "aliases": [a for a in [vid, *aliases] if a and a != primary_id],
        "title": str(record.get("summary") or primary_id)[:200],
        "product": product,
        "exploited": False,
        "cvss": score,
        "epss": None,
        "ranges": ranges,
        "fixed": fixed,
        "url": url,
        "action": None,
    }


def parse_apache_httpd_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse official ``httpd.apache.org/security/vulnerabilities-httpd.xml``."""
    root = ET.fromstring(xml_text)
    out: list[dict[str, Any]] = []
    for issue in root.findall(".//issue"):
        cve_el = issue.find("cve")
        if cve_el is None:
            continue
        cve_id = (cve_el.attrib.get("name") or "").strip().upper()
        if not cve_id:
            continue
        title_el = issue.find("title")
        title = (title_el.text or cve_id).strip() if title_el is not None else cve_id
        sev = (issue.attrib.get("severity") or "").lower()
        score = {"critical": 9.8, "important": 7.5, "moderate": 5.3, "low": 3.1}.get(sev)
        ranges: list[str] = []
        fixed: list[str] = []
        for aff in issue.findall("affects"):
            ver = (aff.attrib.get("version") or "").strip()
            if ver and ver not in ranges:
                ranges.append(ver)
        for fix in issue.findall("fixed"):
            ver = (fix.attrib.get("version") or "").strip()
            if ver and ver not in fixed:
                fixed.append(ver)
        if not ranges:
            continue
        out.append(
            {
                "id": cve_id,
                "aliases": [],
                "title": title,
                "product": "apache-httpd",
                "exploited": False,
                "cvss": score,
                "epss": None,
                "ranges": ranges,
                "fixed": fixed,
                "url": f"https://httpd.apache.org/security/vulnerabilities_24.html#{cve_id}",
                "action": None,
            }
        )
    return out


def parse_nodejs_security_wg(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse official ``nodejs/security-wg`` ``vuln/core/index.json``."""
    out: list[dict[str, Any]] = []
    for rec in data.values():
        if not isinstance(rec, dict):
            continue
        cves = [str(c).upper() for c in (rec.get("cve") or []) if _CVE_RE.match(str(c))]
        if not cves:
            continue
        vuln_expr = str(rec.get("vulnerable") or "").strip()
        patched_expr = str(rec.get("patched") or "").strip()
        ranges: list[str] = []
        for raw_part in vuln_expr.split("||"):
            part = raw_part.strip()
            if not part:
                continue
            # Normalize npm space-separated bounds (">=18.0.0 <18.20.4") into comma-separated clauses.
            clauses = [c.strip() for c in re.split(r"\s+(?=[<>=])", part) if c.strip()]
            ranges.append(", ".join(clauses))
        fixed = [tok for tok in _VER_TOKEN.findall(patched_expr)]
        if not ranges:
            continue
        out.append(
            {
                "id": cves[0],
                "aliases": cves[1:],
                "title": str(rec.get("description") or cves[0])[:200],
                "product": "nodejs",
                "exploited": False,
                "cvss": 7.5,  # refined later by CVEListV5 / CVSS enrichment
                "epss": None,
                "ranges": ranges,
                "fixed": fixed,
                "url": str(rec.get("ref") or f"https://www.cve.org/CVERecord?id={cves[0]}"),
                "action": None,
            }
        )
    return out


def parse_nginx_advisories_html(html: str) -> list[dict[str, Any]]:
    """Parse official ``nginx.org/en/security_advisories.html`` list items."""
    out: list[dict[str, Any]] = []
    blocks = re.split(r"<li\b[^>]*>", html, flags=re.I)
    for block in blocks[1:]:
        cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(block)})
        if not cves:
            continue
        clean = re.sub(r"<[^>]+>", " ", block)
        clean = re.sub(r"\s+", " ", clean).strip()
        m_vuln = re.search(r"Vulnerable:\s*(.+?)(?:Not vulnerable:|Severity:|\.\s|$)", clean, re.I)
        m_fix = re.search(r"Not vulnerable:\s*(.+?)(?:Severity:|The problem|\.\s|$)", clean, re.I)
        if not m_vuln:
            continue
        ranges = [p.strip().rstrip(".") for p in m_vuln.group(1).split(",") if _VER_TOKEN.search(p)]
        fixed = _VER_TOKEN.findall(m_fix.group(1)) if m_fix else []
        sev = 7.5 if re.search(r"Severity:\s*(?:high|critical)", clean, re.I) else 5.3
        if not ranges:
            continue
        out.append(
            {
                "id": cves[0],
                "aliases": cves[1:],
                "title": clean[:180],
                "product": "nginx",
                "exploited": False,
                "cvss": sev,
                "epss": None,
                "ranges": ranges,
                "fixed": fixed,
                "url": "https://nginx.org/en/security_advisories.html",
                "action": None,
            }
        )
    return out


def merge_kev(cisa_data: dict[str, Any], vulncheck_records: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge CISA KEV and VulnCheck KEV into ``kev-extended.json``."""
    seen: dict[str, dict[str, Any]] = {}
    for v in cisa_data.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            seen[cid] = {
                "cveID": cid,
                "source": "cisa-kev",
                "dateAdded": v.get("dateAdded"),
                "shortDescription": v.get("shortDescription", ""),
            }
    for v in vulncheck_records:
        cves = v.get("cve") if isinstance(v.get("cve"), list) else [v.get("cveID") or v.get("cve")]
        for raw in cves:
            cid = str(raw or "").upper()
            if cid and _CVE_RE.match(cid) and cid not in seen:
                seen[cid] = {
                    "cveID": cid,
                    "source": "vulncheck-kev",
                    "dateAdded": v.get("date_added") or v.get("dateAdded"),
                    "shortDescription": str(v.get("short_description") or v.get("vulnerabilityName") or "")[:240],
                }
    return {
        "schema_version": 1,
        "generated": datetime.now(UTC).isoformat(),
        "count": len(seen),
        "vulnerabilities": list(seen.values()),
    }


def build_wordpress_index(wf_feed: dict[str, Any]) -> dict[str, Any]:
    """Compact Wordfence Intelligence v3 index with mandatory Defiant Inc. license attribution."""
    idx = index_wordfence_feed(wf_feed)
    return {
        "schema_version": 1,
        "generated": datetime.now(UTC).isoformat(),
        "attribution": "Wordfence Intelligence Vulnerability Database — Copyright © 2012-2026 Defiant Inc. (https://www.wordfence.com/threat-intel/)",
        "entries": sum(len(v) for v in idx.values()),
        "index": idx,
    }


_BDU_ID_RE = re.compile(r"BDU:\d{4}-\d{4,}", re.I)
_BDU_BITRIX_RE = re.compile(r"(?:1[сc][- ]?битрикс|1c[- ]?bitrix|\bbitrix\b)", re.I)
_BDU_MODULE_RE = re.compile(
    r"(?:модул[ьяеи]\s+[«\"'`]?|module\s+[«\"'`]?|bitrix/modules/)([a-z][a-z0-9_.]{1,32})",
    re.I,
)
_BDU_LT_VER_RE = re.compile(r"(?:до|ниже|ранее|<)\s*v?(\d+\.\d+(?:\.\d+){0,2})", re.I)
_BDU_LTE_VER_RE = re.compile(r"(?:включительно|по|<=)\s*v?(\d+\.\d+(?:\.\d+){0,2})", re.I)
_BDU_CVSS_RE = re.compile(r"\b(10\.0|[0-9]\.[0-9])\b")


def parse_bdu_xlsx(xlsx_bytes: bytes, *, checked_on: date | None = None) -> dict[str, Any]:
    """Parse official BDU FSTEC ``vullist.xlsx`` bytes and extract 1C-Bitrix module advisories."""
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes), read_only=True, data_only=True)
    ws = wb.active
    if ws is None:
        return parse_bdu_bitrix_rows([], checked_on=checked_on)

    header_map: dict[str, int] = {}
    rows_out: list[dict[str, Any]] = []
    try:
        for row in ws.iter_rows(values_only=True):
            cells = [str(c).strip() if c is not None else "" for c in row]
            if not any(cells):
                continue
            if not header_map:
                joined = " ".join(cells).lower()
                if "идентификатор" in joined and ("по" in joined or "уязвим" in joined):
                    for idx, col in enumerate(cells):
                        lc = col.lower()
                        if "идентификатор" in lc and "id" not in header_map:
                            header_map["id"] = idx
                        elif "наименование уязвимости" in lc:
                            header_map["title"] = idx
                        elif "описание уязвимости" in lc:
                            header_map["desc"] = idx
                        elif "название по" in lc:
                            header_map["software"] = idx
                        elif "версия по" in lc:
                            header_map["version"] = idx
                        elif "дата выявления" in lc:
                            header_map["date"] = idx
                        elif (
                            "cvss 3" in lc
                            or "cvss 4" in lc
                            or ("уровень опасности" in lc and "severity" not in header_map)
                        ):
                            if "cvss" in lc:
                                header_map["cvss"] = idx
                            else:
                                header_map["severity"] = idx
                        elif "идентификаторы других систем" in lc:
                            header_map["aliases"] = idx
                        elif "ссылки на источники" in lc:
                            header_map["refs"] = idx
                continue

            def _cell(key: str, row_cells: list[str] = cells) -> str:
                i = header_map.get(key)
                return row_cells[i] if i is not None and i < len(row_cells) else ""

            bid_m = _BDU_ID_RE.search(_cell("id"))
            if not bid_m:
                continue
            software = _cell("software")
            desc = _cell("desc") or _cell("title")
            if not (_BDU_BITRIX_RE.search(software) or _BDU_BITRIX_RE.search(desc)):
                continue
            version_text = _cell("version")
            mod_m = _BDU_MODULE_RE.search(f"{software} {version_text} {desc}")
            module = mod_m.group(1).lower() if mod_m else "main"
            affected = ""
            fixed: str | None = None
            lt_m = _BDU_LT_VER_RE.search(f"{version_text} {desc}")
            lte_m = _BDU_LTE_VER_RE.search(f"{version_text} {desc}")
            if lt_m:
                fixed = lt_m.group(1)
                affected = f"<{fixed}"
            elif lte_m:
                affected = f"<={lte_m.group(1)}"
            else:
                vers = _VER_TOKEN.findall(version_text)
                if vers:
                    affected = f"<={vers[-1]}"
            if not affected:
                continue

            sev_raw = _cell("severity").lower()
            cvss_m = _BDU_CVSS_RE.search(_cell("cvss") + " " + _cell("severity"))
            cvss = float(cvss_m.group(1)) if cvss_m else None
            if "критич" in sev_raw or (cvss is not None and cvss >= 9.0):
                severity = "critical"
            elif "высок" in sev_raw or (cvss is not None and cvss >= 7.0):
                severity = "high"
            elif "низк" in sev_raw or (cvss is not None and cvss < 4.0):
                severity = "low"
            else:
                severity = "medium"

            bid = bid_m.group(0).upper()
            aliases = sorted({m.group(0).upper() for m in _CVE_RE.finditer(_cell("aliases"))})
            raw_date = _cell("date")
            iso_date = None
            m_dmy = re.match(r"^(\d{2})\.(\d{2})\.(\d{4})", raw_date)
            if m_dmy:
                iso_date = f"{m_dmy.group(3)}-{m_dmy.group(2)}-{m_dmy.group(1)}"
            elif re.match(r"^\d{4}-\d{2}-\d{2}", raw_date):
                iso_date = raw_date[:10]
            rows_out.append(
                {
                    "id": bid,
                    "aliases": aliases,
                    "module": module,
                    "affected": affected,
                    "fixed": fixed,
                    "severity": severity,
                    "cvss": cvss,
                    "summary": (desc or f"Уязвимость модуля {module} ({bid})")[:280],
                    "source": f"https://bdu.fstec.ru/vul/{bid.removeprefix('BDU:')}",
                    "source_date": iso_date or (checked_on or date.today()).isoformat(),
                }
            )
    finally:
        wb.close()
    return parse_bdu_bitrix_rows(rows_out, checked_on=checked_on)


def parse_bdu_bitrix_rows(rows: list[dict[str, Any]], *, checked_on: date | None = None) -> dict[str, Any]:
    """Normalize filtered 1C-Bitrix rows from BDU FSTEC export into ``bitrix-advisories.json``."""
    today = (checked_on or date.today()).isoformat()
    out: list[dict[str, Any]] = []
    for r in rows:
        bid = str(r.get("id") or "").strip()
        module = str(r.get("module") or "").strip().lower()
        affected = str(r.get("affected") or "").strip()
        if not (bid and module and affected):
            continue
        out.append(
            {
                "id": bid,
                "aliases": [str(a) for a in (r.get("aliases") or []) if a],
                "module": module,
                "affected": affected,
                "fixed": r.get("fixed"),
                "severity": str(r.get("severity") or "high").lower(),
                "cvss": float(r["cvss"]) if r.get("cvss") is not None else None,
                "summary": str(r.get("summary") or f"Уязвимость модуля {module} ({bid})"),
                "source": str(r.get("source") or f"https://bdu.fstec.ru/vul/{bid.removeprefix('BDU:')}"),
                "source_date": str(r.get("source_date") or today),
                "checked": today,
            }
        )
    return {"schema_version": 1, "generated": datetime.now(UTC).isoformat(), "advisories": out}


def parse_abusech_threatfox(data: dict[str, Any], *, min_confidence: int = 75) -> list[dict[str, Any]]:
    """Parse Abuse.ch ThreatFox JSON (CC0) into BroDefender IoC records."""
    today = date.today().isoformat()
    type_map = {
        "ip:port": "ip",
        "ip": "ip",
        "domain": "domain",
        "url": "url",
        "sha256_hash": "sha256",
        "md5_hash": "md5",
    }
    out: list[dict[str, Any]] = []
    for row in data.get("data") or []:
        if not isinstance(row, dict):
            continue
        if int(row.get("confidence_level") or 0) < min_confidence:
            continue
        ioc_type = type_map.get(str(row.get("ioc_type") or "").lower())
        if ioc_type is None:
            continue
        val = str(row.get("ioc") or "").strip()
        if ioc_type == "ip" and ":" in val:
            val = val.split(":", 1)[0]
        if len(val) < 3:
            continue
        malware = str(row.get("malware_printable") or row.get("malware") or "malware")
        out.append(
            {
                "type": ioc_type,
                "value": val,
                "context": f"Abuse.ch ThreatFox ({malware})",
                "source": "threatfox:cc0",
                "source_date": str(row.get("first_seen") or today)[:10],
                "verified": True,
                "added": today,
            }
        )
    return out


def parse_abusech_feodo(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse Abuse.ch Feodo Tracker JSON (CC0) into verified IP IoCs."""
    today = date.today().isoformat()
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip_address") or "").strip()
        if len(ip) < 7:
            continue
        malware = str(row.get("malware") or "botnet-c2")
        out.append(
            {
                "type": "ip",
                "value": ip,
                "context": f"Abuse.ch Feodo Tracker C2 ({malware})",
                "source": "feodo:cc0",
                "source_date": str(row.get("first_seen") or today)[:10],
                "verified": True,
                "added": today,
            }
        )
    return out
