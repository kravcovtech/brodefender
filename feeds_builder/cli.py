"""CLI to build, validate and sign BroDefender Threat Feed static JSON artifacts.

Usage::

    python -m feeds_builder.cli --out dist/feeds
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from brodefender.vulndata.feeds import ALL_EOL_PRODUCTS, EOL_URL, KEV_URL
from brodefender.vulndata.upstream import PRODUCTS
from brodefender.vulndata.wordpress import WORDFENCE_URL
from feeds_builder import sources

APACHE_XML_URL = "https://httpd.apache.org/security/vulnerabilities-httpd.xml"
NODE_WG_URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
NGINX_HTML_URL = "https://nginx.org/en/security_advisories.html"
GHSA_API_URL = "https://api.github.com/advisories"
BDU_XLSX_URL = "https://bdu.fstec.ru/files/documents/vullist.xlsx"
VULNCHECK_KEV_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"


def canonical_sha256(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def write_feed(out_dir: Path, filename: str, data: Any, manifest_files: dict[str, dict[str, Any]]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    (out_dir / filename).write_text(text, encoding="utf-8", newline="\n")
    manifest_files[filename] = {"sha256": canonical_sha256(data), "bytes": len(text.encode("utf-8"))}


def merge_product_items(
    items_by_product: dict[str, list[dict[str, Any]]], kev_ids: set[str]
) -> dict[str, list[dict[str, Any]]]:
    """Deduplicate by advisory ID per product and mark KEV exploitation flag."""
    out: dict[str, list[dict[str, Any]]] = {}
    for product in PRODUCTS:
        merged: dict[str, dict[str, Any]] = {}
        for item in items_by_product.get(product, []):
            vid = str(item.get("id") or "").upper()
            if not vid:
                continue
            existing = merged.get(vid)
            if existing is None:
                entry = dict(item)
                entry["id"] = vid
                cves = {vid, *(str(a).upper() for a in entry.get("aliases") or [])}
                if cves & kev_ids:
                    entry["exploited"] = True
                merged[vid] = entry
            else:
                for r in item.get("ranges") or []:
                    if r not in existing["ranges"]:
                        existing["ranges"].append(r)
                for f in item.get("fixed") or []:
                    if f not in existing["fixed"]:
                        existing["fixed"].append(f)
                if item.get("cvss") is not None and (existing.get("cvss") is None or item["cvss"] > existing["cvss"]):
                    existing["cvss"] = item["cvss"]
        out[product] = list(merged.values())
    return out


def fetch_ghsa_items(client: httpx.Client, *, max_pages: int = 5) -> dict[str, list[dict[str, Any]]]:
    """Fetch recent reviewed GitHub Security Advisories and map matching products."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    collected: dict[str, list[dict[str, Any]]] = {}
    next_url: str | None = f"{GHSA_API_URL}?type=reviewed&per_page=100"
    for _ in range(max_pages):
        if not next_url:
            break
        r = client.get(next_url, headers=headers)
        if r.status_code != 200:
            print(f"[warn] GHSA fetch HTTP {r.status_code}", file=sys.stderr)
            break
        rows = r.json()
        if not isinstance(rows, list) or not rows:
            break
        for rec in rows:
            if not isinstance(rec, dict):
                continue
            slug = sources.match_ghsa_product(rec)
            if slug is None:
                continue
            parsed = sources.parse_ghsa_record(rec, slug)
            if parsed is not None:
                collected.setdefault(slug, []).append(parsed)
        link = r.headers.get("link", "")
        next_url = None
        for part in link.split(","):
            if 'rel="next"' in part and "<" in part and ">" in part:
                next_url = part.split("<", 1)[1].split(">", 1)[0]
                break
    return collected


def build_from_sources(
    out_dir: Path,
    *,
    cvelist_dir: Path | None = None,
    bdu_xlsx: Path | None = None,
    live: bool = True,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Build all static JSON feeds and return ``manifest.json``."""
    now = datetime.now(UTC).isoformat()
    manifest_files: dict[str, dict[str, Any]] = {}
    items_by_product: dict[str, list[dict[str, Any]]] = {p: [] for p in PRODUCTS}
    kev_ids: set[str] = set()

    owns_client = client is None
    http = client or httpx.Client(
        timeout=60.0, follow_redirects=True, headers={"User-Agent": "brodefender-feeds-builder/1.0"}
    )
    try:
        # 1. CISA KEV + VulnCheck KEV
        cisa_data: dict[str, Any] = {}
        vc_rows: list[dict[str, Any]] = []
        if live:
            try:
                cisa_data = http.get(KEV_URL).json()
            except Exception as e:
                print(f"[warn] CISA KEV fetch failed: {e}", file=sys.stderr)
            vc_key = os.environ.get("VULNCHECK_API_KEY", "").strip()
            if vc_key:
                try:
                    resp = http.get(VULNCHECK_KEV_URL, headers={"Authorization": f"Bearer {vc_key}"}).json()
                    vc_rows = list(resp.get("data") or [])
                except Exception as e:
                    print(f"[warn] VulnCheck KEV fetch failed: {e}", file=sys.stderr)
        kev_bundle = sources.merge_kev(cisa_data, vc_rows)
        kev_ids = {v["cveID"] for v in kev_bundle["vulnerabilities"]}
        write_feed(out_dir, "kev-extended.json", kev_bundle, manifest_files)

        # 2. Local CVEListV5 directory (cloned in GitHub Actions)
        if cvelist_dir and cvelist_dir.is_dir():
            for jf in sorted(cvelist_dir.rglob("CVE-*.json")):
                try:
                    rec = json.loads(jf.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                for item in sources.parse_cvelist_record(rec):
                    if item["product"] in items_by_product:
                        items_by_product[item["product"]].append(item)

        # 3. Direct official vendor feeds (Apache HTTPd, Node.js, nginx) + live GHSA
        if live:
            for label, url, fn, prod in (
                ("Apache HTTPd XML", APACHE_XML_URL, lambda r: sources.parse_apache_httpd_xml(r.text), "apache-httpd"),
                ("Node.js security-wg", NODE_WG_URL, lambda r: sources.parse_nodejs_security_wg(r.json()), "nodejs"),
                ("nginx advisories", NGINX_HTML_URL, lambda r: sources.parse_nginx_advisories_html(r.text), "nginx"),
            ):
                try:
                    r = http.get(url)
                    if r.status_code == 200:
                        items_by_product[prod].extend(fn(r))
                except Exception as e:
                    print(f"[warn] {label} fetch failed: {e}", file=sys.stderr)
            try:
                for prod, ghsa_items in fetch_ghsa_items(http).items():
                    if prod in items_by_product:
                        items_by_product[prod].extend(ghsa_items)
            except Exception as e:
                print(f"[warn] GHSA fetch failed: {e}", file=sys.stderr)

        merged = merge_product_items(items_by_product, kev_ids)
        for product, items in merged.items():
            payload = {"schema_version": 1, "product": product, "generated": now, "items": items}
            write_feed(out_dir, f"upstream-{product}.json", payload, manifest_files)

        # 4. BDU FSTEC live / local export for 1C-Bitrix modules
        bdu_bytes: bytes | None = None
        if bdu_xlsx and bdu_xlsx.is_file():
            bdu_bytes = bdu_xlsx.read_bytes()
        elif live:
            try:
                bdu_ca = os.environ.get("BDU_CA_BUNDLE", "").strip()
                if bdu_ca and Path(bdu_ca).is_file() and owns_client:
                    with httpx.Client(
                        timeout=90.0,
                        follow_redirects=True,
                        verify=bdu_ca,
                        headers={"User-Agent": "brodefender-feeds-builder/1.0"},
                    ) as bdu_http:
                        r = bdu_http.get(BDU_XLSX_URL)
                else:
                    r = http.get(BDU_XLSX_URL, timeout=90.0)
                if r.status_code == 200 and r.content[:2] == b"PK":
                    bdu_bytes = r.content
                else:
                    print(f"[warn] BDU FSTEC export HTTP {r.status_code}", file=sys.stderr)
            except Exception as e:
                print(f"[warn] BDU FSTEC fetch failed: {e}", file=sys.stderr)
        if bdu_bytes is not None:
            try:
                bdu_feed = sources.parse_bdu_xlsx(bdu_bytes)
                if bdu_feed["advisories"]:
                    write_feed(out_dir, "bitrix-advisories.json", bdu_feed, manifest_files)
            except Exception as e:
                print(f"[warn] BDU FSTEC parse failed: {e}", file=sys.stderr)

        # 5. WordPress centralized Wordfence index (when API key is provided in CI)
        wf_key = os.environ.get("WORDFENCE_API_KEY", "").strip()
        if live and wf_key:
            try:
                wf_raw = http.get(WORDFENCE_URL, headers={"Authorization": f"Bearer {wf_key}"}).json()
                wp_idx = sources.build_wordpress_index(wf_raw)
                write_feed(out_dir, "wordpress-index.json", wp_idx, manifest_files)
            except Exception as e:
                print(f"[warn] Wordfence fetch failed: {e}", file=sys.stderr)

        # 6. Live IoCs (Abuse.ch ThreatFox + Feodo Tracker, CC0)
        ioc_rows: list[dict[str, Any]] = []
        if live:
            try:
                tf_headers = {}
                ab_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
                if ab_key:
                    tf_headers["Auth-Key"] = ab_key
                tf_r = http.post(THREATFOX_URL, json={"query": "get_iocs", "days": 7}, headers=tf_headers)
                if tf_r.status_code == 200:
                    ioc_rows.extend(sources.parse_abusech_threatfox(tf_r.json()))
            except Exception as e:
                print(f"[warn] ThreatFox fetch failed: {e}", file=sys.stderr)
            try:
                fd_r = http.get(FEODO_URL)
                if fd_r.status_code == 200 and isinstance(fd_r.json(), list):
                    ioc_rows.extend(sources.parse_abusech_feodo(fd_r.json()))
            except Exception as e:
                print(f"[warn] Feodo fetch failed: {e}", file=sys.stderr)
        write_feed(out_dir, "ioc-live.json", {"schema_version": 1, "generated": now, "iocs": ioc_rows}, manifest_files)

        # 7. EOL bundle snapshot
        if live:
            eol_map: dict[str, Any] = {}
            for prod in ALL_EOL_PRODUCTS:
                try:
                    r = http.get(EOL_URL.format(product=prod))
                    if r.status_code == 200:
                        eol_map[prod] = r.json()
                except Exception as e:
                    print(f"[warn] EOL {prod} fetch failed: {e}", file=sys.stderr)
            write_feed(
                out_dir, "eol-bundle.json", {"schema_version": 1, "generated": now, "products": eol_map}, manifest_files
            )
    finally:
        if owns_client:
            http.close()

    manifest = {
        "schema_version": 1,
        "generated": now,
        "products": list(PRODUCTS),
        "files": manifest_files,
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build BroDefender Threat Feed static JSON snapshots.")
    parser.add_argument("--out", type=Path, default=Path("dist/feeds"), help="Output directory")
    parser.add_argument("--cvelist-dir", type=Path, default=None, help="Path to cloned CVEProject/cvelistV5/cves")
    parser.add_argument("--bdu-xlsx", type=Path, default=None, help="Optional local BDU FSTEC vullist.xlsx file")
    parser.add_argument("--offline", action="store_true", help="Do not make network requests")
    args = parser.parse_args(argv)
    manifest = build_from_sources(args.out, cvelist_dir=args.cvelist_dir, bdu_xlsx=args.bdu_xlsx, live=not args.offline)
    print(f"Built {len(manifest['files'])} feed files in {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
