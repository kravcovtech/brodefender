"""Reference checksums of WordPress core files from api.wordpress.org (IOC-02, spec С7 п. 13).

The hashes of a release never change, so a cached answer is kept for a year. Locale builds differ from
``en_US`` in a few files; the caller asks for the site locale too and accepts either reference.
"""

from __future__ import annotations

from datetime import timedelta

from brodefender.vulndata.fetch import DataUnavailable, Fetcher, load

URL = "https://api.wordpress.org/core/checksums/1.0/"
MAX_AGE = timedelta(days=365)


def checksums(fetcher: Fetcher, version: str, locale: str = "en_US") -> dict[str, str]:
    """``relative path → md5`` for this version and locale; empty when the API knows no such release."""

    def fetch() -> dict:
        return fetcher.get_json(URL, params={"version": version, "locale": locale})

    try:
        data = load("wp-checksums", f"{version}/{locale}", fetch, MAX_AGE).data
    except DataUnavailable:
        raise
    sums = (data or {}).get("checksums") or {}
    if isinstance(sums, dict) and version in sums and isinstance(sums[version], dict):
        sums = sums[version]  # older API shape: {"checksums": {"6.4": {...}}}
    return {k: v for k, v in sums.items() if isinstance(v, str)} if isinstance(sums, dict) else {}
