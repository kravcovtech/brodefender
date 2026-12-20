"""TLS handshakes for EXT-11 (certificate) and EXT-12 (legacy protocols), standard library only.

Each handshake spends one unit of the host budget and waits for the run-wide rate, like an HTTP request.
No application data is sent: the socket is closed right after the handshake.
"""

from __future__ import annotations

import socket
import ssl
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime

from brodefender.i18n import tr
from brodefender.web.client import WebClient

TIMEOUT = 8.0


@dataclass(frozen=True)
class CertResult:
    verified: bool
    verify_code: int | None = None  # OpenSSL X509 verify error (10 expired, 62 hostname mismatch, …)
    message: str = ""
    not_after: datetime | None = None
    issuer: str = ""
    error: str | None = None  # no handshake at all

    @property
    def days_left(self) -> int | None:
        return (self.not_after - datetime.now(UTC)).days if self.not_after else None


def _connect(client: WebClient, host: str, port: int) -> socket.socket:
    ip, real = client.resolve(host, port)
    return socket.create_connection((ip, real), timeout=TIMEOUT)


def certificate(client: WebClient, host: str, port: int = 443, cafile: str | None = None) -> CertResult:
    if not client.take(host):
        return CertResult(False, error=tr("исчерпан лимит запросов на домен", "request budget for domain exhausted"))
    ctx = ssl.create_default_context(cafile=cafile)
    try:
        with _connect(client, host, port) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            cert = s.getpeercert() or {}
    except ssl.SSLCertVerificationError as e:
        return CertResult(False, e.verify_code, e.verify_message or str(e))
    except (OSError, ssl.SSLError) as e:
        return CertResult(False, error=f"{type(e).__name__}: {e}"[:200])
    not_after = None
    if cert.get("notAfter"):
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
    issuer = ", ".join(v for rdn in cert.get("issuer", ()) for k, v in rdn if k in ("organizationName", "commonName"))
    return CertResult(True, not_after=not_after, issuer=issuer)


@dataclass(frozen=True)
class ProtoResult:
    accepted: bool | None  # None: the local TLS library cannot test this protocol
    note: str = ""


def accepts(client: WebClient, host: str, version: ssl.TLSVersion, port: int = 443) -> ProtoResult:
    """Does the server complete a handshake limited to ``version`` (TLS 1.0)?"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # testing the deprecated protocol is the point
            ctx.minimum_version = version
            ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError) as e:
        return ProtoResult(
            None,
            tr(
                f"локальная библиотека TLS не умеет {version.name}: {e}",
                f"local TLS library does not support {version.name}: {e}",
            ),
        )
    if not client.take(host):
        return ProtoResult(None, tr("исчерпан лимит запросов на домен", "request budget for domain exhausted"))
    try:
        with _connect(client, host, port) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            return ProtoResult(True, tr(f"согласован {s.version()}", f"negotiated {s.version()}"))
    except ssl.SSLError as e:
        if "no protocols available" in str(e).lower() or "no_protocols_available" in str(e).lower():
            return ProtoResult(
                None,
                tr(
                    f"локальная библиотека TLS не умеет {version.name}: {e}",
                    f"local TLS library does not support {version.name}: {e}",
                ),
            )
        return ProtoResult(False, tr(f"сервер отказал: {e.reason or e}", f"server refused: {e.reason or e}"))
    except OSError as e:
        return ProtoResult(None, tr(f"нет соединения: {e}", f"connection failed: {e}"))
