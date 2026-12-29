"""Lightweight HTTP fingerprint capture for page-change monitoring.

The design borrows from ScopeSentry's URLSecurity / PageMonitoring module:
record a small, comparable fingerprint of each web endpoint (status, title,
content length and body hash) on every scan so later runs can detect changed,
appeared or disappeared pages without storing the page bodies themselves.

Only the response already fetched by the exposure checks is fingerprinted; no
extra or intrusive requests are needed. The hash is computed over the first
64 KiB of the response, matching what ``findings.fetch_http`` retrieves.
"""

import hashlib
import html
import re
from datetime import datetime, timezone

FINGERPRINT_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Scheme", "Status", "Title",
    "Content_Type", "Body_Length", "Body_SHA256", "Server", "Powered_By",
    "Captured_At",
]

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


def extract_title(body):
    """Return a normalised HTML title from the response body, or ''."""
    text = str(body or "")
    match = _TITLE_RE.search(text[:65536])
    if not match:
        return ""
    title = html.unescape(_TAG_RE.sub(" ", match.group(1)))
    title = _SPACE_RE.sub(" ", title).strip()
    return title[:160]


def fingerprint_response(ip, port, protocol="tcp", service="", tls=False,
                         response=None, captured_at=None):
    """Build one fingerprint row from a ``fetch_http`` response dict."""
    if not response:
        return None
    body = str(response.get("body") or "")
    encoded = body.encode("utf-8", errors="replace")
    headers = {
        str(key).lower(): str(value)
        for key, value in (response.get("headers") or {}).items()
    }
    captured = captured_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {
        "IP": str(ip),
        "Port": str(port),
        "Protocol": str(protocol or "tcp"),
        "Service": str(service or ""),
        "Scheme": "https" if tls else "http",
        "Status": str(response.get("status") or ""),
        "Title": extract_title(body),
        "Content_Type": headers.get("content-type", "")[:120],
        "Body_Length": str(len(encoded)),
        "Body_SHA256": hashlib.sha256(encoded).hexdigest(),
        "Server": headers.get("server", "")[:160],
        "Powered_By": headers.get("x-powered-by", "")[:160],
        "Captured_At": captured,
    }
