"""Version-based CVE matching against the NVD CVE API.

The KEV-based matcher in :mod:`vuln_match` only covers CVEs that CISA has
observed being exploited. This module adds a broader, version-accurate pass
using the public NVD CVE API 2.0:

* every detected ``Product``/``Version`` pair is mapped to a CPE 2.3 name;
* NVD is queried with ``cpeName`` for that exact version, so NVD itself applies
  the published ``versionStartIncluding``/``versionEndExcluding`` ranges;
* all non-rejected CVEs are kept, including recent ones, with CVSS, CWE,
  references and a KEV cross-reference flag.

Responses are cached in ``state/nvd_cpe_cache.json`` so repeated report builds
do not hit the API again. Without ``NVD_API_KEY`` the public rate limit is about
one request every 6 seconds; with a key it is about 0.7 seconds.
"""

import csv
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

NVD_MATCH_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "CPE",
    "CVE", "Severity", "CVSS", "CVSS_Vector", "CWE", "Published",
    "VulnStatus", "KEV", "Description", "Reference", "Evidence_Level",
    "Source",
]

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4}

# Detected Nmap product -> one or more CPE vendor/product pairs. Order matters:
# first match wins, and each product's pairs are all queried.
CPE_PATTERNS = (
    (re.compile(r"apache tomcat|\bcoyote\b|\btomcat\b", re.I),
     (("apache", "tomcat"),)),
    (re.compile(r"microsoft iis|\biis httpd\b", re.I),
     (("microsoft", "internet_information_services"),)),
    (re.compile(r"microsoft httpapi|http\.sys", re.I),
     (("microsoft", "http.sys"),)),
    (re.compile(r"\basp\.?net\b", re.I), (("microsoft", "asp.net"),)),
    (re.compile(r"apache httpd|apache-coyote|apache http server", re.I),
     (("apache", "http_server"),)),
    (re.compile(r"\bnginx\b", re.I),
     (("f5", "nginx"), ("nginx", "nginx"))),
    (re.compile(r"openssh", re.I), (("openbsd", "openssh"),)),
    (re.compile(r"vsftpd", re.I), (("vsftpd_project", "vsftpd"),)),
    (re.compile(r"\bmariadb\b", re.I), (("mariadb", "mariadb"),)),
    (re.compile(r"\bmysql\b", re.I), (("oracle", "mysql"),)),
    (re.compile(r"postgresql", re.I), (("postgresql", "postgresql"),)),
    (re.compile(r"sql server|ms-sql|mssql", re.I),
     (("microsoft", "sql_server"),)),
    (re.compile(r"elasticsearch", re.I), (("elastic", "elasticsearch"),)),
    (re.compile(r"\bphp\b", re.I), (("php", "php"),)),
    (re.compile(r"openssl", re.I), (("openssl", "openssl"),)),
    (re.compile(r"\bexim\b", re.I), (("exim", "exim"),)),
    (re.compile(r"postfix", re.I), (("postfix", "postfix"),)),
    (re.compile(r"dovecot", re.I), (("dovecot", "dovecot"),)),
    (re.compile(r"\bbind\b|\bnamed\b", re.I), (("isc", "bind"),)),
    (re.compile(r"pure-ftp", re.I), (("pure-ftpd", "pure-ftpd"),)),
    (re.compile(r"proftpd", re.I), (("proftpd", "proftpd"),)),
    (re.compile(r"lighttpd", re.I), (("lighttpd", "lighttpd"),)),
    (re.compile(r"jetty", re.I), (("eclipse", "jetty"),)),
    (re.compile(r"caddy", re.I), (("caddyserver", "caddy"),)),
    (re.compile(r"haproxy", re.I), (("haproxy", "haproxy"),)),
    (re.compile(r"redis", re.I), (("redis", "redis"),)),
    (re.compile(r"memcached", re.I), (("memcached", "memcached"),)),
    (re.compile(r"mongodb", re.I), (("mongodb", "mongodb"),)),
    (re.compile(r"couchdb", re.I), (("apache", "couchdb"),)),
)

VERSION_SPLIT = re.compile(r"[^0-9A-Za-z._-]+")


class NvdUnavailable(RuntimeError):
    """Raised when the NVD API cannot be reached or parsed."""


def normalize_version(version):
    """Return a CPE-friendly version string, or '' when nothing usable remains."""
    text = str(version or "").strip()
    if not text:
        return ""
    text = re.sub(r"^[vV]", "", text)
    text = VERSION_SPLIT.sub("", text)
    parts = []
    for part in text.split("."):
        match = re.fullmatch(r"(\d+)(.*)", part)
        if match:
            digits, suffix = match.groups()
            digits = digits.lstrip("0") or "0"
            parts.append(digits + suffix)
        elif part:
            parts.append(part)
    return ".".join(parts) or text


def product_cpes(product, version):
    """Return ``[(vendor, product, version)]`` for a detected software pair."""
    text = str(product or "").strip()
    if not text:
        return []
    version = normalize_version(version)
    if not version:
        return []
    for pattern, pairs in CPE_PATTERNS:
        if pattern.search(text):
            return [(vendor, name, version) for vendor, name in pairs]
    return []


def product_cpe(product, version):
    """Return the first ``(vendor, product, version)`` mapping, or None."""
    matches = product_cpes(product, version)
    return matches[0] if matches else None


def build_cpe(vendor, product, version):
    return (
        f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    )


def _in_scope(ip, networks):
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(
        address.version == network.version and address in network
        for network in networks
    )


def collect_targets(rows, networks):
    """Unique CPE targets from in-scope rows (one per vendor/product/version)."""
    targets = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _in_scope(ip, networks):
            continue
        for vendor, product, version in product_cpes(
            row.get("Product"), row.get("Version")
        ):
            cpe = build_cpe(vendor, product, version)
            targets.setdefault(cpe, {
                "vendor": vendor, "product": product, "version": version, "cpe": cpe,
            })
    return list(targets.values())


def _load_cache(path):
    path = Path(path) if path else None
    if not path or not path.is_file():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _save_cache(path, cache):
    if not path:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _api_get(url, api_key=None, timeout=30):
    headers = {"User-Agent": "asn-recon/1.0 (authorized exposure checks)"}
    if api_key:
        headers["apiKey"] = api_key
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise NvdUnavailable(f"NVD request failed: {exc}") from exc


def fetch_cpe(cpe, api_key=None, cache=None, cache_path=None, min_interval=None,
              timeout=30, sleep=time.sleep, force=False):
    """Return the NVD payload for one CPE, using and updating the local cache."""
    cache = cache if cache is not None else _load_cache(cache_path)
    if not force:
        cached = cache.get(cpe)
        if cached and isinstance(cached.get("vulnerabilities"), list):
            return cached

    interval = min_interval if min_interval is not None else (0.7 if api_key else 6.2)
    results = []
    start_index = 0
    total = None
    first_request = True

    while True:
        query = urllib.parse.urlencode({
            "cpeName": cpe,
            "noRejected": "",
            "resultsPerPage": 2000,
            "startIndex": start_index,
        })
        if not first_request and interval:
            sleep(interval)
        first_request = False
        try:
            payload = _api_get(f"{NVD_URL}?{query}", api_key=api_key, timeout=timeout)
        except NvdUnavailable:
            if results:
                break
            raise
        vulnerabilities = payload.get("vulnerabilities") or []
        results.extend(vulnerabilities)
        total = payload.get("totalResults") or len(results)
        start_index += payload.get("resultsPerPage") or len(vulnerabilities) or 2000
        if not vulnerabilities or start_index >= total:
            break
        if len(results) > 20000:
            break

    entry = {
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cpe": cpe,
        "totalResults": total if total is not None else len(results),
        "vulnerabilities": results,
    }
    cache[cpe] = entry
    _save_cache(cache_path, cache)
    return entry


def _metrics(cve):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = next(
            (item for item in entries if str(item.get("type", "")).lower() == "primary"),
            entries[0],
        )
        data = chosen.get("cvssData") or {}
        severity = data.get("baseSeverity") or chosen.get("baseSeverity") or ""
        severity = str(severity or "").strip().capitalize()
        if severity == "Moderate":
            severity = "Medium"
        return {
            "cvss": data.get("baseScore"),
            "vector": data.get("vectorString", ""),
            "severity": severity,
        }
    return {"cvss": "", "vector": "", "severity": ""}


def _english(items):
    for item in items or []:
        if str(item.get("lang", "")).lower() in ("en", ""):
            return str(item.get("value") or "").strip()
    return ""


def parse_cve(vulnerability):
    """Normalise one NVD API vulnerability entry into a flat dict."""
    cve = vulnerability.get("cve") or {}
    cve_id = str(cve.get("id") or "").strip().upper()
    if not cve_id:
        return None
    scored = _metrics(cve)
    cwe = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = str(description.get("value") or "").strip()
            if value.startswith("CWE-") and value not in cwe:
                cwe.append(value)
    references = []
    for reference in cve.get("references") or []:
        url = str(reference.get("url") or "").strip()
        if url and url not in references:
            references.append(url)
    return {
        "CVE": cve_id,
        "VulnStatus": str(cve.get("vulnStatus") or "").strip(),
        "Published": str(cve.get("published") or "")[:10],
        "Severity": scored["severity"] or "Unknown",
        "CVSS": (
            f"{float(scored['cvss']):.1f}"
            if str(scored["cvss"] or "").strip() else ""
        ),
        "CVSS_Vector": scored["vector"],
        "CWE": "; ".join(cwe),
        "Description": _english(cve.get("descriptions")),
        "Reference": "; ".join(references[:4]),
    }


def match_versions(rows, networks, api_key=None, cache_path=None,
                   kev_ids=None, min_interval=None, timeout=30,
                   sleep=time.sleep, force=False, progress=None):
    """Return version-matched NVD CVE rows for in-scope endpoints.

    ``kev_ids`` is an optional set of CVE IDs from the CISA KEV feed used to
    flag matches that are known-exploited.
    """
    networks = [
        network if hasattr(network, "num_addresses")
        else ipaddress.ip_network(str(network), strict=False)
        for network in networks
    ]
    kev_ids = {str(cve).strip().upper() for cve in (kev_ids or set())}
    cache = _load_cache(cache_path)
    keyed = {}
    for target in collect_targets(rows, networks):
        try:
            payload = fetch_cpe(
                target["cpe"], api_key=api_key, cache=cache,
                cache_path=cache_path, min_interval=min_interval,
                timeout=timeout, sleep=sleep, force=force,
            )
        except NvdUnavailable as exc:
            if progress:
                progress(f"NVD query failed for {target['cpe']}: {exc}")
            continue
        parsed = []
        for vulnerability in payload.get("vulnerabilities") or []:
            entry = parse_cve(vulnerability)
            if entry and entry["VulnStatus"].lower() != "rejected":
                parsed.append(entry)
        keyed[target["cpe"]] = parsed
        if progress:
            progress(f"NVD {target['cpe']}: {len(parsed)} CVE(s)")

    results = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _in_scope(ip, networks):
            continue
        cpes = [
            build_cpe(vendor, product, version)
            for vendor, product, version in product_cpes(
                row.get("Product"), row.get("Version")
            )
        ]
        if not cpes:
            continue
        for cpe in cpes:
            for entry in keyed.get(cpe, []):
                port = str(row.get("Port") or "").strip()
                key = (ip, port, entry["CVE"])
                if key in results:
                    continue
                results[key] = {
                    "IP": ip,
                    "Port": port,
                    "Protocol": str(row.get("Protocol") or "tcp").strip(),
                    "Service": str(row.get("Service") or "").strip(),
                    "Product": str(row.get("Product") or "").strip(),
                    "Version": str(row.get("Version") or "").strip(),
                    "CPE": cpe,
                    "CVE": entry["CVE"],
                    "Severity": entry["Severity"],
                    "CVSS": entry["CVSS"],
                    "CVSS_Vector": entry["CVSS_Vector"],
                    "CWE": entry["CWE"],
                    "Published": entry["Published"],
                    "VulnStatus": entry["VulnStatus"],
                    "KEV": "Yes" if entry["CVE"] in kev_ids else "",
                    "Description": entry["Description"],
                    "Reference": entry["Reference"],
                    "Evidence_Level": "version",
                    "Source": "NVD",
                }

    return sorted(
        results.values(),
        key=lambda item: (
            SEVERITY_RANK.get(item["Severity"], 9),
            -_float(item["CVSS"], -1.0),
            _ip_key(item["IP"]),
            item["CVE"],
        ),
    )


def _float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _ip_key(value):
    try:
        address = ipaddress.ip_address(str(value))
        return (address.version, int(address))
    except ValueError:
        return (99, str(value))


def load_kev_ids(path):
    """Load CVE IDs from a CISA KEV CSV file (or any CSV with a CVE column)."""
    ids = set()
    path = Path(path) if path else None
    if not path or not path.is_file():
        return ids
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            cve = (
                row.get("cve")
                or row.get("CVE")
                or row.get("cveID")
                or row.get("cve_id")
                or ""
            )
            cve = str(cve).strip().upper()
            if cve.startswith("CVE-"):
                ids.add(cve)
    return ids


def summarize(rows):
    """Return ``(unique_cves, by_severity, by_ip)`` for NVD match rows."""
    unique = {}
    by_severity = {}
    for row in rows or []:
        unique[row["CVE"]] = row
        severity = row.get("Severity") or "Unknown"
        by_severity[severity] = by_severity.get(severity, 0) + 1
    by_ip = {}
    for row in rows or []:
        by_ip.setdefault(row["IP"], set()).add(row["CVE"])
    return unique, by_severity, by_ip
