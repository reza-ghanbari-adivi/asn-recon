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
    "VulnStatus", "KEV", "Version_Matched", "Coverage_Note",
    "Description", "Reference", "Evidence_Level", "Source",
]

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4}

# Detected Nmap product -> one or more CPE vendor/product pairs. Order matters:
# first match wins, and each product's pairs are all queried.
CPE_PATTERNS = (
    (re.compile(r"apache tomcat|\bcoyote\b|\btomcat\b", re.I),
     (("apache", "tomcat"),)),
    (re.compile(r"microsoft iis|\biis httpd\b", re.I),
     (("microsoft", "internet_information_services"),)),
    # Microsoft HTTPAPI/HTTP.sys has no standalone NVD CPE product: NVD files
    # HTTP.sys CVEs against Windows OS CPEs (see PRODUCT_NOTES).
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

# Detected products that intentionally have no application CPE, with the
# reason shown in the coverage/gaps table so the gap is explicit.
PRODUCT_NOTES = (
    (re.compile(r"microsoft httpapi|http\.sys", re.I),
     "NVD files HTTP.sys under Windows OS CPEs, not a standalone product; "
     "confirm the Windows patch level."),
    (re.compile(r"python smtp proxy", re.I),
     "No NVD CPE mapping for this banner; confirm the software/version manually."),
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


def product_pairs(product):
    """Return mapped ``[(vendor, product)]`` pairs for a detected product name."""
    text = str(product or "").strip()
    if not text:
        return []
    for pattern, pairs in CPE_PATTERNS:
        if pattern.search(text):
            return list(pairs)
    return []


def product_cpes(product, version):
    """Return ``[(vendor, product, version)]`` for a detected software pair."""
    version = normalize_version(version)
    if not version:
        return []
    return [(vendor, name, version) for vendor, name in product_pairs(product)]


def product_gap_note(product):
    """Return a human explanation when a detected product has no usable CPE."""
    text = str(product or "").strip()
    for pattern, note in PRODUCT_NOTES:
        if pattern.search(text):
            return note
    if not text:
        return "No product name detected in the banner."
    return "No NVD CPE mapping yet; confirm the software and version manually."


def product_cpe(product, version):
    """Return the first ``(vendor, product, version)`` mapping, or None."""
    matches = product_cpes(product, version)
    return matches[0] if matches else None


def build_cpe(vendor, product, version):
    return (
        f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    )


def build_product_string(vendor, product):
    return f"cpe:2.3:a:{vendor}:{product}"


def coverage_targets(rows, networks, matches=None):
    """Every distinct detected product/version with its coverage status.

    Used to prove nothing was silently skipped. ``status`` is one of:

    * ``queried_by_version`` - a CPE mapping exists and a version was detected,
      so NVD was queried by exact CPE (a product-level fallback is also tried
      if that query returns nothing);
    * ``version_not_exposed`` - the banner exposed no version, so no version
      query was possible (a real gap: cannot be ruled out);
    * ``no_cpe_mapping`` - no NVD CPE mapping is known for this product;
    * ``product_not_detected`` - the banner exposed neither product nor version,
      so there is nothing to map to NVD (a real gap: cannot be ruled out).

    ``matches`` optionally supplies NVD result rows to count how many distinct
    CVEs were matched at version level and at product (fallback) level.
    """
    seen = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _in_scope(ip, networks):
            continue
        product = str(row.get("Product") or "").strip()
        version = str(row.get("Version") or "").strip()
        cpe_known = bool(product_pairs(product))
        has_version = bool(normalize_version(version))
        key = (product, version)
        entry = seen.setdefault(key, {
            "product": product,
            "version": version,
            "cpe_known": cpe_known,
            "mapped": cpe_known and has_version,
            "has_version": has_version,
            "endpoints": 0,
            "version_cves": set(),
            "product_cves": set(),
        })
        entry["endpoints"] += 1
    for row in matches or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _in_scope(ip, networks):
            continue
        key = (
            str(row.get("Product") or "").strip(),
            str(row.get("Version") or "").strip(),
        )
        entry = seen.get(key)
        if not entry:
            continue
        cve = str(row.get("CVE") or "").strip().upper()
        if not cve:
            continue
        level = str(row.get("Evidence_Level") or "version").strip().lower()
        if level == "product":
            entry["product_cves"].add(cve)
        else:
            entry["version_cves"].add(cve)
    for entry in seen.values():
        if not entry["product"]:
            entry["status"] = "product_not_detected"
        elif not entry["has_version"]:
            entry["status"] = "version_not_exposed"
        elif entry["mapped"]:
            entry["status"] = "queried_by_version"
        else:
            entry["status"] = "no_cpe_mapping"
        entry["version_cve_count"] = len(entry.pop("version_cves"))
        entry["product_cve_count"] = len(entry.pop("product_cves"))
        if entry["status"] == "queried_by_version":
            entry["note"] = ""
        elif entry["status"] == "product_not_detected":
            entry["note"] = "No product name detected in the banner."
        elif entry["status"] == "version_not_exposed":
            if entry["cpe_known"]:
                entry["note"] = (
                    "Banner exposed no version; the product has a known CPE "
                    "(no version query possible). Confirm the version manually."
                )
            else:
                entry["note"] = (
                    "Banner exposed no version and no NVD CPE mapping is known; "
                    "confirm the software and version manually."
                )
        else:
            entry["note"] = product_gap_note(entry["product"])
    return sorted(
        seen.values(), key=lambda item: (-item["endpoints"], item["product"])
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


def _fetch_query(key, param_name, param_value, api_key=None, cache=None,
                 cache_path=None, min_interval=None, timeout=30,
                 sleep=time.sleep, force=False):
    """Return the NVD payload for one query, using and updating the local cache."""
    cache = cache if cache is not None else _load_cache(cache_path)
    if not force:
        cached = cache.get(key)
        if cached and isinstance(cached.get("vulnerabilities"), list):
            return cached

    interval = min_interval if min_interval is not None else (0.7 if api_key else 6.2)
    results = []
    start_index = 0
    total = None
    first_request = True

    while True:
        query = urllib.parse.urlencode({
            param_name: param_value,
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
        "key": key,
        "query": {param_name: param_value},
        "totalResults": total if total is not None else len(results),
        "vulnerabilities": results,
    }
    cache[key] = entry
    _save_cache(cache_path, cache)
    return entry


def fetch_cpe(cpe, **kwargs):
    """Return the NVD payload for one exact CPE (version-aware match)."""
    return _fetch_query(cpe, "cpeName", cpe, **kwargs)


def fetch_product(product_string, **kwargs):
    """Return the NVD payload for a vendor/product across all versions."""
    return _fetch_query(
        "product:" + product_string, "virtualMatchString", product_string, **kwargs
    )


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
                   sleep=time.sleep, force=False, progress=None,
                   include_product_level=True):
    """Return version-matched NVD CVE rows for in-scope endpoints.

    ``kev_ids`` is an optional set of CVE IDs from the CISA KEV feed used to
    flag matches that are known-exploited. When a version-specific query finds
    nothing and ``include_product_level`` is true, the whole product is queried
    as a fallback and those rows are marked ``Version_Matched=no`` so they are
    still visible but not presented as version-confirmed.
    """
    networks = [
        network if hasattr(network, "num_addresses")
        else ipaddress.ip_network(str(network), strict=False)
        for network in networks
    ]
    kev_ids = {str(cve).strip().upper() for cve in (kev_ids or set())}
    cache = _load_cache(cache_path)
    keyed = {}
    product_level = set()
    for target in collect_targets(rows, networks):
        parsed = _fetch_parsed(
            fetch_cpe, target["cpe"], api_key=api_key, cache=cache,
            cache_path=cache_path, min_interval=min_interval,
            timeout=timeout, sleep=sleep, force=force, progress=progress,
        )
        if not parsed and include_product_level:
            product_string = build_product_string(
                target["vendor"], target["product"]
            )
            parsed = _fetch_parsed(
                fetch_product, product_string, api_key=api_key, cache=cache,
                cache_path=cache_path, min_interval=min_interval,
                timeout=timeout, sleep=sleep, force=force, progress=progress,
            )
            if parsed:
                product_level.add(target["cpe"])
        keyed[target["cpe"]] = parsed
        if progress:
            level = "product-level" if target["cpe"] in product_level else "version"
            progress(f"NVD {target['cpe']}: {len(parsed)} CVE(s) ({level})")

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
            is_product_level = cpe in product_level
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
                    "Version_Matched": "no" if is_product_level else "yes",
                    "Coverage_Note": (
                        "product-level fallback: no CVE matched this exact version, "
                        "so all product CVEs are listed for manual review"
                        if is_product_level else
                        "version-specific: NVD matched this exact CPE/version"
                    ),
                    "Description": entry["Description"],
                    "Reference": entry["Reference"],
                    "Evidence_Level": "product" if is_product_level else "version",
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


def _fetch_parsed(fetcher, value, **kwargs):
    progress = kwargs.pop("progress", None)
    try:
        payload = fetcher(value, **kwargs)
    except NvdUnavailable as exc:
        if progress:
            progress(f"NVD query failed for {value}: {exc}")
        return []
    parsed = []
    for vulnerability in payload.get("vulnerabilities") or []:
        entry = parse_cve(vulnerability)
        if entry and entry["VulnStatus"].lower() != "rejected":
            parsed.append(entry)
    return parsed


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
