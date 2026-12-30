"""Read-only dataset access for the web dashboard.

The dashboard reuses the existing report layer (:mod:`src.report`) to load
and validate a scan tag, then derives a few view-friendly aggregates. Results
are cached in memory and invalidated when any file for that tag changes.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import threading
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS = ROOT / "reports"
DEFAULT_ASN = "AS62367"
DEFAULT_CIDRS = "87.107.134.0/23,87.107.145.0/24"

TAG_RE = re.compile(r"^(?P<asn>[A-Za-z0-9]+)_(?P<stamp>\d{8}_\d{6})$")
FILE_TAG_RE = re.compile(r"_(?P<tag>[A-Za-z0-9]+_\d{8}_\d{6})(?:\.[A-Za-z0-9]+)?$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEV_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1, "Unknown": 0}
EPSS_HIGH = 0.5

_CACHE: "OrderedDict[tuple, tuple]" = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 3


class DatasetError(RuntimeError):
    """Raised when a dataset cannot be loaded or fails the scope check."""


def norm_sev(value) -> str:
    text = str(value or "").strip().lower()
    if text == "informational":
        text = "info"
    for name in SEVERITIES:
        if text == name.lower():
            return name
    return "Unknown"


def norm_cve(value) -> str:
    return str(value or "").strip().upper()


def is_cve_id(value: str) -> bool:
    return bool(CVE_RE.match(str(value or "")))


def parse_networks(text) -> list:
    if isinstance(text, (list, tuple)):
        raw = [str(item) for item in text]
    else:
        raw = [part for part in re.split(r"[,\s]+", str(text or "")) if part]
    networks = []
    for item in raw:
        try:
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise DatasetError(f"Invalid scope prefix: {item!r}") from exc
        networks.append(network)
    return networks


def asn_from_tag(tag: str) -> str:
    match = TAG_RE.match(str(tag or ""))
    return match.group("asn").upper() if match else str(tag or "").split("_")[0]


def discover_tags(reports_dir, asn: str) -> list[str]:
    """Return scan tags in the reports directory, newest first, for one ASN."""
    directory = Path(reports_dir)
    if not directory.is_dir():
        return []
    prefix = str(asn or "").strip().upper() + "_"
    tags = set()
    try:
        entries = list(directory.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.is_file():
            continue
        match = FILE_TAG_RE.search(entry.name)
        if not match:
            continue
        tag = match.group("tag")
        if TAG_RE.match(tag) and tag.upper().startswith(prefix):
            tags.add(tag)
    return sorted(tags, reverse=True)


def _read_json(path: Path):
    try:
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return payload if isinstance(payload, dict) else {}
    except (OSError, ValueError):
        return {}


def _signature(reports_dir: Path, tag: str) -> tuple:
    items = []
    try:
        for path in sorted(reports_dir.glob(f"*_{tag}.*")):
            if path.is_file():
                stat = path.stat()
                items.append((path.name, stat.st_mtime_ns, stat.st_size))
    except OSError:
        pass
    return tuple(items)


def _num(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _fmt_num(value) -> str:
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return ""


def _aggregate_cves(rows, epss_by_cve) -> list[dict]:
    """Collapse endpoint-level NVD rows into one entry per CVE."""
    by_cve: dict[str, dict] = {}
    for row in rows or []:
        cve = norm_cve(row.get("CVE"))
        if not cve:
            continue
        sev = norm_sev(row.get("Severity"))
        cvss = _num(row.get("CVSS"), 0.0)
        entry = by_cve.get(cve)
        if entry is None:
            epss_row = (epss_by_cve or {}).get(cve, {})
            epss = epss_row.get("epss")
            if epss is None:
                epss = row.get("EPSS")
            percentile = epss_row.get("percentile")
            if percentile is None:
                percentile = row.get("EPSS_Percentile")
            entry = {
                "cve": cve,
                "severity": sev,
                "cvss": cvss,
                "vector": str(row.get("CVSS_Vector") or ""),
                "cwe": str(row.get("CWE") or ""),
                "kev": str(row.get("KEV") or "").strip().lower() == "yes",
                "epss": _num(epss, -1.0) if str(epss or "").strip() else None,
                "epss_percentile": (
                    _num(percentile, -1.0) if str(percentile or "").strip() else None
                ),
                "epss_date": str(row.get("EPSS_Date") or ""),
                "published": str(row.get("Published") or ""),
                "vuln_status": str(row.get("VulnStatus") or ""),
                "description": str(row.get("Description") or ""),
                "reference": str(row.get("Reference") or ""),
                "products": set(),
                "endpoints": [],
                "_endpoint_keys": set(),
                "evidence_level": str(row.get("Evidence_Level") or "version"),
                "coverage_note": str(row.get("Coverage_Note") or ""),
                "version_range_check": str(row.get("Version_Range_Check") or ""),
            }
            by_cve[cve] = entry
        if SEV_RANK.get(sev, 0) > SEV_RANK.get(entry["severity"], 0):
            entry["severity"] = sev
        if cvss > entry["cvss"]:
            entry["cvss"] = cvss
            entry["vector"] = str(row.get("CVSS_Vector") or entry["vector"])
        if str(row.get("KEV") or "").strip().lower() == "yes":
            entry["kev"] = True
        product = str(row.get("Product") or "").strip()
        if product:
            entry["products"].add(product)
        ip = str(row.get("IP") or "").strip()
        port = str(row.get("Port") or "").strip()
        key = (ip, port, product, str(row.get("Version") or "").strip())
        if ip and key not in entry["_endpoint_keys"]:
            entry["_endpoint_keys"].add(key)
            entry["endpoints"].append({
                "ip": ip,
                "port": port,
                "protocol": str(row.get("Protocol") or "").strip(),
                "service": str(row.get("Service") or "").strip(),
                "product": product,
                "version": str(row.get("Version") or "").strip(),
                "coverage_note": str(row.get("Coverage_Note") or ""),
                "version_range_check": str(row.get("Version_Range_Check") or ""),
                "evidence_level": str(row.get("Evidence_Level") or ""),
                "reference": str(row.get("Reference") or ""),
                "published": str(row.get("Published") or ""),
                "vuln_status": str(row.get("VulnStatus") or ""),
                "cwe": str(row.get("CWE") or ""),
                "vector": str(row.get("CVSS_Vector") or ""),
            })
    entries = list(by_cve.values())
    for entry in entries:
        entry.pop("_endpoint_keys", None)
        entry["products"] = sorted(entry["products"])
        entry["epss_value"] = entry["epss"] if entry["epss"] is not None else -1.0
        entry["epss_pct"] = (
            entry["epss_percentile"] if entry["epss_percentile"] is not None else -1.0
        )
        entry["endpoint_count"] = len(entry["endpoints"])
        entry["ip_count"] = len({ep["ip"] for ep in entry["endpoints"]})
    entries.sort(key=lambda e: (
        -SEV_RANK.get(e["severity"], 0),
        -e["cvss"],
        -e["epss_value"],
        e["cve"],
    ))
    return entries


def _build_dataset(reports_dir: Path, tag: str, networks: list, asn: str) -> dict:
    from src import report as report_mod

    data = report_mod.load_report_data(reports_dir, tag)
    if not data.get("scan") and not data.get("ports"):
        raise DatasetError(
            f"No scan data was found for dataset {tag} in the reports directory."
        )
    try:
        report_mod.validate_scope(data, networks)
    except (ValueError, RuntimeError) as exc:
        raise DatasetError(f"Dataset {tag} failed the scope check: {exc}") from exc
    facts = report_mod.build_facts(data, networks)

    version_cves = _aggregate_cves(facts.get("nvd_version_rows"), facts.get("epss_by_cve"))
    product_cves = _aggregate_cves(
        facts.get("nvd_product_review_rows"), facts.get("epss_by_cve")
    )
    version_cve_map = {entry["cve"]: entry for entry in version_cves}
    product_cve_map = {entry["cve"]: entry for entry in product_cves}
    kev_cves = [entry for entry in version_cves if entry["kev"]]

    advisories = []
    for row in facts.get("advisory_cve_rows") or []:
        advisories.append({
            "cve": norm_cve(row.get("CVE")),
            "severity": norm_sev(row.get("Severity")),
            "cvss": _num(row.get("CVSS"), 0.0),
            "name": str(row.get("Vulnerability_Name") or "").strip(),
            "description": str(row.get("Description") or "").strip(),
            "required_action": str(row.get("Required_Action") or "").strip(),
            "applicability": str(row.get("Applicability") or "Needs validation").strip(),
            "reason": str(row.get("Applicability_Reason") or "").strip(),
            "products": str(row.get("Products") or "").strip(),
            "kev_products": str(row.get("KEV_Products") or "").strip(),
            "date_added": str(row.get("Date_Added") or "").strip(),
            "ransomware": str(row.get("Ransomware_Use") or "").strip(),
            "reference": str(row.get("Reference") or "").strip(),
            "confidence": str(row.get("Confidence") or "").strip(),
            "match_basis": str(row.get("Match_Basis") or "").strip(),
            "evidence_level": str(row.get("Evidence_Level") or "").strip(),
            "vectors": str(row.get("CVSS_Vector") or "").strip(),
            "cwe": str(row.get("CWE") or "").strip(),
        })
    advisories.sort(key=lambda a: (-SEV_RANK.get(a["severity"], 0), -a["cvss"], a["cve"]))
    advisory_map = {item["cve"]: item for item in advisories}

    drift = _read_json(reports_dir / f"drift_{tag}.json")

    endpoint_count = int(facts.get("endpoint_count") or 0)
    version_endpoints = {
        (str(r.get("IP") or "").strip(), str(r.get("Port") or "").strip())
        for r in facts.get("nvd_version_rows") or []
    }
    product_endpoints = {
        (str(r.get("IP") or "").strip(), str(r.get("Port") or "").strip())
        for r in facts.get("nvd_product_rows") or []
    }
    unmatched = max(endpoint_count - len(version_endpoints), 0)
    coverage = {
        "endpoint_count": endpoint_count,
        "version_matched_endpoints": len(version_endpoints),
        "product_only_endpoints": len(product_endpoints - version_endpoints),
        "unmatched_endpoints": unmatched,
        "unmatched_pct": round((unmatched / endpoint_count) * 100) if endpoint_count else 0,
        "version_cves": len(version_cves),
        "product_review_cves": len(product_cves),
        "kev_cves": len(kev_cves),
        "advisories": len(advisories),
        "epss_high": sum(
            1 for entry in version_cves
            if entry["epss"] is not None and entry["epss"] >= EPSS_HIGH
        ),
    }

    issues_by_sev = Counter(norm_sev(item.get("severity")) for item in facts.get("issues") or [])
    version_by_sev = Counter(entry["severity"] for entry in version_cves)
    if kev_cves:
        risk = {"level": "High", "driver": "Driven by confirmed KEV exposure"}
    elif issues_by_sev.get("Critical") or version_by_sev.get("Critical"):
        risk = {"level": "High", "driver": "Critical-severity findings require remediation"}
    elif issues_by_sev.get("High") or version_by_sev.get("High"):
        risk = {"level": "Medium", "driver": "High-severity findings require remediation"}
    elif facts.get("issues_total") or version_cves:
        risk = {"level": "Low", "driver": "Low-severity or informational findings only"}
    else:
        risk = {"level": "Low", "driver": "No scored findings in this dataset"}

    return {
        "tag": tag,
        "asn": asn,
        "networks": [str(n) for n in networks],
        "scope_text": " · ".join(str(n) for n in networks),
        "data": data,
        "facts": facts,
        "version_cves": version_cves,
        "product_cves": product_cves,
        "version_cve_map": version_cve_map,
        "product_cve_map": product_cve_map,
        "kev_cves": kev_cves,
        "advisories": advisories,
        "advisory_map": advisory_map,
        "drift": drift,
        "coverage": coverage,
        "risk": risk,
        "issues_by_sev": issues_by_sev,
        "version_by_sev": version_by_sev,
    }


def load_dataset(reports_dir, tag: str, networks, asn: str) -> dict:
    reports_path = Path(reports_dir)
    network_key = tuple(str(n) for n in networks)
    key = (str(reports_path), str(tag), network_key, str(asn).upper())
    signature = _signature(reports_path, tag)
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is not None and cached[0] == signature:
            _CACHE.move_to_end(key)
            return cached[1]
    dataset = _build_dataset(reports_path, tag, networks, asn)
    with _CACHE_LOCK:
        _CACHE[key] = (signature, dataset)
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)
    return dataset


def clear_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def paginate(items, page, per_page: int = 25) -> tuple[list, dict]:
    total = len(items)
    pages = max(1, math.ceil(total / per_page)) if total else 1
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    page = max(1, min(page, pages))
    start_index = (page - 1) * per_page
    chunk = list(items[start_index:start_index + per_page])
    meta = {
        "page": page,
        "pages": pages,
        "total": total,
        "per_page": per_page,
        "start": start_index + 1 if total else 0,
        "end": min(total, start_index + per_page),
    }
    return chunk, meta


def severity_breakdown(counts) -> list[dict]:
    counts = counts or {}
    total = sum(int(counts.get(name, 0) or 0) for name in SEVERITIES)
    rows = []
    for name in SEVERITIES:
        value = int(counts.get(name, 0) or 0)
        rows.append({
            "name": name,
            "count": value,
            "pct": round((value / total) * 100) if total else 0,
        })
    return rows


def severity_rows(rows) -> list[dict]:
    """Order arbitrary dict rows by severity, highest first."""
    order = {name: index for index, name in enumerate(("Critical", "High", "Medium", "Low", "Info", "Unknown"))}
    return sorted(rows, key=lambda r: order.get(r.get("severity") or "Unknown", 6))


def extract_references(text: str, limit: int = 12) -> list[str]:
    urls = []
    for token in re.split(r"[\s;,]+", str(text or "")):
        token = token.strip().strip(").,;")
        if token.startswith(("http://", "https://")) and token not in urls:
            urls.append(token)
        if len(urls) >= limit:
            break
    return urls


def numeric_ip_key(value: str):
    try:
        return (0, ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return (1, str(value))


__all__ = [
    "DEFAULT_ASN", "DEFAULT_CIDRS", "DEFAULT_REPORTS", "EPSS_HIGH",
    "DatasetError", "SEVERITIES", "SEV_RANK", "asn_from_tag", "clear_cache",
    "discover_tags", "extract_references", "is_cve_id", "load_dataset",
    "norm_cve", "norm_sev", "numeric_ip_key", "paginate", "parse_networks",
    "severity_breakdown", "severity_rows",
]
