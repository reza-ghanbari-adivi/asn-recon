"""Merge every CVE source into one per-endpoint inventory.

Sources merged here:

* KEV version-gated candidates (``vuln_matches`` rows with ``Evidence_Level``
  ``version``) and KEV product-family advisories (``family``); KEV rows whose
  applicability is ``Not applicable`` are false positives already documented in
  the report appendix and are therefore not re-introduced here;
* NVD version matches and NVD product-level fallbacks (``nvd_matches``);
* CVEs named in Nmap NSE output, especially ``vulners`` (``nmap_vuln``);
* CVE IDs in Nuclei template output (``nuclei_findings``).

The result is one row per ``(IP, port, CVE)`` with the union of sources, the
highest severity/CVSS seen and a KEV flag, so an operator can see every CVE the
assessment touched without having to reconcile several tables. KEV matches that
were ruled ``Not applicable`` are excluded (they are listed with reasons in the
report appendix). Rows are ordered by evidence strength first - version-matched,
product-level in range/unknown, family-level, then product-level out of range
kept for audit - and by severity within each group. Product-level
NVD rows also carry the local ``Range_Check`` status (in-range, out-of-range,
unknown or not-applicable). ``EPSS``, ``EPSS_Percentile`` and ``EPSS_Date`` are
attached afterwards by :mod:`epss` and are blank until enrichment runs.
"""

import ipaddress
import re

INVENTORY_COLUMNS = [
    "IP", "Port", "CVE", "Severity", "CVSS", "KEV",
    "EPSS", "EPSS_Percentile", "EPSS_Date", "Range_Check",
    "Sources", "Evidence_Level", "Title", "Reference",
]

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4}
LEVEL_RANK = {"version": 0, "product": 1, "family": 2, "unknown": 3}
RANGE_RANK = {"in_range": 0, "unknown": 1, "out_of_range": 2, "not_applicable": 3}


def _sev(value):
    text = str(value or "").strip().capitalize()
    return text if text in SEVERITY_RANK else ""


def _ip_key(value):
    try:
        address = ipaddress.ip_address(str(value))
        return (address.version, int(address))
    except ValueError:
        return (99, str(value))


def _in_scope(ip, port, scope):
    if scope is None:
        return True
    return (str(ip), str(port)) in scope


def _float(value, default=-1.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _cves(text):
    return sorted({match.upper() for match in CVE_PATTERN.findall(str(text or ""))})


def _action_rank(row):
    """Order rows so actionable evidence comes before out-of-range audit rows."""
    level = str(row.get("Evidence_Level") or "").strip().lower()
    if level == "version":
        return 0
    if level == "product":
        range_check = str(row.get("Range_Check") or "").strip().lower()
        if range_check == "in_range":
            return 1
        if range_check in ("", "unknown"):
            return 2
        if range_check == "not_applicable":
            return 5
        return 4
    if level == "family":
        return 3
    return 6


def build_inventory(kev_matches=None, nvd_rows=None, nmap_rows=None,
                    nuclei_rows=None, scope=None):
    """Return merged inventory rows sorted by severity then host/CVE.

    ``scope`` is an optional set of ``(ip, port)`` strings to keep.
    """
    try:
        from src import cve_rules
    except ImportError:  # executed directly as src/cve_inventory.py
        import cve_rules

    entries = {}

    def add(ip, port, cve, *, severity="", cvss="", kev=False, source="",
            level="unknown", title="", reference="", range_check=""):
        ip = str(ip or "").strip()
        cve = str(cve or "").strip().upper()
        if not ip or not cve.startswith("CVE-"):
            return
        if not _in_scope(ip, port, scope):
            return
        key = (ip, str(port or "").strip(), cve)
        entry = entries.setdefault(key, {
            "IP": ip, "Port": str(port or "").strip(), "CVE": cve,
            "sources": [], "levels": set(), "rank": 99, "cvss": -1.0,
            "kev": False, "title": "", "reference": "",
            "range_checks": set(),
        })
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        if severity:
            entry["rank"] = min(entry["rank"], SEVERITY_RANK.get(severity, 4))
        value = _float(cvss, -1.0)
        if value > entry["cvss"]:
            entry["cvss"] = value
        entry["levels"].add(level)
        if range_check:
            entry["range_checks"].add(str(range_check).strip().lower())
        entry["kev"] = entry["kev"] or bool(kev)
        if title and not entry["title"]:
            entry["title"] = str(title).strip()[:300]
        if reference and not entry["reference"]:
            entry["reference"] = str(reference).strip()

    for match in kev_matches or []:
        if not cve_rules.is_reportable(match.get("Applicability")):
            continue
        level = cve_rules.row_evidence_level(match)
        source = (
            "KEV version-gated" if level == cve_rules.EVIDENCE_VERSION
            else "KEV product-family"
        )
        add(
            match.get("IP"), match.get("Port"), match.get("CVE"),
            severity=_sev(match.get("Severity")), cvss=match.get("CVSS"),
            kev=True, source=source, level=level,
            title=match.get("Vulnerability_Name") or "",
            reference=match.get("Reference") or "",
        )

    for row in nvd_rows or []:
        level = str(row.get("Evidence_Level") or "version").strip().lower()
        source = "NVD product-level" if level == "product" else "NVD version"
        add(
            row.get("IP"), row.get("Port"), row.get("CVE"),
            severity=_sev(row.get("Severity")), cvss=row.get("CVSS"),
            kev=str(row.get("KEV") or "").strip().lower() == "yes",
            source=source, level=level,
            title=row.get("Description") or "", reference=row.get("Reference") or "",
            range_check=(
                row.get("Version_Range_Check") or "" if level == "product" else ""
            ),
        )

    for row in nmap_rows or []:
        reference = ""
        output = str(row.get("Output") or "")
        url = re.search(r"https?://\S+", output)
        if url:
            reference = url.group(0).rstrip(").,")
        for cve in _cves(row.get("CVEs") or output):
            add(
                row.get("IP"), row.get("Port"), cve,
                severity=_sev(row.get("Severity")), cvss="",
                source="Nmap NSE", level="version",
                title=str(row.get("Script_ID") or ""), reference=reference,
            )

    for row in nuclei_rows or []:
        for cve in _cves(row.get("Template_ID") or "") + _cves(
            row.get("Extracted_Results") or ""
        ):
            add(
                row.get("IP"), row.get("Port"), cve,
                severity=_sev(row.get("Severity")), cvss="",
                source="Nuclei", level="version",
                title=str(row.get("Template_Name") or "").strip(),
                reference=str(row.get("Reference") or "").strip(),
            )

    results = []
    for entry in entries.values():
        sources = "; ".join(sorted(entry["sources"]))
        level = min(
            entry["levels"], key=lambda value: LEVEL_RANK.get(value, 9)
        ) if entry["levels"] else "unknown"
        severity = next(
            (name for name, rank in SEVERITY_RANK.items() if rank == entry["rank"]),
            "",
        )
        range_check = ""
        if level == "product" and entry["range_checks"]:
            range_check = min(
                entry["range_checks"],
                key=lambda value: RANGE_RANK.get(value, 4),
            )
        results.append({
            "IP": entry["IP"],
            "Port": entry["Port"],
            "CVE": entry["CVE"],
            "Severity": severity,
            "CVSS": f"{entry['cvss']:.1f}" if entry["cvss"] >= 0 else "",
            "KEV": "Yes" if entry["kev"] else "",
            "EPSS": "",
            "EPSS_Percentile": "",
            "EPSS_Date": "",
            "Range_Check": range_check,
            "Sources": sources,
            "Evidence_Level": level,
            "Title": entry["title"],
            "Reference": entry["reference"],
        })

    return sorted(
        results,
        key=lambda row: (
            _action_rank(row),
            SEVERITY_RANK.get(row["Severity"], 9),
            -_float(row["CVSS"], -1.0),
            _ip_key(row["IP"]),
            row["CVE"],
        ),
    )


def summarize_inventory(rows):
    """Return ``(unique_cves, by_host, by_severity, sources)`` for inventory rows."""
    unique = {}
    by_host = {}
    by_severity = {}
    sources = {}
    for row in rows or []:
        cve = row["CVE"]
        if cve not in unique or (
            SEVERITY_RANK.get(row["Severity"], 9)
            < SEVERITY_RANK.get(unique[cve]["Severity"], 9)
        ):
            unique[cve] = row
        by_host.setdefault(row["IP"], set()).add(cve)
        severity = row["Severity"] or "Unknown"
        by_severity[severity] = by_severity.get(severity, 0) + 1
        for source in str(row.get("Sources") or "").split(";"):
            source = source.strip()
            if source:
                sources[source] = sources.get(source, 0) + 1
    return unique, by_host, by_severity, sources
