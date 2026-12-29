#!/usr/bin/env python3
"""Build one consolidated, management-ready attack-surface PDF report.

The report is generated from the CSV files of a single scan tag produced by
``src/asn_recon.py``. Only data already collected from in-scope ASN prefixes is
summarised; no network activity is performed by this module.

Usage (rebuild a report from an existing scan tag):

    PYTHONPATH=. .venv/bin/python src/report.py \
        --tag AS62367_20261224_162034 --asn AS62367 \
        --cidrs 87.107.134.0/23,87.107.145.0/24
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

try:
    from src import cve_rules
except ImportError:  # executed directly as src/report.py
    import cve_rules

try:
    from src import nvd_match
except ImportError:  # executed directly as src/report.py
    import nvd_match

try:
    from src import drift as drift_mod
except ImportError:  # executed directly as src/report.py
    import drift as drift_mod

try:
    from src import notify
except ImportError:  # executed directly as src/report.py
    import notify

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS = ROOT / "reports"

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_COLORS = {
    "Critical": "#B42318",
    "High": "#C2410C",
    "Medium": "#A16207",
    "Low": "#1D4ED8",
    "Info": "#475569",
}
SEVERITY_BG = {
    "Critical": "#FEE4E2",
    "High": "#FFEDD5",
    "Medium": "#FEF3C7",
    "Low": "#DBEAFE",
    "Info": "#E2E8F0",
}
STATUS_COLORS = {
    "Applicable": "#166534",
    "Needs validation": "#A16207",
    "Not applicable": "#475569",
}

# Analyst notes for KEV rows that are easy to misread from a product-level
# match. They explain what still has to be verified before remediation claims
# are made. Unknown CVEs receive a generic product-level verification note.
CVE_NOTES = {
    "CVE-2016-8735": "Tomcat JMX/deserialization RCE class. Confirm the installed Tomcat version is patched and whether JMX remote is exposed.",
    "CVE-2017-12615": "Applies to Tomcat 7.0.0-7.0.79 on Windows with HTTP PUT enabled; most newer builds are not affected. Verify the version and readonly setting.",
    "CVE-2017-12617": "Applies to older Tomcat 9/8/7 builds with HTTP PUT enabled. Verify the exact version and patch level.",
    "CVE-2020-1938": "Tomcat AJP (Ghostcat). Requires an AJP connector to be enabled and reachable; verify connector configuration.",
    "CVE-2025-24813": "Tomcat partial PUT / path-equivalence RCE on older 9.0.x builds with default servlet write enabled. Confirm patch level and configuration.",
    "CVE-2026-34486": "Tomcat sensitive-data encryption issue. Confirm the installed version and patch level.",
    "CVE-2023-45648": "Tomcat request-smuggling issue. Confirm the installed version and patch level.",
    "CVE-2017-7269": "KEV requires IIS 6.0 on Windows Server 2003 R2; confirm the actual IIS/OS version. Modern IIS versions are likely false positives.",
    "CVE-2019-1068": "Microsoft SQL Server RCE. Confirm the SQL Server build/patch level and restrict database ports from the internet.",
    "CVE-2020-0618": "SQL Server Reporting Services (SSRS) RCE. An open SQL Server port does not prove SSRS is installed; verify SSRS presence and patch level.",
    "CVE-2026-105519": "IIS path-equivalence issue that requires an ASP.NET Forms-authenticated endpoint with configuration-based restrictions. Confirm the application auth model and IIS patch level.",
    "CVE-2026-142748": "ASP.NET dynamic-compilation code injection (KEV, known ransomware use). Confirm the installed .NET Framework build and patch; CLR 4.0.30319 does not reveal the patch level.",
    "CVE-2024-29059": ".NET Framework ObjRef URI information disclosure. Confirm the .NET Framework patch level and whether the application exposes the affected feature.",
    "CVE-2017-8759": ".NET Framework SOAP WSDL parser RCE; applies only if the application consumes SOAP/WSDL. Confirm the .NET Framework patch level.",
    "CVE-2020-0646": ".NET Framework XAML/DataTable RCE; applies when parsing untrusted XML. Confirm the .NET Framework patch level.",
    "CVE-2020-1147": ".NET Framework/SharePoint/Visual Studio XML deserialization RCE. Confirm the .NET Framework patch level and affected components.",
}

SERVICE_RISK_TEXT = {
    "telnet": "Telnet sends commands and passwords in clear text",
    "ftp": "FTP sends credentials and files in clear text",
    "ldap": "LDAP simple binds may expose directory credentials",
    "microsoft-ds": "SMB file sharing is reachable and signing is not required, enabling relay/tampering",
    "ms-sql-s": "MSSQL is directly reachable for credential attacks and database exploitation",
    "mysql": "MySQL is directly reachable for credential attacks and database exploitation",
    "oracle": "Oracle TNS listener is directly reachable",
    "postgresql": "PostgreSQL is directly reachable for credential attacks and database exploitation",
    "vnc": "VNC exposes a remote desktop protected by a single VNC password (brute-force risk)",
    "socks5": "An open SOCKS5 proxy could be abused for pivoting",
    "ssh": "SSH offers remote administration from the scanned address space",
    "domain": "DNS is reachable and can reveal infrastructure",
    "smtp": "SMTP is reachable",
    "imap": "IMAP is reachable",
    "pop3": "POP3 is reachable",
    "http": "HTTP is reachable",
    "https": "HTTPS is reachable over TLS",
}

# Plain-language issue titles so the unified issue list reads without jargon.
FINDING_PLAIN = {
    "Missing HTTP security headers": "Web responses lack security headers",
    "Server banner discloses software": "Server reveals software details",
    "Server banner discloses software and version": "Server reveals software name and version",
    "Server banner discloses software name": "Server reveals software name",
    "Legacy TLS protocol enabled": "Old TLS versions (1.0/1.1) still accepted",
    "Risky HTTP methods advertised": "Risky HTTP methods advertised (not exercised)",
    "Write-capable HTTP methods advertised": "Write-capable HTTP methods advertised (not exercised)",
    "HTTP TRACE method enabled": "HTTP TRACE method enabled",
    "Default IIS page exposed": "Default IIS placeholder page still online",
    "Default nginx page exposed": "Default nginx placeholder page still online",
    "VNC requires authentication": "VNC is protected by a single password",
    "SSH offers legacy algorithms": "SSH allows old, weak algorithms",
    "Telnet service exposed": "Telnet reachable (passwords sent in clear text)",
    "FTP service exposed": "FTP reachable (credentials sent in clear text)",
    "Elasticsearch service exposed": "Elasticsearch API reachable from the internet",
    "Elasticsearch API requires authentication": "Elasticsearch API requires authentication",
    "LDAP service exposed": "LDAP service reachable",
    "SMB service exposed": "SMB file sharing reachable",
    "MSSQL service exposed": "Microsoft SQL Server reachable",
    "MySQL service exposed": "MySQL reachable",
    "Oracle TNS listener exposed": "Oracle database listener reachable",
    "PostgreSQL service exposed": "PostgreSQL reachable",
    "VNC service exposed": "VNC remote desktop reachable",
    "Expired TLS certificate": "TLS certificate has expired",
    "Self-signed TLS certificate": "Self-signed TLS certificate in use",
    "SMB signing not required": "SMB signing not required",
}

CVE_PLAIN = {
    "CVE-2025-24813": "Tomcat remote code execution (partial PUT)",
    "CVE-2026-142748": ".NET Framework code injection (ASP.NET)",
    "CVE-2020-0646": ".NET Framework remote code execution (XML/XAML)",
    "CVE-2020-1147": ".NET/SharePoint XML remote code execution",
    "CVE-2017-8759": ".NET Framework remote code execution (SOAP/WSDL)",
    "CVE-2024-29059": ".NET Framework information disclosure",
    "CVE-2026-105519": "IIS path-equivalence code execution",
    "CVE-2019-1068": "SQL Server remote code execution",
    "CVE-2016-8735": "Tomcat remote code execution (JMX)",
    "CVE-2020-1938": "Tomcat AJP remote code execution",
    "CVE-2017-12615": "Tomcat JSP upload via HTTP PUT",
    "CVE-2017-12617": "Tomcat JSP upload via HTTP PUT",
    "CVE-2017-7269": "IIS 6.0 WebDAV remote code execution",
    "CVE-2026-34486": "Tomcat EncryptInterceptor bypass",
    "CVE-2023-45648": "Tomcat request smuggling",
    "CVE-2020-0618": "SQL Server Reporting Services remote code execution",
}

TYPE_COLORS = {
    "Observed": "#1D4ED8", "Vulnerability": "#B42318", "Active check": "#6D28D9",
}

MONTH_NAMES = (
    "January", "February", "March", "April", "May", "June", "July",
    "August", "September", "October", "November", "December",
)


class _Markup(str):
    """Marks table/header text that already contains ReportLab paragraph markup."""


def _sev(value):
    text = str(value or "").strip().capitalize()
    return text if text in SEVERITY_RANK else (text or "")


def _num(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


EPSS_HIGH_THRESHOLD = 0.5
RULED_OUT_RANGE_CHECKS = ("out_of_range", "not_applicable")


def _range_check(row):
    return str(row.get("Version_Range_Check") or "").strip().lower()


def _range_ruled_out(row):
    return _range_check(row) in RULED_OUT_RANGE_CHECKS


def _epss_lookup(cve, facts):
    return (facts.get("epss_by_cve") or {}).get(
        str(cve or "").strip().upper()
    )


def _epss_cell(cve, facts):
    info = _epss_lookup(cve, facts)
    if not info:
        return "-"
    score = info.get("epss")
    percentile = info.get("percentile")
    text = f"<b>{score:.3f}</b>" if score is not None else "-"
    if percentile is not None:
        text += f"<br/>{percentile * 100:.1f}%"
    return _Markup(text)


def _inventory_evidence_rank(item):
    """Order inventory CVEs: actionable evidence first, audit rows last."""
    level = str(item.get("Evidence_Level") or "").strip().lower()
    if level == "version":
        return 0
    if level == "product":
        range_check = str(item.get("Range_Check") or "").strip().lower()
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


def _is_excluded(row):
    """True when a match was ruled out by the version/component rules."""
    return str(row.get("Applicability") or "").strip().lower() == "not applicable"


def _ip_key(value):
    try:
        address = ipaddress.ip_address(str(value))
        return address.version, int(address)
    except ValueError:
        return (99, str(value))


def _read_csv(path):
    path = Path(path)
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _report_month(tag):
    match = re.search(r"_(\d{4})(\d{2})\d{2}_", str(tag or ""))
    if match:
        return int(match.group(1)), int(match.group(2))
    now = datetime.now(timezone.utc)
    return now.year, now.month


def default_report_path(reports_dir, tag, asn):
    year, month = _report_month(tag)
    return (
        Path(reports_dir) / "monthly"
        / f"{asn}_Attack_Surface_Report_{year:04d}-{month:02d}.pdf"
    )


def load_report_data(reports_dir, tag):
    reports_dir = Path(reports_dir)
    files = {
        "scan": f"scan_report_{tag}.csv",
        "findings": f"findings_{tag}.csv",
        "matches": f"vuln_matches_{tag}.csv",
        "summary": f"ip_summary_{tag}.csv",
        "ports": f"port_report_{tag}.csv",
        "vulns": f"vulnerabilities_{tag}.csv",
        "dns": f"dns_enrichment_{tag}.csv",
        "hostnames": f"subdomain_ip_map_{tag}.csv",
        "external": f"external_origin_review_{tag}.csv",
        "nuclei": f"nuclei_findings_{tag}.csv",
        "nmap": f"nmap_vuln_{tag}.csv",
        "nvd": f"nvd_matches_{tag}.csv",
        "inventory": f"cve_inventory_{tag}.csv",
        "takeover": f"takeover_{tag}.csv",
        "fingerprints": f"web_fingerprints_{tag}.csv",
    }
    data = {key: _read_csv(reports_dir / name) for key, name in files.items()}
    if not data["scan"] and not data["ports"]:
        raise RuntimeError(
            f"No scan/port data found for tag {tag} in {reports_dir}. "
            "Run the scanner first."
        )
    data["nuclei_ran"] = (reports_dir / files["nuclei"]).is_file()
    data["nmap_ran"] = (reports_dir / files["nmap"]).is_file()
    data["nvd_ran"] = (reports_dir / files["nvd"]).is_file()
    data["inventory_ran"] = (reports_dir / files["inventory"]).is_file()
    data["takeover_ran"] = (reports_dir / files["takeover"]).is_file()
    data["fingerprints_ran"] = (reports_dir / files["fingerprints"]).is_file()
    coverage = {}
    coverage_path = reports_dir / f"nuclei_coverage_{tag}.json"
    if coverage_path.is_file():
        try:
            payload = json.loads(coverage_path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                coverage = payload
        except (OSError, ValueError):
            coverage = {}
    data["nuclei_coverage"] = coverage
    takeover_coverage = {}
    takeover_coverage_path = reports_dir / f"takeover_coverage_{tag}.json"
    if takeover_coverage_path.is_file():
        try:
            payload = json.loads(takeover_coverage_path.read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                takeover_coverage = payload
        except (OSError, ValueError):
            takeover_coverage = {}
    data["takeover_coverage"] = takeover_coverage
    return data


def _split_names(value):
    """Split a semicolon/comma separated DNS-name field into clean values."""
    names = []
    for part in re.split(r"[;,]+", str(value or "")):
        name = part.strip().strip(".").lower()
        if name and name not in names:
            names.append(name)
    return names


def _host_groups(data):
    hosts = {}

    def host(ip):
        ip = str(ip or "").strip()
        if ip not in hosts:
            hosts[ip] = {
                "ip": ip, "ports": set(), "rows": [], "findings": [],
                "matches": [], "cves": {}, "cve_details": {},
                "advisory_matches": [], "advisories": {},
                "nuclei": [], "names": set(), "ptr_names": set(),
                "forward_names": set(), "technologies": set(),
            }
        return hosts[ip]

    for row in data["scan"]:
        ip = str(row.get("IP") or "").strip()
        if not ip:
            continue
        entry = host(ip)
        port = str(row.get("Port") or "").strip()
        if port:
            entry["ports"].add(port)
        entry["rows"].append(row)
        for name in _split_names(row.get("PTR_names_for_IP")):
            entry["names"].add(name)
            entry["ptr_names"].add(name)
        for name in _split_names(row.get("Domain")):
            entry["names"].add(name)
            entry["forward_names"].add(name)
        tech = " ".join(part for part in (
            str(row.get("Product") or "").strip(),
            str(row.get("Version") or "").strip(),
        ) if part)
        if tech:
            entry["technologies"].add(tech)

    for dns_row in data.get("dns") or []:
        ip = str(dns_row.get("IP") or "").strip()
        if not ip:
            continue
        ptr_names = _split_names(dns_row.get("PTR_names"))
        forward_names = _split_names(dns_row.get("Forward_confirmed_PTR"))
        if not (ptr_names or forward_names):
            continue
        if ip not in hosts:
            continue
        entry = hosts[ip]
        entry["ptr_names"].update(ptr_names)
        entry["forward_names"].update(forward_names)
        entry["names"].update(ptr_names)
        entry["names"].update(forward_names)

    for map_row in data.get("hostnames") or []:
        ip = str(map_row.get("IP") or "").strip()
        name = str(map_row.get("Hostname") or "").strip().lower().rstrip(".")
        if not ip or not name:
            continue
        if str(map_row.get("In_ASN_scope") or "").strip().lower() != "yes":
            continue
        if ip not in hosts:
            continue
        entry = hosts[ip]
        entry["forward_names"].add(name)
        entry["names"].add(name)

    for finding in data["findings"]:
        ip = str(finding.get("IP") or "").strip()
        if ip:
            host(ip)["findings"].append(finding)

    for match in data["matches"]:
        ip = str(match.get("IP") or "").strip()
        if not ip:
            continue
        if _is_excluded(match):
            continue
        entry = host(ip)
        cve = str(match.get("CVE") or "").strip()
        severity = _sev(match.get("Severity")) or "Unknown"
        if cve and not cve_rules.is_version_candidate(match):
            entry["advisory_matches"].append(match)
            previous = entry["advisories"].get(cve)
            if previous is None or SEVERITY_RANK.get(severity, 9) < SEVERITY_RANK.get(previous, 9):
                entry["advisories"][cve] = severity
            continue
        entry["matches"].append(match)
        if cve:
            previous = entry["cves"].get(cve)
            if previous is None or SEVERITY_RANK.get(severity, 9) < SEVERITY_RANK.get(previous, 9):
                entry["cves"][cve] = severity
            detail = entry["cve_details"].setdefault(cve, {
                "cve": cve,
                "severity": severity,
                "applicability": "",
                "ports": set(),
                "cvss": "",
                "name": str(match.get("Vulnerability_Name") or cve).strip(),
            })
            if SEVERITY_RANK.get(severity, 9) < SEVERITY_RANK.get(detail["severity"], 9):
                detail["severity"] = severity
            applicability = str(match.get("Applicability") or "").strip()
            if applicability and not detail["applicability"]:
                detail["applicability"] = applicability
            port = str(match.get("Port") or "").strip()
            if port:
                detail["ports"].add(port)
            cvss = str(match.get("CVSS") or "").strip()
            if cvss and not detail["cvss"]:
                detail["cvss"] = cvss

    for row in data.get("nuclei") or []:
        ip = str(row.get("IP") or "").strip()
        if ip:
            host(ip)["nuclei"].append(row)

    for entry in hosts.values():
        entry["ports"] = sorted(
            entry["ports"],
            key=lambda value: (0, int(value)) if value.isdigit() else (1, value),
        )
        entry["names"] = sorted(entry["names"])
        entry["ptr_names"] = sorted(entry["ptr_names"])
        entry["forward_names"] = sorted(entry["forward_names"])

    return hosts


def build_facts(data, networks=None):
    scan = data["scan"]
    findings = data["findings"]
    matches = data["matches"]
    ports = data["ports"]
    vulns = data["vulns"]
    hostnames = data["hostnames"]
    external = data["external"]
    takeover_rows = list(data.get("takeover") or [])
    takeover_by_sev = Counter(_sev(r.get("Severity")) or "Unknown" for r in takeover_rows)
    fingerprint_rows = list(data.get("fingerprints") or [])

    ips = sorted({str(r.get("IP") or "").strip() for r in scan if r.get("IP")}, key=_ip_key)
    findings_by_sev = Counter(_sev(f.get("Severity")) or "Unspecified" for f in findings)
    findings_by_cat = Counter(str(f.get("Category") or "Unclassified") for f in findings)
    cat_sev = defaultdict(Counter)
    for finding in findings:
        category = str(finding.get("Category") or "Unclassified")
        cat_sev[category][_sev(finding.get("Severity")) or "Unspecified"] += 1

    all_cve_rows = sorted(
        vulns,
        key=lambda row: (
            SEVERITY_RANK.get(_sev(row.get("Severity")), 9),
            -_num(row.get("CVSS"), -1),
            str(row.get("CVE") or ""),
        ),
    )
    reportable_cve_rows = [row for row in all_cve_rows if not _is_excluded(row)]
    cve_rows = [
        row for row in reportable_cve_rows if cve_rules.is_version_candidate(row)
    ]
    advisory_cve_rows = [
        row for row in reportable_cve_rows if not cve_rules.is_version_candidate(row)
    ]
    excluded_cve_rows = [row for row in all_cve_rows if _is_excluded(row)]
    cve_by_sev = Counter(_sev(row.get("Severity")) or "Unknown" for row in cve_rows)
    advisory_by_sev = Counter(
        _sev(row.get("Severity")) or "Unknown" for row in advisory_cve_rows
    )
    cve_by_id = {str(row.get("CVE") or ""): row for row in cve_rows}
    advisory_by_id = {str(row.get("CVE") or ""): row for row in advisory_cve_rows}
    applicability_counts = Counter(
        str(row.get("Applicability") or "Unknown").strip() or "Unknown"
        for row in cve_rows
    )
    reportable_matches = [match for match in matches if not _is_excluded(match)]
    candidate_matches = [
        match for match in reportable_matches
        if cve_rules.is_version_candidate(match)
    ]
    advisory_matches = [
        match for match in reportable_matches
        if not cve_rules.is_version_candidate(match)
    ]
    excluded_matches = [match for match in matches if _is_excluded(match)]
    port_sev = Counter(_sev(p.get("Severity")) or "Unrated" for p in ports)
    hosts = _host_groups(data)

    nuclei_rows = []
    seen_nuclei = set()
    for row in data.get("nuclei") or []:
        key = (
            str(row.get("IP") or "").strip(),
            str(row.get("Port") or "").strip(),
            str(row.get("Template_ID") or "").strip(),
            str(row.get("Matcher_Name") or "").strip(),
            str(row.get("Matched_At") or "").strip(),
        )
        if key in seen_nuclei:
            continue
        seen_nuclei.add(key)
        nuclei_rows.append(row)

    for entry in hosts.values():
        finding_counts = Counter(
            _sev(f.get("Severity")) or "Unspecified" for f in entry["findings"]
        )
        entry["finding_counts"] = finding_counts
        entry["critical_cves"] = sorted(
            cve for cve, severity in entry["cves"].items() if severity == "Critical"
        )
        entry["high_cves"] = sorted(
            cve for cve, severity in entry["cves"].items() if severity == "High"
        )
        nuclei_counts = Counter(
            _sev(row.get("Severity")) or "Info" for row in entry["nuclei"]
        )
        entry["nuclei_counts"] = nuclei_counts
        entry["score"] = (
            60 * len(entry["critical_cves"])
            + 15 * len(entry["high_cves"])
            + 10 * finding_counts.get("High", 0)
            + 3 * finding_counts.get("Medium", 0)
            + 80 * nuclei_counts.get("Critical", 0)
            + 30 * nuclei_counts.get("High", 0)
            + 8 * nuclei_counts.get("Medium", 0)
            + 3 * nuclei_counts.get("Low", 0)
            + len(entry["ports"])
        )

    # IP -> DNS name mapping (reverse DNS + in-scope forward DNS names).
    name_map = {}

    def name_entry(ip):
        return name_map.setdefault(
            ip, {"ptr": set(), "forward": set()}
        )

    for dns_row in data.get("dns") or []:
        ip = str(dns_row.get("IP") or "").strip()
        if not ip:
            continue
        ptr_names = _split_names(dns_row.get("PTR_names"))
        forward_names = _split_names(dns_row.get("Forward_confirmed_PTR"))
        if not (ptr_names or forward_names):
            continue
        entry = name_entry(ip)
        entry["ptr"].update(ptr_names)
        entry["forward"].update(forward_names)

    for map_row in hostnames:
        if str(map_row.get("In_ASN_scope") or "").strip().lower() != "yes":
            continue
        ip = str(map_row.get("IP") or "").strip()
        name = str(map_row.get("Hostname") or "").strip().lower().rstrip(".")
        if not ip or not name:
            continue
        name_entry(ip)["forward"].add(name)

    for ip, host in hosts.items():
        if host["ptr_names"] or host["forward_names"]:
            entry = name_entry(ip)
            entry["ptr"].update(host["ptr_names"])
            entry["forward"].update(host["forward_names"])

    ip_name_rows = []
    for ip in sorted(name_map, key=_ip_key):
        entry = name_map[ip]
        names = sorted(entry["ptr"] | entry["forward"])
        if not names:
            continue
        host = hosts.get(ip)
        source = []
        if entry["ptr"]:
            source.append("reverse DNS (PTR)")
        if entry["forward"]:
            source.append("forward DNS")
        ip_name_rows.append({
            "ip": ip,
            "names": names,
            "ptr": sorted(entry["ptr"]),
            "forward": sorted(entry["forward"]),
            "source": " + ".join(source),
            "ports": list(host["ports"]) if host else [],
            "open_ports": bool(host and host["ports"]),
        })

    named_ip_set = {row["ip"] for row in ip_name_rows}
    named_open_hosts = [ip for ip in ips if ip in named_ip_set]
    unnamed_open_hosts = [ip for ip in ips if ip not in named_ip_set]
    forward_name_set = {name for row in ip_name_rows for name in row["forward"]}
    ptr_name_set = {name for row in ip_name_rows for name in row["ptr"]}

    exposed_findings = [
        f for f in findings if str(f.get("Category") or "") == "Exposed service"
    ]
    exposed_hosts = Counter(str(f.get("IP") or "") for f in exposed_findings)
    tls_findings = [
        f for f in findings
        if str(f.get("Category") or "") in ("TLS configuration", "TLS certificate")
    ]
    web_exposure = [
        f for f in findings
        if str(f.get("Category") or "") in ("Web exposure", "Admin interface")
        or str(f.get("Finding") or "") in (
            "Git repository metadata exposed",
            "Environment file (.env) exposed",
            "Spring Boot Actuator env endpoint exposed",
            "Apache server-status page exposed",
            "Tomcat manager interface reachable",
            "Tomcat host-manager interface reachable",
            "phpMyAdmin interface reachable",
            "Apache Solr admin interface reachable",
            "Jenkins interface reachable",
            "Grafana interface reachable",
            "API documentation exposed",
        )
    ]

    in_scope_names = sum(
        1 for row in hostnames if str(row.get("In_ASN_scope") or "").lower() == "yes"
    )
    external_names = sum(
        1 for row in hostnames if str(row.get("In_ASN_scope") or "").lower() == "no"
    )
    external_asns = Counter(
        str(row.get("Origin_ASN") or "").strip()
        for row in external if str(row.get("Origin_ASN") or "").strip()
    )

    # Unified issue list: one grouped row per observed problem or software CVE.
    issue_groups = {}
    for finding in findings:
        raw_title = str(finding.get("Finding") or "").strip()
        if not raw_title:
            continue
        severity = _sev(finding.get("Severity")) or "Info"
        title = FINDING_PLAIN.get(raw_title, raw_title)
        key = ("Observed", severity, title)
        group = issue_groups.setdefault(key, {"endpoints": [], "action": "", "detail": ""})
        endpoint = f"{finding.get('IP')}:{finding.get('Port')}"
        if endpoint not in group["endpoints"]:
            group["endpoints"].append(endpoint)
        recommendation = str(finding.get("Recommendation") or "").strip()
        if recommendation and not group["action"]:
            group["action"] = recommendation
        if not group["detail"]:
            group["detail"] = str(finding.get("Evidence") or "").strip()

    for row in cve_rows:
        cve = str(row.get("CVE") or "")
        severity = _sev(row.get("Severity")) or "Unknown"
        plain = CVE_PLAIN.get(cve) or str(row.get("Vulnerability_Name") or cve).strip()
        key = ("Vulnerability", severity, f"{plain} ({cve})")
        group = issue_groups.setdefault(key, {"endpoints": [], "action": "", "detail": ""})
        for endpoint in str(row.get("Affected_endpoints") or "").split(";"):
            endpoint = endpoint.strip()
            if endpoint and endpoint not in group["endpoints"]:
                group["endpoints"].append(endpoint)
        if not group["action"]:
            group["action"] = (
                "Apply the vendor update and confirm the exact build and patch level."
            )
        if not group["detail"]:
            detail = str(row.get("Applicability_Reason") or "").strip()
            if detail.startswith("the banner does not expose the patch level;"):
                tail = detail.split(";", 1)[1].strip()
                tail = re.sub(
                    r"^verify the installed build and whether ", "Confirm whether ", tail
                )
                tail = re.sub(r"^verify that ", "Confirm that ", tail)
                detail = tail
            if detail:
                detail = detail[:1].upper() + detail[1:]
            group["detail"] = detail

    for row in nuclei_rows:
        ip = str(row.get("IP") or "").strip()
        if not ip:
            continue
        severity = _sev(row.get("Severity")) or "Info"
        template_id = str(row.get("Template_ID") or "").strip()
        title = (
            str(row.get("Template_Name") or "").strip()
            or template_id
            or "Nuclei template match"
        )
        key = ("Active check", severity, title)
        group = issue_groups.setdefault(
            key, {"endpoints": [], "action": "", "detail": "", "template": template_id}
        )
        endpoint = f"{ip}:{row.get('Port')}"
        if endpoint not in group["endpoints"]:
            group["endpoints"].append(endpoint)
        if not group["action"]:
            group["action"] = str(row.get("Remediation") or "").strip() or (
                "Confirm the template evidence manually, then remediate using the "
                "template reference/advisory."
            )
        if not group["detail"]:
            evidence = str(row.get("Extracted_Results") or "").strip()
            if not evidence:
                evidence = str(row.get("Matched_At") or "").strip()
            if evidence:
                group["detail"] = evidence[:300]
        if template_id:
            group["template"] = template_id

    issues = []
    for (kind, severity, title), group in issue_groups.items():
        endpoints = sorted(group["endpoints"], key=_endpoint_sort_key)
        issues.append({
            "kind": kind,
            "severity": severity,
            "title": title,
            "endpoints": endpoints,
            "endpoint_count": len(endpoints),
            "action": group.get("action", ""),
            "detail": group.get("detail", ""),
        })
    issues.sort(key=lambda item: (
        SEVERITY_RANK.get(item["severity"], 9),
        0 if item["kind"] == "Vulnerability" else (
            1 if item["kind"] == "Active check" else 2
        ),
        item["title"],
    ))
    issues_by_sev = Counter(item["severity"] for item in issues)
    observed_by_sev = Counter(
        item["severity"] for item in issues if item["kind"] == "Observed"
    )
    software_by_sev = Counter(
        item["severity"] for item in issues if item["kind"] == "Vulnerability"
    )
    active_by_sev = Counter(
        item["severity"] for item in issues if item["kind"] == "Active check"
    )
    nuclei_by_sev = Counter(
        _sev(row.get("Severity")) or "Info" for row in nuclei_rows
    )
    nmap_rows = list(data.get("nmap") or [])
    nvd_rows = list(data.get("nvd") or [])
    nmap_by_sev = Counter(_sev(row.get("Severity")) or "Info" for row in nmap_rows)

    def _unique_by_cve(rows):
        unique = {}
        for row in rows:
            cve = str(row.get("CVE") or "")
            if not cve:
                continue
            existing = unique.get(cve)
            if existing is None or (
                _num(row.get("CVSS"), -1.0) > _num(existing.get("CVSS"), -1.0)
            ):
                unique[cve] = row
        return unique

    nvd_version_rows = [
        row for row in nvd_rows
        if str(row.get("Evidence_Level") or "version").strip().lower() != "product"
    ]
    nvd_product_rows = [
        row for row in nvd_rows
        if str(row.get("Evidence_Level") or "").strip().lower() == "product"
    ]
    nvd_unique = _unique_by_cve(nvd_rows)
    nvd_version_unique = _unique_by_cve(nvd_version_rows)
    nvd_product_unique = _unique_by_cve(nvd_product_rows)
    nvd_by_sev = Counter(
        _sev(row.get("Severity")) or "Unknown"
        for row in nvd_version_unique.values()
    )
    nvd_product_by_sev = Counter(
        _sev(row.get("Severity")) or "Unknown"
        for row in nvd_product_unique.values()
    )
    nvd_product_review_rows = [
        row for row in nvd_product_rows if not _range_ruled_out(row)
    ]
    nvd_product_ruled_out_rows = [
        row for row in nvd_product_rows if _range_ruled_out(row)
    ]
    product_cve_review = set()
    product_cve_ruled_out = set()
    for row in nvd_product_rows:
        cve = str(row.get("CVE") or "")
        if not cve:
            continue
        if _range_ruled_out(row):
            if cve not in product_cve_review:
                product_cve_ruled_out.add(cve)
        else:
            product_cve_review.add(cve)
            product_cve_ruled_out.discard(cve)
    nvd_product_review_unique = {
        cve: nvd_product_unique[cve]
        for cve in product_cve_review if cve in nvd_product_unique
    }
    nvd_product_ruled_out_unique = {
        cve: nvd_product_unique[cve]
        for cve in product_cve_ruled_out if cve in nvd_product_unique
    }
    nvd_product_review_by_sev = Counter(
        _sev(row.get("Severity")) or "Unknown"
        for row in nvd_product_review_unique.values()
    )
    nvd_by_host = {}
    nvd_version_by_host = {}
    nvd_product_by_host = {}
    product_host_status = {}
    for row in nvd_rows:
        ip = str(row.get("IP") or "")
        cve = str(row.get("CVE") or "")
        nvd_by_host.setdefault(ip, set()).add(cve)
        if str(row.get("Evidence_Level") or "").strip().lower() == "product":
            nvd_product_by_host.setdefault(ip, set()).add(cve)
            entries = product_host_status.setdefault(ip, {})
            entries[cve] = entries.get(cve, False) or (not _range_ruled_out(row))
        else:
            nvd_version_by_host.setdefault(ip, set()).add(cve)
    nvd_product_review_by_host = {}
    nvd_product_ruled_out_by_host = {}
    for ip, entries in product_host_status.items():
        review = {cve for cve, keep in entries.items() if keep}
        ruled = {cve for cve, keep in entries.items() if not keep}
        if review:
            nvd_product_review_by_host[ip] = review
        if ruled:
            nvd_product_ruled_out_by_host[ip] = ruled
    nmap_by_host = {}
    for row in nmap_rows:
        nmap_by_host.setdefault(str(row.get("IP") or ""), []).append(row)
    inventory_rows = list(data.get("inventory") or [])
    inventory_unique = {}
    inventory_by_host = {}
    inventory_by_sev = Counter()
    inventory_sources = Counter()
    level_ranks = {"version": 0, "product": 1, "family": 2, "unknown": 3}
    for row in inventory_rows:
        cve = str(row.get("CVE") or "")
        if not cve:
            continue
        severity = _sev(row.get("Severity")) or "Unknown"
        inventory_by_sev[severity] += 1
        entry = inventory_unique.get(cve)
        if entry is None:
            entry = {
                "CVE": cve, "Severity": severity, "CVSS": "", "KEV": "",
                "Sources": "", "Evidence_Level": "unknown", "Range_Check": "",
                "Title": "", "Reference": "", "_sev_rank": 99, "_cvss": -1.0,
                "_sources": [], "_level_rank": 99, "_range": "",
            }
            inventory_unique[cve] = entry
        if SEVERITY_RANK.get(severity, 9) < entry["_sev_rank"]:
            entry["_sev_rank"] = SEVERITY_RANK.get(severity, 9)
            entry["Severity"] = severity
        value = _num(row.get("CVSS"), -1.0)
        if value > entry["_cvss"]:
            entry["_cvss"] = value
            entry["CVSS"] = str(row.get("CVSS") or "").strip()
        if str(row.get("KEV") or "").strip().lower() == "yes":
            entry["KEV"] = "Yes"
        level = str(row.get("Evidence_Level") or "unknown").strip().lower()
        level_rank = level_ranks.get(level, 4)
        if level_rank < entry["_level_rank"]:
            entry["_level_rank"] = level_rank
            entry["Evidence_Level"] = level
            entry["_range"] = (
                str(row.get("Range_Check") or "").strip().lower()
                if level == "product" else ""
            )
            entry["Range_Check"] = entry["_range"]
        elif level == "product" and entry["_level_rank"] == 1:
            candidate_range = str(row.get("Range_Check") or "").strip().lower()
            if nvd_match.range_status_priority(candidate_range) < (
                nvd_match.range_status_priority(entry["_range"])
            ):
                entry["_range"] = candidate_range
                entry["Range_Check"] = candidate_range
        for source in str(row.get("Sources") or "").split(";"):
            source = source.strip()
            if source:
                inventory_sources[source] += 1
                if source not in entry["_sources"]:
                    entry["_sources"].append(source)
        if not entry["Title"] and row.get("Title"):
            entry["Title"] = str(row.get("Title") or "")
        if not entry["Reference"] and row.get("Reference"):
            entry["Reference"] = str(row.get("Reference") or "")
        inventory_by_host.setdefault(str(row.get("IP") or ""), set()).add(cve)
    for entry in inventory_unique.values():
        entry["Sources"] = "; ".join(sorted(entry.pop("_sources")))
        if entry["_cvss"] < 0:
            entry["CVSS"] = ""
        for key in ("_sev_rank", "_cvss", "_level_rank", "_range"):
            entry.pop(key, None)
    epss_by_cve = {}
    epss_dates = Counter()
    for row in inventory_rows:
        cve = str(row.get("CVE") or "").strip().upper()
        raw = str(row.get("EPSS") or "").strip()
        if not cve or not raw:
            continue
        try:
            score = float(raw)
        except (TypeError, ValueError):
            continue
        try:
            percentile = float(str(row.get("EPSS_Percentile") or "").strip())
        except (TypeError, ValueError):
            percentile = None
        epss_by_cve[cve] = {
            "epss": score,
            "percentile": percentile,
            "date": str(row.get("EPSS_Date") or "").strip(),
        }
        date = str(row.get("EPSS_Date") or "").strip()
        if date:
            epss_dates[date] += 1
    coverage_rows = []
    if data.get("nvd_ran"):
        try:
            coverage_rows = nvd_match.coverage_targets(
                scan, _normalize_networks(networks), matches=nvd_rows
            )
        except (ValueError, TypeError):
            coverage_rows = []

    scope_networks = _normalize_networks(networks)

    return {
        "ips": ips,
        "host_count": len(ips),
        "endpoint_count": len(ports) or len(scan),
        "findings_total": len(findings),
        "findings_by_sev": findings_by_sev,
        "findings_by_cat": findings_by_cat,
        "cat_sev": cat_sev,
        "cve_rows": cve_rows,
        "advisory_cve_rows": advisory_cve_rows,
        "excluded_cve_rows": excluded_cve_rows,
        "cve_by_sev": cve_by_sev,
        "advisory_by_sev": advisory_by_sev,
        "cve_by_id": cve_by_id,
        "advisory_by_id": advisory_by_id,
        "applicability_counts": applicability_counts,
        "unique_cves": len(cve_rows),
        "advisory_cves": len(advisory_cve_rows),
        "excluded_cves": len(excluded_cve_rows),
        "match_rows": len(reportable_matches),
        "candidate_match_rows": len(candidate_matches),
        "advisory_match_rows": len(advisory_matches),
        "excluded_match_rows": len(excluded_matches),
        "raw_match_rows": len(matches),
        "port_count": len(ports),
        "port_sev": port_sev,
        "hosts": hosts,
        "exposed_findings": exposed_findings,
        "exposed_hosts": exposed_hosts,
        "tls_findings": tls_findings,
        "web_exposure": web_exposure,
        "in_scope_names": in_scope_names,
        "external_names": external_names,
        "external_asns": external_asns,
        "scope_networks": scope_networks,
        "issues": issues,
        "issues_total": len(issues),
        "issues_by_sev": issues_by_sev,
        "observed_by_sev": observed_by_sev,
        "software_by_sev": software_by_sev,
        "active_by_sev": active_by_sev,
        "high_issue_count": issues_by_sev.get("Critical", 0) + issues_by_sev.get("High", 0),
        "nuclei_rows": nuclei_rows,
        "nuclei_total": len(nuclei_rows),
        "nuclei_by_sev": nuclei_by_sev,
        "nuclei_ran": bool(data.get("nuclei_ran")),
        "nuclei_coverage": data.get("nuclei_coverage") or {},
        "nmap_rows": nmap_rows,
        "nmap_total": len(nmap_rows),
        "nmap_by_sev": nmap_by_sev,
        "nmap_ran": bool(data.get("nmap_ran")),
        "nmap_by_host": nmap_by_host,
        "nvd_rows": nvd_rows,
        "nvd_total": len(nvd_rows),
        "nvd_by_sev": nvd_by_sev,
        "nvd_unique": nvd_unique,
        "nvd_unique_count": len(nvd_unique),
        "nvd_version_rows": nvd_version_rows,
        "nvd_version_total": len(nvd_version_rows),
        "nvd_version_unique": nvd_version_unique,
        "nvd_version_unique_count": len(nvd_version_unique),
        "nvd_product_rows": nvd_product_rows,
        "nvd_product_total": len(nvd_product_rows),
        "nvd_product_unique": nvd_product_unique,
        "nvd_product_unique_count": len(nvd_product_unique),
        "nvd_product_by_sev": nvd_product_by_sev,
        "nvd_product_review_rows": nvd_product_review_rows,
        "nvd_product_ruled_out_rows": nvd_product_ruled_out_rows,
        "nvd_product_review_unique": nvd_product_review_unique,
        "nvd_product_ruled_out_unique": nvd_product_ruled_out_unique,
        "nvd_product_review_unique_count": len(nvd_product_review_unique),
        "nvd_product_ruled_out_unique_count": len(nvd_product_ruled_out_unique),
        "nvd_product_review_by_sev": nvd_product_review_by_sev,
        "nvd_kev": [row for row in nvd_rows if str(row.get("KEV") or "").strip().lower() == "yes"],
        "nvd_by_host": nvd_by_host,
        "nvd_version_by_host": nvd_version_by_host,
        "nvd_product_by_host": nvd_product_by_host,
        "nvd_product_review_by_host": nvd_product_review_by_host,
        "nvd_product_ruled_out_by_host": nvd_product_ruled_out_by_host,
        "nvd_version_host_count": len(nvd_version_by_host),
        "nvd_product_host_count": len(nvd_product_by_host),
        "nvd_ran": bool(data.get("nvd_ran")),
        "inventory_rows": inventory_rows,
        "inventory_unique": inventory_unique,
        "inventory_unique_count": len(inventory_unique),
        "inventory_by_host": inventory_by_host,
        "inventory_by_sev": inventory_by_sev,
        "inventory_sources": inventory_sources,
        "inventory_ran": bool(data.get("inventory_ran")),
        "epss_by_cve": epss_by_cve,
        "epss_scored_count": len(epss_by_cve),
        "epss_high_count": sum(
            1 for item in epss_by_cve.values()
            if item["epss"] >= EPSS_HIGH_THRESHOLD
        ),
        "epss_date": (
            epss_dates.most_common(1)[0][0] if epss_dates else ""
        ),
        "coverage_rows": coverage_rows,
        "ip_names": ip_name_rows,
        "named_open_hosts": named_open_hosts,
        "unnamed_open_hosts": unnamed_open_hosts,
        "forward_name_count": len(forward_name_set),
        "ptr_name_count": len(ptr_name_set),
        "services": Counter(
            str(r.get("Service") or "unknown") for r in scan if r.get("Service")
        ),
        "takeover_rows": takeover_rows,
        "takeover_total": len(takeover_rows),
        "takeover_by_sev": takeover_by_sev,
        "takeover_ran": bool(data.get("takeover_ran")),
        "takeover_coverage": data.get("takeover_coverage") or {},
        "fingerprint_rows": fingerprint_rows,
        "fingerprint_total": len(fingerprint_rows),
        "fingerprints_ran": bool(data.get("fingerprints_ran")),
    }


def _endpoint_count_text(row):
    try:
        ips = int(row.get("Affected_IP_count") or 0)
    except (TypeError, ValueError):
        ips = 0
    try:
        ports = int(row.get("Affected_endpoint_count") or 0)
    except (TypeError, ValueError):
        ports = 0
    return (
        f"{ips} IP" + ("" if ips == 1 else "s")
        + " / "
        + f"{ports} port" + ("" if ports == 1 else "s")
    )


def _short_endpoints(values, limit=6):
    values = sorted(set(str(v) for v in values), key=_endpoint_sort_key)
    if not values:
        return "none"
    if len(values) <= limit:
        return ", ".join(values)
    return ", ".join(values[:limit]) + f" (+{len(values) - limit} more)"


def _short_values(values, limit=6):
    values = sorted({
        str(value).strip() for value in values or [] if str(value).strip()
    })
    if not values:
        return "none"
    if len(values) <= limit:
        return ", ".join(values)
    return ", ".join(values[:limit]) + f" (+{len(values) - limit} more)"


def _endpoint_sort_key(value):
    ip, _, port = str(value).partition(":")
    return (_ip_key(ip), int(port) if port.isdigit() else 0)


def _join_words(values):
    values = [str(value) for value in values if str(value).strip()]
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    return ", ".join(values[:-1]) + " and " + values[-1]


def _matched_stack_names(facts):
    """Return the major software families implicated by matched KEV rows."""
    families = (
        ("Tomcat", (r"tomcat",)),
        ("ASP.NET/.NET Framework", (r"asp\.net", r"\bnet framework\b")),
        ("IIS", (r"\biis\b", r"internet information services")),
        ("SQL Server", (r"sql server", r"\bmssql\b")),
    )
    found = set()
    for row in facts["cve_rows"]:
        text = " ".join(str(row.get(key) or "") for key in (
            "Vulnerability_Name", "Products", "KEV_Products", "Description",
        )).lower()
        for label, patterns in families:
            if any(re.search(pattern, text) for pattern in patterns):
                found.add(label)
    order = [label for label, _ in families]
    return [label for label in order if label in found]


def _normalize_networks(networks):
    result = []
    for network in networks or []:
        result.append(
            network if hasattr(network, "num_addresses")
            else ipaddress.ip_network(str(network), strict=False)
        )
    return result


def validate_scope(data, networks):
    """Refuse to report any endpoint row outside the confirmed service scope."""
    networks = _normalize_networks(networks)
    if not networks:
        return
    for key, label in (
        ("scan", "scan_report"),
        ("findings", "findings"),
        ("matches", "vuln_matches"),
        ("ports", "port_report"),
        ("nuclei", "nuclei_findings"),
        ("nmap", "nmap_vuln"),
        ("nvd", "nvd_matches"),
        ("inventory", "cve_inventory"),
        ("fingerprints", "web_fingerprints"),
    ):
        for index, row in enumerate(data.get(key) or [], start=2):
            ip = str(row.get("IP") or "").strip()
            if not ip:
                continue
            try:
                address = ipaddress.ip_address(ip)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid IP {ip!r} in {label} row {index}"
                ) from exc
            if not any(
                address.version == network.version and address in network
                for network in networks
            ):
                raise ValueError(
                    f"Out-of-scope IP {ip} in {label} row {index}; "
                    "refusing to include it in the report"
                )


def _cve_verification(row):
    cve = str(row.get("CVE") or "")
    parts = []
    note = CVE_NOTES.get(cve)
    if note:
        parts.append(note)
    reason = str(row.get("Applicability_Reason") or "").strip()
    if reason and reason not in " ".join(parts):
        parts.append(reason)
    if parts:
        return " ".join(parts)
    confidence = str(row.get("Confidence") or "").strip()
    basis = str(row.get("Match_Basis") or "").strip().lower()
    if "observed" in basis:
        return (
            "Matched from observed IIS/ASP.NET technology rather than an exact "
            "version range. Confirm the installed build and patch level against "
            "the vendor advisory before treating it as exploitable."
        )
    if confidence.lower() == "low":
        return (
            "Low-confidence product-level candidate. Verify the installed "
            "version/configuration against the vendor advisory."
        )
    return (
        "Product-level KEV match without version ranges. Verify the installed "
        "version and patch level against the vendor advisory."
    )


def _is_rce_issue(row):
    name = str(row.get("Vulnerability_Name") or "").lower()
    keywords = (
        "remote code execution", "code injection", "path equivalence",
        "improper privilege", "buffer overflow", "deserialization",
        "unrestricted file upload",
    )
    return any(keyword in name for keyword in keywords)


def _rce_group(match):
    """Classify a matched CVE endpoint into a software family for attack paths."""
    csv_product = str(match.get("CSV_Product") or "").lower()
    detected = str(match.get("Product") or "").lower()
    combined = f"{csv_product} {detected}"
    if "tomcat" in combined:
        return "tomcat"
    if "sql server" in combined or "reporting services" in csv_product:
        return "sqlserver"
    if (
        "net framework" in csv_product
        or "asp.net" in csv_product
        or "net framework" in detected
    ):
        return "dotnet"
    if (
        "windows" in csv_product
        or "internet information services" in csv_product
        or re.search(r"\biis\b", csv_product)
        or re.search(r"\biis\b", detected)
    ):
        return "iis"
    return None


def _build_attack_paths(data, facts):
    matches = [match for match in data["matches"] if not _is_excluded(match)]
    hosts = facts["hosts"]
    paths = []

    # 1) Version-gated RCE-capable candidates only. Product-family advisories are
    # deliberately excluded here: without an observed affected version they are not
    # evidence of an exploitable build.
    rce_cves = [
        row for row in facts["cve_rows"]
        if _sev(row.get("Severity")) in ("Critical", "High") and _is_rce_issue(row)
    ]
    if rce_cves:
        rce_ids = {str(row.get("CVE") or "") for row in rce_cves}
        rce_matches = [
            match for match in matches
            if cve_rules.is_version_candidate(match)
            and str(match.get("CVE") or "") in rce_ids
        ]
        labels = (
            ("tomcat", "Tomcat"), ("dotnet", "ASP.NET/.NET"),
            ("iis", "IIS"), ("sqlserver", "SQL Server"),
        )
        grouped_eps = defaultdict(set)
        for match in rce_matches:
            group = _rce_group(match)
            if group:
                grouped_eps[group].add(f"{match.get('IP')}:{match.get('Port')}")

        parts = []
        for group, label in labels:
            endpoints = sorted(grouped_eps[group], key=_endpoint_sort_key)
            if endpoints:
                parts.append(f"{label} endpoint(s) {_short_endpoints(endpoints)}")

        examples = []
        for group, label in labels:
            group_cves = {
                str(match.get("CVE") or "") for match in rce_matches
                if _rce_group(match) == group
            }
            ranked = sorted(
                group_cves,
                key=lambda cve: (
                    SEVERITY_RANK.get(
                        _sev(facts["cve_by_id"].get(cve, {}).get("Severity")), 9
                    ),
                    -_num(facts["cve_by_id"].get(cve, {}).get("CVSS"), -1),
                ),
            )
            if ranked:
                examples.append(f"{label}: " + ", ".join(
                    f"{cve} ({_sev(facts['cve_by_id'].get(cve, {}).get('Severity'))} "
                    f"{facts['cve_by_id'].get(cve, {}).get('CVSS', '?')})"
                    for cve in ranked
                ))

        affected = (
            "; ".join(parts) + ". Version-gated candidate(s): "
            + "; ".join(examples) + "."
        )
        how = (
            "For these candidates the observed product version falls inside the "
            "published affected range, but a configuration prerequisite must still be "
            "confirmed (for example a write-enabled Default Servlet with partial PUT "
            "support for Tomcat, or a reachable database engine running an affected "
            "build). No exploit was attempted, so this is a candidate that still needs "
            "validation, not a demonstrated compromise. If the prerequisites are "
            "present, a successful exploit would give an initial foothold on the "
            "exposed host that could be used to reach internal systems that trust it."
        )
        targets = [
            label for group, label in labels if grouped_eps[group]
        ]
        action = (
            f"Patch or upgrade {_join_words(targets)} first, and confirm the installed "
            "build plus the stated configuration prerequisite before treating the "
            "candidate as exploitable. As a temporary control only, restrict or "
            "virtual-patch the affected interface, disable unused "
            "connectors/servlets/features, restrict admin paths, and review logs for "
            "prior exploitation attempts."
        )
        paths.append({
            "severity": "Critical",
            "title": "1. Version-gated remote code execution candidate (requires confirmation)",
            "affected": affected,
            "how": how,
            "action": action,
        })

    # 2) Broad multi-service hosts / exposed management services.
    exposed = facts["exposed_findings"]
    if exposed:
        by_host = defaultdict(list)
        for finding in exposed:
            by_host[str(finding.get("IP") or "")].append(finding)
        top_ip, _ = max(
            by_host.items(),
            key=lambda item: (len(item[1]), len(hosts.get(item[0], {}).get("ports", []))),
        )
        host = hosts.get(top_ip, {})
        port_labels = []
        for row in host.get("rows", []):
            port = str(row.get("Port") or "").strip()
            service = str(row.get("Service") or "").strip()
            product = str(row.get("Product") or "").strip()
            label = f"{port}/{service}" if service else port
            if product:
                label += f" ({product})"
            port_labels.append(label)
        affected = (
            f"Host {top_ip} has {len(host.get('ports', []))} open port(s): "
            + ", ".join(port_labels)
            + f". {len(exposed)} exposed-service finding(s) were recorded across "
            + f"{len(by_host)} host(s)."
        )
        service_ports = defaultdict(set)
        for row in host.get("rows", []):
            service = str(row.get("Service") or "").lower()
            if service:
                service_ports[service].add(str(row.get("Port") or "").strip())
        reasons = []
        clear_text = [
            name for name in ("telnet", "ftp", "ldap") if name in service_ports
        ]
        if clear_text:
            reasons.append(
                "clear-text administration or directory protocols ("
                f"{', '.join(name.upper() for name in clear_text)}) expose credentials "
                "to network capture"
            )
        database_labels = []
        for name in ("ms-sql-s", "mysql", "oracle", "postgresql"):
            if name in service_ports:
                database_labels.append(
                    f"{name} on {', '.join(sorted(service_ports[name]))}"
                )
        if database_labels:
            reasons.append(
                "directly reachable database services ("
                + "; ".join(database_labels)
                + ") invite credential attacks and exploitation of unpatched engines"
            )
        if "microsoft-ds" in service_ports or any(
            str(f.get("Category") or "").lower() == "smb configuration"
            for f in host.get("findings", [])
        ):
            reasons.append(
                "SMB is exposed with signing not required, enabling relay and tampering"
            )
        remote_labels = []
        for name in ("ssh", "vnc"):
            if name in service_ports:
                remote_labels.append(
                    f"{name.upper()} on {', '.join(sorted(service_ports[name]))}"
                )
        if remote_labels:
            reasons.append(
                "remote administration is reachable ("
                + "; ".join(remote_labels)
                + "); VNC relies on a single password and legacy SSH algorithms were flagged"
            )
        if "elasticsearch" in service_ports:
            if any(
                str(f.get("Finding") or "") == "Elasticsearch API requires authentication"
                for f in facts["findings"]
            ):
                reasons.append(
                    "Elasticsearch is exposed but enforces authentication (the "
                    "anonymous probe received HTTP 401); restrict API access to "
                    "trusted hosts regardless"
                )
            else:
                reasons.append(
                    "Elasticsearch is exposed and the anonymous probe confirmed open "
                    "access; enable authentication and restrict API access"
                )
        if "socks5" in service_ports:
            reasons.append("an open SOCKS5 proxy can be abused for pivoting")
        if not reasons:
            reasons = [
                SERVICE_RISK_TEXT[name]
                for name in sorted(service_ports) if name in SERVICE_RISK_TEXT
            ]
        how = (
            "Multiple independent management and data services are reachable from the "
            "scanned address space: " + "; ".join(reasons) + ". An attacker can try "
            "weak or reused credentials, capture clear-text credentials where present, "
            "or relay/tamper with unsigned SMB traffic; any single weak password can "
            "lead to remote access and a pivot into the internal network."
        )
        action = (
            "Immediately restrict management and database ports to a VPN, bastion "
            "host or trusted admin ranges. Disable clear-text protocols where "
            "possible, require SMB signing, enforce strong unique credentials and "
            "MFA, and alert on authentication failures and new remote sessions. "
            "Segment this host from other internal systems until the services are "
            "reviewed."
        )
        paths.append({
            "severity": "High",
            "title": f"2. Broad multi-service exposure on {top_ip}",
            "affected": affected,
            "how": how,
            "action": action,
        })

    # 3) TLS / certificate weaknesses.
    tls = facts["tls_findings"]
    if tls:
        grouped = defaultdict(list)
        for finding in tls:
            grouped[str(finding.get("Finding") or "TLS issue")].append(
                f"{finding.get('IP')}:{finding.get('Port')}"
            )
        summary_parts = []
        for name, endpoints in sorted(
            grouped.items(),
            key=lambda item: (-len(item[1]), item[0]),
        ):
            summary_parts.append(f"{name} ({len(endpoints)} endpoint(s))")
        expired_eps = [
            f"{f.get('IP')}:{f.get('Port')}" for f in tls
            if "expired" in str(f.get("Finding") or "").lower()
        ]
        affected = "; ".join(summary_parts) + "."
        if expired_eps:
            affected += " Expired certificate endpoint(s): " + _short_endpoints(expired_eps) + "."
        how = (
            "Legacy TLS versions and expired/self-signed certificates weaken the "
            "transport layer. A network attacker can downgrade or intercept "
            "sessions, steal credentials/session cookies, or present a certificate "
            "that users have been trained to click through. This does not usually "
            "give direct code execution, but it enables phishing and credential "
            "reuse against the same management interfaces."
        )
        action = (
            "Replace expired certificates, stop using self-signed certificates on "
            "internet-facing services, disable TLS 1.0/1.1, and enable modern "
            "cipher suites and HSTS at the reverse proxy or load balancer."
        )
        paths.append({
            "severity": "Medium",
            "title": "3. Legacy TLS and certificate failures",
            "affected": affected,
            "how": how,
            "action": action,
        })

    # 4) HTTP method and header hardening.
    http_conf = [
        f for f in data["findings"]
        if str(f.get("Category") or "") in ("HTTP configuration", "HTTP hardening")
    ]
    if http_conf:
        trace_enabled = [
            f for f in http_conf
            if str(f.get("Finding") or "") == "HTTP TRACE method enabled"
        ]
        write_advertised = [
            f for f in http_conf
            if str(f.get("Finding") or "") == "Write-capable HTTP methods advertised"
        ]
        hardening = [
            f for f in http_conf
            if str(f.get("Finding") or "") == "Missing HTTP security headers"
        ]
        details = []
        if trace_enabled:
            trace_eps = [
                "{ip}:{port}".format(ip=f.get("IP"), port=f.get("Port"))
                for f in trace_enabled
            ]
            details.append(
                f"{len(trace_enabled)} endpoint(s) confirmed as echoing TRACE "
                f"({_short_endpoints(trace_eps)})"
            )
        if write_advertised:
            details.append(
                f"{len(write_advertised)} endpoint(s) advertise write-capable methods "
                "in OPTIONS (not exercised)"
            )
        if hardening:
            details.append(
                f"{len(hardening)} endpoint(s) are missing recommended security headers"
            )
        affected = "; ".join(details) + "."
        how_parts = []
        if trace_enabled:
            how_parts.append(
                "A confirmed TRACE response can enable cross-site tracing."
            )
        if write_advertised:
            how_parts.append(
                "Write-capable methods are advertised in OPTIONS but were not "
                "exercised, so they are a configuration observation to confirm."
            )
        if hardening:
            how_parts.append(
                "Missing security headers make client-side attacks such as "
                "clickjacking and cross-site scripting easier."
            )
        how = " ".join(how_parts) or (
            "These are configuration hardening observations, not confirmed "
            "exploitable conditions."
        )
        action_parts = []
        if trace_enabled:
            action_parts.append("Disable TRACE where it is confirmed enabled")
        if write_advertised:
            action_parts.append("confirm whether the advertised write methods are required")
        if hardening:
            action_parts.append(
                "add CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy "
                "and Strict-Transport-Security headers centrally"
            )
        action = "; ".join(action_parts).capitalize() + "."
        paths.append({
            "severity": "Medium" if trace_enabled else "Low",
            "title": "4. HTTP method and header hardening gaps",
            "affected": affected,
            "how": how,
            "action": action,
        })

    # 5) Exposed sensitive files or admin consoles (if any path probe hit).
    if facts["web_exposure"]:
        grouped = defaultdict(list)
        for finding in facts["web_exposure"]:
            grouped[str(finding.get("Finding") or "Web exposure")].append(
                f"{finding.get('IP')}:{finding.get('Port')}"
            )
        affected = "; ".join(
            f"{name} ({_short_endpoints(eps, 4)})" for name, eps in sorted(grouped.items())
        ) + "."
        how = (
            "Exposed repository metadata, environment files or admin consoles give "
            "an attacker credentials or a management foothold without needing a "
            "software exploit. No credentials were submitted during this assessment."
        )
        action = (
            "Remove sensitive files from web roots, block dotfiles, restrict admin "
            "consoles to trusted networks, and rotate any secrets that may have "
            "been exposed."
        )
        paths.append({
            "severity": "High",
            "title": "5. Sensitive files or admin consoles reachable",
            "affected": affected,
            "how": how,
            "action": action,
        })

    return paths


FONT_BODY = "Helvetica"
FONT_BOLD = "Helvetica-Bold"
FONT_MONO = "Courier"


def _ensure_fonts():
    global FONT_BODY, FONT_BOLD, FONT_MONO
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    if "ReportSans" in pdfmetrics.getRegisteredFontNames():
        FONT_BODY, FONT_BOLD, FONT_MONO = "ReportSans", "ReportSans-Bold", "ReportMono"
        return

    font_dir = Path("/usr/share/fonts/truetype/dejavu")
    files = {
        "ReportSans": font_dir / "DejaVuSans.ttf",
        "ReportSans-Bold": font_dir / "DejaVuSans-Bold.ttf",
        "ReportMono": font_dir / "DejaVuSansMono.ttf",
    }
    if all(path.is_file() for path in files.values()):
        for name, path in files.items():
            pdfmetrics.registerFont(TTFont(name, str(path)))
        pdfmetrics.registerFontFamily(
            "ReportSans", normal="ReportSans", bold="ReportSans-Bold",
            italic="ReportSans", boldItalic="ReportSans-Bold",
        )
        FONT_BODY, FONT_BOLD, FONT_MONO = "ReportSans", "ReportSans-Bold", "ReportMono"
    else:
        FONT_BODY, FONT_BOLD, FONT_MONO = "Helvetica", "Helvetica-Bold", "Courier"


def _styles():
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.enums import TA_LEFT

    _ensure_fonts()
    alignment = TA_LEFT
    text_color = "#1F2937"
    return {
        "title": ParagraphStyle(
            "title", fontName=FONT_BOLD, fontSize=19, leading=23,
            textColor="#FFFFFF", alignment=alignment, spaceAfter=2,
        ),
        "title_sub": ParagraphStyle(
            "title_sub", fontName=FONT_BODY, fontSize=9.0, leading=12,
            textColor="#DCE6F5", alignment=alignment, spaceAfter=0,
        ),
        "eyebrow": ParagraphStyle(
            "eyebrow", fontName=FONT_BOLD, fontSize=7.5, leading=9,
            textColor="#93C5FD", alignment=alignment, spaceAfter=3,
        ),
        "h2": ParagraphStyle(
            "h2", fontName=FONT_BOLD, fontSize=13, leading=16,
            textColor="#12213F", alignment=alignment, spaceBefore=10, spaceAfter=5,
            keepWithNext=1,
        ),
        "h3": ParagraphStyle(
            "h3", fontName=FONT_BOLD, fontSize=9.8, leading=12.5,
            textColor="#1E3A5F", alignment=alignment, spaceBefore=6, spaceAfter=2.5,
            keepWithNext=1,
        ),
        "body": ParagraphStyle(
            "body", fontName=FONT_BODY, fontSize=8.9, leading=12.1,
            textColor=text_color, alignment=alignment, spaceAfter=4,
        ),
        "bullet": ParagraphStyle(
            "bullet", fontName=FONT_BODY, fontSize=8.9, leading=12.1,
            textColor=text_color, alignment=alignment, spaceAfter=2,
            leftIndent=10, bulletIndent=1,
        ),
        "small": ParagraphStyle(
            "small", fontName=FONT_BODY, fontSize=7.4, leading=9.6,
            textColor="#5B6778", alignment=alignment, spaceAfter=3,
        ),
        "table_header": ParagraphStyle(
            "table_header", fontName=FONT_BOLD, fontSize=7.4, leading=9.0,
            textColor="#FFFFFF", alignment=alignment,
        ),
        "table_cell": ParagraphStyle(
            "table_cell", fontName=FONT_BODY, fontSize=7.4, leading=9.1,
            textColor=text_color, alignment=alignment,
        ),
        "table_cell_small": ParagraphStyle(
            "table_cell_small", fontName=FONT_BODY, fontSize=6.8, leading=8.5,
            textColor=text_color, alignment=alignment,
        ),
        "table_cell_center": ParagraphStyle(
            "table_cell_center", fontName=FONT_BODY, fontSize=7.4, leading=9.1,
            textColor=text_color, alignment=1,
        ),
        "kpi_value": ParagraphStyle(
            "kpi_value", fontName=FONT_BOLD, fontSize=17, leading=19,
            textColor="#12213F", alignment=alignment,
        ),
        "kpi_label": ParagraphStyle(
            "kpi_label", fontName=FONT_BODY, fontSize=6.9, leading=8.6,
            textColor="#5B6778", alignment=alignment,
        ),
        "box_title": ParagraphStyle(
            "box_title", fontName=FONT_BOLD, fontSize=9.2, leading=11.5,
            textColor="#12213F", alignment=alignment,
        ),
        "box_body": ParagraphStyle(
            "box_body", fontName=FONT_BODY, fontSize=8.5, leading=11.3,
            textColor=text_color, alignment=alignment,
        ),
        "box_label": ParagraphStyle(
            "box_label", fontName=FONT_BOLD, fontSize=7.6, leading=9.2,
            textColor="#1E3A5F", alignment=alignment,
        ),
    }


def _esc(value):
    return escape(str(value if value is not None else ""))


def _sev_markup(value):
    severity = _sev(value) or "Unrated"
    color = SEVERITY_COLORS.get(severity, "#475569")
    return _Markup(f'<font color="{color}"><b>{_esc(severity)}</b></font>')


def _status_markup(value):
    status = str(value or "").strip() or "Unknown"
    color = STATUS_COLORS.get(status, "#475569")
    return _Markup(f'<font color="{color}"><b>{_esc(status)}</b></font>')


def _table(header, rows, widths, styles, *, repeat=True, cell_style="table_cell"):
    from reportlab.lib import colors
    from reportlab.platypus import Paragraph, Table, TableStyle

    data = [[Paragraph(_esc(cell), styles["table_header"]) for cell in header]]
    for row in rows:
        rendered = []
        for cell in row:
            if isinstance(cell, Paragraph):
                rendered.append(cell)
            elif isinstance(cell, _Markup):
                rendered.append(Paragraph(str(cell), styles[cell_style]))
            else:
                rendered.append(Paragraph(_esc(cell), styles[cell_style]))
        data.append(rendered)

    table = Table(data, colWidths=widths, repeatRows=1 if repeat else 0, hAlign="LEFT")
    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2A44")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
        ("LEFTPADDING", (0, 0), (-1, -1), 3.2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3.2),
        ("TOPPADDING", (0, 0), (-1, -1), 2.4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
    ]
    table.setStyle(TableStyle(commands))
    return table


def _callout(text, styles, bg="#F1F5F9", border="#94A3B8", width=None):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Table, TableStyle

    width = width or (A4[0] - 28 * mm)
    cell = Paragraph(text, styles["box_body"]) if isinstance(text, str) else text
    table = Table([[cell]], colWidths=[width], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor(border)),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _path_box(path, styles, width):
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Table, TableStyle

    accent = SEVERITY_COLORS.get(_sev(path.get("severity")), "#334155")
    title = (
        f'<font color="{accent}"><b>{_esc(_sev(path.get("severity")))}</b></font>'
        f' &nbsp; {_esc(path.get("title", ""))}'
    )
    label_style = styles["box_label"]
    body_style = styles["box_body"]
    label_width = 30 * mm
    rows = [
        [Paragraph(title, styles["box_title"]), ""],
        [Paragraph("Affected", label_style),
         Paragraph(_esc(path.get("affected", "")), body_style)],
        [Paragraph("How an attacker could use it", label_style),
         Paragraph(_esc(path.get("how", "")), body_style)],
        [Paragraph("What to do", label_style),
         Paragraph(_esc(path.get("action", "")), body_style)],
    ]
    table = Table(rows, colWidths=[label_width, width - label_width], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("SPAN", (0, 0), (-1, 0)),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("LINEBEFORE", (0, 0), (0, -1), 2.2, colors.HexColor(accent)),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("INNERGRID", (0, 1), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#F8FAFC")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.2),
    ]))
    return table


def _endpoint_candidate_summary(host, port):
    """Highest severity and top issue labels for one endpoint, candidates only."""
    items = []
    for finding in (host or {}).get("findings") or []:
        if str(finding.get("Port") or "") != str(port):
            continue
        severity = _sev(finding.get("Severity")) or "Info"
        raw = str(finding.get("Finding") or "").strip()
        if raw:
            items.append((SEVERITY_RANK.get(severity, 9), severity, FINDING_PLAIN.get(raw, raw)))
    for detail in ((host or {}).get("cve_details") or {}).values():
        if str(port) not in {str(p) for p in (detail.get("ports") or [])}:
            continue
        severity = _sev(detail.get("severity")) or "Unknown"
        label = CVE_PLAIN.get(detail.get("cve")) or detail.get("cve") or "CVE"
        items.append((
            SEVERITY_RANK.get(severity, 9), severity,
            f"{label} ({detail.get('cve')})",
        ))
    if not items:
        return "", "-"
    items.sort(key=lambda item: (item[0], item[2]))
    severity = items[0][1]
    labels = []
    for _, _, label in items:
        if label and label not in labels:
            labels.append(label)
    text = "; ".join(labels[:2])
    if len(labels) > 2:
        text += f" (+{len(labels) - 2} more)"
    return severity, text


def _host_name_text(host):
    names = host.get("names") or []
    return ", ".join(names) if names else "No DNS name"


def _host_primary_label(host):
    """DNS name first when one exists, with the IP in parentheses."""
    names = host.get("names") or []
    if names:
        return f"{', '.join(names)} ({host['ip']})"
    return str(host.get("ip") or "")


def _severity_count_text(counter):
    parts = []
    for severity in SEVERITIES:
        value = int(counter.get(severity, 0) or 0)
        if value:
            parts.append(f"{value} {severity}")
    return ", ".join(parts) or "none"


def _nuclei_coverage_info(facts):
    """Return per-CVE active-template coverage rows and aggregate counts."""
    coverage = facts.get("nuclei_coverage") or {}
    raw = coverage.get("cves")
    mapping = {}
    if isinstance(raw, dict):
        mapping = raw
    elif isinstance(raw, list):
        mapping = {
            str(item.get("cve") or ""): item
            for item in raw if isinstance(item, dict)
        }
    counts = {
        "eligible": 0, "excluded": 0, "not_in_profile": 0,
        "no_template": 0, "unknown": 0,
    }
    rows = []
    for cve_row in facts.get("cve_rows") or []:
        cve = str(cve_row.get("CVE") or "")
        entry = mapping.get(cve) if isinstance(mapping.get(cve), dict) else {}
        status = str(entry.get("status") or "unknown")
        if status not in counts:
            status = "unknown"
        counts[status] += 1
        templates = entry.get("templates")
        if not isinstance(templates, list):
            templates = []
        template_ids = []
        excluded_tags = set()
        for item in templates:
            if not isinstance(item, dict):
                continue
            template_id = str(
                item.get("template_id") or item.get("file") or ""
            ).strip()
            if template_id and template_id not in template_ids:
                template_ids.append(template_id)
            for tag in item.get("excluded_by") or []:
                excluded_tags.add(str(tag))
        rows.append({
            "cve": cve,
            "severity": _sev(cve_row.get("Severity")) or "Unknown",
            "status": status,
            "template_ids": template_ids,
            "excluded_tags": sorted(excluded_tags),
        })
    return rows, counts, coverage.get("targets"), coverage.get("template_count")


def _sort_ports(ports):
    return sorted(
        {str(port).strip() for port in ports or [] if str(port).strip()},
        key=lambda value: (0, int(value)) if value.isdigit() else (1, value),
    )


def _host_observed_rows(host):
    """Group a host's observed findings by severity/title with their ports."""
    grouped = {}
    for finding in host.get("findings") or []:
        raw_title = str(finding.get("Finding") or "").strip()
        if not raw_title:
            continue
        severity = _sev(finding.get("Severity")) or "Info"
        title = FINDING_PLAIN.get(raw_title, raw_title)
        key = (severity, title)
        ports = grouped.setdefault(key, set())
        port = str(finding.get("Port") or "").strip()
        if port:
            ports.add(port)
    rows = []
    for (severity, title), ports in sorted(
        grouped.items(),
        key=lambda item: (SEVERITY_RANK.get(item[0][0], 9), item[0][1]),
    ):
        rows.append((severity, title, _sort_ports(ports)))
    return rows


def _host_cve_rows(host):
    rows = []
    for detail in host.get("cve_details", {}).values():
        rows.append({
            "cve": detail["cve"],
            "severity": detail["severity"],
            "applicability": detail.get("applicability") or "",
            "ports": _sort_ports(detail.get("ports") or []),
            "cvss": detail.get("cvss") or "",
            "plain": CVE_PLAIN.get(detail["cve"])
            or detail.get("name")
            or detail["cve"],
        })
    rows.sort(key=lambda row: (
        SEVERITY_RANK.get(row["severity"], 9), row["cve"],
    ))
    return rows


def _host_advisory_rows(host):
    rows = []
    for cve, severity in (host.get("advisories") or {}).items():
        rows.append({
            "cve": cve,
            "severity": severity,
            "plain": CVE_PLAIN.get(cve) or cve,
        })
    rows.sort(key=lambda row: (
        SEVERITY_RANK.get(row["severity"], 9), row["cve"],
    ))
    return rows


def _host_nuclei_rows(host):
    rows = []
    for row in host.get("nuclei") or []:
        severity = _sev(row.get("Severity")) or "Info"
        label = (
            str(row.get("Template_Name") or "").strip()
            or str(row.get("Template_ID") or "").strip()
            or "Nuclei match"
        )
        rows.append((severity, label, str(row.get("Port") or "").strip()))
    rows.sort(key=lambda item: (
        SEVERITY_RANK.get(item[0], 9), item[1], item[2],
    ))
    return rows


def _build_story(data, facts, styles, *, tag, asn, networks, generated_at):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether, PageBreak, Paragraph, Spacer, Table, TableStyle,
    )

    content_width = A4[0] - 28 * mm
    story = []
    year, month = _report_month(tag)
    period_label = f"{MONTH_NAMES[month - 1]} {year}"
    scope_networks = facts["scope_networks"]
    scope_text = ", ".join(str(n) for n in scope_networks) if scope_networks else "confirmed ASN prefixes"
    network_addresses = sum(n.num_addresses for n in scope_networks) if scope_networks else 0

    # Title banner.
    title_box = Table(
        [[
            Paragraph("ATTACK SURFACE ASSESSMENT &nbsp;|&nbsp; CONFIDENTIAL", styles["eyebrow"]),
            "",
        ], [
            Paragraph(f"{_esc(asn)} External Attack Surface Report", styles["title"]),
            "",
        ], [
            Paragraph(
                f"Monthly security report - {_esc(period_label)} &nbsp;|&nbsp; "
                f"scan tag {_esc(tag)}<br/>Generated {_esc(generated_at)} &nbsp;|&nbsp; "
                "authorized in-scope assessment; conservative checks only",
                styles["title_sub"],
            ),
            "",
        ]],
        colWidths=[content_width],
        hAlign="LEFT",
    )
    title_box.setStyle(TableStyle([
        ("SPAN", (0, 0), (-1, 0)),
        ("SPAN", (0, 1), (-1, 1)),
        ("SPAN", (0, 2), (-1, 2)),
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#12213F")),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (0, 0), 9),
        ("TOPPADDING", (0, 1), (0, 1), 0),
        ("TOPPADDING", (0, 2), (0, 2), 2),
        ("BOTTOMPADDING", (0, 2), (0, 2), 10),
        ("BOTTOMPADDING", (0, 0), (0, 1), 0),
    ]))
    story.append(title_box)
    story.append(Spacer(1, 7))

    # KPI cards.
    high_count = facts["findings_by_sev"].get("High", 0)
    medium_count = facts["findings_by_sev"].get("Medium", 0)
    critical_cves = facts["cve_by_sev"].get("Critical", 0)
    advisory_total = facts["advisory_cves"]
    cve_noun = "candidate" if facts["unique_cves"] == 1 else "candidates"
    candidate_label = (
        f"version-gated CVE {cve_noun} ({critical_cves} Critical)"
        + (f"; {advisory_total} unverified advisories" if advisory_total else "")
        + (
            f"; {facts['nvd_version_unique_count']} version-matched NVD CVEs"
            if facts.get("nvd_ran") else ""
        )
        + (
            f"; {facts['nvd_product_unique_count']} product-level NVD CVEs to review"
            if facts.get("nvd_ran") and facts.get("nvd_product_unique_count") else ""
        )
    )
    cards = [
        (str(facts["host_count"]), "in-scope hosts with open ports", "#12213F"),
        (str(facts["endpoint_count"]), "open endpoints (ports)", "#12213F"),
        (str(facts["high_issue_count"]),
         "top issues to fix (Critical/High)", "#B42318"),
        (str(facts["issues_total"]), "grouped issues in total", "#C2410C"),
        (str(facts["unique_cves"]), candidate_label, "#B42318"),
    ]
    # Wrap each KPI card in its own bordered table for a clean card look.
    card_gap = 4
    card_width = (content_width - 4 * card_gap) / 5
    wrapped_cards = []
    for value, label, color in cards:
        card = Table(
            [[Paragraph(f'<font color="{color}"><b>{_esc(value)}</b></font>', styles["kpi_value"])],
             [Paragraph(_esc(label), styles["kpi_label"])]],
            colWidths=[card_width],
        )
        card.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("LINEABOVE", (0, 0), (-1, 0), 2.0, colors.HexColor(color)),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (0, 0), 6),
            ("BOTTOMPADDING", (0, 0), (0, 0), 0),
            ("TOPPADDING", (0, 1), (0, 1), 0),
            ("BOTTOMPADDING", (0, 1), (0, 1), 5),
        ]))
        wrapped_cards.append(card)
    card_row = []
    card_widths = []
    for index, card in enumerate(wrapped_cards):
        if index:
            card_row.append(Spacer(card_gap, 1))
            card_widths.append(card_gap)
        card_row.append(card)
        card_widths.append(card_width)
    cards_table = Table([card_row], colWidths=card_widths, hAlign="LEFT")
    cards_table.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(cards_table)
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "Scope: only the confirmed ASN prefixes were port-scanned, probed and "
        "matched against vulnerabilities. Out-of-scope DNS answers are recorded "
        "for review only and are never contacted.", styles["small"]))
    story.append(Spacer(1, 2))

    # Executive summary.
    story.append(Paragraph("Executive summary", styles["h2"]))
    primary_hosts = sorted(
        facts["hosts"].values(), key=lambda h: (-h["score"], _ip_key(h["ip"]))
    )[:3]
    primary_text = "; ".join(
        f"{_host_primary_label(h)} - {len(h['ports'])} port(s), "
        + (
            f"{len(h['cves'])} version-gated CVE candidate"
            + ("" if len(h["cves"]) == 1 else "s")
            if h["cves"] else "no version-gated CVE candidate"
        )
        + (f", {len(h.get('advisories') or {})} unverified advisory lead(s)"
           if h.get("advisories") else "")
        for h in primary_hosts
    ) or "none identified"
    coverage_rows, coverage_counts, coverage_targets, coverage_templates = (
        _nuclei_coverage_info(facts)
    )
    has_coverage = bool(facts.get("nuclei_coverage")) and bool(coverage_rows)
    matched_stacks = _matched_stack_names(facts)
    high_cves = [
        row for row in facts["cve_rows"]
        if _sev(row.get("Severity")) in ("Critical", "High")
    ]
    priority_steps = []
    if high_cves:
        stack_suffix = (
            f" on {_join_words(matched_stacks)}" if matched_stacks else ""
        )
        cve_word = "candidate CVE" if len(high_cves) == 1 else "candidate CVEs"
        priority_steps.append(
            f"validate and patch the {len(high_cves)} Critical/High KEV "
            f"{cve_word}{stack_suffix}"
        )
    if facts["exposed_hosts"]:
        priority_steps.append(
            f"restrict exposed management/database services on "
            f"{len(facts['exposed_hosts'])} host(s) to trusted admin networks"
        )
    if facts["tls_findings"]:
        priority_steps.append("replace expired certificates and disable legacy TLS")
    if facts["web_exposure"]:
        priority_steps.append("remove exposed sensitive files or admin consoles")
    top_priority_text = "; ".join(priority_steps) or (
        "review the findings and matched KEV candidates in this report"
    )
    if facts["nuclei_ran"]:
        target_phrase = (
            f"{coverage_targets} in-scope HTTP(S) endpoint(s)"
            if coverage_targets else "the in-scope HTTP(S) endpoints"
        )
        active_summary = (
            f"<b>Active validation:</b> Nuclei ran against {target_phrase} with "
            f"KEV-tagged HTTP templates; {facts['nuclei_total']} match(es) "
            f"({facts['nuclei_by_sev'].get('Critical', 0)} Critical, "
            f"{facts['nuclei_by_sev'].get('High', 0)} High, "
            f"{facts['nuclei_by_sev'].get('Medium', 0)} Medium, "
            f"{facts['nuclei_by_sev'].get('Low', 0)} Low, "
            f"{facts['nuclei_by_sev'].get('Info', 0)} Info). "
        )
        if has_coverage:
            no_coverage = (
                coverage_counts["no_template"] + coverage_counts["not_in_profile"]
            )
            candidate_word = (
                "candidate CVE" if len(coverage_rows) == 1 else "candidate CVEs"
            )
            active_summary += (
                f"<b>Coverage is narrow:</b> of the {len(coverage_rows)} version-gated "
                f"{candidate_word}, {coverage_counts['eligible']} had an eligible "
                f"template, {coverage_counts['excluded']} had a template skipped by the "
                f"safety profile, and {no_coverage} have no eligible template. "
                + (
                    "A 0-match result therefore does not mean the hosts are patched "
                    "or safe."
                    if facts["nuclei_total"] == 0 else
                    "Matches are validation leads; template coverage is still partial."
                )
            )
        else:
            active_summary += (
                "Each match is a validation lead that still requires manual "
                "confirmation."
            )
    else:
        active_summary = (
            "<b>Active validation:</b> Nuclei template checks were not run for "
            "this scan tag (optional --nuclei flag)."
        )
    summary_bullets = [
        f"<b>Exposure:</b> {facts['host_count']} in-scope host(s) expose "
        f"{facts['endpoint_count']} open endpoint(s). The highest-risk hosts are "
        f"{primary_text}.",
        f"<b>IP names:</b> {len(facts['named_open_hosts'])} of {facts['host_count']} "
        f"open-port host(s) have a DNS name. {facts['forward_name_count']} in-scope "
        f"forward DNS name(s) resolve to {len(facts['ip_names'])} IP(s); "
        f"{facts['ptr_name_count']} reverse (PTR) name(s) exist. The remaining "
        f"{len(facts['unnamed_open_hosts'])} open-port IP(s) have no PTR or "
        "in-scope forward DNS name.",
        f"<b>Issues:</b> {facts['issues_total']} grouped issues, of which "
        f"{facts['high_issue_count']} are Critical/High. By severity: "
        f"{facts['issues_by_sev'].get('Critical', 0)} Critical, "
        f"{facts['issues_by_sev'].get('High', 0)} High, "
        f"{facts['issues_by_sev'].get('Medium', 0)} Medium, "
        f"{facts['issues_by_sev'].get('Low', 0)} Low, "
        f"{facts['issues_by_sev'].get('Info', 0)} Info. "
        "Most are observed configuration/exposure issues. "
        f"Version-gated vulnerability candidates: {facts['unique_cves']}."
        + (
            f" Unverified product-family advisories (not counted): "
            f"{facts['advisory_cves']}."
            if facts["advisory_cves"] else ""
        ),
        f"<b>Vulnerabilities:</b> {facts['raw_match_rows']} raw product-level "
        f"matches were reduced to {facts['unique_cves']} version-gated candidate "
        + ("CVE" if facts["unique_cves"] == 1 else "CVEs")
        + f" after version and component gating; {facts['advisory_cves']} "
        "product-family advisory leads remain unverified because the affected version "
        "or patch level was not observed. These are candidates, not confirmed "
        "exploits: each row states what still has to be checked.",
        f"<b>False-positive control:</b> {facts['excluded_cves']} unique CVE(s) "
        f"({facts['excluded_match_rows']} match row(s)) were excluded as not "
        "applicable because the detected version is outside the affected range or "
        "a required component is missing (for example the IIS 6.0-only CVE-2017-7269 "
        "and fixed Tomcat builds). See Appendix B for the full list.",
        *(
            [
                f"<b>Unverified advisory watchlist:</b> {facts['advisory_cves']} "
                "CVE(s) matched only at product-family level (for example ASP.NET/"
                ".NET, IIS or SQL Server) where the affected version or patch level "
                "could not be read from the outside. They are not counted as "
                "findings, scores or remediation priorities; they are listed for "
                "owner validation in the advisory section. Some are CISA KEV entries "
                "under active exploitation and are highlighted separately as not "
                "externally verifiable - do not read 'not counted' as 'not "
                "vulnerable'."
            ]
            if facts["advisory_cves"] else []
        ),
        *(
            [
                f"<b>NVD version review:</b> {facts['nvd_version_unique_count']} "
                f"unique CVE(s) matched by exact product/version CPE across "
                f"{facts['nvd_version_host_count']} host(s) "
                f"({facts['nvd_by_sev'].get('Critical', 0)} Critical, "
                f"{facts['nvd_by_sev'].get('High', 0)} High, "
                f"{facts['nvd_by_sev'].get('Medium', 0)} Medium, "
                f"{facts['nvd_by_sev'].get('Low', 0)} Low); "
                f"{len(facts['nvd_kev'])} endpoint row(s) are also in CISA KEV. "
                "This is version-based NVD matching, not exploited-only KEV matching."
            ]
            if facts["nvd_ran"] else []
        ),
        *(
            [
                f"<b>NVD product-level fallback:</b> "
                f"{facts['nvd_product_unique_count']} unique CVE(s) "
                f"({facts['nvd_product_total']} endpoint row(s) on "
                f"{facts['nvd_product_host_count']} host(s)) come from products "
                "where the exact version CPE returned nothing, so the whole "
                "product was queried. A local check against NVD's published "
                f"version ranges puts <b>{facts['nvd_product_review_unique_count']}</b> "
                "of them in range or undetermined (review list) and "
                f"<b>{facts['nvd_product_ruled_out_unique_count']}</b> out of range "
                "for the detected version (they affect other versions only and are "
                "kept in the CSV and inventory for audit). None are version-confirmed "
                "or scored; the review list is a verification checklist."
            ]
            if facts["nvd_ran"] and facts.get("nvd_product_unique_count") else []
        ),
        *(
            [
                "<b>NVD coverage gaps:</b> "
                + str(sum(
                    item["endpoints"] for item in facts["coverage_rows"]
                    if item["status"] == "version_not_exposed"
                ))
                + " endpoint(s) exposed no version, "
                + str(sum(
                    item["endpoints"] for item in facts["coverage_rows"]
                    if item["status"] == "no_cpe_mapping"
                ))
                + " had no NVD CPE mapping, and "
                + str(sum(
                    item["endpoints"] for item in facts["coverage_rows"]
                    if item["status"] == "product_not_detected"
                ))
                + " exposed no product at all. These could not be version-matched "
                "and cannot be ruled out; every entry is listed in the NVD coverage "
                "and gaps table."
            ]
            if (facts["coverage_rows"] and any(
                item["status"] != "queried_by_version"
                for item in facts["coverage_rows"]
            )) else []
        ),
        *(
            [
                f"<b>All-source CVE inventory:</b> {facts['inventory_unique_count']} "
                f"unique CVE(s) in {len(facts['inventory_rows'])} endpoint row(s), "
                f"merged from KEV, NVD, Nmap NSE and Nuclei across "
                f"{len(facts['inventory_by_host'])} host(s). The complete inventory "
                "appendix lists every CVE and the per-host counts."
            ]
            if facts["inventory_ran"] and facts["inventory_unique_count"] else []
        ),
        *(
            [
                f"<b>Exploit likelihood (EPSS):</b> FIRST EPSS scores are "
                f"available for {facts['epss_scored_count']} of "
                f"{facts['inventory_unique_count']} unique CVE(s)"
                + (
                    f" (data as of {_esc(facts['epss_date'])})"
                    if facts.get("epss_date") else ""
                )
                + f"; {facts['epss_high_count']} have EPSS >= "
                f"{EPSS_HIGH_THRESHOLD:.1f} (at least a 50% estimated chance of "
                "exploitation in the next 30 days). EPSS is a statistical estimate; "
                "CISA KEV remains the absolute priority and CVSS measures impact, "
                "not likelihood."
            ]
            if facts["epss_scored_count"] else []
        ),
        *(
            [
                f"<b>Active service checks (Nmap NSE):</b> {facts['nmap_total']} "
                f"result(s) "
                f"({facts['nmap_by_sev'].get('Medium', 0)} Medium, "
                f"{facts['nmap_by_sev'].get('Low', 0)} Low, "
                f"{facts['nmap_by_sev'].get('Info', 0)} Info). Each result is a "
                "review lead that needs manual confirmation."
            ]
            if facts["nmap_ran"] else []
        ),
        active_summary,
        f"<b>Top priorities:</b> {_esc(top_priority_text)}.",
        f"<b>Scope assurance:</b> {facts['in_scope_names']} in-scope DNS mapping record(s); "
        f"{facts['external_names']} hostname mapping(s) resolve outside {_esc(asn)} "
        "and were saved for review only - never port-scanned, probed or "
        "vulnerability-matched.",
    ]
    for bullet in summary_bullets:
        story.append(Paragraph(bullet, styles["bullet"], bulletText="-"))

    # Actively exploited product-family advisories that cannot be ruled out from
    # outside. This is deliberately prominent so a "not counted as a candidate"
    # result is never read as "not vulnerable".
    featured = [
        row for row in facts["advisory_cve_rows"]
        if str(row.get("Ransomware_Use") or "").strip().lower() == "known"
        or str(row.get("CVE") or "").upper() in ("CVE-2026-142748", "CVE-2026-105519")
    ]
    if featured:
        story.append(Spacer(1, 3))
        story.append(Paragraph(
            "Actively exploited and not externally verifiable", styles["h2"],
        ))
        story.append(Paragraph(
            "These CISA KEV entries affect the product families observed on your "
            "hosts, but the affected version/patch level cannot be read from the "
            "banner. They are <b>not ruled out</b> by this scan: they sit in the "
            "advisory watchlist because they could not be tied to a confirmed "
            "vulnerable version, which is different from being safe. Verify the "
            "installed build/patch on each host.",
            styles["small"],
        ))
        for row in featured:
            cve = str(row.get("CVE") or "")
            endpoints = [
                value.strip()
                for value in str(row.get("Affected_endpoints") or "").split(";")
                if value.strip()
            ]
            hosts = sorted({value.split(":")[0] for value in endpoints})
            ransomware = (
                " <b>Known ransomware use.</b>"
                if str(row.get("Ransomware_Use") or "").strip().lower() == "known"
                else ""
            )
            reason = str(row.get("Applicability_Reason") or "").strip()
            reason = re.sub(
                r"^the banner does not expose the patch level; verify the "
                r"installed build and whether ",
                "Confirm whether ",
                reason,
            )
            if reason:
                reason = reason[:1].upper() + reason[1:]
            story.append(Paragraph(
                f"<b>{_esc(cve)}</b> - {_esc(row.get('Vulnerability_Name') or cve)} "
                f"({_esc(row.get('Severity') or '')} "
                f"{_esc(str(row.get('CVSS') or '').strip())}). "
                f"Observed on {len(hosts)} host(s) / {len(endpoints)} endpoint(s); "
                f"KEV added {_esc(row.get('Date_Added') or 'n/a')}.{ransomware} "
                f"<i>{_esc(reason)}</i>",
                styles["bullet"], bulletText="-",
            ))
        nemesis = next(
            (row for row in featured if str(row.get("CVE")) == "CVE-2026-142748"),
            None,
        )
        if nemesis:
            nemesis_endpoints = [
                value.strip()
                for value in str(nemesis.get("Affected_endpoints") or "").split(";")
                if value.strip()
            ]
            nemesis_hosts = sorted({
                value.split(":")[0] for value in nemesis_endpoints
            })
            story.append(Spacer(1, 2))
            story.append(_callout(
                "<b>NemesIIS (CVE-2026-142748) - urgent.</b> Classic ASP.NET on "
                ".NET Framework (3.5, 4.6.2-4.7.2, 4.8, 4.8.1) allows "
                "unauthenticated remote code execution through the ASP.NET dynamic "
                "compilation pipeline. It was added to CISA KEV on 2026-12-09 and is "
                "under mass exploitation. Your scan observed classic ASP.NET on "
                f"{len(nemesis_hosts)} host(s): "
                + _esc(_short_endpoints(nemesis_hosts, 8))
                + ". The banner exposes the CLR version (4.0.30319), which is shared "
                "by all .NET Framework 4.x builds, so the patch level cannot be "
                "determined remotely. If the December 2026 .NET Framework "
                "cumulative update is not installed, these hosts are affected. "
                "Confirm the installed build on each host, for example in "
                "PowerShell:<br/><font face='Courier'>Get-ItemProperty "
                "'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' "
                "| Select-Object Version, Release</font><br/>and compare the release "
                "against the Microsoft advisory (and confirm the December 2026 "
                "update is present). Until that is done, treat these hosts as at "
                "risk and consider virtual patching, WAF rules and request "
                "filtering.",
                styles, width=content_width,
            ))
        story.append(Spacer(1, 4))

    # Scope and method.
    story.append(Paragraph("Scope, method and data quality", styles["h2"]))
    excluded_ids = {str(row.get("CVE") or "") for row in facts["excluded_cve_rows"]}
    data_notes = []
    if "CVE-2017-7269" in excluded_ids:
        data_notes.append(
            "CVE-2017-7269 was excluded: it is specific to IIS 6.0 on Windows "
            "Server 2003 R2 and the scan detected newer IIS builds."
        )
    if "CVE-2020-0618" in excluded_ids:
        data_notes.append(
            "CVE-2020-0618 was excluded: it requires SQL Server Reporting "
            "Services, which was not detected behind the open SQL Server port."
        )
    if facts["nuclei_ran"]:
        active_method = (
            "<b>Active validation (optional):</b> Nuclei was run only against "
            "in-scope HTTP(S) endpoints using KEV-tagged HTTP templates. The "
            "conservative profile excludes fuzzing, DoS, brute-force, OAST/"
            "interactsh, headless, file, code, SSRF and default-login tags, disables "
            "redirects, disables OAST interaction and omits request/response bodies. "
            "Matches are validation leads, not proof of exploitability."
        )
    else:
        active_method = (
            "<b>Active validation:</b> Nuclei template checks were not run for "
            "this scan tag."
        )
    method_bullets = [
        f"<b>Authorized scope:</b> {_esc(asn)} - {_esc(scope_text)}"
        + (f" ({network_addresses} IPv4 address(es))." if network_addresses else "."),
        "<b>Checks performed:</b> port discovery, service/version detection, TLS "
        "certificate and protocol checks, one HTTP GET for sensitive paths and admin "
        "consoles, OPTIONS method discovery (with one read-only TRACE request only "
        "when TRACE is advertised, to confirm it), and single read-only protocol "
        "probes for Redis, Memcached, Docker, Elasticsearch, CouchDB, etcd, Kubelet, "
        "Kubernetes, VNC, SSH and SMB.",
        "<b>Defensive only:</b> no credential attacks, brute force or destructive "
        "actions were used. Active template checks are limited to the conservative "
        "profile below and require manual confirmation. WAF/EDR testing requires "
        "separate authorization.",
        active_method,
        "<b>Vulnerability source:</b> CISA Known Exploited Vulnerabilities (KEV) with "
        "NVD CVSS scores. KEV has no version ranges, so matches are first treated as "
        "candidates, then separated into two groups. <b>Version-gated candidates</b> "
        "are matches where the banner exposed a version that could be checked against "
        "the affected range (for example Tomcat 9.0.91); only these are counted as "
        "vulnerability candidates. <b>Product-family advisories</b> are matches where "
        "only the product or technology family was observed and the affected version "
        "or patch level could not be read from outside (for example ASP.NET/.NET, IIS "
        "or SQL Server); they are listed separately as unverified and are not counted. "
        "Matches ruled out by version/component gating are in Appendix B.",
        "<b>Verification status:</b> <i>Applicable</i> means the detected version is "
        "inside the published affected range; <i>Needs validation</i> means the "
        "version is inside the range but a configuration prerequisite cannot be "
        "confirmed from outside (for example a write-enabled Default Servlet). Only "
        "version-gated candidates appear in the issue counts and remediation "
        "priorities; product-family advisories are never scored as findings.",
    ]
    if data_notes:
        method_bullets.append(
            "<b>Data quality note:</b> " + " ".join(_esc(note) for note in data_notes)
        )
    if facts["nmap_ran"]:
        method_bullets.append(
            "<b>Active service checks (Nmap NSE):</b> Nmap ran its vulnerability "
            "script category (<font face='Courier'>vuln and not dos</font>) against "
            "the in-scope open ports. Raw script output, including the "
            "<font face='Courier'>vulners</font> version-to-CVE mapping, is a review "
            "lead that still needs manual confirmation."
        )
    if facts["nvd_ran"]:
        method_bullets.append(
            "<b>NVD version review:</b> each detected product/version pair is mapped "
            "to a CPE and matched against <b>all</b> NVD CVEs whose published version "
            "range contains it (recent CVEs and non-KEV entries included). This is a "
            "separate, broader review than the KEV candidate list and is not used for "
            "host scoring. Where the exact version CPE returns no CVE, the whole "
            "product is queried as a fallback and labelled product-level "
            "(not version-confirmed). Products with no exposed version, no CPE "
            "mapping, or no detected product are listed as coverage gaps and cannot "
            "be ruled out from the outside."
        )
    for bullet in method_bullets:
        story.append(Paragraph(bullet, styles["bullet"], bulletText="-"))

    # Unified issue overview.
    story.append(Paragraph("Issues at a glance", styles["h2"]))
    story.append(_callout(
        "<b>One list, three kinds of issue.</b> "
        "<b>Observed</b> = something the scan saw directly on the system, such as an "
        "open Telnet port, a missing security header or an expired certificate. "
        "<b>Vulnerability</b> = a known exploited software flaw where the observed "
        "version falls inside the published affected range; a configuration "
        "prerequisite may still need confirmation. <b>Active check</b> = a match "
        "from the optional Nuclei KEV-tagged HTTP templates, which is a validation "
        "lead rather than proof of compromise. Product-family advisory leads that "
        "could not be tied to an affected version are kept in a separate, clearly "
        "labelled watchlist and are not counted here.",
        styles, width=content_width,
    ))
    story.append(Spacer(1, 4))
    overview = _table(
        ["Severity", "Observed issues", "Vulnerability candidates",
         "Active template hits"],
        [
            [_sev_markup(severity),
             str(facts["observed_by_sev"].get(severity, 0)),
             str(facts["software_by_sev"].get(severity, 0)),
             str(facts["active_by_sev"].get(severity, 0))]
            for severity in SEVERITIES
        ] + [[
            _Markup("<b>Total</b>"),
            _Markup(f"<b>{sum(facts['observed_by_sev'].values())}</b>"),
            _Markup(f"<b>{sum(facts['software_by_sev'].values())}</b>"),
            _Markup(f"<b>{sum(facts['active_by_sev'].values())}</b>"),
        ]],
        [28 * mm, 36 * mm, 42 * mm, 36 * mm], styles, repeat=False,
    )
    story.append(overview)
    story.append(Spacer(1, 6))

    # Unified, plain-language issue list.
    story.append(Paragraph("All issues, highest priority first", styles["h2"]))
    story.append(Paragraph(
        "One row per issue type, grouped across endpoints and sorted by severity. "
        "'Where' shows the number of affected endpoints with examples. "
        "'Vulnerability' rows are software flaws that still need the stated "
        "confirmation; 'Observed' rows were seen directly; 'Active check' rows are "
        "Nuclei KEV-template hits that need manual validation. Technical details are "
        "in the server-by-server section and the appendices.",
        styles["small"],
    ))
    issue_rows = []
    for issue in facts["issues"]:
        kind_color = TYPE_COLORS.get(issue["kind"], "#475569")
        kind_cell = _Markup(
            f'<font color="{kind_color}"><b>{_esc(issue["kind"])}</b></font>'
        )
        detail = str(issue.get("detail") or "").strip()
        if issue["kind"] in ("Vulnerability", "Active check") and detail:
            title_cell = _Markup(
                f"{_esc(issue['title'])}<br/><i>{_esc(detail)}</i>"
            )
        else:
            title_cell = _esc(issue["title"])
        where = _Markup(
            f"{issue['endpoint_count']} endpoint(s)"
            + (
                f"<br/><i>{_esc(_short_endpoints(issue['endpoints'], 3))}</i>"
                if issue["endpoints"] else ""
            )
        )
        issue_rows.append([
            _sev_markup(issue["severity"]),
            kind_cell,
            title_cell,
            where,
            _esc(issue["action"] or "-"),
        ])
    story.append(_table(
        ["Severity", "Type", "Issue", "Where", "What to do"],
        issue_rows,
        [15 * mm, 22 * mm, 42 * mm, 34 * mm, 69 * mm],
        styles, cell_style="table_cell_small",
    ))

    # Hosts.
    story.append(Paragraph("Hosts to review first", styles["h3"]))
    story.append(Paragraph(
        "One row per host, highest-risk first (plus the broadest service host and "
        "the host(s) serving Tomcat). DNS names are shown first where available, "
        "with the IP underneath. The counts are the number of observed findings and "
        "version-gated candidate CVEs recorded for each server, broken down by "
        "severity; product-family advisory leads are counted separately as an "
        "unverified watchlist and do not affect the ranking.", styles["small"],
    ))
    ranked_hosts = sorted(
        facts["hosts"].values(), key=lambda h: (-h["score"], _ip_key(h["ip"]))
    )
    review_hosts = list(ranked_hosts[:8])
    seen_hosts = {host["ip"] for host in review_hosts}

    def include_host(candidate):
        if candidate and candidate["ip"] not in seen_hosts:
            review_hosts.append(candidate)
            seen_hosts.add(candidate["ip"])

    broadest_hosts = sorted(
        facts["hosts"].values(),
        key=lambda h: (-len(h["ports"]), -h["score"], _ip_key(h["ip"])),
    )
    if broadest_hosts:
        include_host(broadest_hosts[0])
    tomcat_hosts = [
        host for host in ranked_hosts
        if any("tomcat" in str(tech).lower() for tech in host["technologies"])
    ]
    if tomcat_hosts:
        include_host(tomcat_hosts[0])
    review_hosts.sort(key=lambda h: (-h["score"], _ip_key(h["ip"])))

    host_rows = []
    for host in review_hosts:
        names = host.get("names") or []
        if names:
            server_html = f"<b>{_esc(', '.join(names))}</b><br/>{_esc(host['ip'])}"
        else:
            server_html = f"<b>{_esc(host['ip'])}</b><br/><i>No DNS name</i>"
        server_html += (
            f"<br/><i>Ports ({len(host['ports'])}): "
            + _esc(", ".join(host["ports"]) or "none") + "</i>"
        )
        sev_counts = host["finding_counts"]
        cve_counts = Counter(host["cves"].values())
        nuclei_counts = host.get("nuclei_counts") or {}
        active_total = sum(int(value or 0) for value in nuclei_counts.values())
        advisory_total = len(host.get("advisories") or {})
        counts_html = (
            f"<b>Observed ({sum(sev_counts.values())}):</b> "
            f"{_esc(_severity_count_text(sev_counts))}<br/>"
            f"<b>CVE candidates ({len(host['cves'])}):</b> "
            f"{_esc(_severity_count_text(cve_counts))}<br/>"
            f"<b>Active hits:</b> {active_total}"
        )
        if advisory_total:
            counts_html += (
                f"<br/><b>Advisory watchlist:</b> {advisory_total} "
                "<i>(unverified, not counted)</i>"
            )
        candidates = []
        for cve, severity in host["cves"].items():
            label = CVE_PLAIN.get(cve) or cve
            candidates.append((
                SEVERITY_RANK.get(severity, 9),
                _sev(severity) or "Unknown",
                f"{label} ({cve})",
            ))
        for finding in host["findings"]:
            severity = _sev(finding.get("Severity"))
            raw_title = str(finding.get("Finding") or "")
            label = FINDING_PLAIN.get(raw_title, raw_title)
            if label:
                candidates.append((
                    SEVERITY_RANK.get(severity, 9),
                    severity or "Info",
                    label,
                ))
        for row in host["nuclei"]:
            severity = _sev(row.get("Severity")) or "Info"
            label = (
                str(row.get("Template_Name") or "").strip()
                or str(row.get("Template_ID") or "").strip()
                or "Nuclei match"
            )
            candidates.append((
                SEVERITY_RANK.get(severity, 9),
                severity,
                f"{label} (active)",
            ))
        unique_items = []
        seen_labels = set()
        for rank, severity, label in sorted(candidates, key=lambda item: (item[0], item[2])):
            key = (severity, label)
            if key in seen_labels:
                continue
            seen_labels.add(key)
            unique_items.append((severity, label))
        if unique_items:
            top_problems_html = "<br/>".join(
                f'<font color="{SEVERITY_COLORS.get(sev, "#475569")}">'
                f"<b>{_esc(sev)}</b></font> {_esc(label)}"
                for sev, label in unique_items[:3]
            )
            if len(unique_items) > 3:
                top_problems_html += (
                    f"<br/><i>+{len(unique_items) - 3} more issue(s)</i>"
                )
        else:
            top_problems_html = "<i>None recorded</i>"
        host_rows.append([
            _Markup(server_html),
            _Markup(counts_html),
            _Markup(top_problems_html),
        ])
    story.append(_table(
        ["Server (DNS name / IP, open ports)", "Issues by type and count",
         "Top problems"],
        host_rows, [56 * mm, 52 * mm, 74 * mm],
        styles, cell_style="table_cell_small",
    ))
    story.append(Spacer(1, 3))

    # IP -> DNS name mapping.
    story.append(Paragraph("IP addresses and DNS names", styles["h2"]))
    story.append(Paragraph(
        "Reverse DNS (PTR) and in-scope forward DNS records were collected with "
        f"Iranian public resolvers where possible. {len(facts['ip_names'])} IP(s) "
        f"have at least one DNS name: {facts['forward_name_count']} forward name(s) "
        f"and {facts['ptr_name_count']} PTR name(s). "
        f"{len(facts['named_open_hosts'])} of the {facts['host_count']} open-port "
        "host(s) appear in this table; open ports are shown for context. Out-of-scope "
        "DNS answers are excluded from this table.",
        styles["small"],
    ))
    if facts["ip_names"]:
        name_rows = []
        for row in facts["ip_names"]:
            name_rows.append([
                _Markup(f"<b>{_esc(row['ip'])}</b>"),
                "; ".join(row["names"]),
                row["source"],
                ", ".join(row["ports"]) if row["ports"] else "None observed",
            ])
        story.append(_table(
            ["IP address", "DNS name(s)", "Name source", "Open ports"],
            name_rows, [28 * mm, 76 * mm, 30 * mm, 48 * mm],
            styles, cell_style="table_cell_small",
        ))
    else:
        story.append(Paragraph(
            "No in-scope IP had a reverse or forward DNS name in this scan.",
            styles["small"],
        ))
    if facts["unnamed_open_hosts"]:
        story.append(Spacer(1, 3))
        story.append(Paragraph(
            f"<b>{len(facts['unnamed_open_hosts'])} open-port IP(s) have no PTR or "
            "in-scope forward DNS name:</b> "
            + ", ".join(_esc(ip) for ip in facts["unnamed_open_hosts"]),
            styles["small"],
        ))
    story.append(Spacer(1, 4))

    # Priority attack paths.
    paths = _build_attack_paths(data, facts)
    story.append(Paragraph("How an attacker could chain these issues", styles["h2"]))
    story.append(Paragraph(
        "The paths below translate the observed exposure into concrete attack "
        "scenarios. They are risk hypotheses derived from banners, findings and "
        "KEV/NVD data - not proof that an exploit succeeded. No manual exploitation "
        "was attempted.", styles["small"],
    ))
    for path in paths:
        story.append(KeepTogether([
            _path_box(path, styles, content_width),
            Spacer(1, 4),
        ]))

    # Technical backing for the vulnerability issues above.
    story.append(Paragraph("Vulnerability candidates in detail (KEV/NVD)", styles["h2"]))
    story.append(Paragraph(
        "Technical backing for the 'Vulnerability' rows above. One row per unique "
        "version-gated candidate CVE; product-family advisory leads are in the "
        "watchlist section, and candidates that fail version/component gating are in "
        "Appendix B with the reason. <b>Applicable</b>: detected version is inside "
        "the published affected range. <b>Needs validation</b>: the detected version "
        "is inside the range but a configuration prerequisite must be confirmed. No "
        "manual exploitation was attempted, so even Applicable rows still need the "
        "stated verification.",
        styles["small"],
    ))
    vuln_table_rows = []
    for row in facts["cve_rows"]:
        cve = str(row.get("CVE") or "")
        severity = _sev(row.get("Severity")) or "Unknown"
        cvss = str(row.get("CVSS") or "").strip()
        ransomware = str(row.get("Ransomware_Use") or "").strip()
        kev_added = str(row.get("Date_Added") or "").strip()
        cve_markup = f"<b>{_esc(cve)}</b>"
        if ransomware.lower() == "known":
            cve_markup += '<br/><font color="#B42318"><b>Ransomware: Known</b></font>'
        if kev_added:
            cve_markup += f"<br/><i>KEV {_esc(kev_added)}</i>"
        status_cell = _status_markup(row.get("Applicability") or "Needs validation")
        sev_cell = _Markup(
            f"{_sev_markup(severity)}<br/>{_esc(cvss) if cvss else 'n/a'}"
        )
        affected = _endpoint_count_text(row)
        products = str(row.get("Products") or "").strip() or "not reported"
        confidence = str(row.get("Confidence") or "").strip()
        confidence = confidence.replace("; ", " / ")
        basis = str(row.get("Match_Basis") or "").strip()
        if "observed" in basis.lower():
            product_cell = _Markup(
                f"{_esc(products)}<br/><i>technology match ({_esc(confidence)})</i>"
            )
        elif confidence:
            product_cell = _Markup(
                f"{_esc(products)}<br/><i>product match ({_esc(confidence)})</i>"
            )
        else:
            product_cell = products
        vuln_table_rows.append([
            _Markup(cve_markup), status_cell, sev_cell, affected, product_cell,
            _cve_verification(row),
        ])
    story.append(_table(
        ["CVE", "Status", "Severity / CVSS", "Endpoints", "Matched product",
         "Why it applies and what to verify"],
        vuln_table_rows,
        [27 * mm, 20 * mm, 15 * mm, 18 * mm, 28 * mm, 74 * mm],
        styles, cell_style="table_cell_small",
    ))

    # Unverified product-family advisory watchlist (not counted as findings).
    if facts["advisory_cve_rows"]:
        story.append(Paragraph(
            "Unverified product-family advisory watchlist (not counted)",
            styles["h2"],
        ))
        story.append(Paragraph(
            f"These {facts['advisory_cves']} CVE(s) matched an observed product or "
            "technology family (for example ASP.NET/.NET, IIS or SQL Server) but the "
            "affected version or patch level could not be read from the outside. "
            "They are listed so an owner can verify them, but they are not counted "
            "as issues, version-gated candidates, scores or remediation priorities. "
            "A match here is not evidence that the installed build is vulnerable - "
            "and, importantly, it is not evidence that it is safe either: entries "
            "flagged above as actively exploited and not externally verifiable stay "
            "open until the patch level is confirmed on the host.",
            styles["small"],
        ))
        advisory_rows = []
        for row in facts["advisory_cve_rows"]:
            cve = str(row.get("CVE") or "")
            severity = _sev(row.get("Severity")) or "Unknown"
            cvss = str(row.get("CVSS") or "").strip()
            products = str(row.get("Products") or "").strip() or "not reported"
            reason = str(row.get("Applicability_Reason") or "").strip()
            advisory_rows.append([
                _Markup(f"<b>{_esc(cve)}</b>"),
                _Markup(
                    f"{_sev_markup(severity)}<br/>{_esc(cvss) if cvss else 'n/a'}"
                ),
                _endpoint_count_text(row),
                _esc(products),
                _esc(reason or _cve_verification(row)),
            ])
        story.append(_table(
            ["CVE", "Severity / CVSS", "Endpoints", "Matched product",
             "Why it is unverified and what to check"],
            advisory_rows,
            [31 * mm, 15 * mm, 16 * mm, 29 * mm, 91 * mm],
            styles, cell_style="table_cell_small",
        ))
        story.append(Spacer(1, 5))

    # Version-based CVE review from the NVD (all CVEs, not just KEV).
    if facts["nvd_ran"]:
        story.append(Paragraph("Version-based CVE review (NVD, all CVEs)", styles["h2"]))
        story.append(Paragraph(
            "Unlike the KEV section above, this section matches each detected "
            "product/version pair to its CPE and asks NVD for every non-rejected CVE "
            "whose published version range contains that version (recent CVEs "
            "included). A match means the installed version is in the affected "
            "range, but a specific build/backport can still be fixed, so treat each "
            "row as a candidate to confirm. When the exact version CPE returns "
            "nothing, the whole product is queried as a <b>product-level "
            "fallback</b>; each fallback row is then checked locally against NVD's "
            "published <font face='Courier'>cpeMatch</font> version ranges "
            "(<b>Version_Range_Check</b>: in range, out of range, unknown or not "
            "applicable). The report separates rows that may apply to the detected "
            "version from rows that affect other versions only, while keeping every "
            "row in the CSV and all-source inventory for audit. Fallback rows are "
            "labelled 'not version-confirmed', are never scored, and remain a "
            "verification checklist. The complete machine-readable list is in "
            "<font face='Courier'>nvd_matches_&lt;tag&gt;.csv</font>. None of these "
            "counts are used for host scoring or remediation priorities.",
            styles["small"],
        ))
        nvd_counts = facts["nvd_by_sev"]
        story.append(Paragraph(
            f"<b>{facts['nvd_version_unique_count']}</b> unique CVE(s) version-matched "
            f"{facts['nvd_version_total']} endpoint row(s) across "
            f"{facts['nvd_version_host_count']} host(s): "
            f"{nvd_counts.get('Critical', 0)} Critical, "
            f"{nvd_counts.get('High', 0)} High, "
            f"{nvd_counts.get('Medium', 0)} Medium, "
            f"{nvd_counts.get('Low', 0)} Low. "
            f"{len(facts['nvd_kev'])} endpoint row(s) are also in CISA KEV."
            + (
                f" In addition, <b>{facts['nvd_product_unique_count']}</b> unique "
                f"CVE(s) in {facts['nvd_product_total']} endpoint row(s) come from "
                "the product-level fallback (not version-confirmed). The local "
                "NVD range check puts "
                f"<b>{facts['nvd_product_review_unique_count']}</b> in range or "
                "undetermined (review list; "
                f"{facts['nvd_product_review_by_sev'].get('Critical', 0)} Critical, "
                f"{facts['nvd_product_review_by_sev'].get('High', 0)} High) and "
                f"<b>{facts['nvd_product_ruled_out_unique_count']}</b> out of range "
                "for the detected version (they affect other versions only)."
                if facts["nvd_product_unique_count"] else ""
            ),
            styles["small"],
        ))

        # Per-endpoint inventory: IP, port, product/version, evidence, CVE counts.
        inventory = {}
        for row in facts["nvd_rows"]:
            is_product_level = (
                str(row.get("Evidence_Level") or "").strip().lower() == "product"
            )
            if is_product_level:
                evidence_key = (
                    "product_out" if _range_ruled_out(row) else "product_review"
                )
            else:
                evidence_key = "version"
            key = (
                str(row.get("IP") or ""), str(row.get("Port") or ""),
                str(row.get("Product") or ""), str(row.get("Version") or ""),
                evidence_key,
            )
            entry = inventory.setdefault(key, {"cves": set(), "kev": set(), "top": []})
            cve = str(row.get("CVE") or "")
            entry["cves"].add(cve)
            if str(row.get("KEV") or "").lower() == "yes":
                entry["kev"].add(cve)
            entry["top"].append((row.get("CVSS") or "0", cve))
        inventory_rows = []
        for (ip, port, product, version, level), entry in sorted(
            inventory.items(),
            key=lambda item: (-len(item[1]["cves"]), item[0][0], item[0][1]),
        )[:60]:
            top = sorted(
                entry["top"], key=lambda pair: -_num(pair[0], -1.0)
            )[:6]
            top_text = ", ".join(cve for _, cve in top)
            if len(entry["cves"]) > len(top):
                top_text += f" (+{len(entry['cves']) - len(top)} more)"
            host = facts["hosts"].get(ip)
            label = _host_primary_label(host) if host else ip
            inventory_rows.append([
                _Markup(f"<b>{_esc(label)}</b><br/>{_esc(port)}"),
                _esc(" ".join(part for part in (product, version) if part) or "unknown"),
                {
                    "version": "Version-matched",
                    "product_review": "Product-level (in range/unknown)",
                    "product_out": "Product-level (out of range)",
                }.get(level, level),
                str(len(entry["cves"])),
                str(len(entry["kev"])) if entry["kev"] else "-",
                _esc(top_text or "-"),
            ])
        if inventory_rows:
            story.append(_table(
                ["Server (IP) / port", "Detected product / version",
                 "Evidence", "CVE count", "KEV", "Top CVEs by CVSS"],
                inventory_rows,
                [35 * mm, 31 * mm, 30 * mm, 12 * mm, 9 * mm, 63 * mm],
                styles, cell_style="table_cell_small",
            ))

        # Detailed table for high-impact CVEs (CVSS >= 7 or KEV).
        detail = sorted(
            (
                row for row in facts["nvd_version_unique"].values()
                if _num(row.get("CVSS"), 0.0) >= 7.0
                or str(row.get("KEV") or "").lower() == "yes"
            ),
            key=lambda row: (
                -_num(row.get("CVSS"), -1.0), str(row.get("CVE") or "")
            ),
        )
        if detail:
            story.append(Spacer(1, 3))
            story.append(Paragraph(
                "High-impact version matches (CVSS 7.0+ or CISA KEV)", styles["h3"],
            ))
            detail_rows = []
            for row in detail[:80]:
                cve = str(row.get("CVE") or "")
                severity = _sev(row.get("Severity")) or "Unknown"
                cvss = str(row.get("CVSS") or "").strip()
                kev = "Yes" if str(row.get("KEV") or "").lower() == "yes" else "-"
                endpoints = sorted(
                    f"{item.get('IP')}:{item.get('Port')}"
                    for item in facts["nvd_version_rows"]
                    if str(item.get("CVE") or "") == cve
                )
                products = sorted({
                    " ".join(part for part in (
                        str(item.get("Product") or ""), str(item.get("Version") or "")
                    ) if part).strip()
                    for item in facts["nvd_version_rows"]
                    if str(item.get("CVE") or "") == cve
                })
                detail_rows.append([
                    _Markup(f"<b>{_esc(cve)}</b>"),
                    _Markup(f"{_sev_markup(severity)}<br/>{_esc(cvss) if cvss else 'n/a'}"),
                    kev,
                    _epss_cell(cve, facts),
                    _esc(_short_endpoints(endpoints, 4)),
                    _esc(_short_values(products, 3)),
                    _esc(str(row.get("Description") or "")[:220]),
                ])
            story.append(_table(
                ["CVE", "Severity / CVSS", "KEV", "EPSS", "Affected endpoints",
                 "Detected product / version", "Summary"],
                detail_rows,
                [26 * mm, 16 * mm, 9 * mm, 14 * mm, 33 * mm, 35 * mm, 49 * mm],
                styles, cell_style="table_cell_small",
            ))
            if len(detail) > 80:
                story.append(Paragraph(
                    f"{len(detail) - 80} additional high-impact match(es) are in "
                    "the NVD CSV.", styles["small"],
                ))
        # Product-level fallback: not version-confirmed, kept separate.
        if facts["nvd_product_rows"]:
            story.append(Spacer(1, 3))
            story.append(Paragraph(
                "Product-level fallback matches (not version-confirmed)",
                styles["h3"],
            ))
            story.append(Paragraph(
                "For these products the exact version CPE query returned no NVD "
                "CVE, so the whole product was queried instead. Every fallback row "
                "is checked locally against NVD's own <font face='Courier'>cpeMatch"
                "</font> version ranges for the detected version. <b>To review</b> "
                "means the detected version falls inside a published range, or the "
                "range is undetermined (for example NVD lists the product with no "
                "version, '-'). <b>Out of range</b> means the published ranges "
                "exclude the detected version, so the CVE applies to other versions "
                "only (for example the IIS 6.0-only CVE-2017-7269 against IIS "
                "10.0). Out-of-range rows stay in the CSV and all-source inventory "
                "for audit but are not a review priority. Neither bucket is "
                "version-confirmed or scored - confirm the installed build and "
                "patch level before acting.",
                styles["small"],
            ))
            story.append(Paragraph(
                f"<b>{facts['nvd_product_review_unique_count']}</b> unique fallback "
                "CVE(s) are in the review bucket "
                f"({facts['nvd_product_review_by_sev'].get('Critical', 0)} Critical, "
                f"{facts['nvd_product_review_by_sev'].get('High', 0)} High, "
                f"{facts['nvd_product_review_by_sev'].get('Medium', 0)} Medium, "
                f"{facts['nvd_product_review_by_sev'].get('Low', 0)} Low) and "
                f"<b>{facts['nvd_product_ruled_out_unique_count']}</b> are out of "
                "range for the detected version (other versions only).",
                styles["small"],
            ))
            groups = {}
            for row in facts["nvd_product_rows"]:
                key = (
                    str(row.get("Product") or "unknown"),
                    str(row.get("Version") or ""),
                )
                entry = groups.setdefault(key, {
                    "endpoints": set(), "cves": {},
                })
                entry["endpoints"].add(f"{row.get('IP')}:{row.get('Port')}")
                cve = str(row.get("CVE") or "")
                if cve:
                    existing = entry["cves"].get(cve)
                    if existing is None or (
                        nvd_match.range_status_priority(_range_check(row))
                        < nvd_match.range_status_priority(_range_check(existing))
                        or (
                            _range_check(row) == _range_check(existing)
                            and _num(row.get("CVSS"), -1.0)
                            > _num(existing.get("CVSS"), -1.0)
                        )
                    ):
                        entry["cves"][cve] = row
            group_rows = []
            for (product, version), entry in sorted(
                groups.items(),
                key=lambda item: (
                    -sum(
                        1 for row in item[1]["cves"].values()
                        if not _range_ruled_out(row)
                    ),
                    -sum(
                        1 for row in item[1]["cves"].values()
                        if not _range_ruled_out(row)
                        and _sev(row.get("Severity")) == "Critical"
                    ),
                    -len(item[1]["endpoints"]),
                    item[0][0],
                ),
            ):
                cves = list(entry["cves"].values())
                review = [row for row in cves if not _range_ruled_out(row)]
                ruled_out = [row for row in cves if _range_ruled_out(row)]
                review.sort(key=lambda row: (
                    nvd_match.range_status_priority(_range_check(row)),
                    SEVERITY_RANK.get(_sev(row.get("Severity")), 9),
                    -_num(row.get("CVSS"), -1.0),
                    -_num(row.get("EPSS"), -1.0),
                    str(row.get("CVE") or ""),
                ))
                top = review[:8]
                top_parts = []
                for row in top:
                    status = _range_check(row)
                    status_text = (
                        "in range" if status == "in_range" else "range unknown"
                    )
                    epss_info = _epss_lookup(row.get("CVE"), facts)
                    epss_text = (
                        f"; EPSS {epss_info['epss']:.3f}" if epss_info else ""
                    )
                    top_parts.append(
                        f"{row.get('CVE')} ({_num(row.get('CVSS'), 0.0):.1f}; "
                        f"{status_text}{epss_text})"
                    )
                if top_parts:
                    top_text = ", ".join(top_parts)
                    if len(review) > len(top):
                        top_text += f" (+{len(review) - len(top)} more in CSV)"
                else:
                    top_text = (
                        "none in range or undetermined for "
                        f"{version or 'this version'}; all {len(ruled_out)} "
                        "fallback CVE(s) affect other versions only"
                    )
                label = " ".join(part for part in (product, version) if part)
                group_rows.append([
                    _Markup(f"<b>{_esc(label)}</b>"),
                    str(len(entry["endpoints"])),
                    str(len(cves)),
                    f"{len(review)} / {len(ruled_out)}",
                    _esc(top_text),
                ])
            story.append(_table(
                ["Detected product / version", "Endpoints", "Unique CVEs",
                 "Review / out of range", "Top CVEs to review (CVSS; range; EPSS)"],
                group_rows,
                [31 * mm, 18 * mm, 15 * mm, 21 * mm, 97 * mm],
                styles, cell_style="table_cell_small",
            ))

        if facts["coverage_rows"]:
            story.append(Spacer(1, 3))
            story.append(Paragraph("NVD coverage and gaps", styles["h3"]))
            story.append(Paragraph(
                "Every in-scope detected product/version entry is listed here so "
                "nothing is silently skipped. <b>Version-matched</b>: a CPE mapping "
                "and version existed and NVD returned CVEs. <b>Queried, no CVE</b>: "
                "queried at version and product level with no result. <b>GAP - no "
                "version</b>, <b>GAP - no CPE mapping</b> and <b>GAP - no product "
                "detected</b>: the service could not be matched to NVD at all. A "
                "gap is <b>not</b> a clean result - it means the CVE status of "
                "those endpoints cannot be ruled out from the outside and their "
                "version/patch level must be confirmed manually. Where a fallback "
                "found CVEs, the outcome and note show how many are in range or "
                "undetermined versus out of range for the detected version.",
                styles["small"],
            ))
            gap_endpoints = {
                status: sum(
                    item["endpoints"] for item in facts["coverage_rows"]
                    if item["status"] == status
                )
                for status in (
                    "version_not_exposed", "no_cpe_mapping",
                    "product_not_detected",
                )
            }
            story.append(Paragraph(
                f"<b>{len(facts['coverage_rows'])}</b> product/version entries: "
                f"{sum(1 for item in facts['coverage_rows'] if item['status'] == 'queried_by_version')} "
                f"queried by version; gaps cover "
                f"{gap_endpoints['version_not_exposed']} endpoint(s) with no version, "
                f"{gap_endpoints['no_cpe_mapping']} endpoint(s) with no CPE mapping, "
                f"{gap_endpoints['product_not_detected']} endpoint(s) with no product "
                "detected.",
                styles["small"],
            ))
            status_label = {
                "queried_by_version": "Queried",
                "version_not_exposed": "GAP - no version",
                "no_cpe_mapping": "GAP - no CPE mapping",
                "product_not_detected": "GAP - no product detected",
            }
            coverage_table = []
            for item in facts["coverage_rows"][:80]:
                outcome = status_label.get(item["status"], item["status"])
                if item["status"] == "queried_by_version":
                    if item["version_cve_count"]:
                        outcome = "Version-matched"
                    elif item["product_cve_count"]:
                        review_count = item.get(
                            "product_review_count", item["product_cve_count"]
                        )
                        if review_count:
                            outcome = (
                                f"No version match; {review_count} fallback "
                                "CVE(s) to review"
                            )
                        else:
                            outcome = (
                                "No version match; fallback out of range"
                            )
                    else:
                        outcome = "Queried; no CVE found"
                product = item["product"] or "(no product detected)"
                coverage_table.append([
                    _esc(product),
                    _esc(item["version"] or "-"),
                    _esc(outcome),
                    str(item["endpoints"]),
                    str(item["version_cve_count"]) if item["version_cve_count"] else "-",
                    str(item["product_cve_count"]) if item["product_cve_count"] else "-",
                    _esc(str(item.get("note") or "")[:180]),
                ])
            story.append(_table(
                ["Detected product", "Version", "Outcome", "Endpoints",
                 "Version CVEs", "Product CVEs", "Coverage note"],
                coverage_table,
                [31 * mm, 14 * mm, 36 * mm, 18 * mm, 15 * mm, 15 * mm, 53 * mm],
                styles, cell_style="table_cell_small",
            ))
            if len(facts["coverage_rows"]) > 80:
                story.append(Paragraph(
                    f"{len(facts['coverage_rows']) - 80} additional coverage "
                    "entry(ies) are not shown.", styles["small"],
                ))
        story.append(Spacer(1, 5))

    # Active Nmap NSE service checks.
    if facts["nmap_ran"]:
        story.append(Paragraph("Active service checks (Nmap NSE)", styles["h2"]))
        story.append(Paragraph(
            "Nmap ran its vulnerability script category against the in-scope open "
            "ports, excluding denial-of-service scripts. Results below are raw "
            "script output; each is a review lead. The <font face='Courier'>vulners"
            "</font> script maps the detected version to a CVE list, and the "
            "<font face='Courier'>http-vuln-*</font>/<font face='Courier'>ssl-*"
            "</font> scripts probe specific conditions.",
            styles["small"],
        ))
        nmap_counts = facts["nmap_by_sev"]
        story.append(Paragraph(
            f"{facts['nmap_total']} script result(s): "
            f"{nmap_counts.get('Medium', 0)} Medium, "
            f"{nmap_counts.get('Low', 0)} Low, {nmap_counts.get('Info', 0)} Info.",
            styles["small"],
        ))
        nmap_rows = []
        for row in facts["nmap_rows"]:
            nmap_rows.append([
                _Markup(
                    f"<b>{_esc(row.get('IP'))}</b><br/>"
                    f"{_esc(row.get('Port') or '')}"
                ),
                _esc(str(row.get("Script_ID") or "")),
                _Markup(_sev_markup(row.get("Severity"))),
                _esc(str(row.get("Confidence") or "")),
                _esc(str(row.get("CVEs") or "")[:120]),
                _esc(str(row.get("Output") or "")[:600]),
            ])
        story.append(_table(
            ["Endpoint", "NSE script", "Severity", "Confidence",
             "CVEs in output", "Raw output (truncated)"],
            nmap_rows,
            [17 * mm, 29 * mm, 12 * mm, 20 * mm, 30 * mm, 73 * mm],
            styles, cell_style="table_cell_small",
        ))
        story.append(Spacer(1, 5))

    # Complete, merged CVE inventory across every source.
    if facts["inventory_ran"]:
        story.append(Paragraph("Complete CVE inventory (all sources)", styles["h2"]))
        story.append(Paragraph(
            "Every CVE the assessment touched, from every source, merged into one "
            "list so nothing is missed: CISA KEV version-gated candidates and "
            "product-family advisories, NVD version and product-level matches, CVEs "
            "named in Nmap NSE output, and Nuclei template CVEs. One row per "
            "endpoint/CVE with the union of sources, the highest severity/CVSS "
            "seen, a KEV flag, the FIRST EPSS exploit-likelihood score and (for "
            "product-level NVD rows) the local range check. The table below lists "
            "every unique CVE ordered by evidence strength (version-matched, "
            "product-level in range/unknown, family-level, then out-of-range "
            "product-level rows kept for audit), then by severity; Evidence shows "
            "the strongest source (version-matched, product-level in range / range "
            "unknown / out of range, or family-level unverified). CISA KEV rows "
            "ruled Not applicable are excluded here and listed with reasons in "
            "Appendix B. KEV marks confirmed "
            "exploitation; EPSS estimates the 30-day probability of exploitation "
            "(with its percentile below); CVSS measures impact, not likelihood. "
            "Review KEV and high EPSS/high CVSS rows first, then use the "
            "product/family rows as verification checklists. 'Nh / Ne' means N "
            "hosts / N listed endpoints (including out-of-range audit rows; the "
            "range check takes precedence for the detected version). "
            "Per-endpoint detail and titles are in "
            "<font face='Courier'>cve_inventory_&lt;tag&gt;.csv</font>.",
            styles["small"],
        ))
        inv_sev = facts["inventory_by_sev"]
        if facts["epss_scored_count"]:
            epss_note = (
                f" EPSS scored {facts['epss_scored_count']} of "
                f"{facts['inventory_unique_count']} unique CVE(s); "
                f"{facts['epss_high_count']} have EPSS >= "
                f"{EPSS_HIGH_THRESHOLD:.1f}"
                + (
                    f" (data as of {_esc(facts['epss_date'])})."
                    if facts.get("epss_date") else "."
                )
            )
        else:
            epss_note = " EPSS scores were not available for this run."
        story.append(Paragraph(
            f"<b>{facts['inventory_unique_count']}</b> unique CVE(s), "
            f"{len(facts['inventory_rows'])} endpoint row(s), "
            f"{len(facts['inventory_by_host'])} host(s). "
            f"Sources: "
            + _esc(", ".join(
                f"{name} ({count})"
                for name, count in sorted(
                    facts["inventory_sources"].items(), key=lambda kv: -kv[1]
                )
            ))
            + f". Severity (endpoint rows): {inv_sev.get('Critical', 0)} Critical, "
            f"{inv_sev.get('High', 0)} High, {inv_sev.get('Medium', 0)} Medium, "
            f"{inv_sev.get('Low', 0)} Low."
            + epss_note,
            styles["small"],
        ))
        level_labels = {
            "version": "version", "product": "product (unverified)",
            "family": "family (unverified)", "unknown": "lead",
        }
        inventory_table = []
        for row in sorted(
            facts["inventory_unique"].values(),
            key=lambda item: (
                _inventory_evidence_rank(item),
                0 if str(item.get("KEV") or "").strip() == "Yes" else 1,
                SEVERITY_RANK.get(_sev(item.get("Severity")), 9),
                -_num(item.get("CVSS"), -1.0),
                str(item.get("CVE") or ""),
            ),
        ):
            cve = str(row.get("CVE") or "")
            endpoints = sorted(
                f"{item.get('IP')}:{item.get('Port')}"
                for item in facts["inventory_rows"]
                if str(item.get("CVE") or "") == cve
            )
            hosts = sorted({value.split(":")[0] for value in endpoints})
            level = str(row.get("Evidence_Level") or "unknown").strip().lower()
            if level == "product":
                range_check = str(row.get("Range_Check") or "").strip().lower()
                evidence_label = {
                    "in_range": "product (in range)",
                    "unknown": "product (range unknown)",
                    "": "product (range unknown)",
                    "out_of_range": "product (out of range)",
                    "not_applicable": "product (not applicable)",
                }.get(range_check, f"product ({range_check})")
            else:
                evidence_label = level_labels.get(level, level)
            inventory_table.append([
                _Markup(f"<b>{_esc(cve)}</b>"),
                _Markup(
                    f"{_sev_markup(row.get('Severity'))} "
                    f"{_esc(str(row.get('CVSS') or '').strip() or 'n/a')}"
                ),
                "Yes" if str(row.get("KEV") or "").strip() == "Yes" else "-",
                _epss_cell(cve, facts),
                _esc(evidence_label),
                _esc(str(row.get("Sources") or "-")),
                _esc(f"{len(hosts)}h / {len(endpoints)}e"),
            ])
        story.append(_table(
            ["CVE", "Severity / CVSS", "KEV", "EPSS", "Evidence", "Source(s)",
             "Listed"],
            inventory_table,
            [27 * mm, 20 * mm, 9 * mm, 17 * mm, 27 * mm, 60 * mm, 22 * mm],
            styles, cell_style="table_cell_small",
        ))
        story.append(Spacer(1, 4))
        story.append(Paragraph("CVE count per host (all sources)", styles["h3"]))
        host_rows = []
        for ip, cves in sorted(
            facts["inventory_by_host"].items(),
            key=lambda item: (-len(item[1]), _ip_key(item[0])),
        ):
            kev_count = sum(
                1 for row in facts["inventory_rows"]
                if str(row.get("IP") or "") == ip
                and str(row.get("KEV") or "").strip() == "Yes"
            )
            host = facts["hosts"].get(ip)
            label = _host_primary_label(host) if host else ip
            source_names = sorted({
                source.strip()
                for row in facts["inventory_rows"]
                if str(row.get("IP") or "") == ip
                for source in str(row.get("Sources") or "").split(";")
                if source.strip()
            })
            host_rows.append([
                _Markup(f"<b>{_esc(label)}</b>"),
                str(len(cves)),
                str(kev_count) if kev_count else "-",
                _esc(", ".join(source_names)),
                _esc(_short_endpoints(
                    sorted(
                        f"{row.get('IP')}:{row.get('Port')}"
                        for row in facts["inventory_rows"]
                        if str(row.get("IP") or "") == ip
                    ),
                    4,
                )),
            ])
        story.append(_table(
            ["Host", "Unique CVEs", "KEV", "Sources", "Example endpoints"],
            host_rows,
            [44 * mm, 22 * mm, 12 * mm, 46 * mm, 42 * mm],
            styles, cell_style="table_cell_small",
        ))
        story.append(Spacer(1, 5))

    # Server-by-server details.
    story.append(Paragraph("Server-by-server findings and vulnerabilities", styles["h2"]))
    story.append(Paragraph(
        "Every in-scope host with an open port is listed below, highest-risk first. "
        "For each server the table shows its DNS name(s), open ports, directly "
        "observed issues, version-gated vulnerability candidates and any active "
        "Nuclei matches. Unverified product-family advisory leads are summarised as "
        "a watchlist line so they are visible without being counted as findings. "
        "'None observed' / 'No candidate CVE' means that class of issue was not "
        "reported for that server in this run.",
        styles["small"],
    ))
    server_rows = []
    for host in sorted(
        facts["hosts"].values(), key=lambda h: (-h["score"], _ip_key(h["ip"]))
    ):
        if not host["ports"]:
            continue
        names = host.get("names") or []
        if names:
            server_cell = _Markup(
                f"<b>{_esc(', '.join(names))}</b><br/>{_esc(host['ip'])}"
                + "<br/><i>Ports: "
                + _esc(", ".join(host["ports"]) if host["ports"] else "none")
                + "</i>"
            )
        else:
            server_cell = _Markup(
                f"<b>{_esc(host['ip'])}</b><br/><i>No DNS name</i>"
                + "<br/><i>Ports: "
                + _esc(", ".join(host["ports"]) if host["ports"] else "none")
                + "</i>"
            )
        observed = _host_observed_rows(host)
        if observed:
            observed_html = "<br/>".join(
                f'<font color="{SEVERITY_COLORS.get(sev, "#475569")}">'
                f"<b>{_esc(sev)}</b></font> {_esc(title)}"
                + (f" <i>({_esc(', '.join(ports))})</i>" if ports else "")
                for sev, title, ports in observed
            )
        else:
            observed_html = "<i>None observed</i>"
        cves = _host_cve_rows(host)
        if cves:
            cve_lines = []
            for row in cves:
                status = row["applicability"] or "Needs validation"
                cvss = f" CVSS {row['cvss']}" if row["cvss"] else ""
                cve_lines.append(
                    f'<font color="{SEVERITY_COLORS.get(row["severity"], "#475569")}">'
                    f'<b>{_esc(row["severity"])}</b></font> '
                    f"{_esc(row['plain'])} ({_esc(row['cve'])}){_esc(cvss)} "
                    f"<i>- {_esc(status)}</i>"
                    + (
                        f" <i>({_esc(', '.join(row['ports']))})</i>"
                        if row["ports"] else ""
                    )
                )
            cve_html = "<br/>".join(cve_lines)
        else:
            cve_html = "<i>No version-gated candidate</i>"
        advisories = _host_advisory_rows(host)
        if advisories:
            advisory_ids = ", ".join(row["cve"] for row in advisories)
            cve_html += (
                f"<br/><i>Advisory watchlist ({len(advisories)}, unverified): "
                f"{_esc(advisory_ids)}</i>"
            )
        nuclei_host_rows = _host_nuclei_rows(host)
        if nuclei_host_rows:
            active_html = "<br/>".join(
                f'<font color="{SEVERITY_COLORS.get(sev, "#475569")}">'
                f"<b>{_esc(sev)}</b></font> {_esc(label)}"
                + (f" <i>({_esc(port)})</i>" if port else "")
                for sev, label, port in nuclei_host_rows
            )
        else:
            active_html = (
                "<i>No matches</i>" if facts["nuclei_ran"] else "<i>Not run</i>"
            )
        nvd_version_host = facts["nvd_version_by_host"].get(host["ip"]) or set()
        nvd_product_host = facts["nvd_product_by_host"].get(host["ip"]) or set()
        nvd_product_review = (
            facts.get("nvd_product_review_by_host", {}).get(host["ip"]) or set()
        )
        nvd_product_ruled_out = (
            facts.get("nvd_product_ruled_out_by_host", {}).get(host["ip"]) or set()
        )
        if nvd_version_host:
            cve_html += (
                f"<br/><i>NVD version-matched CVEs: {len(nvd_version_host)} "
                "(not scored; see NVD section)</i>"
            )
        if nvd_product_review:
            cve_html += (
                f"<br/><i>NVD product-level CVEs to review: "
                f"{len(nvd_product_review)} (range in/unknown; not "
                "version-confirmed)</i>"
            )
        if nvd_product_ruled_out:
            cve_html += (
                f"<br/><i>NVD product-level out of range for detected version: "
                f"{len(nvd_product_ruled_out)} (other versions only; see CSV)</i>"
            )
        elif nvd_product_host and not nvd_product_review:
            cve_html += (
                f"<br/><i>NVD product-level CVEs: {len(nvd_product_host)} "
                "(not version-confirmed)</i>"
            )
        inventory_host = facts["inventory_by_host"].get(host["ip"]) or set()
        if inventory_host:
            cve_html += (
                f"<br/><i>All-source CVEs: {len(inventory_host)} "
                "(merged inventory)</i>"
            )
        nmap_host = facts["nmap_by_host"].get(host["ip"]) or []
        if nmap_host:
            nmap_medium = sum(
                1 for row in nmap_host if row.get("Severity") == "Medium"
            )
            active_html += (
                f"<br/><i>Nmap NSE: {len(nmap_host)} result(s)"
                + (f", {nmap_medium} Medium" if nmap_medium else "")
                + "</i>"
            )
        server_rows.append([
            server_cell, _Markup(observed_html), _Markup(cve_html),
            _Markup(active_html),
        ])
    story.append(_table(
        ["Server (DNS name, IP, open ports)", "Observed issues",
         "Vulnerability candidates", "Active check"],
        server_rows,
        [42 * mm, 52 * mm, 62 * mm, 26 * mm],
        styles, cell_style="table_cell_small",
    ))
    story.append(Spacer(1, 5))

    # Active template validation results.
    if facts["nuclei_ran"] or facts["nuclei_total"]:
        story.append(Paragraph(
            "Active HTTP validation (Nuclei KEV templates)", styles["h2"]
        ))
        story.append(Paragraph(
            "Nuclei was run only against in-scope HTTP(S) endpoints listed in the "
            "inventory, with CISA KEV-tagged HTTP templates under a conservative "
            "profile: fuzzing, DoS, brute-force, OAST/interactsh, headless, file, "
            "code, SSRF and default-login tags are excluded, redirects are disabled "
            "and request/response bodies are omitted. A match is a validation lead, "
            "not proof of compromise; confirm each result manually before treating it "
            "as exploitable.",
            styles["small"],
        ))
        meta_bits = []
        if coverage_targets:
            meta_bits.append(f"{coverage_targets} in-scope HTTP(S) endpoint(s)")
        if coverage_templates:
            meta_bits.append(
                f"{coverage_templates} HTTP template(s) loaded in the active profile"
            )
        if facts["nuclei_ran"]:
            meta_bits.append(f"{facts['nuclei_total']} match(es) returned")
        if meta_bits:
            coverage_meta = facts.get("nuclei_coverage") or {}
            profile_tags = ", ".join(coverage_meta.get("tags") or ["kev"])
            excluded_tags_text = ", ".join(coverage_meta.get("excluded_tags") or [])
            story.append(Spacer(1, 2))
            story.append(_callout(
                "<b>What ran:</b> " + _esc("; ".join(meta_bits)) + ". "
                "Profile: tag(s) <b>" + _esc(profile_tags or "kev")
                + "</b>; excluded tags: "
                + _esc(excluded_tags_text or "not recorded") + ".",
                styles,
            ))
            story.append(Spacer(1, 3))
        if facts["nuclei_rows"]:
            active_rows = []
            for row in facts["nuclei_rows"]:
                severity = _sev(row.get("Severity")) or "Info"
                template_id = str(row.get("Template_ID") or "").strip()
                template = (
                    str(row.get("Template_Name") or "").strip() or template_id or "-"
                )
                evidence_parts = []
                if template_id:
                    evidence_parts.append(template_id)
                matcher = str(row.get("Matcher_Name") or "").strip()
                if matcher:
                    evidence_parts.append("matcher: " + matcher)
                extracted = str(row.get("Extracted_Results") or "").strip()
                if extracted:
                    evidence_parts.append(extracted[:160])
                matched_at = str(row.get("Matched_At") or "").strip()
                if matched_at:
                    evidence_parts.append(matched_at)
                action = str(row.get("Remediation") or "").strip()
                if not action:
                    reference = str(row.get("Reference") or "").strip()
                    action = (
                        "Confirm manually and remediate per: " + reference[:120]
                        if reference
                        else "Confirm the finding manually and remediate."
                    )
                active_rows.append([
                    _sev_markup(severity),
                    _esc(f"{row.get('IP')}:{row.get('Port')}"),
                    template,
                    "; ".join(evidence_parts) or "-",
                    action,
                ])
            story.append(_table(
                ["Severity", "Endpoint", "Template", "Evidence", "What to do"],
                active_rows,
                [15 * mm, 27 * mm, 38 * mm, 56 * mm, 46 * mm],
                styles, cell_style="table_cell_small",
            ))
        else:
            story.append(Paragraph(
                "No Nuclei template matched any in-scope endpoint in this scan.",
                styles["small"],
            ))
        if has_coverage:
            no_coverage = (
                coverage_counts["no_template"] + coverage_counts["not_in_profile"]
            )
            story.append(Spacer(1, 4))
            story.append(Paragraph(
                "Why the active check found nothing"
                if facts["nuclei_total"] == 0
                else "Active template coverage for the version-gated candidate CVEs",
                styles["h3"],
            ))
            if facts["nuclei_total"] == 0:
                lead = (
                    "<b>0 active matches is not proof that these servers are safe.</b> "
                )
            else:
                lead = (
                    "<b>Active matches are validation leads, not full coverage.</b> "
                )
            story.append(Paragraph(
                lead
                + f"Of the {len(coverage_rows)} version-gated "
                + ("candidate CVE" if len(coverage_rows) == 1 else "candidate CVEs")
                + f", {coverage_counts['eligible']} had an eligible template included "
                f"in the active scan, {coverage_counts['excluded']} had a template that "
                f"was skipped by the safety profile, and {no_coverage} have no "
                "eligible template at all. Nuclei only tests the specific exploit "
                "pattern encoded in each template; it does not read installed patch "
                "levels, and the KEV-tagged HTTP subset covers only a small fraction "
                "of known CVEs. The version-gated candidates in this report remain "
                "open until the actual builds and prerequisites are verified. The "
                "product-family advisories in the watchlist are not included in this "
                "active coverage because no affected version was observed.",
                styles["small"],
            ))
            coverage_table_rows = []
            for item in coverage_rows:
                status = item["status"]
                template_ids = item["template_ids"]
                template_text = ", ".join(template_ids)
                if status == "eligible":
                    status_text = "Template ran"
                    outcome = (
                        f"The {template_text or 'Nuclei'} template was included in "
                        "the active KEV profile and returned no match."
                        if facts["nuclei_total"] == 0 else
                        f"The {template_text or 'Nuclei'} template was included in "
                        "the active KEV profile; see results above."
                    )
                elif status == "excluded":
                    status_text = "Skipped (safety)"
                    tags_text = ", ".join(item["excluded_tags"]) or "intrusive"
                    outcome = (
                        f"The {template_text or 'Nuclei'} template exists but was "
                        "excluded by the conservative profile "
                        f"(safety tag(s): {tags_text}); intrusive templates may "
                        "upload files or change server state, so they are not run "
                        "automatically."
                    )
                elif status == "not_in_profile":
                    status_text = "Not in profile"
                    outcome = (
                        "A template exists but it is not tagged for the selected "
                        "active profile."
                    )
                elif status == "no_template":
                    status_text = "No template"
                    outcome = (
                        "No Nuclei template for this CVE exists in the selected "
                        "templates repository."
                    )
                else:
                    status_text = "Unknown"
                    outcome = (
                        "Template coverage metadata is not available for this CVE."
                    )
                coverage_table_rows.append([
                    _Markup(f"<b>{_esc(item['cve'])}</b>"),
                    _Markup(_sev_markup(item["severity"])),
                    _esc(status_text),
                    _esc(outcome),
                ])
            story.append(_table(
                ["Version-gated candidate CVE", "Severity", "Template coverage",
                 "What happened in the active scan"],
                coverage_table_rows,
                [32 * mm, 15 * mm, 25 * mm, 110 * mm],
                styles, cell_style="table_cell_small",
            ))
        story.append(Spacer(1, 5))

    # Recommendations.
    story.append(Paragraph("Recommended remediation plan", styles["h2"]))
    immediate = []
    top_issue_titles = [
        f"{issue['title']} ({issue['endpoint_count']} endpoint(s))"
        for issue in facts["issues"]
        if issue["severity"] in ("Critical", "High")
    ][:5]
    if top_issue_titles:
        immediate.append(
            f"Fix the {facts['high_issue_count']} Critical/High issue type(s) first: "
            + "; ".join(top_issue_titles) + "."
        )
    if high_cves:
        top_ids = [str(row.get("CVE") or "") for row in high_cves[:6]]
        stack_text = _join_words(matched_stacks) if matched_stacks else "affected software"
        suffix = (
            f" (+{len(high_cves) - len(top_ids)} more)"
            if len(high_cves) > len(top_ids) else ""
        )
        immediate.append(
            f"Validate and patch the {len(high_cves)} Critical/High version-gated KEV "
            + ("candidate" if len(high_cves) == 1 else "candidates")
            + f" affecting {stack_text}: " + ", ".join(top_ids) + suffix +
            ". Confirm the installed build and the configuration prerequisite stated "
            "in the issue detail before treating the candidate as exploitable."
        )
    nemesis_open = any(
        str(row.get("CVE") or "") == "CVE-2026-142748"
        for row in facts["advisory_cve_rows"]
    )
    if nemesis_open:
        immediate.append(
            "NemesIIS (CVE-2026-142748): treat every host exposing classic ASP.NET "
            "as potentially affected until the December 2026 .NET Framework update "
            "is confirmed installed. Verify the .NET Framework build (for example "
            "the NDP\\v4\\Full Release value), apply the update, and use WAF/virtual "
            "patching until then."
        )
    if facts["exposed_findings"]:
        exposed_names = sorted({
            str(f.get("Finding") or "").strip()
            for f in facts["exposed_findings"]
            if str(f.get("Finding") or "").strip()
        })
        clear_text = any(
            word in name.lower()
            for name in exposed_names
            for word in ("telnet", "ftp", "ldap")
        )
        immediate.append(
            "Restrict the exposed management/database services to trusted admin "
            f"networks (VPN/bastion): {_short_values(exposed_names, 6)}."
            + (
                " Rotate credentials that may have crossed clear-text services "
                "(Telnet/FTP/LDAP) and disable legacy remote administration where possible."
                if clear_text else ""
            )
        )
    if facts["tls_findings"]:
        immediate.append(
            "Replace expired or self-signed certificates and disable legacy TLS "
            "1.0/1.1 on internet-facing services; terminate TLS on a centrally "
            "managed proxy where possible."
        )
    if any(
        str(f.get("Finding") or "") == "HTTP TRACE method enabled"
        for f in data["findings"]
    ):
        immediate.append(
            "Disable HTTP TRACE where it was confirmed enabled at the web server or "
            "reverse-proxy layer."
        )
    if not immediate:
        immediate.append(
            "Review the findings and matched KEV candidates in this report and assign "
            "owners for validation."
        )
    if facts["cve_rows"]:
        short_term = [
            "Confirm or close every version-gated candidate against the vendor "
            "advisory; the observed version being in range is not proof that the "
            "configuration prerequisite is present."
        ]
    else:
        short_term = []
    if facts["advisory_cve_rows"]:
        short_term.append(
            f"Verify the {facts['advisory_cves']} unverified product-family advisory "
            "lead(s) by recording the actual runtime/application build and patch "
            "level; they are not counted as findings until an affected version is "
            "confirmed."
        )
    special_notes = []
    if "CVE-2017-7269" in excluded_ids:
        special_notes.append(
            "CVE-2017-7269 (excluded; IIS 6.0 / Server 2003 R2-only) should be "
            "re-opened only if that legacy build is actually in production"
        )
    if "CVE-2020-0618" in excluded_ids:
        special_notes.append(
            "CVE-2020-0618 (excluded; requires SQL Server Reporting Services) "
            "should be re-opened only if SSRS is confirmed present"
        )
    if special_notes:
        short_term.append("Re-check excluded matches only on new version evidence: " + "; ".join(special_notes) + ".")
    short_term.extend([
        "Review Appendix B for the excluded matches and confirm the detected "
        "versions are complete enough to trust the exclusions.",
        "Remove software version disclosure (X-Powered-By, X-AspNet-Version, "
        "X-AspNetMvc-Version, verbose Server headers), disable unused HTTP methods, "
        "and add the missing security headers centrally.",
        "Require SMB signing, replace Telnet/FTP/LDAP clear-text administration "
        "with encrypted alternatives, and enforce MFA on remote administration "
        "where supported.",
        "Review VNC, remote-desktop and database authentication settings; use "
        "strong unique passwords and network allow-lists.",
    ])
    ninety_days = [
        "Segment internet-facing web servers, database servers and management "
        "services into separate network zones with deny-by-default ACLs.",
        "Retire unsupported legacy platforms (for example IIS 7.5/8.5 and old .NET "
        "Framework builds) and establish a recurring patch SLA plus this monthly "
        "attack-surface review.",
        "Retain and review authentication, WAF and database logs for indicators "
        "of exploitation or credential stuffing.",
    ]
    for heading, items in (
        ("Immediate (0-7 days)", immediate),
        ("Short term (30 days)", short_term),
        ("Structural (90 days)", ninety_days),
    ):
        story.append(Paragraph(heading, styles["h3"]))
        for index, text in enumerate(items, 1):
            story.append(Paragraph(_esc(text), styles["bullet"], bulletText=f"{index}."))

    # Appendix: full endpoint inventory.
    story.append(PageBreak())
    story.append(Paragraph("Appendix A - Full open endpoint inventory", styles["h2"]))
    story.append(Paragraph(
        "All in-scope open endpoints observed during the scan, sorted by IP and "
        "port, with the DNS name(s) mapped to each IP. Severity is the highest "
        "observed finding or version-gated candidate rating for that endpoint.",
        styles["small"],
    ))
    inventory_rows = []
    for row in sorted(
        data["ports"],
        key=lambda r: (_ip_key(r.get("IP")), int(r.get("Port")) if str(r.get("Port") or "").isdigit() else 0),
    ):
        product = " ".join(part for part in (
            str(row.get("Product") or "").strip(), str(row.get("Version") or "").strip()
        ) if part) or "-"
        service = str(row.get("Service") or "-").strip()
        port = str(row.get("Port") or "").strip()
        host_entry = facts["hosts"].get(str(row.get("IP") or ""))
        severity, issue = _endpoint_candidate_summary(host_entry, port)
        inventory_rows.append([
            str(row.get("IP") or ""),
            _host_name_text(host_entry) if host_entry else "No DNS name",
            port, service, product,
            _sev_markup(severity) if severity else "-",
            issue,
        ])
    story.append(_table(
        ["IP", "Server name(s)", "Port", "Service", "Product / version",
         "Severity", "Top finding / CVE"],
        inventory_rows,
        [20 * mm, 39 * mm, 9 * mm, 16 * mm, 34 * mm, 15 * mm, 49 * mm],
        styles, cell_style="table_cell_small",
    ))
    story.append(Spacer(1, 6))
    story.append(_callout(
        "<b>How to use this report:</b> the executive summary and the issue list are "
        "written for management; the vulnerability detail section and Appendix A are "
        "the technical backing. 'Observed' issues were seen directly, while "
        "'Vulnerability' rows are software candidates that still need the stated "
        "verification. Ruled-out matches are listed in Appendix B so the decision is "
        "auditable. Findings come from single, non-invasive checks; absence of a "
        "finding does not prove absence of a weakness.",
        styles, width=content_width,
    ))

    # Appendix B: matches excluded by version/component gating.
    story.append(PageBreak())
    story.append(Paragraph(
        "Appendix B - Excluded as not applicable to the detected versions", styles["h2"]
    ))
    story.append(Paragraph(
        "These product-level KEV matches were ruled out by the detected version or "
        "a missing prerequisite. They are not counted as vulnerabilities above, but "
        "they are kept here so the exclusion decision can be reviewed.",
        styles["small"],
    ))
    excluded_rows = []
    for row in facts["excluded_cve_rows"]:
        cve = str(row.get("CVE") or "")
        severity = _sev(row.get("Severity")) or "Unknown"
        cvss = str(row.get("CVSS") or "").strip()
        kev_added = str(row.get("Date_Added") or "").strip()
        cve_markup = f"<b>{_esc(cve)}</b>"
        if kev_added:
            cve_markup += f"<br/><i>KEV {_esc(kev_added)}</i>"
        products = str(row.get("Products") or "").strip() or "not reported"
        reason = str(row.get("Applicability_Reason") or "").strip() or _cve_verification(row)
        excluded_rows.append([
            _Markup(cve_markup),
            _Markup(f"{_sev_markup(severity)}<br/>{_esc(cvss) if cvss else 'n/a'}"),
            _endpoint_count_text(row),
            _esc(products),
            _esc(reason),
        ])
    if excluded_rows:
        story.append(_table(
            ["CVE", "Severity / CVSS", "Endpoints", "Matched product", "Why it was excluded"],
            excluded_rows,
            [28 * mm, 16 * mm, 17 * mm, 30 * mm, 91 * mm],
            styles, cell_style="table_cell_small",
        ))
    else:
        story.append(Paragraph(
            "No matches were excluded in this report.", styles["small"]
        ))

    return story


def build_report(reports_dir, tag, asn, networks=None, output_path=None, generated_at=None,
                 previous_tag=None, drift_enabled=True, notify_url=None):
    """Generate the PDF report from CSV data and return the output path.

    When ``drift_enabled`` is true, a snapshot for ``tag`` is written and
    compared with ``previous_tag`` (or the latest earlier tag for the same
    ASN); the PDF includes the comparison. ``notify_url`` additionally sends
    one JSON webhook after the PDF has been written.
    """
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import mm
        from reportlab.platypus import BaseDocTemplate, PageTemplate, Frame
    except ImportError as exc:  # pragma: no cover - dependency error path
        raise RuntimeError(
            "reportlab is required for the PDF report. Run: "
            ".venv/bin/pip install -r requirements.txt"
        ) from exc

    reports_dir = Path(reports_dir)
    output_path = Path(output_path) if output_path else default_report_path(reports_dir, tag, asn)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = load_report_data(reports_dir, tag)
    scope_networks = _normalize_networks(networks)
    validate_scope(data, scope_networks)
    facts = build_facts(data, scope_networks)
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    drift = {}
    if drift_enabled:
        drift = drift_mod.build_drift(reports_dir, tag, previous_tag=previous_tag)
    data["drift"] = drift
    facts["drift"] = drift

    try:
        from src import assessment as _assessment
    except ImportError:  # pragma: no cover - script execution from src/
        import assessment as _assessment

    report_path = _assessment.build_assessment_pdf(
        data, facts, tag=tag, asn=asn, networks=scope_networks,
        generated_at=generated_at, output_path=output_path,
    )
    if notify_url:
        result = notify.notify_after_report(
            notify_url, facts, drift=drift, tag=tag, asn=asn,
            report_path=report_path, token=os.getenv("NOTIFY_WEBHOOK_TOKEN") or None,
        )
        data["notification"] = {key: value for key, value in result.items() if key != "payload"}
        if result.get("ok"):
            print(f"[+] Webhook notification delivered (HTTP {result.get('status')})", file=sys.stderr)
        else:
            print(f"[!] Webhook notification failed: {result.get('error')}", file=sys.stderr)
    return report_path


def parse_cidrs(text):
    if not text:
        return []
    return [
        ipaddress.ip_network(part.strip(), strict=False)
        for part in str(text).split(",") if part.strip()
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build one consolidated PDF attack-surface report from a scan tag"
    )
    parser.add_argument("--tag", required=True, help="Scan tag, for example AS62367_20261224_162034")
    parser.add_argument("--asn", default="AS62367", help="ASN label shown in the report")
    parser.add_argument("--cidrs", help="Comma-separated confirmed scope prefixes for the report")
    parser.add_argument("--reports-dir", default=str(DEFAULT_REPORTS), help="Directory containing scan reports")
    parser.add_argument("--output", help="Output PDF path")
    parser.add_argument("--previous-tag", help="Compare with this earlier scan tag (default: latest earlier tag for the ASN)")
    parser.add_argument("--no-drift", action="store_true", help="Do not write snapshot/drift JSON or compare with a previous scan")
    parser.add_argument("--notify-webhook", help="POST one JSON summary to this webhook after building the PDF (or NOTIFY_WEBHOOK_URL)")
    args = parser.parse_args(argv)

    asn = args.asn.upper()
    if not asn.startswith("AS"):
        asn = "AS" + asn

    try:
        import reportlab  # noqa: F401
    except ImportError:
        print(
            "reportlab is required. Run: .venv/bin/pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 1

    try:
        path = build_report(
            Path(args.reports_dir), args.tag, asn,
            networks=parse_cidrs(args.cidrs), output_path=args.output,
            previous_tag=args.previous_tag, drift_enabled=not args.no_drift,
            notify_url=args.notify_webhook or os.getenv("NOTIFY_WEBHOOK_URL") or None,
        )
    except Exception as exc:
        print(f"[!] Report generation failed: {exc}", file=sys.stderr)
        return 1

    print(f"[+] PDF report: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
