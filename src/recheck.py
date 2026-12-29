"""Fast new-CVE impact check against an existing scan inventory.

ScopeSentry's "when new vulnerabilities emerge, check the concerned
components" workflow is implemented here without any new scanning: one or
more CVE IDs are read from NVD (cached in the same ``nvd_cpe_cache.json``),
the CVE's CPE match criteria and version ranges are evaluated locally against
the Product/Version pairs already recorded in ``scan_report_<tag>.csv``, and
the affected endpoints are written to a CSV.

The result is a prioritisation aid: a CPE match means the recorded version is
in the published range, not that the CVE is exploitable on that host. Rows
whose version range cannot be evaluated are kept with
``Version_Range_Check=unknown`` for manual validation. Endpoints without a
CPE mapping remain unassessable and are counted in the summary.
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    from src import nvd_match
except ImportError:  # executed directly as src/recheck.py
    import nvd_match

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS = ROOT / "reports"
DEFAULT_STATE = ROOT / "state"

RECHECK_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "CVE",
    "Severity", "CVSS", "CVSS_Vector", "KEV", "Version_Range_Check",
    "Evidence_Basis", "Description", "Reference",
]
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _networks(networks):
    if not networks:
        return []
    return [
        network if hasattr(network, "num_addresses")
        else ipaddress.ip_network(str(network), strict=False)
        for network in networks
    ]


def _in_scope(ip, networks):
    if not networks:
        return True
    return nvd_match._in_scope(ip, networks)


def load_scan_rows(path):
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Scan inventory not found: {path}")
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def normalize_cve_ids(values):
    ids = []
    for value in values or []:
        for part in re.split(r"[\s,;]+", str(value or "").strip()):
            cve = part.strip().upper()
            if not cve:
                continue
            if not _CVE_RE.match(cve):
                raise ValueError(f"Invalid CVE ID: {part}")
            if cve not in ids:
                ids.append(cve)
    return ids


def fetch_cve(cve_id, cache_path=None, api_key=None, timeout=30, sleep=time.sleep):
    """Return the parsed NVD entry for one CVE ID, using the NVD cache."""
    cve_id = cve_id.strip().upper()
    payload = nvd_match._fetch_query(
        f"cve:{cve_id}", "cveId", cve_id, api_key=api_key,
        cache_path=cache_path, timeout=timeout, sleep=sleep,
    )
    for vulnerability in payload.get("vulnerabilities") or []:
        entry = nvd_match.parse_cve(vulnerability)
        if entry and entry["CVE"] == cve_id and entry["VulnStatus"].lower() != "rejected":
            return entry
    return None


def match_cve_to_endpoints(entry, rows, networks=None, kev_ids=None):
    """Evaluate one parsed NVD CVE against in-scope scan rows."""
    kev_ids = {str(cve).strip().upper() for cve in (kev_ids or set())}
    networks = _networks(networks)
    cpe_matches = entry.get("_CPE_Match") or []
    matches = []
    total = assessable = unmapped = 0

    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _in_scope(ip, networks):
            continue
        total += 1
        product = str(row.get("Product") or "").strip()
        version = str(row.get("Version") or "").strip()
        pairs = nvd_match.product_pairs(product)
        if not pairs or not nvd_match.normalize_version(version) or not cpe_matches:
            unmapped += 1
            continue
        assessable += 1
        statuses = []
        for vendor, cpe_product in pairs:
            status = nvd_match.evaluate_version_range(
                cpe_matches, vendor, cpe_product, version
            )
            if status == "in_range":
                statuses = ["in_range"]
                break
            if status == "unknown":
                statuses.append("unknown")
        if not statuses:
            continue
        status = "in_range" if "in_range" in statuses else "unknown"
        basis = (
            "recheck: recorded version falls within an NVD CPE match range"
            if status == "in_range" else
            "recheck: NVD CPE range is undetermined; validate the installed build manually"
        )
        matches.append({
            "IP": ip,
            "Port": str(row.get("Port") or "").strip(),
            "Protocol": str(row.get("Protocol") or "tcp").strip(),
            "Service": str(row.get("Service") or "").strip(),
            "Product": product,
            "Version": version,
            "CVE": entry["CVE"],
            "Severity": entry.get("Severity") or "Unknown",
            "CVSS": entry.get("CVSS") or "",
            "CVSS_Vector": entry.get("CVSS_Vector") or "",
            "KEV": "Yes" if entry["CVE"] in kev_ids else "",
            "Version_Range_Check": status,
            "Evidence_Basis": basis,
            "Description": entry.get("Description") or "",
            "Reference": entry.get("Reference") or "",
        })
    return matches, {
        "in_scope_endpoints": total,
        "assessable_endpoints": assessable,
        "unmapped_endpoints": unmapped,
        "matched_endpoints": len(matches),
    }


def _row_sort_key(row):
    try:
        ip_key = int(ipaddress.ip_address(row["IP"]))
    except ValueError:
        ip_key = 0
    try:
        cvss = float(row.get("CVSS") or -1)
    except ValueError:
        cvss = -1.0
    port = int(row["Port"]) if str(row.get("Port") or "").isdigit() else 0
    return (
        nvd_match.SEVERITY_RANK.get(row.get("Severity"), 9),
        -cvss,
        ip_key,
        port,
        row.get("CVE") or "",
    )


def recheck_cves(rows, cve_ids, networks=None, cache_path=None, kev_ids=None,
                 api_key=None, pause=0.0, sleep=time.sleep, timeout=30):
    """Check one or more CVE IDs against scan rows and return a result dict."""
    ids = normalize_cve_ids(cve_ids)
    if not ids:
        raise ValueError("At least one CVE ID is required.")
    all_rows = []
    summary = {
        "cve_ids": ids,
        "found": [],
        "not_found": [],
        "in_scope_endpoints": 0,
        "assessable_endpoints": 0,
        "unmapped_endpoints": 0,
        "matched_endpoints": 0,
        "matched_by_cve": {},
    }
    scope = _networks(networks)
    for index, cve_id in enumerate(ids):
        if index and pause:
            sleep(pause)
        entry = fetch_cve(cve_id, cache_path=cache_path, api_key=api_key, timeout=timeout)
        if not entry:
            summary["not_found"].append(cve_id)
            continue
        summary["found"].append(cve_id)
        matches, counts = match_cve_to_endpoints(entry, rows, scope, kev_ids=kev_ids)
        all_rows.extend(matches)
        for key in ("in_scope_endpoints", "assessable_endpoints", "unmapped_endpoints"):
            summary[key] = max(summary[key], counts[key])
        summary["matched_endpoints"] += counts["matched_endpoints"]
        summary["matched_by_cve"][cve_id] = counts["matched_endpoints"]
    all_rows.sort(key=_row_sort_key)
    summary["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return {"rows": all_rows, "summary": summary}


def write_recheck_csv(path, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RECHECK_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in RECHECK_COLUMNS})
    return path


def _parse_cidrs(text):
    if not text:
        return []
    return [
        ipaddress.ip_network(part.strip(), strict=False)
        for part in str(text).split(",") if part.strip()
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check newly published CVE IDs against an existing scan inventory (no scanning)"
    )
    parser.add_argument("--tag", help="Existing scan tag, for example AS62367_20261224_162034")
    parser.add_argument("--scan-csv", help="Explicit scan_report CSV (overrides --tag)")
    parser.add_argument("--reports-dir", default=str(DEFAULT_REPORTS))
    parser.add_argument("--cidrs", help="Comma-separated in-scope prefixes used to filter scan rows")
    parser.add_argument("--cve", action="append", required=True, help="CVE ID to check (repeatable or comma-separated)")
    parser.add_argument("--cache", default=str(DEFAULT_STATE / "nvd_cpe_cache.json"), help="NVD cache JSON path")
    parser.add_argument("--kev-csv", default=str(DEFAULT_STATE / "cisa_kev.csv"), help="CISA KEV CSV for KEV flags")
    parser.add_argument("--api-key", help="NVD API key (default: NVD_API_KEY environment variable)")
    parser.add_argument("--output", help="Output CSV path")
    parser.add_argument("--summary", help="Optional summary JSON output path")
    args = parser.parse_args(argv)

    reports_dir = Path(args.reports_dir)
    if args.scan_csv:
        scan_path = Path(args.scan_csv)
    elif args.tag:
        scan_path = reports_dir / f"scan_report_{args.tag}.csv"
    else:
        parser.error("Provide --tag or --scan-csv")

    try:
        cve_ids = normalize_cve_ids(args.cve)
        rows = load_scan_rows(scan_path)
        api_key = args.api_key or os.getenv("NVD_API_KEY") or None
        pause = 6.2 if (len(cve_ids) > 1 and not api_key) else (0.7 if len(cve_ids) > 1 else 0.0)
        kev_path = Path(args.kev_csv) if args.kev_csv else None
        kev_ids = nvd_match.load_kev_ids(kev_path) if kev_path and kev_path.is_file() else set()
        result = recheck_cves(
            rows, cve_ids, networks=_parse_cidrs(args.cidrs),
            cache_path=args.cache, kev_ids=kev_ids, api_key=api_key, pause=pause,
        )
    except (ValueError, FileNotFoundError, nvd_match.NvdUnavailable, OSError) as exc:
        print(f"[!] Recheck failed: {exc}", file=sys.stderr)
        return 1

    output = Path(args.output) if args.output else reports_dir / (
        f"recheck_{args.tag}.csv" if args.tag else f"recheck_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    )
    write_recheck_csv(output, result["rows"])
    summary = result["summary"]
    if args.summary:
        Path(args.summary).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(
        f"[+] Recheck: {len(summary['found'])} CVE(s) found on NVD, "
        f"{summary['matched_endpoints']} affected endpoint row(s); "
        f"{summary['unmapped_endpoints']} of {summary['in_scope_endpoints']} endpoint(s) have no usable CPE mapping"
    )
    if summary["not_found"]:
        print("[!] Not found or rejected on NVD: " + ", ".join(summary["not_found"]))
    for row in result["rows"][:25]:
        print(
            f"    [{row['Severity']}] {row['CVE']} {row['IP']}:{row['Port']} "
            f"{row['Product']} {row['Version']} ({row['Version_Range_Check']})"
        )
    print(f"[+] Saved: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
