"""Scan-to-scan drift: asset, finding, CVE and page-fingerprint changes.

Inspired by ScopeSentry's change-oriented views (new assets, page monitoring
hashes, result diffing), this module stores a compact JSON snapshot per scan
tag and compares it with the previous tag for the same ASN. The comparison is
deliberately conservative:

* endpoints and findings are compared on every scan;
* CVE changes are reported only when BOTH tags have NVD version-match data;
* page changes are reported only when BOTH tags have web-fingerprint data;
* capability differences between tags (for example a previous scan that did
  not run NVD or Nmap) are listed as coverage changes, never as new exposure;
* finding wording changes that map to the same normalised family are reported
  as relabelled, not as new or resolved.
"""

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
COVERAGE_STREAMS = ("nvd", "nmap", "inventory", "nuclei", "dns", "fingerprints", "takeover")
COVERAGE_LABELS = {
    "nvd": "NVD version matching",
    "nmap": "Nmap NSE vulnerability scripts",
    "inventory": "CVE inventory",
    "nuclei": "Nuclei active templates",
    "dns": "DNS enrichment",
    "fingerprints": "Web fingerprint / page monitoring",
    "takeover": "Subdomain takeover screening",
}

# Finding labels that changed wording between scanner versions but describe
# the same observation. Keep the raw label for evidence; group on the family.
_FINDING_FAMILY_PATTERNS = (
    (re.compile(r"^server banner discloses software(?: and version| name)?$", re.I),
     "Server banner discloses software"),
)


def normalize_finding(label):
    """Return a stable family label for a finding title."""
    text = re.sub(r"\s+", " ", str(label or "").strip())
    for pattern, family in _FINDING_FAMILY_PATTERNS:
        if pattern.match(text):
            return family
    return text


def _read_rows(path):
    path = Path(path)
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _endpoint(row):
    ip = str(row.get("IP") or "").strip()
    port = str(row.get("Port") or "").strip()
    return ip, port, f"{ip}:{port}" if ip and port else ""


def _severity(value):
    text = str(value or "").strip().capitalize()
    return "Medium" if text == "Moderate" else text


def _sort_key(item):
    ip, _, port = str(item.get("endpoint") or item.get("key") or "").partition(":")
    port_number = int(port) if port.isdigit() else 0
    octets = tuple(int(part) if part.isdigit() else 0 for part in ip.split("."))
    return (
        SEVERITY_ORDER.get(_severity(item.get("severity") or item.get("Severity")), 9),
        octets,
        port_number,
        str(item.get("finding") or item.get("cve") or item.get("key") or ""),
    )


def build_snapshot(reports_dir, tag):
    """Read the report CSVs of one tag and return a JSON-serialisable snapshot."""
    reports_dir = Path(reports_dir)
    scan_path = reports_dir / f"scan_report_{tag}.csv"
    findings_path = reports_dir / f"findings_{tag}.csv"
    nvd_path = reports_dir / f"nvd_matches_{tag}.csv"
    fingerprints_path = reports_dir / f"web_fingerprints_{tag}.csv"
    takeover_path = reports_dir / f"takeover_{tag}.csv"

    coverage = {
        "nvd": nvd_path.is_file(),
        "nmap": (reports_dir / f"nmap_vuln_{tag}.csv").is_file(),
        "inventory": (reports_dir / f"cve_inventory_{tag}.csv").is_file(),
        "nuclei": (reports_dir / f"nuclei_findings_{tag}.csv").is_file(),
        "dns": (reports_dir / f"dns_enrichment_{tag}.csv").is_file(),
        "fingerprints": fingerprints_path.is_file(),
        "takeover": takeover_path.is_file(),
    }

    endpoints = {}
    for row in _read_rows(scan_path):
        ip, port, endpoint = _endpoint(row)
        if not endpoint:
            continue
        endpoints[endpoint] = {
            "endpoint": endpoint,
            "ip": ip,
            "port": port,
            "protocol": str(row.get("Protocol") or "").strip(),
            "service": str(row.get("Service") or "").strip(),
            "product": str(row.get("Product") or "").strip(),
            "version": str(row.get("Version") or "").strip(),
        }

    findings = {}
    for row in _read_rows(findings_path):
        ip, port, endpoint = _endpoint(row)
        raw = re.sub(r"\s+", " ", str(row.get("Finding") or "").strip())
        if not endpoint or not raw:
            continue
        family = normalize_finding(raw)
        key = f"{endpoint}|{family}"
        findings[key] = {
            "key": key,
            "endpoint": endpoint,
            "ip": ip,
            "port": port,
            "finding": family,
            "raw_finding": raw,
            "severity": _severity(row.get("Severity")),
            "category": str(row.get("Category") or "").strip(),
            "evidence": str(row.get("Evidence") or "").strip(),
        }

    cves = {}
    if coverage["nvd"]:
        for row in _read_rows(nvd_path):
            if str(row.get("Evidence_Level") or "").strip().lower() != "version":
                continue
            ip, port, endpoint = _endpoint(row)
            cve = str(row.get("CVE") or "").strip().upper()
            if not cve or not endpoint:
                continue
            entry = cves.setdefault(cve, {
                "cve": cve, "severity": _severity(row.get("Severity")),
                "cvss": str(row.get("CVSS") or "").strip(), "kev": False, "endpoints": set(),
            })
            if SEVERITY_ORDER.get(_severity(row.get("Severity")), 9) < SEVERITY_ORDER.get(entry["severity"], 9):
                entry["severity"] = _severity(row.get("Severity"))
            if str(row.get("KEV") or "").strip().lower() == "yes":
                entry["kev"] = True
            entry["endpoints"].add(endpoint)
    for entry in cves.values():
        entry["endpoints"] = sorted(entry["endpoints"])

    web = {}
    for row in _read_rows(fingerprints_path):
        ip, port, endpoint = _endpoint(row)
        if not endpoint:
            continue
        web[endpoint] = {
            "endpoint": endpoint,
            "scheme": str(row.get("Scheme") or "").strip(),
            "status": str(row.get("Status") or "").strip(),
            "title": str(row.get("Title") or "").strip(),
            "content_type": str(row.get("Content_Type") or "").strip(),
            "body_length": str(row.get("Body_Length") or "").strip(),
            "body_sha256": str(row.get("Body_SHA256") or "").strip(),
            "server": str(row.get("Server") or "").strip(),
            "powered_by": str(row.get("Powered_By") or "").strip(),
        }

    takeover = {}
    if takeover_path.is_file():
        for row in _read_rows(takeover_path):
            hostname = str(row.get("Hostname") or "").strip().lower().rstrip(".")
            if hostname:
                takeover[hostname] = {
                    "hostname": hostname,
                    "final_target": str(row.get("Final_Target") or "").strip(),
                    "provider": str(row.get("Provider") or "").strip(),
                    "signal": str(row.get("Signal") or "").strip(),
                    "severity": _severity(row.get("Severity")),
                    "evidence": str(row.get("Evidence") or "").strip(),
                }

    return {
        "tag": tag,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "coverage": coverage,
        "endpoints": endpoints,
        "findings": findings,
        "cves": cves,
        "web": web,
        "takeover": takeover,
    }


def find_previous_tag(reports_dir, tag):
    """Return the latest earlier scan tag for the same ASN, or None."""
    match = re.match(r"^(AS\d+)_(\d{8}_\d{6})$", str(tag or ""))
    if not match:
        return None
    asn, current_stamp = match.groups()
    reports_dir = Path(reports_dir)
    candidates = []
    pattern = re.compile(rf"^scan_report_{re.escape(asn)}_(\d{{8}}_\d{{6}})\.csv$")
    for path in reports_dir.glob(f"scan_report_{asn}_*.csv"):
        found = pattern.match(path.name)
        if found and found.group(1) < current_stamp:
            candidates.append((found.group(1), f"{asn}_{found.group(1)}"))
    return max(candidates)[1] if candidates else None


def _coverage_diff(previous, current):
    added = [stream for stream in COVERAGE_STREAMS if current.get(stream) and not previous.get(stream)]
    removed = [stream for stream in COVERAGE_STREAMS if previous.get(stream) and not current.get(stream)]
    return {
        "previous": {stream: bool(previous.get(stream)) for stream in COVERAGE_STREAMS},
        "current": {stream: bool(current.get(stream)) for stream in COVERAGE_STREAMS},
        "added": added,
        "removed": removed,
    }


def compare_snapshots(previous, current):
    """Compare two snapshots and return a JSON-friendly drift document."""
    prev_endpoints = previous.get("endpoints") or {}
    cur_endpoints = current.get("endpoints") or {}
    endpoints_added = [cur_endpoints[key] for key in sorted(set(cur_endpoints) - set(prev_endpoints))]
    endpoints_removed = [prev_endpoints[key] for key in sorted(set(prev_endpoints) - set(cur_endpoints))]
    service_changes = []
    for key in sorted(set(prev_endpoints) & set(cur_endpoints)):
        before, after = prev_endpoints[key], cur_endpoints[key]
        for field in ("service", "product", "version"):
            if str(before.get(field) or "") != str(after.get(field) or ""):
                service_changes.append({
                    "endpoint": key, "ip": after.get("ip"), "port": after.get("port"),
                    "field": field, "previous": before.get(field) or "",
                    "current": after.get(field) or "",
                })

    prev_findings = previous.get("findings") or {}
    cur_findings = current.get("findings") or {}
    findings_added = [cur_findings[key] for key in set(cur_findings) - set(prev_findings)]
    findings_resolved = [prev_findings[key] for key in set(prev_findings) - set(cur_findings)]
    findings_relabeled = []
    for key in set(prev_findings) & set(cur_findings):
        before, after = prev_findings[key], cur_findings[key]
        if before.get("raw_finding") != after.get("raw_finding"):
            findings_relabeled.append({
                "endpoint": key.split("|", 1)[0], "finding": after.get("finding"),
                "previous": before.get("raw_finding"), "current": after.get("raw_finding"),
            })
    findings_added.sort(key=_sort_key)
    findings_resolved.sort(key=_sort_key)
    findings_relabeled.sort(key=lambda item: (item["endpoint"], item["finding"] or ""))

    cve_comparison = {"available": False, "reason": "", "added": [], "removed": []}
    if previous.get("coverage", {}).get("nvd") and current.get("coverage", {}).get("nvd"):
        prev_cves = previous.get("cves") or {}
        cur_cves = current.get("cves") or {}
        cve_comparison = {
            "available": True, "reason": "",
            "added": [cur_cves[cve] for cve in sorted(set(cur_cves) - set(prev_cves))],
            "removed": [prev_cves[cve] for cve in sorted(set(prev_cves) - set(cur_cves))],
        }
    else:
        missing = [
            label for label, snap in (("previous", previous), ("current", current))
            if not snap.get("coverage", {}).get("nvd")
        ]
        cve_comparison["reason"] = (
            "NVD version-match data is unavailable for the "
            + " and ".join(missing) + " snapshot."
        )

    web_comparison = {"available": False, "reason": "", "changes": [], "endpoints_changed": 0}
    if previous.get("coverage", {}).get("fingerprints") and current.get("coverage", {}).get("fingerprints"):
        prev_web = previous.get("web") or {}
        cur_web = current.get("web") or {}
        changes = []
        for key in sorted(set(prev_web) & set(cur_web)):
            before, after = prev_web[key], cur_web[key]
            for field, label in (
                ("status", "HTTP status"),
                ("title", "Page title"),
                ("body_sha256", "Page content"),
                ("server", "Server header"),
                ("powered_by", "X-Powered-By header"),
            ):
                if str(before.get(field) or "") != str(after.get(field) or ""):
                    changes.append({
                        "endpoint": key, "field": field, "label": label,
                        "previous": before.get(field) or "", "current": after.get(field) or "",
                    })
        web_comparison = {
            "available": True, "reason": "", "changes": changes,
            "endpoints_changed": len({item["endpoint"] for item in changes}),
        }
    else:
        missing = [
            label for label, snap in (("previous", previous), ("current", current))
            if not snap.get("coverage", {}).get("fingerprints")
        ]
        web_comparison["reason"] = (
            "Web fingerprint (page monitoring) data is unavailable for the "
            + " and ".join(missing) + " snapshot."
        )

    takeover = {
        "available": bool(current.get("coverage", {}).get("takeover")),
        "findings": [], "added": [], "resolved": [],
    }
    if takeover["available"]:
        cur_take = current.get("takeover") or {}
        takeover["findings"] = [cur_take[key] for key in sorted(cur_take)]
        if previous.get("coverage", {}).get("takeover"):
            prev_take = previous.get("takeover") or {}
            takeover["added"] = [cur_take[key] for key in sorted(set(cur_take) - set(prev_take))]
            takeover["resolved"] = [prev_take[key] for key in sorted(set(prev_take) - set(cur_take))]

    counts = {
        "endpoints_added": len(endpoints_added),
        "endpoints_removed": len(endpoints_removed),
        "service_changes": len(service_changes),
        "findings_added": len(findings_added),
        "findings_resolved": len(findings_resolved),
        "findings_relabeled": len(findings_relabeled),
        "cves_added": len(cve_comparison["added"]),
        "cves_removed": len(cve_comparison["removed"]),
        "web_changes": len(web_comparison["changes"]),
        "web_endpoints_changed": web_comparison.get("endpoints_changed", 0),
        "takeover_findings": len(takeover["findings"]),
    }
    return {
        "available": True,
        "previous_tag": previous.get("tag"),
        "current_tag": current.get("tag"),
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "coverage": _coverage_diff(previous.get("coverage") or {}, current.get("coverage") or {}),
        "endpoints_added": endpoints_added,
        "endpoints_removed": endpoints_removed,
        "service_changes": service_changes,
        "findings_added": findings_added,
        "findings_resolved": findings_resolved,
        "findings_relabeled": findings_relabeled,
        "cve_comparison": cve_comparison,
        "web_comparison": web_comparison,
        "takeover": takeover,
        "counts": counts,
    }


def build_drift(reports_dir, tag, previous_tag=None, write=True):
    """Build (and by default persist) the snapshot and drift documents."""
    reports_dir = Path(reports_dir)
    current = build_snapshot(reports_dir, tag)
    previous_name = previous_tag or find_previous_tag(reports_dir, tag)
    if previous_name and previous_name != tag and (reports_dir / f"scan_report_{previous_name}.csv").is_file():
        previous = build_snapshot(reports_dir, previous_name)
        drift = compare_snapshots(previous, current)
    else:
        reason = (
            f"Previous tag {previous_name} has no scan_report CSV in {reports_dir}; "
            "drift was not computed."
            if previous_name else
            "No earlier scan tag for this ASN was found; this scan is the baseline snapshot."
        )
        drift = {
            "available": False,
            "previous_tag": previous_name,
            "current_tag": tag,
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "reason": reason,
            "coverage": _coverage_diff({}, current.get("coverage") or {}),
        }
    if write:
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / f"snapshot_{tag}.json").write_text(
            json.dumps(current, indent=2), encoding="utf-8"
        )
        (reports_dir / f"drift_{tag}.json").write_text(
            json.dumps(drift, indent=2), encoding="utf-8"
        )
    return drift
