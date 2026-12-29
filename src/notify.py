"""Generic webhook notification for a completed assessment.

Borrows ScopeSentry's notification idea (push scan results to an external
HTTP endpoint) in a deliberately small form: one JSON POST to an operator
supplied webhook URL, with a short human-readable ``text`` field plus
structured summary and change data. No credentials, page bodies or full
inventory rows are included. Delivery failures are reported, never fatal to
the scan or report build.

Configure with ``--notify-webhook URL`` or ``NOTIFY_WEBHOOK_URL``. If
``NOTIFY_WEBHOOK_TOKEN`` is set it is sent as a Bearer token.
"""

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
_TEXT_LIMIT = 1500


def _utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _summary(facts):
    facts = facts or {}
    issues_by_sev = dict(facts.get("issues_by_sev") or {})
    version_unique = facts.get("nvd_version_unique") or {}
    version_kev = sorted(
        cve for cve, row in version_unique.items()
        if str((row or {}).get("KEV") or "").strip().lower() == "yes"
    )
    takeover = list(facts.get("takeover_rows") or facts.get("takeover") or [])
    return {
        "hosts": int(facts.get("host_count") or 0),
        "endpoints": int(facts.get("endpoint_count") or 0),
        "raw_findings": int(facts.get("findings_total") or 0),
        "grouped_issues": int(facts.get("issues_total") or 0),
        "issues_by_severity": issues_by_sev,
        "critical_high_issues": int(facts.get("high_issue_count") or 0),
        "version_matched_cves": int(facts.get("nvd_version_unique_count") or 0),
        "version_confirmed_kev": version_kev,
        "kev_watchlist_advisories": int(facts.get("advisory_cves") or 0),
        "takeover_findings": len(takeover),
    }


def _changes(drift):
    drift = drift or {}
    if not drift.get("available"):
        return {
            "available": False,
            "reason": str(drift.get("reason") or "No previous snapshot available."),
            "counts": {},
            "new_findings": [],
            "new_cves": [],
            "new_takeover": [],
            "coverage_added": [],
        }
    added_findings = sorted(
        drift.get("findings_added") or [],
        key=lambda item: (SEVERITY_ORDER.get(item.get("severity"), 9), item.get("endpoint") or ""),
    )[:12]
    cve_added = list((drift.get("cve_comparison") or {}).get("added") or [])
    cve_added.sort(key=lambda item: (SEVERITY_ORDER.get(item.get("severity"), 9), item.get("cve") or ""))
    relevant_cves = [
        {
            "cve": item.get("cve"),
            "severity": item.get("severity"),
            "kev": bool(item.get("kev")),
            "endpoints": len(item.get("endpoints") or []),
        }
        for item in cve_added
        if SEVERITY_ORDER.get(item.get("severity"), 9) <= 1 or item.get("kev")
    ][:15]
    takeover = list((drift.get("takeover") or {}).get("findings") or [])
    return {
        "available": True,
        "previous_tag": drift.get("previous_tag"),
        "counts": dict(drift.get("counts") or {}),
        "new_findings": [
            {
                "endpoint": item.get("endpoint"),
                "severity": item.get("severity"),
                "finding": item.get("finding"),
            }
            for item in added_findings
        ],
        "new_cves": relevant_cves,
        "new_cve_count": len(cve_added),
        "cve_comparison_available": bool((drift.get("cve_comparison") or {}).get("available")),
        "coverage_added": list((drift.get("coverage") or {}).get("added") or []),
        "takeover_review_leads": [
            {
                "hostname": item.get("hostname"),
                "target": item.get("final_target"),
                "severity": item.get("severity"),
            }
            for item in takeover[:15]
        ],
    }


def build_payload(facts, drift=None, tag="", asn="", report_path=None, generated_at=None):
    """Build the JSON payload sent to the webhook."""
    summary = _summary(facts)
    changes = _changes(drift)
    issues = summary["issues_by_severity"]
    severity_text = ", ".join(
        f"{count} {name}" for name, count in sorted(
            issues.items(), key=lambda item: SEVERITY_ORDER.get(item[0], 9)
        ) if count
    ) or "none"
    parts = [
        f"{asn or 'ASN'} scan {tag or ''} completed: {summary['grouped_issues']} grouped issue(s) "
        f"({severity_text}); {summary['version_matched_cves']} version-matched CVE(s); "
        f"{len(summary['version_confirmed_kev'])} version-confirmed KEV; "
        f"{summary['takeover_findings']} takeover review lead(s)."
    ]
    if summary["version_confirmed_kev"]:
        parts.append("KEV: " + ", ".join(summary["version_confirmed_kev"]) + ".")
    if changes["available"]:
        counts = changes["counts"]
        parts.append(
            f"Since {changes.get('previous_tag')}: {counts.get('findings_added', 0)} new finding(s), "
            f"{counts.get('findings_resolved', 0)} resolved, {counts.get('endpoints_added', 0)} new endpoint(s), "
            f"{changes.get('new_cve_count', 0)} new version-matched CVE(s)."
        )
        for item in changes["new_findings"][:6]:
            parts.append(f"NEW [{item['severity']}] {item['endpoint']}: {item['finding']}")
        for item in changes["new_cves"][:6]:
            parts.append(
                f"NEW CVE [{item['severity']}] {item['cve']}"
                + (" (KEV)" if item.get("kev") else "")
                + f" on {item['endpoints']} endpoint(s)"
            )
        for item in changes["takeover_review_leads"][:5]:
            parts.append(
                f"REVIEW [{item['severity']}] dangling CNAME {item['hostname']} -> {item['target']}"
            )
    else:
        parts.append("Baseline snapshot: " + changes.get("reason", "no previous scan."))
    text = " ".join(parts)
    if len(text) > _TEXT_LIMIT:
        text = text[: _TEXT_LIMIT - 3].rstrip() + "..."
    payload = {
        "event": "assessment.completed",
        "tag": tag,
        "asn": asn,
        "generated_at": generated_at or _utcnow(),
        "text": text,
        "summary": summary,
        "changes": changes,
    }
    if report_path:
        payload["report"] = {"file": Path(report_path).name}
    return payload


def validate_webhook_url(url):
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Webhook URL must be an http(s) URL with a host")
    return str(url).strip()


def send_webhook(url, payload, timeout=10, token=None, opener=None):
    """POST a JSON payload once and return ``{'ok', 'status', 'error'}``."""
    try:
        target = validate_webhook_url(url)
    except ValueError as exc:
        return {"ok": False, "status": None, "error": str(exc)}
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "asn-recon/1.0 (authorized exposure checks)",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(target, data=body, headers=headers, method="POST")
    send = opener or urllib.request.urlopen
    try:
        with send(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            status = int(status)
            return {"ok": 200 <= status < 300, "status": status, "error": "" if 200 <= status < 300 else f"HTTP {status}"}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "status": None, "error": str(exc)}


def notify_after_report(url, facts, drift=None, tag="", asn="", report_path=None,
                        timeout=10, token=None, opener=None):
    """Build and send the notification; never raises on delivery failure."""
    payload = build_payload(
        facts, drift=drift, tag=tag, asn=asn, report_path=report_path
    )
    result = send_webhook(
        url, payload, timeout=timeout, token=token, opener=opener
    )
    result["payload"] = payload
    return result
