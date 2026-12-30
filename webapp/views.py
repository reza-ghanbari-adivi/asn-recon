"""Read-only dashboard views over the scan reports."""

from __future__ import annotations

from pathlib import Path

from flask import (Blueprint, abort, current_app, render_template, request,
                   send_file, url_for)

from . import data as data_mod
from .auth import login_required
from .data import (DatasetError, EPSS_HIGH, SEV_RANK, SEVERITIES, norm_cve,
                   norm_sev, paginate)

bp = Blueprint("views", __name__)


# -- helpers ----------------------------------------------------------------

def get_dataset() -> dict:
    reports_dir = Path(current_app.config["REPORTS_DIR"])
    asn = current_app.config["ASN"]
    tags = data_mod.discover_tags(reports_dir, asn)
    if not tags:
        raise DatasetError(
            f"No scan datasets were found for {asn} in {reports_dir}. "
            "Run an assessment first (for example ./monthly_report.sh)."
        )
    requested = (request.args.get("tag") or "").strip()
    if requested:
        if requested not in tags:
            abort(404, description="Dataset tag not found in the reports directory.")
        tag = requested
    else:
        tag = tags[0]
    networks = data_mod.parse_networks(current_app.config["CIDRS"])
    return data_mod.load_dataset(reports_dir, tag, networks, asn)


def _latest_pdf(asn: str):
    monthly = Path(current_app.config["REPORTS_DIR"]) / "monthly"
    if not monthly.is_dir():
        return None
    candidates = [p for p in monthly.glob(f"{asn}_Attack_Surface_Report_*.pdf") if p.is_file()]
    if not candidates:
        return None
    try:
        return max(candidates, key=lambda p: (p.stat().st_mtime, p.name))
    except OSError:
        return max(candidates, key=lambda p: p.name)


def _host_worst_severity(host: dict) -> str:
    rank = 1 if (host.get("ports") or host.get("rows")) else 0
    if host.get("critical_cves"):
        rank = max(rank, SEV_RANK["Critical"])
    if host.get("high_cves"):
        rank = max(rank, SEV_RANK["High"])
    for counts in (host.get("finding_counts") or {}, host.get("nuclei_counts") or {}):
        for name, value in counts.items():
            if value:
                rank = max(rank, SEV_RANK.get(norm_sev(name), 0))
    for name in reversed(SEVERITIES):
        if SEV_RANK[name] == rank:
            return name
    return "Info" if rank else "Unknown"


def _finding_sort_key(row):
    return (-SEV_RANK.get(norm_sev(row.get("Severity")), 0), str(row.get("IP") or ""), str(row.get("Finding") or ""))


def _port_sort_key(row):
    port = str(row.get("Port") or "")
    return (0, int(port)) if port.isdigit() else (1, port)


def _page_number() -> int:
    try:
        return max(1, int(request.args.get("page") or 1))
    except (TypeError, ValueError):
        return 1


# -- dashboard --------------------------------------------------------------

@bp.route("/")
@login_required
def dashboard():
    ds = get_dataset()
    facts = ds["facts"]
    issues = facts.get("issues") or []
    pdf = _latest_pdf(current_app.config["ASN"])
    return render_template(
        "dashboard.html",
        ds=ds,
        facts=facts,
        risk=ds["risk"],
        priority_issues=issues[:6],
        issue_sev_rows=data_mod.severity_breakdown(ds["issues_by_sev"]),
        version_sev_rows=data_mod.severity_breakdown(ds["version_by_sev"]),
        kev_cves=ds["kev_cves"],
        advisories=ds["advisories"],
        drift=ds["drift"],
        coverage=ds["coverage"],
        latest_pdf=pdf.name if pdf else None,
        epss_high=EPSS_HIGH,
    )


@bp.route("/report.pdf")
@login_required
def report_pdf():
    path = _latest_pdf(current_app.config["ASN"])
    if path is None:
        abort(404, description="No PDF report has been generated yet.")
    return send_file(
        path, mimetype="application/pdf", as_attachment=True,
        download_name=path.name, max_age=0,
    )


# -- assets / open ports ----------------------------------------------------

@bp.route("/assets")
@login_required
def assets():
    ds = get_dataset()
    facts = ds["facts"]
    hosts = facts.get("hosts") or {}
    version_by_host = facts.get("nvd_version_by_host") or {}
    q = (request.args.get("q") or "").strip().lower()
    sev_filter = (request.args.get("sev") or "").strip()
    named_filter = request.args.get("named") == "1"

    rows = []
    for ip in facts.get("ips") or []:
        host = hosts.get(ip)
        if not host:
            continue
        names = list(host.get("names") or [])
        techs = sorted(host.get("technologies") or [])
        ports = list(host.get("ports") or [])
        worst = _host_worst_severity(host)
        if sev_filter and worst != sev_filter:
            continue
        if named_filter and not names:
            continue
        if q:
            service_bits = [
                " ".join(str(r.get(field) or "") for field in ("Service", "Product", "Version"))
                for r in host.get("rows") or []
            ]
            haystack = " ".join([ip, *names, *techs, *ports, *service_bits]).lower()
            if q not in haystack:
                continue
        rows.append({
            "ip": ip,
            "names": names,
            "ports": ports,
            "port_count": len(ports),
            "technologies": techs,
            "worst": worst,
            "finding_count": sum((host.get("finding_counts") or {}).values()),
            "cve_count": len(version_by_host.get(ip) or ()),
            "score": int(host.get("score") or 0),
            "open": bool(host.get("ports")),
        })
    rows.sort(key=lambda item: (-SEV_RANK.get(item["worst"], 0), -item["score"], data_mod.numeric_ip_key(item["ip"])))
    chunk, meta = paginate(rows, _page_number(), 25)
    return render_template(
        "assets.html", ds=ds, rows=chunk, meta=meta, total=len(rows), q=q,
        sev_filter=sev_filter, named_filter=named_filter,
        severities=SEVERITIES,
    )


@bp.route("/asset/<ip>")
@login_required
def asset_detail(ip):
    ds = get_dataset()
    facts = ds["facts"]
    hosts = facts.get("hosts") or {}
    host = hosts.get(ip)
    if not host:
        abort(404, description="Host not found in this dataset.")
    port_rows = sorted(host.get("rows") or [], key=_port_sort_key)
    findings = sorted(host.get("findings") or [], key=_finding_sort_key)
    def _host_cve_rows(cve_ids, mapping):
        rows = []
        for cve in cve_ids:
            entry = mapping.get(cve)
            if not entry:
                continue
            eps = [e for e in entry["endpoints"] if e["ip"] == ip] or entry["endpoints"]
            rows.append({
                "cve": entry["cve"],
                "severity": entry["severity"],
                "cvss": entry["cvss"],
                "epss": entry["epss"],
                "epss_value": entry["epss_value"],
                "epss_percentile": entry["epss_percentile"],
                "kev": entry["kev"],
                "ports": ", ".join(sorted({e["port"] for e in eps if e.get("port")})),
                "products": ", ".join(sorted({e["product"] for e in eps if e.get("product")})),
                "versions": ", ".join(sorted({e["version"] for e in eps if e.get("version")})),
            })
        rows.sort(key=lambda r: (
            -SEV_RANK.get(r["severity"], 0), -r["cvss"], -r["epss_value"], r["cve"],
        ))
        return rows

    version_ids = sorted(facts.get("nvd_version_by_host", {}).get(ip) or ())
    version_cves = _host_cve_rows(version_ids, ds["version_cve_map"])
    product_ids = sorted(facts.get("nvd_product_review_by_host", {}).get(ip) or ())
    product_cves = _host_cve_rows(product_ids, ds["product_cve_map"])
    advisories = []
    seen = set()
    for match in host.get("advisory_matches") or []:
        cve = norm_cve(match.get("CVE"))
        if not cve or cve in seen:
            continue
        seen.add(cve)
        advisory = ds["advisory_map"].get(cve)
        if advisory:
            advisories.append(advisory)
    fingerprints = [
        row for row in (facts.get("fingerprint_rows") or [])
        if str(row.get("IP") or "") == ip
    ]
    fingerprints.sort(key=_port_sort_key)
    nmap_rows = facts.get("nmap_by_host", {}).get(ip) or []
    return render_template(
        "asset_detail.html",
        ds=ds,
        host=host,
        port_rows=port_rows,
        findings=findings,
        version_cves=version_cves,
        product_cves=product_cves,
        advisories=advisories,
        fingerprints=fingerprints,
        nmap_rows=nmap_rows,
        worst=_host_worst_severity(host),
        ip=ip,
    )


@bp.route("/ports")
@login_required
def ports():
    ds = get_dataset()
    rows = list(ds["data"].get("ports") or ds["data"].get("scan") or [])
    q = (request.args.get("q") or "").strip().lower()
    service = (request.args.get("service") or "").strip()
    sev_filter = (request.args.get("sev") or "").strip()
    services = sorted({str(r.get("Service") or "").strip() for r in rows if str(r.get("Service") or "").strip()})

    filtered = []
    for row in rows:
        if service and str(row.get("Service") or "").strip() != service:
            continue
        if sev_filter and norm_sev(row.get("Severity")) != sev_filter:
            continue
        if q:
            haystack = " ".join(str(row.get(field) or "") for field in (
                "IP", "Port", "Protocol", "Service", "Product", "Version",
                "Domain", "PTR", "Findings", "CVEs", "Vulnerability_Names",
            )).lower()
            if q not in haystack:
                continue
        filtered.append(row)
    filtered.sort(key=lambda r: (
        -SEV_RANK.get(norm_sev(r.get("Severity")), 0),
        data_mod.numeric_ip_key(str(r.get("IP") or "")),
        _port_sort_key(r),
    ))
    chunk, meta = paginate(filtered, _page_number(), 25)
    return render_template(
        "ports.html", ds=ds, rows=chunk, meta=meta, total=len(filtered),
        q=q, service=service, sev_filter=sev_filter, services=services,
        severities=SEVERITIES,
    )


# -- findings ---------------------------------------------------------------

@bp.route("/findings")
@login_required
def findings():
    ds = get_dataset()
    facts = ds["facts"]
    issues = list(facts.get("issues") or [])

    iq = (request.args.get("iq") or "").strip().lower()
    isev = (request.args.get("isev") or "").strip()
    ikind = (request.args.get("ikind") or "").strip()
    kinds = sorted({str(item.get("kind") or "") for item in issues if item.get("kind")})

    issue_rows = []
    for item in issues:
        if isev and norm_sev(item.get("severity")) != isev:
            continue
        if ikind and str(item.get("kind") or "") != ikind:
            continue
        if iq:
            haystack = " ".join([
                str(item.get("title") or ""), str(item.get("detail") or ""),
                str(item.get("action") or ""), " ".join(item.get("endpoints") or []),
            ]).lower()
            if iq not in haystack:
                continue
        issue_rows.append(item)

    raw = list(ds["data"].get("findings") or [])
    fq = (request.args.get("fq") or "").strip().lower()
    fsev = (request.args.get("fsev") or "").strip()
    fcat = (request.args.get("fcat") or "").strip()
    categories = sorted({str(r.get("Category") or "").strip() for r in raw if str(r.get("Category") or "").strip()})
    filtered = []
    for row in raw:
        if fsev and norm_sev(row.get("Severity")) != fsev:
            continue
        if fcat and str(row.get("Category") or "").strip() != fcat:
            continue
        if fq:
            haystack = " ".join(str(row.get(field) or "") for field in (
                "IP", "Port", "Service", "Category", "Finding", "Evidence", "Recommendation",
            )).lower()
            if fq not in haystack:
                continue
        filtered.append(row)
    filtered.sort(key=_finding_sort_key)
    chunk, meta = paginate(filtered, _page_number(), 30)
    return render_template(
        "findings.html", ds=ds,
        issue_rows=issue_rows, issues_total=len(issues),
        raw_rows=chunk, raw_total=len(filtered), raw_all=len(raw), meta=meta,
        iq=iq, isev=isev, ikind=ikind, kinds=kinds,
        fq=fq, fsev=fsev, fcat=fcat, categories=categories,
        severities=SEVERITIES,
    )


# -- vulnerabilities / CVEs -------------------------------------------------

@bp.route("/cves")
@login_required
def cves():
    ds = get_dataset()
    view = request.args.get("view") or "version"
    if view not in ("version", "product"):
        view = "version"
    q = (request.args.get("q") or "").strip().lower()
    sev = (request.args.get("sev") or "").strip()
    kev_only = request.args.get("kev") == "1"
    epss_only = request.args.get("epss") == "1"

    source = ds["version_cves"] if view == "version" else ds["product_cves"]
    filtered = []
    for entry in source:
        if sev and entry["severity"] != sev:
            continue
        if kev_only and not entry["kev"]:
            continue
        if epss_only and not (entry["epss"] is not None and entry["epss"] >= EPSS_HIGH):
            continue
        if q:
            haystack = " ".join([
                entry["cve"], " ".join(entry.get("products") or []),
                entry.get("description") or "", entry.get("cwe") or "",
                " ".join(f"{e['ip']}:{e['port']}" for e in entry.get("endpoints") or []),
            ]).lower()
            if q not in haystack:
                continue
        filtered.append(entry)
    filtered.sort(key=lambda e: (
        not e["kev"], -SEV_RANK.get(e["severity"], 0), -e["cvss"],
        -e["epss_value"], e["cve"],
    ))
    chunk, meta = paginate(filtered, _page_number(), 25)
    return render_template(
        "cves.html", ds=ds, coverage=ds["coverage"],
        view=view, rows=chunk, meta=meta, filtered_total=len(filtered),
        q=q, sev=sev, kev_only=kev_only, epss_only=epss_only,
        kev_cves=ds["kev_cves"], advisories=ds["advisories"],
        version_count=len(ds["version_cves"]), product_count=len(ds["product_cves"]),
        epss_high=EPSS_HIGH, severities=SEVERITIES,
    )


@bp.route("/cve/<cve>")
@login_required
def cve_detail(cve):
    cve = norm_cve(cve)
    if not data_mod.is_cve_id(cve):
        abort(404, description="CVE not found in this dataset.")
    ds = get_dataset()
    version = ds["version_cve_map"].get(cve)
    product = ds["product_cve_map"].get(cve)
    advisory = ds["advisory_map"].get(cve)
    vuln_row = None
    for row in ds["data"].get("vulns") or []:
        if norm_cve(row.get("CVE")) == cve:
            vuln_row = row
            break
    if not any((version, product, advisory, vuln_row)):
        abort(404, description="CVE not found in this dataset.")
    primary = version or product or {}
    reference_text = (
        primary.get("reference")
        or (advisory or {}).get("reference")
        or (vuln_row or {}).get("Reference")
        or (product or {}).get("reference")
    )
    references = data_mod.extract_references(reference_text)
    return render_template(
        "cve_detail.html", ds=ds, cve=cve, version=version, product=product,
        advisory=advisory, vuln=vuln_row, references=references,
        epss_high=EPSS_HIGH,
    )


# -- takeover / fingerprints / drift ----------------------------------------

@bp.route("/takeover")
@login_required
def takeover():
    ds = get_dataset()
    facts = ds["facts"]
    rows = list(facts.get("takeover_rows") or [])
    rows.sort(key=lambda r: (
        -SEV_RANK.get(norm_sev(r.get("Severity")), 0),
        str(r.get("Hostname") or ""),
    ))
    return render_template(
        "takeover.html", ds=ds, rows=rows,
        coverage=facts.get("takeover_coverage") or {},
        ran=bool(facts.get("takeover_ran")),
    )


@bp.route("/fingerprints")
@login_required
def fingerprints():
    ds = get_dataset()
    facts = ds["facts"]
    rows = list(facts.get("fingerprint_rows") or [])
    q = (request.args.get("q") or "").strip().lower()
    scheme = (request.args.get("scheme") or "").strip()
    schemes = sorted({str(r.get("Scheme") or "") for r in rows if str(r.get("Scheme") or "")})
    filtered = []
    for row in rows:
        if scheme and str(row.get("Scheme") or "") != scheme:
            continue
        if q:
            haystack = " ".join(str(row.get(field) or "") for field in (
                "IP", "Port", "Service", "Scheme", "Status", "Title",
                "Content_Type", "Server", "Powered_By",
            )).lower()
            if q not in haystack:
                continue
        filtered.append(row)
    filtered.sort(key=lambda r: (data_mod.numeric_ip_key(str(r.get("IP") or "")), _port_sort_key(r)))
    chunk, meta = paginate(filtered, _page_number(), 25)
    return render_template(
        "fingerprints.html", ds=ds, rows=chunk, meta=meta, total=len(filtered),
        all_total=len(rows), q=q, scheme=scheme, schemes=schemes,
        ran=bool(facts.get("fingerprints_ran")),
    )


@bp.route("/drift")
@login_required
def drift():
    ds = get_dataset()
    return render_template("drift.html", ds=ds, drift=ds["drift"] or {})
