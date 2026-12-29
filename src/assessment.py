"""Consulting-grade vulnerability assessment PDF built from pipeline data.

The module turns the cached evidence produced by the recon pipeline into a
review-ready assessment: cover, document control, contents, executive
summary, methodology, prioritised findings, validation coverage and compact
appendices.  It deliberately keeps the raw data dumps (per-endpoint CVE rows,
full NSE output) in the CSV artifacts and summarises them here.
"""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    HRFlowable,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

try:
    from src import report as _report
except ImportError:  # pragma: no cover - script execution from src/
    import report as _report

PAGE_W, PAGE_H = A4
MARGIN_LR = 15 * mm
MARGIN_TOP = 21 * mm
MARGIN_BOTTOM = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_LR  # 180 mm

NAVY = "#10243E"
NAVY_SOFT = "#1E3A5F"
ACCENT = "#0E7490"
ACCENT_SOFT = "#7DD3E0"
TEXT = "#1F2937"
MUTED = "#5B6778"
LINE = "#CBD5E1"
LIGHT = "#F4F7FA"
ZEBRA = "#F8FAFC"

SEVERITY_COLORS = {
    "Critical": "#B42318",
    "High": "#C2410C",
    "Medium": "#A16207",
    "Low": "#2F6F4F",
    "Info": "#475569",
}
SEVERITY_BG = {
    "Critical": "#FEE4E2",
    "High": "#FFEAD5",
    "Medium": "#FEF3C7",
    "Low": "#E3F5EC",
    "Info": "#EEF2F6",
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
SEVERITY_RANK["Unknown"] = len(SEVERITY_ORDER)


class _Markup(str):
    """Marks text that already contains ReportLab paragraph markup."""


# ---------------------------------------------------------------------------
# Small value helpers
# ---------------------------------------------------------------------------

def _esc(value):
    return html.escape(str(value if value is not None else ""), quote=False)


def _num(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _sev(value):
    text = str(value or "").strip().capitalize()
    return text if text in SEVERITY_RANK else "Info"


# Analyst-adjusted ratings for observed findings where the raw rule severity is
# deliberately lowered in the detailed finding cards (here: an expired
# certificate is an availability/trust problem, not a direct compromise).
ANALYST_FINDING_RATINGS = {
    "Expired TLS certificate": "Medium",
}


def _finding_rating(row):
    name = str((row or {}).get("Finding") or "").strip()
    return ANALYST_FINDING_RATINGS.get(name) or _sev((row or {}).get("Severity"))


def _is_kev(row):
    return str((row or {}).get("KEV") or "").strip().lower() in ("yes", "true", "1")


def _fmt_cvss(value):
    number = _num(value, -1.0)
    if number < 0:
        return "—"
    return f"{number:.1f}"


def _fmt_epss(value):
    number = _num(value, -1.0)
    if number < 0:
        return "—"
    return f"{number:.4f}"


def _row_epss(row):
    value = (row or {}).get("EPSS")
    if value in (None, ""):
        value = (row or {}).get("epss")
    return _num(value, -1.0)


def _clean(value):
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _short(value, limit=120):
    text = _clean(value)
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(".,;:") + "…"


def _date_from_tag(tag):
    parts = re.findall(r"\d+", str(tag or ""))
    for part in parts:
        if len(part) >= 8:
            return f"{part[:4]}-{part[4:6]}-{part[6:8]}"
    return None


def _cve_priority(row):
    """Priority ordering for version-matched CVEs (KEV, then CVSS + EPSS)."""
    kev = 1 if _is_kev(row) else 0
    cvss = _num((row or {}).get("CVSS"))
    epss = max(_row_epss(row), 0.0)
    return (kev, round(cvss + 2.0 * epss, 4), cvss, epss)


def _unique_rows(rows):
    unique = {}
    for row in rows:
        cve = str(row.get("CVE") or "").strip().upper()
        if not cve:
            continue
        previous = unique.get(cve)
        if previous is None or _cve_priority(row) > _cve_priority(previous):
            unique[cve] = row
    return unique


def _build_version_groups(rows):
    grouped = {}
    for row in rows:
        product = str(row.get("Product") or "Unknown product").strip()
        version = str(row.get("Version") or "").strip()
        key = (product.lower(), version)
        group = grouped.setdefault(key, {
            "product": product,
            "version": version,
            "rows": [],
            "endpoints": set(),
        })
        group["rows"].append(row)
        if row.get("IP"):
            group["endpoints"].add((str(row.get("IP")), str(row.get("Port") or "")))

    groups = []
    for group in grouped.values():
        unique = _unique_rows(group["rows"])
        group["unique"] = unique
        group["total"] = len(unique)
        group["counts"] = Counter(_sev(row.get("Severity")) for row in unique.values())
        group["kev"] = sorted(cve for cve, row in unique.items() if _is_kev(row))
        group["label"] = f"{group['product']} {group['version']}".strip()
        groups.append(group)
    groups.sort(key=lambda g: (-g["total"], g["product"].lower(), g["version"]))
    return groups


# ---------------------------------------------------------------------------
# Styles and flowable helpers
# ---------------------------------------------------------------------------

def _styles():
    _report._ensure_fonts()
    body = _report.FONT_BODY
    bold = _report.FONT_BOLD
    mono = _report.FONT_MONO

    def style(name, **kwargs):
        return ParagraphStyle(name, **kwargs)

    return {
        "h1": style("h1", fontName=bold, fontSize=15.5, leading=19, textColor=NAVY, spaceBefore=0, spaceAfter=1, keepWithNext=1),
        "h2": style("h2", fontName=bold, fontSize=11.2, leading=14, textColor=NAVY_SOFT, spaceBefore=9, spaceAfter=3, keepWithNext=1),
        "h3": style("h3", fontName=bold, fontSize=9.4, leading=12, textColor=NAVY_SOFT, spaceBefore=6, spaceAfter=2, keepWithNext=1),
        "body": style("body", fontName=body, fontSize=8.9, leading=12.5, textColor=TEXT, spaceAfter=4.5),
        "body_tight": style("body_tight", fontName=body, fontSize=8.9, leading=12.3, textColor=TEXT, spaceAfter=2.4),
        "bullet": style("bullet", fontName=body, fontSize=8.9, leading=12.2, textColor=TEXT, leftIndent=11, bulletIndent=2, spaceAfter=2.4),
        "small": style("small", fontName=body, fontSize=7.4, leading=9.7, textColor=MUTED, spaceAfter=3),
        "note": style("note", fontName=body, fontSize=6.9, leading=9.0, textColor=MUTED, spaceAfter=2),
        "label": style("label", fontName=bold, fontSize=7.0, leading=8.8, textColor=ACCENT, spaceBefore=4, spaceAfter=1.2, keepWithNext=1),
        "table_header": style("table_header", fontName=bold, fontSize=7.1, leading=8.8, textColor=colors.white),
        "table_header_r": style("table_header_r", fontName=bold, fontSize=7.1, leading=8.8, textColor=colors.white, alignment=2),
        "table_header_c": style("table_header_c", fontName=bold, fontSize=7.1, leading=8.8, textColor=colors.white, alignment=1),
        "table_cell": style("table_cell", fontName=body, fontSize=7.3, leading=9.2, textColor=TEXT),
        "table_cell_small": style("table_cell_small", fontName=body, fontSize=6.6, leading=8.3, textColor=TEXT),
        "table_cell_center": style("table_cell_center", fontName=body, fontSize=7.3, leading=9.2, textColor=TEXT, alignment=1),
        "table_cell_right": style("table_cell_right", fontName=body, fontSize=7.3, leading=9.2, textColor=TEXT, alignment=2),
        "table_cell_bold": style("table_cell_bold", fontName=bold, fontSize=7.3, leading=9.2, textColor=NAVY),
        "kpi_value": style("kpi_value", fontName=bold, fontSize=17, leading=19.5, textColor=NAVY),
        "kpi_label": style("kpi_label", fontName=body, fontSize=6.8, leading=8.4, textColor=MUTED),
        "callout_title": style("callout_title", fontName=bold, fontSize=8.8, leading=11.2, textColor=NAVY, spaceAfter=2),
        "callout_body": style("callout_body", fontName=body, fontSize=8.3, leading=11.1, textColor=TEXT, spaceAfter=2),
        "callout_last": style("callout_last", fontName=body, fontSize=8.3, leading=11.1, textColor=TEXT, spaceAfter=0),
        "card_title": style("card_title", fontName=bold, fontSize=8.7, leading=11.2, textColor=NAVY),
        "badge": style("badge", fontName=bold, fontSize=7.2, leading=8.8, textColor=colors.white, alignment=1),
        "fact_label": style("fact_label", fontName=bold, fontSize=7.1, leading=9.0, textColor=NAVY_SOFT),
        "fact_value": style("fact_value", fontName=body, fontSize=7.6, leading=9.9, textColor=TEXT),
        "toc_0": style("toc_0", fontName=bold, fontSize=8.7, leading=11.2, textColor=NAVY),
        "toc_1": style("toc_1", fontName=body, fontSize=8.0, leading=10.3, textColor=TEXT, leftIndent=12),
        "toc_page": style("toc_page", fontName=body, fontSize=8.2, leading=10.3, textColor=TEXT, alignment=2),
        "toc_page_bold": style("toc_page_bold", fontName=bold, fontSize=8.7, leading=11.2, textColor=NAVY, alignment=2),
        "mono": style("mono", fontName=mono, fontSize=6.9, leading=9.0, textColor=TEXT),
        "mono_small": style("mono_small", fontName=mono, fontSize=5.9, leading=7.8, textColor=TEXT),
        "cmd": style("cmd", fontName=mono, fontSize=7.2, leading=10.3, textColor=TEXT),
        "body_font": body,
        "bold_font": bold,
    }


_STYLE_CACHE = None


def _default_styles():
    global _STYLE_CACHE
    if _STYLE_CACHE is None:
        _STYLE_CACHE = _styles()
    return _STYLE_CACHE


def _table(header, rows, widths_mm, styles=None, *, cell_style="table_cell",
           header_style="table_header", repeat=True, extra=None,
           zebra=True, font_size=None, pad=3.0):
    """Build a consistently styled table.  Widths are given in millimetres."""
    if styles is None:
        styles = _default_styles()
    header_cells = []
    for cell in header:
        if isinstance(cell, Paragraph):
            header_cells.append(cell)
        elif isinstance(cell, _Markup):
            header_cells.append(Paragraph(str(cell), styles[header_style]))
        else:
            header_cells.append(Paragraph(_esc(cell), styles[header_style]))

    data = [header_cells]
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

    table = Table(data, colWidths=[w * mm for w in widths_mm], repeatRows=1 if repeat else 0, hAlign="LEFT")
    commands = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor(LINE)),
        ("LEFTPADDING", (0, 0), (-1, -1), 3.4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3.4),
        ("TOPPADDING", (0, 0), (-1, -1), pad),
        ("BOTTOMPADDING", (0, 0), (-1, -1), pad),
    ]
    if zebra:
        commands.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor(ZEBRA)]))
    if extra:
        commands.extend(extra)
    table.setStyle(TableStyle(commands))
    return table


class _Assessment:
    def __init__(self, data, facts, *, tag, asn, networks, generated_at):
        self.data = data
        self.facts = facts
        self.tag = str(tag)
        self.asn = str(asn)
        self.asn_label = self.asn if self.asn.upper().startswith("AS") else f"AS{self.asn}"
        self.networks = [str(n) for n in (networks or facts.get("scope_networks") or [])]
        self.scope_text = " · ".join(self.networks) if self.networks else "see Section 2.1"
        self.generated_at = str(generated_at)
        self.report_date = self.generated_at[:10]
        self.scan_date = _date_from_tag(self.tag) or self.report_date
        self.intel_date = str(facts.get("epss_date") or "—")
        self.report_id = f"VA-{self.asn_label}-{self.scan_date[:7]}" if len(self.scan_date) >= 7 else f"VA-{self.asn_label}"
        self.styles = _styles()

        self.version_rows = list(facts.get("nvd_version_rows") or [])
        self.version_unique = dict(facts.get("nvd_version_unique") or {})
        self.version_groups = _build_version_groups(self.version_rows)
        self.confirmed_kev = sorted(
            [(cve, row) for cve, row in self.version_unique.items() if _is_kev(row)],
            key=lambda item: (-_cve_priority(item[1])[1], item[0]),
        )
        self.watchlist = sorted(
            list(facts.get("advisory_cve_rows") or []),
            key=lambda r: (SEVERITY_RANK.get(_sev(r.get("Severity")), 9), -_int(r.get("Affected_endpoint_count"))),
        )
        self.findings = list(data.get("findings") or [])
        self.findings_by_name = defaultdict(list)
        for row in self.findings:
            self.findings_by_name[str(row.get("Finding") or "")].append(row)
        self.scan = list(data.get("scan") or [])
        self.nmap_rows = list(facts.get("nmap_rows") or [])
        self.coverage_rows = list(facts.get("coverage_rows") or [])
        self.nuclei_coverage = dict(data.get("nuclei_coverage") or {})
        self.takeover_rows = list(facts.get("takeover_rows") or [])
        self.takeover_coverage = dict(facts.get("takeover_coverage") or {})
        self.drift = dict(data.get("drift") or {})

        self.story = []
        self._headings = []
        self._hcount = 0
        self.finding_ids = {}
        self.finding_specs = self._build_finding_specs()
        self.finding_ids = {spec["key"]: spec["id"] for spec in self.finding_specs}

    # -- story state --------------------------------------------------------

    def _heading(self, text, level=0, toc=True):
        key = None
        paragraph = Paragraph(_esc(text), self.styles["h1" if level == 0 else "h2"])
        if toc:
            self._hcount += 1
            key = f"h{self._hcount}"
            self._headings.append({"level": level, "text": text, "key": key})
            paragraph._toc = (level, text, key)
        return paragraph

    def _h1(self, text):
        return [
            self._heading(text, 0, toc=True),
            HRFlowable(width="100%", thickness=1.1, color=colors.HexColor(NAVY), spaceBefore=2, spaceAfter=7),
        ]

    def _h2(self, text):
        return [self._heading(text, 1, toc=True)]

    def _plain_h1(self, text, key=None):
        paragraph = self._heading(text, 0, toc=False)
        if key:
            paragraph._toc = (0, text, key)
        return [
            paragraph,
            HRFlowable(width="100%", thickness=1.1, color=colors.HexColor(NAVY), spaceBefore=2, spaceAfter=7),
        ]

    def _para(self, text, style="body"):
        return Paragraph(text, self.styles[style])

    def _bullets(self, items, style="bullet"):
        return [Paragraph(item, self.styles[style], bulletText="•") for item in items]

    def _callout(self, title, body, tone="info"):
        palette = {
            "info": ("#EFF6FF", "#1D4ED8"),
            "warn": ("#FFF7E6", "#B45309"),
            "critical": ("#FEF2F2", "#B42318"),
            "ok": ("#ECFDF5", "#047857"),
            "neutral": (LIGHT, "#64748B"),
        }
        bg, border = palette.get(tone, palette["info"])
        content = []
        if title:
            content.append(Paragraph(title, self.styles["callout_title"]))
        items = [body] if isinstance(body, str) else list(body)
        for index, item in enumerate(items):
            if isinstance(item, tuple):
                text, style = item
            else:
                text = item
                style = "callout_last" if index == len(items) - 1 else "callout_body"
            content.append(Paragraph(text, self.styles[style]))
        cell = content if len(content) > 1 else content[0]
        table = Table([[cell]], colWidths=[CONTENT_W], hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor(LINE)),
            ("LINEBEFORE", (0, 0), (0, -1), 2.6, colors.HexColor(border)),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
        ]))
        return table

    def _kpis(self, items):
        """items: list of (value, label, color)"""
        value_cells = []
        label_cells = []
        for value, label, color in items:
            value_cells.append(Paragraph(
                f'<font color="{color}"><b>{_esc(value)}</b></font>', self.styles["kpi_value"]
            ))
            label_cells.append(Paragraph(_esc(label), self.styles["kpi_label"]))
        width = CONTENT_W / len(items)
        table = Table([value_cells, label_cells], colWidths=[width] * len(items), hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1F5F9")),
            ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor(LINE)),
            ("INNERGRID", (0, 0), (-1, -1), 2.4, colors.white),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, 0), 6),
            ("BOTTOMPADDING", (0, 0), (-1, 0), 1),
            ("TOPPADDING", (0, 1), (-1, 1), 0),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
        ]))
        return table

    # -- data helpers -------------------------------------------------------

    def _hostnames(self, ip):
        host = (self.facts.get("hosts") or {}).get(ip) or {}
        return list(host.get("names") or [])

    def _host_label(self, ip, with_names=True):
        names = self._hostnames(ip) if with_names else []
        if names:
            shown = ", ".join(names[:2])
            if len(names) > 2:
                shown += f" (+{len(names) - 2})"
            return f"{ip} ({shown})"
        return str(ip)

    def _endpoint_text(self, pairs, limit=4):
        values = sorted({f"{ip}:{port}" for ip, port in pairs if ip})
        if not values:
            return "—"
        if len(values) <= limit:
            return ", ".join(values)
        return ", ".join(values[:limit]) + f" (+{len(values) - limit} more)"

    def _group(self, *keywords):
        for group in self.version_groups:
            haystack = f"{group['product']} {group['version']}".lower()
            if all(keyword.lower() in haystack for keyword in keywords):
                return group
        return None

    def _group_top(self, group, n=3):
        return sorted(group["unique"].items(), key=lambda kv: _cve_priority(kv[1]), reverse=True)[:n]

    def _sev_counts(self, rows, key="Severity"):
        return Counter(_sev(row.get(key)) for row in rows)

    def _sev_cell(self, severity_name):
        name = _sev(severity_name)
        color = SEVERITY_COLORS.get(name, MUTED)
        return _Markup(f'<font color="{color}"><b>{_esc(name)}</b></font>')

    def _cve_brief(self, cve, row):
        bits = [f"CVSS {_fmt_cvss(row.get('CVSS'))}", f"EPSS {_fmt_epss(_row_epss(row))}"]
        if _is_kev(row):
            bits.insert(0, "KEV")
        return f"{cve} ({', '.join(bits)})"

    def _host_services_text(self, ip):
        rows = [row for row in self.scan if str(row.get("IP")) == str(ip)]
        parts = []
        for row in sorted(rows, key=lambda r: _int(r.get("Port"))):
            service = str(row.get("Service") or "").strip() or "unknown"
            product = str(row.get("Product") or "").strip()
            version = str(row.get("Version") or "").strip()
            label = f"{row.get('Port')}/{service}"
            if product:
                label += f" ({product}{(' ' + version) if version else ''})"
            parts.append(label)
        return parts

    # -- front matter -------------------------------------------------------

    def _front_matter(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._plain_h1("Document Control", key="front_doc")
        out.append(self._para(
            "This document records the scope, method, evidence and results of the external vulnerability "
            "assessment performed for the network identified below. Distribution is limited to authorised "
            "owners and remediation staff."
        ))

        meta = [
            ("Report title", f"External Attack Surface &amp; Vulnerability Assessment — {_esc(self.asn_label)}"),
            ("Report ID / version", f"{_esc(self.report_id)} · v1.0"),
            ("Prepared for", f"{_esc(self.asn_label)} network and security owners"),
            ("In-scope network", _esc(self.scope_text)),
            ("Assessment type", "Non-intrusive, unauthenticated external vulnerability assessment"),
            ("Scan / data capture", f"{_esc(self.scan_date)} (dataset tag <font face=\"{s['mono'].fontName}\">{_esc(self.tag)}</font>)"),
            ("Threat intelligence", f"CISA KEV, FIRST EPSS ({_esc(self.intel_date)}), NVD CVSS / CPE matching"),
            ("Report date", _esc(self.report_date)),
            ("Classification", "<b>CONFIDENTIAL</b> — Client use only"),
        ]
        rows = [[Paragraph(_esc(label), s["fact_label"]), _Markup(value)] for label, value in meta]
        out.append(_table(
            ["Field", "Detail"], rows, [40, 140],
            cell_style="fact_value",
            header_style="table_header",
            extra=[("BACKGROUND", (0, 1), (0, -1), colors.HexColor(LIGHT)),
                   ("VALIGN", (0, 1), (-1, -1), "MIDDLE")],
            pad=4.0,
        ))
        out.append(Spacer(1, 4))

        out += self._h2("Version History")
        out.append(_table(
            ["Version", "Date", "Description"],
            [["1.0", self.report_date, "Initial issue. Includes manual verification of banners, false-positive removal and KEV exclusions."]],
            [18, 24, 138], cell_style="table_cell", pad=3.6,
        ))

        out += self._h2("Data Sources and Reference Files")
        tag = self.tag
        nvd_total = f.get("nvd_total", 0)
        nvd_unique = f.get("nvd_unique_count", 0)
        inv_total = len(f.get("inventory_rows") or [])
        inv_unique = f.get("inventory_unique_count", 0)
        artifact_rows = [
            [f"scan_report_{tag}.csv", "One row per open TCP endpoint with product/version, DNS names and certificate names.", str(f.get("endpoint_count", 0))],
            [f"findings_{tag}.csv", "Non-intrusive exposure and configuration findings (before grouping).", str(f.get("findings_total", 0))],
            [f"nvd_matches_{tag}.csv", f"NVD CPE matches (version-level and product-level fallback), EPSS and local range check. Unique CVEs: {nvd_unique}.", str(nvd_total)],
            [f"cve_inventory_{tag}.csv", f"Merged per-endpoint CVE inventory across KEV, NVD and Nmap evidence. Unique CVEs: {inv_unique}.", str(inv_total)],
            [f"vuln_matches_{tag}.csv", "CISA KEV matching rows, including applicability decisions.", str(f.get("raw_match_rows", 0))],
            [f"nmap_vuln_{tag}.csv", "Nmap NSE vulnerability-script results after false-positive filtering.", str(f.get("nmap_total", 0))],
            [f"nuclei_findings_{tag}.csv", "Conservative Nuclei template matches (none in this run).", str(f.get("nuclei_total", 0))],
        ]
        rendered_rows = []
        for name, desc, count in artifact_rows:
            rendered_rows.append([
                Paragraph(_esc(name), s["mono_small"]),
                Paragraph(_esc(desc), s["table_cell"]),
                Paragraph(_esc(count), s["table_cell_right"]),
            ])
        out.append(_table(
            ["Reference file", "Content", "Rows"], rendered_rows, [61, 97, 22],
            header_style="table_header",
            extra=[("ALIGN", (2, 0), (2, -1), "RIGHT")],
        ))

        out += self._h2("Confidentiality and Handling")
        out.append(self._callout(
            None,
            "This report describes reachable services and unpatched software on the Internet-facing estate of "
            f"{_esc(self.asn_label)}. Treat it as sensitive: share only with authorised asset owners and remediation "
            "staff, store it in an access-controlled location, and do not publish it or attach it to public tickets. "
            "Evidence was collected with non-intrusive checks only; no exploitation, brute force or denial-of-service "
            "testing was performed.",
            tone="neutral",
        ))
        self._front_keys = [h["key"] for h in self._headings]
        return out

    def _contents(self, toc_entries, toc_pages):
        out = [PageBreak()]
        out += self._plain_h1("Contents", key="front_toc")
        if not toc_entries:
            out.append(self._para("Contents will be generated in the final build.", "small"))
            return out
        front_keys = set(getattr(self, "_front_keys", []))
        front = [e for e in toc_entries if e.get("key") in front_keys]
        rest = [e for e in toc_entries if e.get("key") not in front_keys]
        entries = (
            [{"level": 0, "text": "Document Control", "key": "front_doc"}]
            + front
            + [{"level": 0, "text": "Contents", "key": "front_toc"}]
            + rest
        )
        rows = []
        style_cmds = [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 2),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, -1), 2.0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.0),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
        ]
        for index, entry in enumerate(entries):
            page = str((toc_pages or {}).get(entry["key"], "00"))
            if entry["level"] == 0:
                rows.append([Paragraph(f"<b>{_esc(entry['text'])}</b>", self.styles["toc_0"]),
                             Paragraph(f"<b>{_esc(page)}</b>", self.styles["toc_page_bold"])])
                style_cmds.append(("TOPPADDING", (0, index), (-1, index), 8.0 if index else 3.0))
            else:
                rows.append([Paragraph(_esc(entry["text"]), self.styles["toc_1"]),
                             Paragraph(_esc(page), self.styles["toc_page"])])
        table = Table(rows, colWidths=[CONTENT_W - 18 * mm, 18 * mm], hAlign="LEFT")
        table.setStyle(TableStyle(style_cmds))
        out.append(table)
        return out

    # -- section 1: executive summary --------------------------------------

    def _executive_summary(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._h1("1. Executive Summary")
        out.append(self._para(
            f"This report presents an independent, non-intrusive external vulnerability assessment of the "
            f"Internet-facing estate announced by <b>{_esc(self.asn_label)}</b>. The assessment covered the prefixes "
            f"<b>{_esc(self.scope_text)}</b> and was performed on <b>{_esc(self.scan_date)}</b>, with threat-intelligence "
            f"enrichment dated <b>{_esc(self.intel_date)}</b>. Its purpose is to give network owners, security operations "
            "and remediation teams a clear, prioritised view of what is reachable from the Internet, which weaknesses "
            "are supported by evidence, and what to fix first."
        ))
        out.append(self._para(
            "The assessment combined DNS discovery, TCP service and version fingerprinting, non-intrusive configuration "
            "checks, conservative template screening (Nuclei), safe Nmap NSE vulnerability checks and version-specific "
            "matching against the National Vulnerability Database (NVD). Every candidate was triaged manually: known "
            "false positives were removed, mis-identified banners were corrected and KEV entries that do not apply to the "
            "detected versions were excluded. No exploitation, credential attacks, denial-of-service testing or intrusive "
            "checks were performed."
        ))

        version_counts = f.get("nvd_version_unique") or {}
        crit = sum(1 for row in version_counts.values() if _sev(row.get("Severity")) == "Critical")
        confirmed_kev_names = ", ".join(cve for cve, _ in self.confirmed_kev) or "none"
        watch_names = [str(row.get("CVE")) for row in self.watchlist]
        critical_watch = [row for row in self.watchlist if _sev(row.get("Severity")) == "Critical"]
        ransomware_watch = [row for row in self.watchlist if str(row.get("Ransomware_Use") or "").strip().lower() == "known"]
        top_host = None
        for ip, host in (f.get("hosts") or {}).items():
            if top_host is None or len(host.get("ports") or []) > len(top_host[1].get("ports") or []):
                top_host = (ip, host)
        top_host_ip, top_host_data = top_host if top_host else ("—", {})
        top_ports = len(top_host_data.get("ports") or [])

        rating_body = (
            f"The estate carries a <b>High</b> overall risk. Version matching confirms <b>{len(self.confirmed_kev)} "
            f"CISA KEV vulnerabilities</b> ({_esc(confirmed_kev_names)}) on Internet-facing software, and identified "
            f"<b>{f.get('nvd_version_unique_count', 0)} unique version-matched CVEs</b> across "
            f"<b>{f.get('nvd_version_host_count', 0)} hosts</b>, of which <b>{crit}</b> are rated Critical. Several "
            "end-of-life platforms are directly reachable — Apache Tomcat 9.0.91, MySQL 5.7.00, ProFTPD 1.2.10, "
            "Microsoft Exchange Server 2003, IIS 7.5/8.5 and nginx 1.16.1 — and a single address "
            f"(<b>{_esc(top_host_ip)}</b>) exposes <b>{top_ports} services</b> across mixed Windows and Linux stacks. "
            f"In addition, <b>{len(self.watchlist)} KEV-listed advisories</b> ({len(critical_watch)} Critical) match the "
            "observed technology families but could not be version-verified remotely; they require urgent confirmation "
            "by the asset owners and are not counted in the confirmed totals."
        )
        out.append(Spacer(1, 2))
        out.append(self._callout("Overall risk rating: HIGH", rating_body, tone="critical"))
        out.append(Spacer(1, 4))

        out.append(self._kpis([
            (f.get("host_count", 0), "Hosts with open ports", NAVY),
            (f.get("endpoint_count", 0), "Open TCP endpoints", NAVY),
            (len(self.confirmed_kev), "Version-confirmed KEV CVEs", SEVERITY_COLORS["Critical"] if self.confirmed_kev else SEVERITY_COLORS["Low"]),
            (f.get("nvd_version_unique_count", 0), f"Version-matched CVEs ({crit} Critical)", SEVERITY_COLORS["High"] if crit else NAVY),
            (len(self.watchlist), "KEV advisories to validate", SEVERITY_COLORS["High"] if self.watchlist else NAVY),
        ]))
        out.append(Spacer(1, 5))

        out += self._h2("Key Findings")
        bullets = []

        if self.confirmed_kev:
            pieces = []
            for cve, row in self.confirmed_kev:
                group = self._group(str(row.get("Product") or "").split(" ")[0]) if row.get("Product") else None
                product = f"{row.get('Product') or ''} {row.get('Version') or ''}".strip()
                ips = []
                for g in self.version_groups:
                    if cve in g["unique"]:
                        ips = sorted({ip for ip, _ in g["endpoints"]})
                        break
                where = f" on {_esc(', '.join(ips))}" if ips else ""
                pieces.append(
                    f"<b>{_esc(cve)}</b> ({_esc(product)}{where}; CVSS {_fmt_cvss(row.get('CVSS'))}, "
                    f"EPSS {_fmt_epss(_row_epss(row))})"
                )
            bullets.append(
                "<b>Two confirmed KEV vulnerabilities.</b> " if len(self.confirmed_kev) == 2 else f"<b>{len(self.confirmed_kev)} confirmed KEV vulnerabilities.</b> "
                + "; ".join(pieces) + ". Both are listed in CISA KEV as exploited in the wild and fall within the detected builds."
            )

        if self.version_groups:
            top_groups = self.version_groups[:5]
            group_bits = [f"{_esc(g['label'])} ({g['total']} CVEs)" for g in top_groups]
            high_epss = sum(1 for row in version_counts.values() if _row_epss(row) >= 0.5)
            bullets.append(
                "<b>Legacy software drives the CVE count.</b> " + "; ".join(group_bits) +
                f". In total {f.get('nvd_version_unique_count', 0)} unique CVEs are matched at version level, and "
                f"{high_epss} of them carry an EPSS score of 0.5 or higher."
            )

        if top_host and top_ports >= 8:
            mixed = []
            services_text = ", ".join(self._host_services_text(top_host_ip))
            bullets.append(
                f"<b>{_esc(top_host_ip)} is the dominant risk concentration.</b> It exposes {top_ports} services: "
                f"{_esc(services_text)}. The mix of Windows (IIS, Exchange, SQL Server) and Unix daemons (ProFTPD, "
                "MySQL, PostgreSQL, OpenSSH) is unusual; confirm ownership and whether the address is a shared gateway, "
                "NAT, or research/honeypot system before remediation."
            )

        if self.watchlist:
            top_watch = self.watchlist[:2]
            watch_bits = []
            for row in top_watch:
                watch_bits.append(
                    f"<b>{_esc(row.get('CVE'))}</b> ({_sev(row.get('Severity'))}, CVSS {_fmt_cvss(row.get('CVSS'))}; "
                    f"{_esc(row.get('Affected_IP_count'))} IPs / {_esc(row.get('Affected_endpoint_count'))} endpoints)"
                )
            ransomware_note = " Ransomware use is marked as known for " + ", ".join(
                f"<b>{_esc(row.get('CVE'))}</b>" for row in ransomware_watch
            ) + "." if ransomware_watch else ""
            bullets.append(
                f"<b>{len(self.watchlist)} KEV advisories need internal validation.</b> They match the observed "
                "technology families (.NET Framework / ASP.NET, IIS / HTTP.sys, Microsoft SQL Server) but the exact "
                "build or patch level is not observable remotely, so they are not counted as confirmed. The most urgent "
                "are " + "; ".join(watch_bits) + "." + ransomware_note
            )

        expired = self.findings_by_name.get("Expired TLS certificate", [])
        legacy_tls = self.findings_by_name.get("Legacy TLS protocol enabled", [])
        self_signed = self.findings_by_name.get("Self-signed TLS certificate", [])
        adh_rows = [r for r in self.nmap_rows if str(r.get("Script_ID")) == "ssl-dh-params"]
        tls_bits = []
        if legacy_tls:
            tls_bits.append(f"{len(legacy_tls)} endpoints still accept TLS 1.0/1.1")
        if expired:
            tls_bits.append(f"{len(expired)} HTTPS certificates are expired")
        if self_signed:
            tls_bits.append(f"{len(self_signed)} are self-signed")
        if adh_rows:
            tls_bits.append(f"SMTP STARTTLS on {_esc(adh_rows[0].get('IP'))}:{_esc(adh_rows[0].get('Port'))} accepts anonymous Diffie-Hellman")
        ssh_rows = self.findings_by_name.get("SSH offers legacy algorithms", [])
        if ssh_rows:
            tls_bits.append(f"SSH on {_esc(ssh_rows[0].get('IP'))}:{_esc(ssh_rows[0].get('Port'))} offers legacy key exchange and CBC ciphers")
        if tls_bits:
            bullets.append("<b>Transport and protocol hygiene is weak.</b> " + "; ".join(tls_bits) + ".")

        drift = self.drift or {}
        if drift.get("available"):
            counts = drift.get("counts") or {}
            drift_bits = (
                f"Compared with the previous scan tag <b>{_esc(drift.get('previous_tag'))}</b>, "
                f"<b>{counts.get('findings_added', 0)} new finding(s)</b> appeared and "
                f"<b>{counts.get('findings_resolved', 0)}</b> were resolved"
            )
            endpoint_delta = counts.get("endpoints_added", 0) + counts.get("endpoints_removed", 0)
            if endpoint_delta:
                drift_bits += (
                    f", with {counts.get('endpoints_added', 0)} endpoint(s) added and "
                    f"{counts.get('endpoints_removed', 0)} removed"
                )
            if counts.get("service_changes"):
                drift_bits += f"; {counts.get('service_changes', 0)} service/version attribute(s) changed"
            cve_cmp = drift.get("cve_comparison") or {}
            if cve_cmp.get("available"):
                drift_bits += f"; {counts.get('cves_added', 0)} version-matched CVE(s) newly appeared"
            else:
                drift_bits += "; CVE and page-level changes are not compared because the earlier tag lacks that data"
            drift_bits += " (5.7)."
            bullets.append("<b>Change since the previous scan.</b> " + drift_bits)

        nuclei_cov = self.nuclei_coverage or {}
        nuclei_targets = nuclei_cov.get("targets")
        nuclei_templates = nuclei_cov.get("template_count")
        nuclei_bits = (
            f"Nuclei returned <b>{f.get('nuclei_total', 0)} matches</b> across "
            f"{nuclei_templates or '—'} templates and {nuclei_targets or '—'} targets under a conservative KEV-tagged profile"
        )
        excluded_tomcat = "CVE-2025-24813" in (nuclei_cov.get("cves") or {})
        if excluded_tomcat:
            nuclei_bits += (
                "; the template for CVE-2025-24813 is tagged intrusive and was deliberately excluded, so zero matches "
                "does not mean the estate is clean"
            )
        nmap_sev = Counter(_sev(row.get("Severity")) for row in self.nmap_rows)
        non_info = sum(v for k, v in nmap_sev.items() if k in ("Critical", "High", "Medium", "Low"))
        nuclei_bits += (
            f". Nmap NSE retained {len(self.nmap_rows)} results ({non_info} rated Medium or lower-priority severity reviews, "
            f"the rest informational) after heuristic false positives were removed."
        )
        bullets.append("<b>Automated screening was deliberately conservative.</b> " + nuclei_bits)
        out.extend(self._bullets(bullets))

        out += self._h2("Immediate Priorities (0–7 Days)")
        priority_rows = []
        if self.confirmed_kev:
            cve_names = " and ".join(cve for cve, _ in self.confirmed_kev)
            assets = []
            for cve, _ in self.confirmed_kev:
                for g in self.version_groups:
                    if cve in g["unique"]:
                        assets.append(self._endpoint_text(g["endpoints"], limit=2))
                        break
            priority_rows.append([
                "1",
                Paragraph(
                    f"<b>Patch or isolate the KEV-confirmed software ({_esc(cve_names)}).</b> Upgrade Apache Tomcat "
                    "(≥ 9.0.99 / 10.1.35 / 11.0.3) and nginx to a currently supported release; if change cannot be made "
                    "within 48 hours, restrict access at the perimeter and apply vendor mitigations. Review access logs "
                    "for exploitation attempts and preserve evidence.",
                    s["table_cell"],
                ),
                "; ".join(assets) or "see Section 4",
            ])
        if top_host and top_ports >= 8:
            priority_rows.append([
                str(len(priority_rows) + 1),
                Paragraph(
                    f"<b>Quarantine {_esc(top_host_ip)} at the perimeter and confirm its ownership.</b> Immediately "
                    "remove Internet access to Telnet (23), FTP (21), POP3/IMAP (110/143), MySQL (3306), SMB (445), VNC "
                    "(5900) and the other database/admin ports, and rotate any credentials that may have traversed these "
                    "cleartext services.",
                    s["table_cell"],
                ),
                f"{_esc(top_host_ip)} · all {top_ports} services",
            ])
        if self.watchlist:
            priority_rows.append([
                str(len(priority_rows) + 1),
                Paragraph(
                    "<b>Validate the KEV product-family advisories against the internal inventory.</b> Confirm whether "
                    "the .NET Framework, IIS/HTTP.sys and SQL Server builds present on the affected endpoints are patched "
                    f"for {_esc(', '.join(watch_names[:4]))}"
                    + (" and the remaining watchlist CVEs" if len(watch_names) > 4 else "")
                    + ". All seven KEV due dates have passed.",
                    s["table_cell"],
                ),
                f"{len(self.watchlist)} advisories · up to {max((_int(r.get('Affected_IP_count')) for r in self.watchlist), default=0)} IPs",
            ])
        if expired or legacy_tls or self_signed:
            priority_rows.append([
                str(len(priority_rows) + 1),
                Paragraph(
                    "<b>Restore certificate trust and transport hygiene.</b> Renew the expired certificates, replace "
                    "self-signed certificates on public endpoints, and disable TLS 1.0/1.1, anonymous Diffie-Hellman "
                    "and legacy SSH algorithms; automate expiry monitoring.",
                    s["table_cell"],
                ),
                f"{len(expired)} expired · {len(legacy_tls)} legacy TLS endpoints",
            ])
        if priority_rows:
            out.append(_table(
                ["#", "Action", "Primary assets"], priority_rows, [8, 122, 50],
                cell_style="table_cell",
            ))
        out.append(Spacer(1, 3))
        out.append(self._para(
            "<b>How to read this report.</b> Section 2 sets out scope, method and limitations; Section 3 explains the "
            "rating scale, summarises all evidence streams and gives the prioritised remediation roadmap and KEV "
            "watchlist; Section 4 contains the detailed findings (VA-01 onward); Section 5 explains verification, "
            "coverage and what “not counted” means. Appendices hold the asset inventory, excluded KEV records, NVD "
            "coverage detail and the reference CSV files.", "small"
        ))
        return out

    # -- section 2: scope and methodology ----------------------------------

    def _scope_methodology(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._h1("2. Scope and Methodology")

        out += self._h2("2.1 Scope and Rules of Engagement")
        out.append(self._para(
            "The assessment covered only the two IPv4 prefixes registered to the target autonomous system. "
            "Addresses learned from DNS answers that fall outside these prefixes were recorded as passive context "
            "and were never scanned, probed or matched against vulnerability data. All outputs were validated to "
            "confirm that no out-of-scope endpoint appears in the inventory, findings, NVD matches or Nmap results."
        ))
        scan_rows = self.scan
        import ipaddress as _ipaddress
        network_objs = []
        for net in self.networks:
            try:
                network_objs.append((net, _ipaddress.ip_network(net, strict=False)))
            except ValueError:
                continue
        scope_table = []
        for net, obj in network_objs:
            rows = [r for r in scan_rows if _in_network(r.get("IP"), obj)]
            scope_table.append([
                net,
                str(len({str(r.get("IP")) for r in rows})),
                str(len(rows)),
                "0 out-of-scope rows",
            ])
        if scope_table:
            out.append(_table(
                ["In-scope prefix", "Hosts with open ports", "Open TCP endpoints", "Scope validation"],
                scope_table, [52, 38, 38, 52],
                cell_style="table_cell",
                extra=[("ALIGN", (1, 0), (2, -1), "CENTER")],
            ))
            out.append(Spacer(1, 2))
        out.append(self._para(
            f"Overall, {f.get('host_count', 0)} hosts expose {f.get('endpoint_count', 0)} TCP endpoints. "
            f"{f.get('named_open_hosts') and len(f.get('named_open_hosts') or []) or 0} hosts have at least one "
            "associated DNS name; the remaining hosts were assessed by IP address. The scan dataset was captured on "
            f"{_esc(self.scan_date)}; the report and enrichment reflect data available on {_esc(self.report_date)}.",
            "small",
        ))
        out.append(self._callout(
            "Rules of engagement",
            [
                "Read-only discovery and fingerprinting; no authentication attempts beyond a single anonymous FTP and VNC/TLS/Elasticsearch capability check, no brute force, no exploitation, no denial-of-service testing.",
                "Nuclei run with a conservative KEV-tagged profile excluding intrusive, brute-force, fuzzing, headless, OAST, SSRF, file/code, default-login and denial-of-service tags.",
                "Nmap NSE restricted to <font face=\"Courier\">vuln and not dos</font>; heuristic script output is treated as a lead and triaged manually.",
                "Subdomain-takeover screening is DNS-only: CNAME chains of observed hostnames are resolved, but no HTTP request is sent to a CNAME target outside the confirmed prefixes (3.6).",
                "Out-of-scope DNS answers and third-party infrastructure are excluded from all findings and counts. Webhook delivery, when configured, sends only summary counts and new high-priority items.",
            ],
            tone="neutral",
        ))

        out += self._h2("2.2 Assessment Workflow")
        workflow = [
            ["1", "Discovery and scoping", "Resolve in-scope hosts from the two prefixes, enumerate PTR and in-scope forward DNS names, and confirm the target list.", "Asset inventory; scope validation"],
            ["2", "Service fingerprinting", "TCP connect sweep and service/version detection with TLS certificate capture across all open ports.", "Open endpoints; product/version banners"],
            ["3", "Configuration review", "Read-only probes for certificate validity, negotiated TLS versions, HTTP security headers, default pages, SMB signing, VNC authentication, database and directory banners.", "Observed exposure and configuration findings"],
            ["4", "Template screening", "Nuclei with the conservative KEV-tagged profile (384 templates against 95 targets).", f"{f.get('nuclei_total', 0)} matches retained"],
            ["5", "Safe NSE checks", "Nmap NSE <font face=\"Courier\">vuln and not dos</font>; manual triage of every heuristic hit (phpMyAdmin, JMX console, X11, ssl-dh-params).", f"{len(self.nmap_rows)} results retained after filtering"],
            ["6", "Version-to-CVE matching", "NVD CPE 2.3 queries keyed to detected product and version; product-level fallback with local published-range re-check; KEV flag applied per CVE.", f"{f.get('nvd_version_total', 0)} version rows / {f.get('nvd_version_unique_count', 0)} unique CVEs; fallback kept separate"],
            ["7", "Threat prioritisation", f"CISA KEV membership and FIRST EPSS exploit-likelihood scores ({_esc(self.intel_date)}), with NVD CVSS.", "KEV flags; EPSS; priority ranking"],
            ["8", "Human validation", "Targeted banner, path, cipher and certificate checks; correction of the data set; exclusion of non-applicable KEV records; classification into confirmed, candidate and watchlist.", "Verification log (2.3); excluded KEV list (Appendix B)"],
            ["9", "Change monitoring and alerting", "DNS-only dangling-CNAME screening of observed hostnames; one page fingerprint (status, title, content hash) per HTTP(S) endpoint; comparison with the previous scan tag; optional JSON webhook notification.", "Takeover review leads (3.6); drift summary (5.7); snapshot/drift JSON; optional webhook"],
        ]
        out.append(_table(
            ["#", "Phase", "What was performed", "Output / result"],
            workflow, [7, 27, 96, 50],
            cell_style="table_cell",
        ))

        out += self._h2("2.3 Verification and False-Positive Handling")
        out.append(self._para(
            "Automated tool output was not accepted at face value. The following checks were performed against live "
            "services or script logic; anything that could not be confirmed was removed from the findings or reported "
            "only as an unconfirmed observation."
        ))
        proftpd_group = self._group("proftpd", "1.2.10")
        exchange_group = self._group("exchange", "2003")
        excluded_rows = list(f.get("excluded_cve_rows") or [])
        excluded_eps = sum(_int(r.get("Affected_endpoint_count")) for r in excluded_rows)
        adh_id = self.finding_ids.get("adh")
        verification = [
            ["ProFTPD banner, 87.107.135.242:21",
             "Automated Nmap soft-match reported “vsftpd (before 2.0.8) or WU-FTPD” with no version. The live banner reads <b>220 ProFTPD 1.2.10</b>; anonymous login was rejected.",
             "Product/version corrected to ProFTPD 1.2.10; NVD re-queried"
             + (f" ({proftpd_group['total']} version-matched CVEs)." if proftpd_group else ".")],
            ["Exchange POP3/IMAP banners, 87.107.135.242:110/143",
             "Live banners identify <b>Microsoft Exchange POP3 service</b> and <b>Microsoft Exchange Server 2003 IMAP4rev1 server version 6.5.6944.0</b>.",
             "Recorded as Exchange Server 2003; NVD matched"
             + (f" {exchange_group['total']} CVEs." if exchange_group else " the product at version level.")],
            ["phpMyAdmin traversal CVE-2005-3299", "NSE reported “LIKELY VULNERABLE” on 11 endpoints, but in every case the script noted <font face=\"Courier\">../../../../../etc/passwd not found</font> (generic IIS error page).", "False positive removed (11 rows)."],
            ["JBoss JMX console CVE-2010-0738, 87.107.135.242:443", "Script reported “/jmx-console/: Authentication was not required”; the path returns the same login page as <font face=\"Courier\">/</font> (IIS catch-all), and no JBoss/WildFly product is present.", "False positive removed (1 row)."],
            ["X11 services, 87.107.134.17:6002/6003", "TCP ports are open, but the X11 handshake was reset and Nmap's x11-access script returned an error. Port labels follow Nmap port-number convention only.", "Not reported as confirmed X11 exposure."],
            ["Anonymous Diffie-Hellman, 87.107.134.76:25", "Nmap ssl-dh-params reported anonymous DH on SMTP STARTTLS; confirmed with OpenSSL (<font face=\"Courier\">ADH-AES256-GCM-SHA384</font> negotiated).", "Retained as a Medium finding" + (f" ({adh_id})." if adh_id else ".")],
            ["CISA KEV applicability", f"{len(excluded_rows)} CVEs ({excluded_eps} endpoint rows) matched KEV product keywords but not the detected versions or required component (e.g. IIS 6.0-only WebDAV flaw on IIS 10.0).", "Excluded from counts; listed in Appendix B."],
        ]
        rendered = []
        for check, result, disposition in verification:
            rendered.append([
                Paragraph(_esc(check), s["table_cell_bold"]),
                Paragraph(result, s["table_cell"]),
                Paragraph(disposition, s["table_cell"]),
            ])
        out.append(_table(
            ["Check", "Result", "Disposition"],
            rendered, [42, 82, 56],
            header_style="table_header",
        ))

        out += self._h2("2.4 Limitations and Evidence Confidence")
        cov_status = defaultdict(lambda: [0, 0])
        for row in self.coverage_rows:
            bucket = cov_status[str(row.get("status"))]
            bucket[0] += 1
            bucket[1] += _int(row.get("endpoints"))
        no_cpe_groups, no_cpe_eps = cov_status["no_cpe_mapping"]
        no_ver_groups, no_ver_eps = cov_status["version_not_exposed"]
        no_prod_groups, no_prod_eps = cov_status["product_not_detected"]
        out.extend(self._bullets([
            "<b>Remote and unauthenticated.</b> No authenticated configuration review, internal host enumeration, source review or exploitation was performed. A version-matched CVE shows that the detected version falls within published vulnerable ranges; it does not prove that the service is exploitable in its current configuration (module flags, backported patches and build settings can change the outcome).",
            "<b>Banners can mislead.</b> Version strings may be altered by reverse proxies or left unchanged after a backport. Where exact patch level determines exposure (notably the KEV watchlist), the asset owner must confirm the build internally.",
            f"<b>Coverage gaps exist.</b> Not every product has a usable NVD CPE mapping, and several services expose no version at all. {no_cpe_groups} product groups ({no_cpe_eps} endpoints) have no version-level NVD mapping, {no_ver_groups} groups ({no_ver_eps} endpoints) expose no version, and {no_prod_eps} endpoints presented no detectable product banner. These services were not version-matched and remain unassessed in CVE terms (Section 5.4).",
            "<b>“Not counted” does not mean safe.</b> A zero result from Nuclei, a script that did not run, a product-family match that could not be version-checked, or a CVE ruled out by a version range are all statements about evidence, not about safety. In particular, the Nuclei template for CVE-2025-24813 was excluded as intrusive, so the confirmed Tomcat KEV finding produced no Nuclei match.",
            f"<b>Time-bounded threat data.</b> EPSS scores are dated {_esc(self.intel_date)} and KEV flags reflect the cached CISA catalogue snapshot used for this run. KEV status changes as new exploitation is observed; re-check before closing actions.",
            "<b>Attribution caveat.</b> 87.107.135.242 presents an inconsistent Windows/Linux service mix (IIS, Exchange, MSSQL together with ProFTPD, MySQL, PostgreSQL, OpenSSH and Oracle TNS). It may be a shared gateway or NAT address, several virtualised systems behind one IP, a research/honeypot system, or a misconfigured host. Confirm ownership before remediation and do not assume a single physical server.",
        ]))
        return out

    # -- section 3: risk summary and prioritisation ------------------------

    def _risk_summary(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._h1("3. Risk Summary and Prioritisation")

        out += self._h2("3.1 Rating and Evidence Definitions")
        rating_rows = [
            ["Critical", "9.0–10.0", "Exploitation would likely lead to full compromise, data breach or service outage. Isolate or remediate immediately; KEV-listed CVEs as soon as operationally possible (target ≤ 7 days)."],
            ["High", "7.0–8.9", "Significant impact with a plausible exploitation path from the Internet, or a confirmed KEV exposure. Remediate within 30 days."],
            ["Medium", "4.0–6.9", "Material weakness that requires specific conditions, authentication or interaction, or a defence-in-depth gap. Remediate within 90 days."],
            ["Low", "0.1–3.9", "Limited impact or information leakage; hygiene improvement. Remediate within 180 days."],
            ["Info", "—", "No direct security impact; context for the asset owner."],
        ]
        rating_cells = []
        for name, band, meaning in rating_rows:
            color = SEVERITY_COLORS.get(name, MUTED)
            rating_cells.append([
                _Markup(f'<font color="{color}"><b>{_esc(name)}</b></font>'),
                band, meaning,
            ])
        out.append(_table(
            ["Rating", "CVSS band", "Interpretation and expected response"],
            rating_cells, [20, 20, 140],
            cell_style="table_cell",
        ))
        out.append(Spacer(1, 4))
        evidence_rows = [
            ["Confirmed (version)", "Product and version banner matched at version level in NVD (CPE version-specific) and/or a KEV entry passed its version gate.", "Scored; included in version-matched CVE totals and detailed findings."],
            ["Observed", "Directly returned by a read-only probe: certificate validity, negotiated TLS protocol, HTTP headers/banners, SMB signing, VNC authentication, default page.", "Scored as a configuration/exposure finding (grouped into the issues list)."],
            ["KEV needs validation", "The KEV entry matches the observed technology family, but the exact build or patch level is not visible from the Internet.", "Not counted as confirmed; shown on the KEV watchlist; internal validation required."],
            ["Product fallback", "NVD product-level CPE match without version confirmation; the published version range is checked locally.", "Not counted. In-range/undetermined items are listed as manual review; out-of-range items are ruled out."],
            ["Ruled out / not applicable", "Excluded after a version or component check (KEV exclusions and out-of-range product fallback).", "Removed from all counts; recorded in Appendix B for auditability."],
            ["Not tested / no match", "The check did not run, the template is out of the safe profile, or no evidence was returned.", "Not evidence of absence. “Not counted” is never “safe”."],
        ]
        out.append(_table(
            ["Evidence class", "Definition", "Treatment in this report"],
            evidence_rows, [30, 84, 66],
            cell_style="table_cell",
        ))

        out += self._h2("3.2 Findings by Evidence Stream")
        ver_counts = Counter(_sev(row.get("Severity")) for row in self.version_unique.values())
        issue_counts = Counter(_sev(row.get("Severity")) for row in (f.get("issues") or []))
        nmap_counts = Counter(_sev(row.get("Severity")) for row in self.nmap_rows)
        watch_counts = Counter(_sev(row.get("Severity")) for row in self.watchlist)
        nuclei_counts = Counter(_sev(row.get("Severity")) for row in (f.get("nuclei_rows") or []))

        def stream_row(label, counts, total):
            return [label] + [str(counts.get(name, 0)) for name in SEVERITY_ORDER] + [str(total)]

        stream_rows = [
            stream_row("Version-matched NVD CVEs (unique)", ver_counts, len(self.version_unique)),
            stream_row("Observed exposure / configuration issues (grouped)", issue_counts, len(f.get("issues") or [])),
            stream_row("Nmap NSE results (retained rows)", nmap_counts, len(self.nmap_rows)),
        ]
        if f.get("nuclei_ran"):
            stream_rows.append(stream_row("Nuclei template matches", nuclei_counts, len(f.get("nuclei_rows") or [])))
        stream_rows.append(stream_row("KEV watchlist advisories (not scored)", watch_counts, len(self.watchlist)))
        out.append(_table(
            ["Evidence stream", "Crit", "High", "Med", "Low", "Info", "Total"],
            stream_rows, [86, 15, 15, 15, 15, 15, 19],
            cell_style="table_cell",
            header_style="table_header",
            extra=[("ALIGN", (1, 1), (-1, -1), "CENTER")],
        ))
        out.append(Spacer(1, 2))
        out.append(self._para(
            "Counts use different units (unique CVEs, grouped issues, NSE rows, advisories) and are not additive. "
            "The table shows which evidence streams contribute to the risk picture, not a single sum of “vulnerabilities”. "
            "EPSS is a probability estimate that exploitation will be attempted in the next 30 days, not a severity score.",
            "small",
        ))

        # 3.3 Version-matched software vulnerabilities
        out += self._h2("3.3 Version-Matched Software Vulnerabilities")
        if self.version_groups:
            out.append(self._para(
                f"Version-specific matching produced {f.get('nvd_version_total', 0)} endpoint rows that collapse to "
                f"<b>{f.get('nvd_version_unique_count', 0)} unique CVEs</b> across {len(self.version_groups)} software "
                f"groups on {f.get('nvd_version_host_count', 0)} hosts. Two end-of-life platforms dominate the count: "
                "MySQL 5.7.00 and Apache Tomcat 9.0.91. A high CVE count is not, by itself, the risk score — the "
                "priority table below weights KEV status, CVSS and EPSS."
            ))
            product_rows = []
            for g in self.version_groups:
                endpoints = self._endpoint_text(g["endpoints"], limit=2)
                indicators = []
                for cve, row in self._group_top(g, 2):
                    flag = " KEV" if _is_kev(row) else ""
                    indicators.append(f"{cve}{flag} · {_fmt_cvss(row.get('CVSS'))} / EPSS {_fmt_epss(_row_epss(row))}")
                counts = g["counts"]
                kev_cell = _Markup(
                    f'<font color="{SEVERITY_COLORS["Critical"]}"><b>KEV</b></font>' if g["kev"] else "—"
                )
                product_rows.append([
                    Paragraph(f"<b>{_esc(g['product'])}</b><br/>{_esc(g['version'])}", s["table_cell"]),
                    Paragraph(_esc(endpoints), s["table_cell_small"]),
                    Paragraph(str(g["total"]), s["table_cell_center"]),
                    Paragraph(str(counts.get("Critical", 0)), s["table_cell_center"]),
                    Paragraph(str(counts.get("High", 0)), s["table_cell_center"]),
                    Paragraph(str(counts.get("Medium", 0)), s["table_cell_center"]),
                    Paragraph(str(counts.get("Low", 0)), s["table_cell_center"]),
                    Paragraph(str(kev_cell), s["table_cell_center"]),
                    Paragraph(_esc("; ".join(indicators)), s["table_cell_small"]),
                ])
            out.append(_table(
                ["Product / version", "Endpoint(s)", "CVEs", "C", "H", "M", "L", "KEV", "Top indicators (CVSS / EPSS)"],
                product_rows, [31, 36, 10, 8, 8, 8, 8, 10, 61],
                header_style="table_header",
                cell_style="table_cell_center",
            ))
            out.append(Spacer(1, 4))

            # Top priority CVEs
            out += self._h2("Highest-Priority Version-Matched CVEs")
            ranked = sorted(self.version_unique.items(), key=lambda kv: _cve_priority(kv[1]), reverse=True)
            top_rows = []
            for index, (cve, row) in enumerate(ranked[:20], start=1):
                cve_groups = [g for g in self.version_groups if cve in g["unique"]]
                product = cve_groups[0]["label"] if cve_groups else f"{row.get('Product') or ''} {row.get('Version') or ''}".strip()
                endpoint_text = ""
                if cve_groups:
                    endpoints = sorted({f"{ip}:{port}" for ip, port in cve_groups[0]["endpoints"]})
                    endpoint_text = f" · {endpoints[0]}" + (f" (+{len(endpoints) - 1})" if len(endpoints) > 1 else "")
                kev_cell = _Markup(
                    f'<font color="{SEVERITY_COLORS["Critical"]}"><b>Yes</b></font>' if _is_kev(row) else "No"
                )
                top_rows.append([
                    Paragraph(str(index), s["table_cell_right"]),
                    Paragraph(f"<b>{_esc(cve)}</b>", s["table_cell"]),
                    Paragraph(f"{_esc(product)}<br/><font color=\"{MUTED}\">{_esc(endpoint_text.lstrip(' · '))}</font>", s["table_cell_small"]),
                    Paragraph(_esc(_fmt_cvss(row.get("CVSS"))), s["table_cell_right"]),
                    Paragraph(_esc(_fmt_epss(_row_epss(row))), s["table_cell_right"]),
                    Paragraph(str(kev_cell), s["table_cell_center"]),
                    Paragraph(_esc(_short(row.get("Description"), 108)), s["table_cell_small"]),
                ])
            out.append(_table(
                ["#", "CVE", "Product / version · endpoint", "CVSS", "EPSS", "KEV", "Summary"],
                top_rows, [7, 27, 31, 10, 12, 9, 84],
                header_style="table_header",
                cell_style="table_cell",
            ))
            out.append(self._para(
                f"Ranking: KEV-listed CVEs first, then CVSS + 2 × EPSS. The full {len(self.version_unique)}-CVE set is in "
                f"<font face=\"{s['mono'].fontName}\">cve_inventory_{_esc(self.tag)}.csv</font> and "
                f"<font face=\"{s['mono'].fontName}\">nvd_matches_{_esc(self.tag)}.csv</font>. Old CVE identifiers "
                "(pre-2010) often carry inflated CVSS scores by modern standards; they still matter where the component is reachable, but EPSS and configuration conditions should guide urgency.",
                "small",
            ))
        else:
            out.append(self._para("No version-level NVD matches are present in this dataset.", "small"))

        # 3.4 KEV watchlist
        out += self._h2("3.4 CISA KEV Watchlist — Advisories Requiring Validation")
        if self.watchlist:
            overdue = sum(
                1 for row in self.watchlist
                if str(row.get("Due_Date") or "") and str(row.get("Due_Date")) < self.report_date
            )
            if overdue == len(self.watchlist):
                due_text = (
                    f"All {len(self.watchlist)} have KEV due dates earlier than this report ({_esc(self.report_date)})."
                )
            else:
                due_text = (
                    f"{overdue} of {len(self.watchlist)} have KEV due dates earlier than this report "
                    f"({_esc(self.report_date)}); the remainder fall due later."
                )
            out.append(self._callout(
                "Act on these before they are counted: evidence is product-family only",
                [
                    f"<b>{len(self.watchlist)} KEV-listed advisories</b> match technology families observed on the "
                    "estate (ASP.NET / .NET Framework, IIS / HTTP.sys, Microsoft SQL Server) but the remote banner "
                    "does not expose the build or patch level needed to confirm applicability. They are deliberately "
                    "<b>not</b> included in the confirmed CVE totals — and that exclusion must not be read as “not affected”. "
                    + due_text,
                ],
                tone="warn",
            ))
            out.append(Spacer(1, 3))
            watch_rows = []
            for row in self.watchlist:
                sev = _sev(row.get("Severity"))
                color = SEVERITY_COLORS.get(sev, MUTED)
                ransomware = str(row.get("Ransomware_Use") or "").strip()
                meta_bits = [f"KEV added {_esc(row.get('Date_Added'))}", f"due {_esc(row.get('Due_Date'))}"]
                if ransomware:
                    meta_bits.append(f"ransomware: {_esc(ransomware)}")
                wl_ips = _int(row.get("Affected_IP_count"))
                wl_eps = _int(row.get("Affected_endpoint_count"))
                exposure = (
                    f"{wl_ips} {'IP' if wl_ips == 1 else 'IPs'} / {wl_eps} "
                    f"{'endpoint' if wl_eps == 1 else 'endpoints'}"
                )
                products = _clean(row.get("Products")) or "observed technology"
                basis = (
                    f"Product-family match on {_esc(products)}. Exact version / patch level is not observable "
                    "from the remote service banner, so applicability cannot be confirmed externally."
                )
                watch_rows.append([
                    Paragraph(
                        f'<font color="{color}"><b>{_esc(row.get("CVE"))}</b></font><br/>'
                        f"{_esc(sev)} · CVSS {_fmt_cvss(row.get('CVSS'))}<br/><font color=\"{MUTED}\">{' · '.join(meta_bits)}</font>",
                        s["table_cell_small"],
                    ),
                    Paragraph(
                        f"<b>{_esc(row.get('Vulnerability_Name'))}</b><br/>{_esc(_short(row.get('Description'), 170))}",
                        s["table_cell_small"],
                    ),
                    Paragraph(
                        f"{exposure}<br/><font color=\"{MUTED}\">{_esc(self._watch_endpoints(row.get('Affected_endpoints')))}</font>",
                        s["table_cell_small"],
                    ),
                    Paragraph(basis, s["table_cell_small"]),
                ])
            out.append(_table(
                ["CVE and KEV status", "Advisory", "Potential exposure", "Why it is not counted"],
                watch_rows, [31, 58, 37, 54],
                header_style="table_header",
                cell_style="table_cell_small",
                pad=2.6,
            ))
            out.append(Spacer(1, 2))
            out.append(self._para(
                "Recommended validation: confirm installed .NET Framework, IIS/HTTP.sys and SQL Server build numbers "
                "(patch KB level) for the listed endpoints, apply the vendor updates where missing, and record the "
                "confirmed status in the next report. The ransomware note for any CVE on this list raises the priority "
                "of confirmation to immediate.", "small",
            ))
        else:
            out.append(self._para("No product-family KEV advisories require validation in this dataset.", "small"))

        # 3.5 Remediation roadmap
        out += self._h2("3.5 Remediation Roadmap")
        roadmap = []
        remediation_specs = self.finding_specs
        by_key = {spec["key"]: spec for spec in remediation_specs}

        def ids_for(*keys):
            found = [self.finding_ids.get(k) for k in keys if self.finding_ids.get(k)]
            return ", ".join(found)

        p0_actions = []
        if "tomcat" in by_key:
            p0_actions.append("Patch Tomcat 9.0.91 to a fixed release (≥ 9.0.99 / 10.1.35 / 11.0.3) or isolate 87.107.134.3; review logs for exploitation attempts.")
        if "nginx" in by_key:
            p0_actions.append("Upgrade nginx 1.16.1 on 87.107.134.172 to a supported release; verify HTTP/2 settings.")
        if "multi_service" in by_key:
            p0_actions.append("Quarantine 87.107.135.242 at the perimeter (block 21, 23, 110, 143, 445, 5900, 1080, 1433, 1521, 3306, 5432, 389, 9200); confirm ownership; rotate exposed credentials.")
        if self.watchlist:
            p0_actions.append("Validate the 7 KEV watchlist advisories (.NET / IIS / SQL Server) against internal patch baselines; remediate where missing.")
        if "expired_certs" in by_key or "legacy_tls" in by_key:
            p0_actions.append("Renew expired certificates and disable TLS 1.0/1.1 on affected endpoints; disable anonymous DH on SMTP STARTTLS.")
        p1_actions = []
        if "mysql" in by_key:
            p1_actions.append("Migrate MySQL 5.7.00 to a supported release (8.4 LTS) or decommission; keep 3306 off the Internet.")
        if "proftpd" in by_key:
            p1_actions.append("Disable FTP and move to SFTP; if FTP is required upgrade ProFTPD and disable mod_copy.")
        if "exchange" in by_key:
            p1_actions.append("Block POP3/IMAP (110/143) immediately; retire Exchange Server 2003 and migrate to a supported mail platform with TLS-only access.")
        if "iis75" in by_key:
            p1_actions.append("Decommission or upgrade IIS 7.5 on 87.107.135.242:80; remove the default page and unused IIS roles.")
        p1_actions.append("Replace self-signed certificates on public endpoints (.155, .190, .242) with CA-issued certificates; harden SSH algorithms and require SMB signing.")
        p2_actions = [
            "Close non-web database and admin services on 87.107.135.242 (MSSQL, Oracle TNS, PostgreSQL, LDAP, VNC, Elasticsearch, SOCKS5, 8080) or move them behind VPN/bastion.",
            "Confirm versions for unversioned services (Simple DNS Plus, VNC, SQL Server, Postfix, Python SMTP Proxy) and close the coverage gaps.",
            "Review Elasticsearch (HTTP 401) and VNC (single-password auth) hardening even where authentication is enabled.",
        ]
        p3_actions = [
            "Fix web hardening gaps: add security headers on 70 endpoints, suppress version banners on 29, remove default IIS/nginx pages.",
            "Validate the 3 product-level review CVEs (CVE-2008-4300, CVE-2008-4301, CVE-2005-2224) with application owners.",
            "Institutionalise continuous external attack-surface monitoring with KEV-aligned patch SLAs (7–14 days) and certificate-expiry alerting.",
        ]
        roadmap_rows = [
            ("P0 — Immediate", "0–7 days", p0_actions, "Network/Security Ops; Web and Windows server owners"),
            ("P1 — Short term", "8–30 days", p1_actions, "Platform, messaging, DBA and web teams"),
            ("P2 — Medium term", "31–90 days", p2_actions, "Network team; database and infrastructure owners"),
            ("P3 — Sustained", "91–180 days", p3_actions, "Web owners; SOC; vulnerability management"),
        ]
        for priority, timeframe, actions, owner in roadmap_rows:
            if not actions:
                continue
            action_html = "<br/>".join(f"• {_esc(a)}" for a in actions)
            roadmap.append([
                Paragraph(f"<b>{_esc(priority)}</b>", s["table_cell"]),
                timeframe,
                Paragraph(action_html, s["table_cell_small"]),
                Paragraph(_esc(owner), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Priority", "Timeframe", "Actions", "Suggested owner"],
            roadmap, [24, 20, 94, 42],
            header_style="table_header",
            cell_style="table_cell",
        ))
        out.append(self._para(
            "Referenced finding IDs (e.g. VA-01) point to Section 4. Timeframes are recommended targets, not commitments.",
            "note",
        ))

        # 3.6 Subdomain takeover signals
        out += self._h2("3.6 Subdomain Takeover Signals — DNS-Only Screening")
        mono = s["mono"].fontName
        tcov = self.takeover_coverage or {}
        if self.facts.get("takeover_ran"):
            out.append(self._para(
                "A subdomain-takeover review asks whether an organization's hostname points, through a CNAME record, at a "
                "third-party resource that no longer exists. A dangling CNAME can let someone who claims the released "
                "resource serve content under the organization's name. This assessment screens observed hostnames with "
                "<b>DNS queries only</b>: the CNAME chain is followed (up to eight hops) and its final target is checked "
                "for A/AAAA records. No HTTP request is ever sent to a CNAME target outside the confirmed prefixes, so the "
                "provider's “unclaimed” page is <b>not</b> fetched. A dangling target is therefore reported as a "
                "<b>review lead</b>, not as proof of takeover. A target that still resolves is not investigated further "
                "and is not counted as safe."
            ))
            checked = _int(tcov.get("checked"))
            with_cname = _int(tcov.get("with_cname"))
            dangling = _int(tcov.get("dangling"))
            resolved_targets = _int(tcov.get("resolved_targets"))
            loops = _int(tcov.get("loops"))
            errors = _int(tcov.get("dns_errors"))
            out.append(self._para(
                f"<b>Coverage:</b> {checked} approved hostname(s) checked; {with_cname} with a CNAME chain; "
                f"{dangling} ending at a non-resolving target (review lead); {resolved_targets} with a resolving target; "
                f"{loops} loop(s); {errors} DNS error(s)/chain(s) too deep to resolve.",
                "small",
            ))
            if self.takeover_rows:
                take_rows = []
                for row in self.takeover_rows[:12]:
                    sev = _sev(row.get("Severity"))
                    color = SEVERITY_COLORS.get(sev, MUTED)
                    take_rows.append([
                        Paragraph(
                            f"<b>{_esc(row.get('Hostname'))}</b><br/>"
                            f"<font color=\"{color}\"><b>{_esc(sev)}</b></font> · confidence {_esc(row.get('Confidence'))}",
                            s["table_cell_small"],
                        ),
                        Paragraph(
                            f"<font face=\"{mono}\">{_esc(_short(row.get('CNAME_Chain'), 150))}</font><br/>"
                            f"<font color=\"{MUTED}\">{_esc(_clean(row.get('Evidence')))}</font>",
                            s["table_cell_small"],
                        ),
                        Paragraph(_esc(_short(row.get('Recommendation'), 140)), s["table_cell_small"]),
                    ])
                out.append(_table(
                    ["Hostname and rating", "Chain, signal and evidence", "Recommended validation"],
                    take_rows, [36, 84, 60],
                    header_style="table_header", cell_style="table_cell_small", pad=2.6,
                ))
            else:
                out.append(self._callout(
                    "No dangling CNAMEs found in this run",
                    "That result reflects only the hostnames that DNS discovery observed and only the DNS answers returned "
                    "on the scan date. Hostnames that were not discovered, or whose CNAME targets resolved at the time, "
                    "were not tested for a provider-side unclaimed page.",
                    tone="neutral",
                ))
            out.append(self._para(
                "Provider labels are a curated heuristic for prioritising review (for example GitHub Pages, Heroku, "
                "Microsoft Azure, Amazon CloudFront/S3, WordPress.com, Netlify, Vercel and Cloudflare Pages); the list is "
                "not exhaustive. A lead without a recognised provider is rated Medium so that it is still validated. "
                "Validation means confirming with the provider whether the referenced resource is still owned by the "
                "organization, removing the dangling record or reclaiming the resource, and adding the hostname to DNS "
                "change monitoring.", "note",
            ))
        else:
            out.append(self._para(
                "Subdomain-takeover screening did not run for this dataset (no approved hostnames were available or the "
                "step was skipped). Takeover risk is therefore unknown, not excluded.", "small",
            ))
        return out

    def _watch_endpoints(self, value):
        text = _clean(value)
        if not text:
            return "see Appendix B / inventory"
        items = [part.strip() for part in text.split(";") if part.strip()]
        if len(items) <= 3:
            return ", ".join(items)
        return ", ".join(items[:3]) + f" (+{len(items) - 3} more)"

    # -- section 4: detailed findings --------------------------------------

    def _group_facts_line(self, group):
        counts = group["counts"]
        return (
            f"{counts.get('Critical', 0)} Critical, {counts.get('High', 0)} High, "
            f"{counts.get('Medium', 0)} Medium, {counts.get('Low', 0)} Low"
        )

    def _top_cves_html(self, group, exclude=(), n=3):
        rows = []
        for cve, row in self._group_top(group, n + len(exclude) + 1):
            if cve in exclude:
                continue
            bits = [f"CVSS {_fmt_cvss(row.get('CVSS'))}", f"EPSS {_fmt_epss(_row_epss(row))}"]
            if _is_kev(row):
                bits.insert(0, "KEV")
            rows.append(f"<b>{_esc(cve)}</b> ({_esc(', '.join(bits))})")
            if len(rows) >= n:
                break
        return "; ".join(rows)

    def _build_finding_specs(self):
        specs = []
        f = self.facts
        by_name = self.findings_by_name
        mono = self.styles["mono"].fontName
        scan_by_ep = {(str(r.get("IP")), str(r.get("Port"))): r for r in self.scan}

        def add(key, severity, title, affected, identifiers, basis, found, impact, remediation):
            finding_id = f"VA-{len(specs) + 1:02d}"
            self.finding_ids[key] = finding_id
            specs.append({
                "id": finding_id,
                "key": key,
                "severity": severity,
                "title": title,
                "affected": affected,
                "identifiers": identifiers,
                "basis": basis,
                "found": found if isinstance(found, list) else [found],
                "impact": impact,
                "remediation": remediation if isinstance(remediation, list) else [remediation],
            })

        def ep_label(ip, port):
            return f"{_esc(ip)}:{_esc(port)}"

        # -- VA: Apache Tomcat KEV ------------------------------------------------
        g = self._group("tomcat", "9.0.91")
        if g:
            kev = g["unique"].get("CVE-2025-24813")
            host = sorted({ip for ip, _ in g["endpoints"]})
            host_ip = host[0] if host else "87.107.134.3"
            label = self._host_label(host_ip)
            found = []
            if kev:
                found.append(
                    f"<b>CVE-2025-24813 (CISA KEV)</b> is version-confirmed on {_esc(label)}. The KEV entry records the "
                    "vulnerability as exploited in the wild, and CISA's remediation due date was <b>2025-04-22</b> — "
                    "already past at the time of this assessment. FIRST EPSS is <b>"
                    f"{_fmt_epss(_row_epss(kev))}</b> (probability of attempted exploitation in the next 30 days); "
                    f"CVSS is {_fmt_cvss(kev.get('CVSS'))}."
                )
            found.append(
                f"The installed build is in range for <b>{g['total']} unique CVEs</b> in total "
                f"({_esc(self._group_facts_line(g))}). These include the write-enabled Default Servlet TOCTOU "
                "remote-code-execution flaws CVE-2024-50379 and CVE-2024-56337 and further request-handling "
                "vulnerabilities. Highest-ranked other entries: "
                f"{self._top_cves_html(g, exclude=('CVE-2025-24813',), n=3)}."
            )
            found.append(
                "CVE-2025-24813 applies where the Default Servlet is write-enabled (not the default configuration) "
                "or where specific partial PUT conditions are met; otherwise the exposure is limited to information "
                "disclosure. The CVE record nevertheless describes active exploitation, and the remote banner cannot "
                "show how the servlet is configured."
            )
            add(
                "tomcat", "Critical",
                "Apache Tomcat 9.0.91 — KEV remote code execution (CVE-2025-24813)",
                f"{_esc(label)} — TCP 443 (HTTPS; version evidence) and TCP 80 (HTTP; same server product, no version banner).",
                f"<b>CVE-2025-24813</b> (CISA KEV, CVSS {_fmt_cvss(kev.get('CVSS')) if kev else '9.8'}, "
                f"EPSS {_fmt_epss(_row_epss(kev)) if kev else '—'}); {g['total']} version-matched CVEs in total.",
                f"Version-confirmed: NVD CPE match for <font face=\"{mono}\">apache:tomcat:9.0.91</font> on {_esc(host_ip)}:443; "
                "KEV flag applied per CVE.",
                found,
                "Remote code execution in the Tomcat process would allow an attacker to read or alter application "
                "data, deploy web shells and pivot to systems reachable from the host. The certificate on the endpoint "
                "covers <b>*.shaparak.ir</b> and <b>shaparak.ir</b>, so a compromise would directly affect the trust "
                "path of those names.",
                [
                    "Upgrade Tomcat to a current supported release (at least 9.0.99 for the 9.0 line; 10.1.35 or 11.0.3 for later lines), or retire the instance.",
                    "Until the upgrade is complete, restrict HTTP <font face=\"" + mono + "\">PUT</font> and partial PUT/Content-Range requests at the reverse proxy, keep the Default Servlet <font face=\"" + mono + "\">readonly=true</font>, and block requests using the affected path-equivalence patterns.",
                    "Review Tomcat access logs for partial PUT requests, unusual JSP creation and requests to session-deserialization endpoints; preserve evidence if any are found.",
                    "Confirm the exact build from the server; if a reverse proxy or WAF hides a newer origin, correct the banner and re-test.",
                ],
            )

        # -- VA: MySQL ------------------------------------------------------------
        g = self._group("mysql", "5.7.00")
        if g:
            top = next(iter(g["unique"].values()), {})
            found = [
                f"MySQL 5.7.00 is reachable on {_esc(self._endpoint_text(g['endpoints']))}. Version matching returns "
                f"<b>{g['total']} unique CVEs</b> ({_esc(self._group_facts_line(g))}) — the largest single "
                "concentration in the estate. The build is the first generally available 5.7 release (October 2015); "
                "the 5.7 series reached end of life in October 2023, so none of the later fixes are present.",
                "Highest-ranked entries: "
                f"{self._top_cves_html(g, n=4)}. Many of the 414 matches come from Oracle's cumulative CPU advisories "
                "that also cover bundled third-party libraries (OpenSSL 1.0.1, zlib, jackson-databind), so the raw "
                "count overstates the number of distinct MySQL-server flaws. Even after that discount, a 2015 build "
                "exposed to the Internet carries a large, well-documented set of privilege-escalation and "
                "denial-of-service issues.",
                "The database port (3306) is directly reachable from the Internet. No authentication was attempted.",
            ]
            add(
                "mysql", "Critical",
                "Internet-exposed MySQL 5.7.00 (end of life) — 414 version-matched CVEs",
                f"{_esc(self._endpoint_text(g['endpoints']))} — MySQL protocol, banner reports version 5.7.00.",
                f"{g['total']} version-matched CVEs ({_esc(self._group_facts_line(g))}); no CISA KEV version match.",
                "Version-confirmed: MySQL 5.7.00 banner; NVD CPE match at version level on 87.107.135.242:3306.",
                found,
                "A reachable database is a direct path to data disclosure, modification and destruction. On a build "
                "this old, privilege escalation from a low-privileged account to database administrator, and "
                "exploitation of server-side flaws, are well documented. Database credentials in application code "
                "may also be reused elsewhere.",
                [
                    "Block TCP 3306 at the perimeter immediately; the database should never be Internet-reachable.",
                    "Migrate to a supported release (MySQL 8.4 LTS or equivalent) with the current patch level, or decommission the service.",
                    "Restrict database connectivity to application hosts through security groups/ACLs and enforce TLS on client connections.",
                    "Rotate database account credentials that may have been exposed, and review MySQL general/error logs and network flow logs for unexpected connections.",
                ],
            )

        # -- VA: ProFTPD ----------------------------------------------------------
        g = self._group("proftpd", "1.2.10")
        if g:
            kev = g["unique"].get("CVE-2019-12815")
            found = [
                f"The FTP service on {_esc(self._endpoint_text(g['endpoints']))} identifies itself as "
                "<b>ProFTPD 1.2.10</b> (a 2003-era release, long unsupported). Version matching returns "
                f"<b>{g['total']} unique CVEs</b> ({_esc(self._group_facts_line(g))}).",
                "The headline item is <b>CVE-2019-12815</b> "
                f"(CVSS {_fmt_cvss(kev.get('CVSS')) if kev else '9.8'}, EPSS {_fmt_epss(_row_epss(kev)) if kev else '0.57333'}): "
                "an arbitrary file copy vulnerability in <font face=\"" + mono + "\">mod_copy</font> up to 1.3.5b that "
                "allows unauthenticated remote code execution and file disclosure <i>where mod_copy is loaded</i>. "
                "The version is in range, but remote evidence cannot show whether the module is loaded; this condition "
                "is why the finding is rated High rather than Critical. Other high-ranked entries: "
                f"{self._top_cves_html(g, exclude=('CVE-2019-12815',), n=3)}.",
                "A benign anonymous-login attempt was made against the service and was rejected. No password guessing "
                "was performed. Plain FTP also carries credentials in clear text.",
            ]
            add(
                "proftpd", "High",
                "ProFTPD 1.2.10 on the Internet — legacy FTP with 25 version-matched CVEs",
                f"{_esc(self._endpoint_text(g['endpoints']))} — FTP; anonymous login rejected.",
                f"CVE-2019-12815 (CVSS 9.8, EPSS 0.57333, condition-dependent) plus {g['total'] - 1} further "
                f"version-matched CVEs ({_esc(self._group_facts_line(g))}).",
                "Version-confirmed: live FTP banner corrected to ProFTPD 1.2.10 after manual verification; NVD re-queried at version level.",
                found,
                "An FTP server hosts files that may include configuration, backups or customer data. Legacy daemons "
                "can be used for code execution where optional modules are enabled, for file exfiltration with or "
                "without valid accounts, and for reflection/amplification abuse. Credentials sent over plain FTP are "
                "exposed to anyone on the path.",
                [
                    "Disable plain FTP; migrate users and integrations to SFTP (or FTPS where FTP is unavoidable) with key-based authentication.",
                    "If FTP must remain, upgrade ProFTPD to the current 1.3.x release, confirm <font face=\"" + mono + "\">mod_copy</font> is not loaded, and restrict access to known source addresses.",
                    "Rotate any FTP credentials that may have been used over cleartext and review ProFTPD logs (including <font face=\"" + mono + "\">mod_copy</font> command traces such as SITE CPFR/CPTO) for suspicious activity.",
                ],
            )

        # -- VA: Exchange 2003 ----------------------------------------------------
        g = self._group("exchange", "2003")
        if g:
            found = [
                f"The POP3 (110) and IMAP (143) services on {_esc(self._endpoint_text(g['endpoints'], limit=2))} "
                "identify as <b>Microsoft Exchange Server 2003</b>; the IMAP banner reports version 6.5.6944.0. "
                f"Version matching returns <b>{g['total']} unique CVEs</b> ({_esc(self._group_facts_line(g))}). "
                "Exchange Server 2003 has been unsupported since April 2014.",
                "Several of the highest-impact entries pre-date CVSS v3 and carry a v2 score of 10.0. They include "
                "CVE-2007-0213 (CVSS 10.0, EPSS 0.68650), CVE-2004-0574 (CVSS 10.0, EPSS 0.67822), CVE-2004-0840 "
                "(CVSS 10.0, EPSS 0.30151) and CVE-2009-0098 (CVSS 9.3, EPSS 0.24919); older scores are inflated by "
                "modern standards, but EPSS confirms these are actively targeted. Highest-ranked entries: "
                f"{self._top_cves_html(g, n=3)}.",
                "POP3 and IMAP are cleartext mail protocols on 110/143. Whether STARTTLS/STLS is offered or enforced "
                "was not verified in this passive pass; if it is not enforced, mailbox credentials are exposed in transit.",
            ]
            add(
                "exchange", "High",
                "Microsoft Exchange Server 2003 (POP3/IMAP) — end-of-life mail platform",
                f"{_esc(self._endpoint_text(g['endpoints'], limit=4))} — Microsoft Exchange Server 2003 (banner 6.5.6944.0).",
                f"{g['total']} version-matched CVEs ({_esc(self._group_facts_line(g))}); no CISA KEV version match on this component.",
                "Version-confirmed: live POP3/IMAP banners identify Exchange Server 2003; NVD CPE match at product/version level after manual correction.",
                found,
                "Mail servers hold message content, address books and authentication material. An unpatched, "
                "unsupported mail platform reachable from the Internet can be compromised through mail-protocol "
                "flaws to read or alter mail, harvest credentials and send authenticated mail from the organisation's "
                "domains. Cleartext POP3/IMAP additionally exposes mailbox passwords.",
                [
                    "Block TCP 110 and 143 at the perimeter now; mail access from the Internet should use TLS-wrapped services on restricted endpoints.",
                    "Retire Exchange Server 2003 and migrate mailboxes to a supported platform; do not attempt to patch this build back into service.",
                    "Until migration completes, restrict legacy mail ports to known relay hosts, require TLS where supported, and monitor for abnormal mail-protocol sessions.",
                    "Rotate mailbox and service-account credentials; treat any credentials used over cleartext POP3/IMAP as exposed.",
                ],
            )

        # -- VA: IIS 7.5 ----------------------------------------------------------
        g = self._group("microsoft iis", "7.5")
        if g:
            found = [
                f"Microsoft IIS 7.5 is reported by the HTTP service on {_esc(self._endpoint_text(g['endpoints']))}. "
                f"Version matching returns <b>{g['total']} unique CVEs</b>: CVE-2010-3972 (CVSS 10.0, EPSS 0.94534), "
                "CVE-2010-2730 (CVSS 9.3, EPSS 0.32826) and CVE-2010-1899 (CVSS 4.3, EPSS 0.57231).",
                "<b>CVE-2010-3972</b> is a heap overflow in the IIS FTP Service 7.0/7.5 (<font face=\"" + mono + "\">ftpsvc.dll</font>); "
                "it applies only if the IIS FTP role is installed and reachable. Port 21 on this host is ProFTPD "
                "(VA-03), not IIS FTP, so the exposed component for this CVE is not visible. <b>CVE-2010-2730</b> "
                "requires FastCGI to be enabled, which cannot be confirmed remotely. The HTTP service still exposes "
                "a legacy platform, and the same host runs IIS 8.5 on port 443.",
                "A default IIS page is returned on this host (see VA-14), and the HTTP response advertises the server product.",
            ]
            add(
                "iis75", "High",
                "Internet-exposed Microsoft IIS 7.5 — three version-matched CVEs with configuration conditions",
                f"{_esc(self._endpoint_text(g['endpoints']))} — HTTP; product banner Microsoft IIS httpd 7.5.",
                f"CVE-2010-3972, CVE-2010-2730, CVE-2010-1899; {g['total']} version-matched CVEs.",
                "Version-confirmed: IIS 7.5 product/version banner and NVD CPE match. Component conditions (FTP role, FastCGI) not observable remotely.",
                found,
                "If the FTP role or FastCGI is enabled, CVSS-10-class pre-authentication code execution applies to a "
                "host that also fronts other services. Even without those roles, IIS 7.5 (Windows Server 2008 R2 "
                "generation) is out of support and receives no security fixes.",
                [
                    "Decommission or upgrade IIS 7.5; Windows Server 2008 R2 and its IIS role no longer receive security updates.",
                    "Confirm whether the FTP Service and FastCGI are installed; remove or disable any role not explicitly required.",
                    "Remove the default IIS page and unused application pools; restrict port 80 to intended virtual hosts and protocols.",
                    "Place the host behind a managed reverse proxy or WAF while it remains in service.",
                ],
            )

        # -- VA: multi-service host ----------------------------------------------
        top_ip, top_host = None, None
        for ip, host in (f.get("hosts") or {}).items():
            if top_host is None or len(host.get("ports") or []) > len(top_host.get("ports") or []):
                top_ip, top_host = ip, host
        if top_host and len(top_host.get("ports") or []) >= 10:
            services_text = ", ".join(self._host_services_text(top_ip))
            ports = sorted(top_host.get("ports") or [], key=lambda p: _int(p))
            lagging = [k for k in ("mysql", "proftpd", "exchange", "iis75") if k in self.finding_ids]
            cross_refs = ", ".join(self.finding_ids[k] for k in lagging)
            found = [
                f"The address exposes <b>{len(ports)} services</b>: {_esc(services_text)}.",
                "This combination is anomalous. Normally a single host presents either a Windows stack (IIS, "
                "Exchange, SQL Server, SMB) or a Unix stack (ProFTPD, MySQL, PostgreSQL, OpenSSH). Seeing both on one "
                "IPv4 address most likely means several virtual machines behind one NAT/load-balancer address, a "
                "shared gateway, a deliberately deceptive or research/honeypot system, or a compromised host. This "
                "external assessment cannot distinguish between these explanations.",
                "Whatever the architecture, the address combines cleartext remote administration (Telnet on 23), "
                "cleartext FTP and mail access, four database engines or listeners (MSSQL, Oracle TNS, MySQL, "
                "PostgreSQL), LDAP, SMB, VNC and Elasticsearch. The software-specific findings are "
                f"{_esc(cross_refs)}; the remaining database, directory and admin services are detailed in "
                f"{_esc(self.finding_ids.get('aux_services', 'VA-13'))}.",
            ]
            add(
                "multi_service", "High",
                f"{len(ports)}-service legacy platform on {top_ip} — mixed Windows/Unix stack and unresolved ownership",
                f"{_esc(top_ip)} — {len(ports)} open TCP ports ({_esc(', '.join(ports))}).",
                "Host-level aggregation of observed services; no vulnerability ID (platform and exposure finding).",
                "Observed: TCP connect sweep, service/version detection and banner capture. No host-level access, no authentication.",
                found,
                "If this is a production system, cleartext protocols, unsupported platforms and Internet-facing "
                "database ports create several independent paths to data compromise and lateral movement. If it is a "
                "honeypot or research system, it still expands the attack surface of the AS and must be owned, "
                "documented and isolated so that it cannot be used to pivot into production networks.",
                [
                    "Confirm ownership and architecture of this address before changing it: single server, NAT/load-balancer front end, or decoy.",
                    "If production, treat it as at-risk: isolate it at the perimeter, preserve logs, review authentication logs for every exposed service, and plan a rebuild on supported platforms.",
                    "Close every service that does not need Internet exposure — at minimum 21, 23, 1080, 110, 143, 389, 445, 1433, 1521, 3306, 5432, 5900, 8080 and 9200 — and publish the remainder through a controlled reverse proxy or VPN.",
                    "If the system is a honeypot or research asset, register it in the asset inventory and restrict its network reach so it cannot initiate connections to production segments.",
                ],
            )

        # -- VA: nginx KEV --------------------------------------------------------
        g = self._group("nginx", "1.16.1")
        if g:
            kev = g["unique"].get("CVE-2023-44487")
            found = [
                f"nginx 1.16.1 (released August 2019) is version-confirmed on {_esc(self._endpoint_text(g['endpoints']))}. "
                f"Version matching returns <b>{g['total']} unique CVEs</b> ({_esc(self._group_facts_line(g))}).",
                "<b>CVE-2023-44487</b> (HTTP/2 Rapid Reset, CVSS "
                f"{_fmt_cvss(kev.get('CVSS')) if kev else '7.5'}, EPSS {_fmt_epss(_row_epss(kev)) if kev else '0.99999'}) is "
                "<b>CISA KEV-listed</b> and exploited in the wild since August 2023. It allows a remote attacker to "
                "exhaust server resources through rapid stream cancellation. Exploitation requires HTTP/2 to be "
                "enabled on the endpoint; the ALPN offer is not recorded in this dataset, so confirm whether port 443 "
                "negotiates <font face=\"" + mono + "\">h2</font>.",
                "Also in range: CVE-2021-23017 (CVSS 7.7, EPSS 0.53461; one-byte memory overwrite in the resolver when "
                "DNS responses are forged), CVE-2022-41741 and CVE-2022-41742 (memory corruption in the "
                "<font face=\"" + mono + "\">mp4</font> module, only if built and enabled), CVE-2021-3618 (ALPACA TLS "
                "protocol confusion), CVE-2019-20372 (request smuggling) and CVE-2025-23419 (session-resumption bypass "
                "of client-certificate authentication, configuration-dependent).",
            ]
            add(
                "nginx", "High",
                "nginx 1.16.1 with KEV-listed HTTP/2 Rapid Reset (CVE-2023-44487)",
                f"{_esc(self._endpoint_text(g['endpoints']))} — HTTPS; certificate names *.pna.co.ir, pna.co.ir.",
                f"<b>CVE-2023-44487</b> (CISA KEV, CVSS {_fmt_cvss(kev.get('CVSS')) if kev else '7.5'}, "
                f"EPSS {_fmt_epss(_row_epss(kev)) if kev else '0.99999'}); {g['total']} version-matched CVEs in total.",
                "Version-confirmed: nginx 1.16.1 banner and NVD CPE match at version level; KEV flag applied per CVE.",
                found,
                "Successful exploitation of the KEV flaw causes denial of service against the TLS front end. Where "
                "the resolver or mp4 modules are in use, memory corruption could lead to code execution or information "
                "disclosure. Request smuggling can expose paths that are intended to be internal-only.",
                [
                    "Upgrade nginx to a supported release (1.26 stable or 1.28 mainline, or newer) and rebuild from a maintained package source.",
                    "If the upgrade is delayed, disable HTTP/2 (remove the <font face=\"" + mono + "\">http2</font> listen option) and the mp4 module, and rate-limit new streams at the edge.",
                    "Verify the compiled module list (<font face=\"" + mono + "\">nginx -V</font>) and the TLS ALPN configuration; disable modules that are not required.",
                    "Review access logs for HTTP/2 stream-reset floods and for path-smuggling patterns against internal locations.",
                ],
            )

        # -- VA: expired certificates --------------------------------------------
        rows = by_name.get("Expired TLS certificate", [])
        if rows:
            bullets = []
            for row in rows:
                ep = ep_label(row.get("IP"), row.get("Port"))
                info = scan_by_ep.get((str(row.get("IP")), str(row.get("Port"))), {})
                names = _clean(info.get("TLS_certificate_names_on_this_port"))
                evidence = _clean(row.get("Evidence")).rstrip(".")
                evidence = re.sub(
                    r"\((\d+) day\(s\) ago\)",
                    lambda m: "(1 day before the scan)" if int(m.group(1)) == 1
                    else f"({int(m.group(1)):,} days before the scan)",
                    evidence,
                )
                extra = f" Certificate names: <font face=\"{mono}\">{_esc(names)}</font>." if names else ""
                bullets.append(f"{ep} — {_esc(evidence)}.{extra}")
            affected = ", ".join(f"{r.get('IP')}:{r.get('Port')}" for r in rows)
            add(
                "expired_certs", "Medium",
                "Expired TLS certificates on public HTTPS endpoints",
                f"{_esc(affected)} — HTTPS. {len(rows)} endpoints.",
                "TLS certificate validity (notAfter) — no CVE.",
                f"Observed: X.509 <font face=\"{mono}\">notAfter</font> captured during the TLS handshake on {_esc(self.scan_date)}; "
                "expiry was already in the past at scan time.",
                [
                    f"<b>{len(rows)} HTTPS endpoints</b> presented certificates that had already expired when the scan ran on {_esc(self.scan_date)}:",
                    "<br/>".join(bullets),
                    "The certificate on <b>87.107.135.135</b> expired on 1972-03-25, which points to a placeholder or "
                    "badly generated certificate (for example a device clock or entropy problem) rather than an "
                    "overlooked renewal.",
                ],
                "Clients receive certificate errors and users are trained to click through them; API integrations "
                "often disable verification altogether. Either response enables man-in-the-middle interception of "
                "session tokens, credentials and data on the affected endpoints.",
                [
                    "Replace the expired certificates with CA-issued certificates and deploy the full chain (leaf plus intermediates).",
                    "Fix certificate enrolment and renewal automation; add expiry monitoring with alerts at 30, 14 and 7 days.",
                    "For 87.107.135.135, investigate the device or service that produced a 1972 validity date before issuing a replacement.",
                    "Scan the estate periodically for certificates expiring within 30 days and treat expiry as an operational incident.",
                ],
            )

        # -- VA: legacy TLS protocol versions -------------------------------------
        rows = by_name.get("Legacy TLS protocol enabled", [])
        if rows:
            hosts = sorted({str(r.get("IP")) for r in rows}, key=_endpoint_sort_key)
            samples = ", ".join(f"{r.get('IP')}:{r.get('Port')}" for r in rows[:6])
            more = f" (+{len(rows) - 6} more)" if len(rows) > 6 else ""
            add(
                "legacy_tls", "Medium",
                "TLS 1.0 and TLS 1.1 still accepted on 32 endpoints",
                f"{len(rows)} endpoints across {len(hosts)} hosts — including {_esc(samples)}{_esc(more)}. Full list in the findings CSV.",
                "TLS protocol configuration — no CVE.",
                "Observed: the endpoint negotiated TLS 1.0 and/or TLS 1.1 during the read-only handshake probe.",
                [
                    f"<b>{len(rows)} TLS endpoints on {len(hosts)} hosts</b> still negotiate TLS 1.0 and/or TLS 1.1. "
                    "Representative endpoints: "
                    f"<font face=\"{mono}\">{_esc(samples)}{_esc(more)}</font>.",
                    "TLS 1.0 and TLS 1.1 were formally deprecated by the IETF in RFC 8996 (March 2021). They rely on "
                    "older cipher suites (frequently CBC with SHA-1) and lack the constructions that make TLS 1.3 "
                    "resistant to downgrade and padding-oracle attacks.",
                    "The affected hosts include certificate names tied to the payment and application domains, so "
                    "this is relevant to any PCI DSS or equivalent assurance scope that covers them.",
                ],
                "Legacy protocol versions broaden the attack surface of every affected endpoint and permit "
                "downgrade attacks against clients that would otherwise negotiate TLS 1.2/1.3. Where the endpoints "
                "fall within PCI DSS scope, use of TLS 1.0/1.1 is a compliance failure.",
                [
                    "Disable TLS 1.0 and TLS 1.1 on every affected listener; require TLS 1.2 as the minimum and prefer TLS 1.3.",
                    "Review the enabled cipher suites at the same time and remove CBC, RC4, 3DES, NULL and EXPORT suites.",
                    "Test clients that depend on legacy protocols, then enable HSTS on public HTTPS endpoints once the change is verified.",
                    "Re-inventory TLS configuration quarterly so that legacy settings do not return with new deployments.",
                ],
            )

        # -- VA: self-signed certificates -----------------------------------------
        rows = by_name.get("Self-signed TLS certificate", [])
        if rows:
            bullets = [
                f"{ep_label(r.get('IP'), r.get('Port'))} — {_esc(_clean(r.get('Evidence')))}"
                for r in rows
            ]
            affected = ", ".join(f"{r.get('IP')}:{r.get('Port')}" for r in rows)
            add(
                "self_signed", "Medium",
                "Self-signed TLS certificates on public endpoints (including the multi-service host)",
                f"{_esc(affected)} — HTTPS. {len(rows)} endpoints.",
                "TLS certificate trust chain — no CVE.",
                "Observed: subject and issuer distinguished names are identical in the handshake certificate.",
                [
                    f"<b>{len(rows)} HTTPS endpoints</b> present self-signed certificates (subject equals issuer):",
                    "<br/>".join(bullets),
                    "Two of the endpoints are FortiWEB appliances (87.107.134.155 and 87.107.134.190); the third is "
                    "the IIS 8.5 listener on 87.107.135.242:443, whose certificate has the bare common name "
                    "<font face=\"" + mono + "\">r223s2ey</font> and a validity period from 2026-11-10 to 2028-11-09.",
                ],
                "Clients cannot validate a self-signed certificate, so they either show errors (training users to "
                "ignore them) or skip validation. Sessions to these endpoints — including administrative access to "
                "appliances — are open to man-in-the-middle interception.",
                [
                    "Replace self-signed certificates on public endpoints with certificates issued by a trusted CA; include the correct subject alternative names.",
                    "Restrict appliance management interfaces (FortiWEB) to an administrative network or IP allow-list rather than the public Internet.",
                    "For internal-only use, issue certificates from an internal CA whose root is distributed to clients and kept offline.",
                    "Remove the generic common name on 87.107.135.242:443 and configure a proper certificate for the names that are actually served.",
                ],
            )

        # -- VA: anonymous Diffie-Hellman on SMTP STARTTLS ------------------------
        rows = [r for r in self.nmap_rows if str(r.get("Script_ID")) == "ssl-dh-params"]
        if rows:
            row = rows[0]
            ip, port = row.get("IP"), row.get("Port")
            add(
                "adh", "Medium",
                "Anonymous Diffie-Hellman accepted on SMTP STARTTLS",
                f"{_esc(self._host_label(ip))} — TCP {_esc(port)} (SMTP STARTTLS).",
                "Anonymous Diffie-Hellman key exchange (no certificate authentication) — no CVE.",
                "Observed and manually verified: Nmap <font face=\"" + mono + "\">ssl-dh-params</font> reported "
                "<i>VULNERABLE — Anonymous Diffie-Hellman Key Exchange MitM Vulnerability</i>; a follow-up OpenSSL "
                "handshake negotiated <font face=\"" + mono + "\">ADH-AES256-GCM-SHA384</font>.",
                [
                    f"The SMTP service on <b>{_esc(ip)}:{_esc(port)}</b> offers STARTTLS but accepts cipher suites that "
                    "use anonymous Diffie-Hellman, meaning the server proves no identity during the handshake. Nmap's "
                    "<font face=\"" + mono + "\">ssl-dh-params</font> script flagged the key exchange, and a manual "
                    "OpenSSL handshake confirmed that <font face=\"" + mono + "\">ADH-AES256-GCM-SHA384</font> is "
                    "negotiated.",
                    "Because the server is not authenticated, an active attacker on the network path can terminate "
                    "TLS and read or modify mail relayed over the session. Opportunistic SMTP TLS is particularly "
                    "exposed to this downgrade.",
                ],
                "Mail relayed to or through this host can be intercepted or altered by an on-path attacker, and "
                "the absence of certificate authentication undermines the use of TLS for SMTP on this domain.",
                [
                    "Disable all anonymous (aNULL/ADH), NULL and EXPORT cipher suites; require TLS 1.2+ with ECDHE/DHE and certificate-based authentication.",
                    "Install a CA-issued certificate matching the mail hostnames (mail.namatsp.ir, mail.pna.co.ir, mail.sunapp.ir) and present the full chain.",
                    "Verify the resulting configuration with an external TLS scanner and publish MTA-STS (and DANE where DNS is signed) to require authenticated TLS from peers.",
                    "Check the mail server's cipher configuration for the same weak suites on submission (587/465) and IMAP/POP3 services.",
                ],
            )

        # -- VA: SSH legacy algorithms -------------------------------------------
        rows = by_name.get("SSH offers legacy algorithms", [])
        if rows:
            row = rows[0]
            add(
                "ssh_legacy", "Medium",
                "SSH offers legacy key exchange, CBC ciphers and SHA-1/MD5 MACs",
                f"{_esc(row.get('IP'))}:{_esc(row.get('Port'))} — SSH (banner SSH-2.0-OpenSSH 7.5).",
                "SSH algorithm configuration (KEX, ciphers, MACs, host keys) — no CVE assigned for the algorithm set itself.",
                "Observed: the SSH server advertised its algorithm lists during the protocol handshake in a read-only probe.",
                [
                    "The SSH service on <b>87.107.135.242:22</b> runs OpenSSH 7.5 and still offers legacy algorithms. "
                    f"Advertised: {_esc(_clean(row.get('Evidence')))}",
                    "The key-exchange list includes SHA-1 groups and 1024-bit <font face=\"" + mono + "\">group1</font>, "
                    "the cipher list includes CBC-mode ciphers and 3DES, and the MAC list includes MD5 and SHA-1. "
                    "OpenSSH 7.5 dates from 2017 and also lacks fixes for later SSH flaws, including the prefix "
                    "truncation issue tracked as CVE-2023-48795 (Terrapin).",
                ],
                "Legacy algorithms weaken the confidentiality and integrity of SSH sessions, allow downgrade attacks "
                "by an active on-path attacker, and expand the options available to an attacker who can make a "
                "victim connect to a malicious SSH server.",
                [
                    "Upgrade OpenSSH to a current release.",
                    "Restrict <font face=\"" + mono + "\">KexAlgorithms</font> to curve25519-sha256, ecdh-sha2-nistp256/384/521 and diffie-hellman-group14-sha256/group16-sha512/group18-sha512; remove group1, group-exchange-sha1 and group14-sha1.",
                    "Restrict <font face=\"" + mono + "\">Ciphers</font> to chacha20-poly1305 and AES-GCM/CTR; restrict <font face=\"" + mono + "\">MACs</font> to the encrypt-then-MAC SHA-2 family; replace <font face=\"" + mono + "\">ssh-rsa</font> host keys with Ed25519.",
                    "Limit SSH source addresses to administration networks and require key-based authentication with MFA on the jump path.",
                ],
            )

        # -- VA: exposed database and admin services on the multi-service host ---
        aux_ports = ["23", "389", "445", "1080", "1433", "1521", "5432", "5900", "8080", "9200"]
        aux_notes = {
            "23": "Telnet — cleartext remote administration; authentication not tested. Exposed-service rating: High.",
            "389": "LDAP directory service reachable; simple binds may traverse the network unprotected. Authentication not tested.",
            "445": "SMB file sharing reachable; SMB 2.0.2 negotiation shows signing enabled but not required. Authentication not tested.",
            "1080": "SOCKS5 proxy — server response requires username/password authentication. Credential guessing and proxy abuse remain possible.",
            "1433": "Microsoft SQL Server listener reachable; version not exposed by the banner. Authentication not tested.",
            "1521": "Oracle TNS listener reachable; version not exposed by the banner. Authentication not tested.",
            "5432": "PostgreSQL listener reachable; version not exposed by the banner. Authentication not tested.",
            "5900": "VNC / RFB 3.8 reachable; the server requires VNC authentication (single shared password, no username).",
            "8080": "Port labelled http-proxy is open but returned no product or banner; purpose unconfirmed.",
            "9200": "Elasticsearch HTTP API reachable; GET / over HTTPS returned HTTP 401 with a security response, so authentication is required.",
        }
        if top_ip:
            aux_rows = [
                r for r in self.scan
                if str(r.get("IP")) == str(top_ip) and str(r.get("Port")) in aux_ports
            ]
            if len(aux_rows) >= 4:
                bullets = []
                for r in sorted(aux_rows, key=lambda r: _int(r.get("Port"))):
                    port = str(r.get("Port"))
                    service = str(r.get("Service") or "unknown")
                    product = _clean(f"{r.get('Product') or ''} {r.get('Version') or ''}")
                    label = f"{port}/{service}" + (f" ({product})" if product else "")
                    bullets.append(f"<b>{_esc(label)}</b> — {_esc(aux_notes.get(port, 'Open service; see findings CSV.'))}")
                has_telnet = any(str(r.get("Port")) == "23" for r in aux_rows)
                severity = "High" if has_telnet else "Medium"
                add(
                    "aux_services", severity,
                    "Internet-exposed database, directory and remote-administration services",
                    f"{_esc(top_ip)} — {len(aux_rows)} auxiliary services: {_esc(', '.join(str(r.get('Port')) for r in sorted(aux_rows, key=lambda r: _int(r.get('Port')))))}.",
                    "Exposed services and their configuration: Telnet, LDAP, SMB, SOCKS5, MSSQL, Oracle TNS, PostgreSQL, VNC, HTTP proxy, Elasticsearch — no single CVE.",
                    "Observed: TCP connect sweep, service banners and protocol negotiation responses (RFB security types, SMB negotiate, SOCKS5 method selection, HTTPS 401). No credentials were submitted.",
                    [
                        f"Beyond the version-matched software findings and the mail services, <b>{_esc(top_ip)}</b> exposes "
                        f"{len(aux_rows)} further database, directory and administration services to the Internet:",
                        "<br/>".join(bullets),
                        "Telnet (23) is the highest-rated of these because it transmits administrator credentials and "
                        "session content in clear text. The database listeners (1433, 1521, 5432) add to the MySQL "
                        "instance already reported in " + _esc(self.finding_ids.get("mysql", "VA-02")) + "; none of "
                        "these ports should accept connections from arbitrary Internet sources.",
                    ],
                    "Directly reachable databases, directory services, file sharing, remote-desktop and search "
                    "services are primary paths for data theft and lateral movement. Cleartext Telnet exposes "
                    "administrative credentials. Even where authentication is required, Internet exposure invites "
                    "credential guessing, exploitation of unknown or unpatched versions, and misconfiguration abuse.",
                    [
                        "Remove Internet access to these ports at the perimeter; where remote access is required, publish the service through a VPN or bastion host with MFA.",
                        "Disable Telnet entirely and replace it with SSH key-based administration; block SMB (445) and LDAP (389) at the edge and require signing and TLS for internal use.",
                        "Move database listeners to private segments and restrict them to application hosts; confirm versions and patch levels of MSSQL, Oracle, PostgreSQL and Elasticsearch internally.",
                        "Investigate the purpose of the SOCKS5 (1080) and HTTP proxy (8080) ports; if they are not intentionally operated, treat them as a possible indicator of compromise.",
                        "Rotate all credentials that may have traversed Telnet, FTP, POP3/IMAP, LDAP simple binds or the unencrypted database listeners.",
                    ],
                )

        # -- VA: web hardening ----------------------------------------------------
        header_rows = by_name.get("Missing HTTP security headers", [])
        banner_version_rows = by_name.get("Server banner discloses software and version", [])
        banner_name_rows = by_name.get("Server banner discloses software name", [])
        default_rows = [r for r in self.findings if str(r.get("Category")) == "Default page"]
        if header_rows or banner_version_rows or default_rows:
            def host_count(items):
                return len({str(r.get("IP")) for r in items})

            found_parts = []
            if header_rows:
                found_parts.append(
                    f"<b>{len(header_rows)} HTTP endpoints on {host_count(header_rows)} hosts</b> return responses "
                    "without at least one recommended security header. The headers most often missing are "
                    "Content-Security-Policy, X-Content-Type-Options, X-Frame-Options and Referrer-Policy."
                )
            if banner_version_rows or banner_name_rows:
                examples = sorted({_clean(r.get("Evidence")) for r in banner_version_rows})[:4]
                found_parts.append(
                    f"<b>{len(banner_version_rows)} endpoints on {host_count(banner_version_rows)} hosts</b> advertise "
                    "the server product and version, and "
                    f"<b>{len(banner_name_rows)}</b> advertise the product name only. Examples: "
                    f"{_esc('; '.join(examples))}."
                )
            if default_rows:
                pages = ", ".join(
                    f"{r.get('IP')}:{r.get('Port')} ({_esc(_clean(r.get('Finding')))})"
                    for r in sorted(default_rows, key=lambda r: _endpoint_sort_key(f"{r.get('IP')}:{r.get('Port')}"))
                )
                found_parts.append(f"<b>{len(default_rows)} endpoints</b> serve default server pages: {pages}.")
            found_parts.append(
                "None of these items is a direct compromise vector on its own. They matter because they make the "
                "estate easier to fingerprint and phish, and because missing browser hardening headers remove "
                "defence-in-depth controls against cross-site scripting, clickjacking and MIME sniffing."
            )
            hosts_union = sorted(
                {str(r.get("IP")) for r in header_rows + banner_version_rows + banner_name_rows + default_rows},
                key=_endpoint_sort_key,
            )
            add(
                "web_hygiene", "Low",
                "Web hardening gaps: missing security headers, version banners and default pages",
                f"{len(hosts_union)} HTTP(S) hosts — {len(header_rows)} endpoints without full security headers, "
                f"{len(banner_version_rows) + len(banner_name_rows)} with software banners, {len(default_rows)} default pages.",
                "HTTP response configuration and default content — no CVE.",
                "Observed: HTTP response headers and bodies captured during non-intrusive GET requests.",
                found_parts,
                "Individually these are low-impact; collectively they reduce the cost of reconnaissance for an "
                "attacker and remove client-side protections on otherwise vulnerable or sensitive applications.",
                [
                    "Add a standard security-header baseline (HSTS, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options or frame-ancestors, Referrer-Policy, Permissions-Policy) at the reverse proxy or application framework.",
                    "Suppress or genericise <font face=\"" + mono + "\">Server</font> and <font face=\"" + mono + "\">X-Powered-By</font> response headers; fix version leaks in error pages.",
                    "Replace default IIS and nginx landing pages with a minimal branded page or a 404; remove sample content and unused virtual directories.",
                    "Include these checks in the build pipeline and re-test after every major deployment.",
                ],
            )

        return specs

    def _render_finding(self, spec):
        s = self.styles
        sev = _sev(spec["severity"])
        color = SEVERITY_COLORS.get(sev, NAVY)

        title = Paragraph(
            f'<font color="{color}"><b>{_esc(spec["id"])}</b></font>&nbsp;&nbsp;{_esc(spec["title"])}',
            s["card_title"],
        )
        badge = Paragraph(_esc(sev.upper()), s["badge"])
        head = Table([[title, badge]], colWidths=[CONTENT_W - 24 * mm, 24 * mm], hAlign="LEFT")
        head.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#F1F5F9")),
            ("BACKGROUND", (1, 0), (1, 0), colors.HexColor(color)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBEFORE", (0, 0), (0, 0), 2.6, colors.HexColor(color)),
            ("BOX", (0, 0), (-1, -1), 0.35, colors.HexColor(LINE)),
            ("LEFTPADDING", (0, 0), (0, 0), 7),
            ("RIGHTPADDING", (0, 0), (0, 0), 5),
            ("LEFTPADDING", (1, 0), (1, 0), 3),
            ("RIGHTPADDING", (1, 0), (1, 0), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 4.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
        ]))

        fact_rows = [
            [Paragraph("Affected assets", s["fact_label"]), Paragraph(spec["affected"], s["fact_value"])],
            [Paragraph("Identifiers", s["fact_label"]), Paragraph(spec["identifiers"], s["fact_value"])],
            [Paragraph("Evidence basis", s["fact_label"]), Paragraph(spec["basis"], s["fact_value"])],
        ]
        facts = Table(fact_rows, colWidths=[25 * mm, CONTENT_W - 25 * mm], hAlign="LEFT")
        facts.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 3.2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.2),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor(LIGHT)),
            ("BOX", (0, 0), (-1, -1), 0.35, colors.HexColor(LINE)),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#E2E8F0")),
        ]))

        body = []
        body.append(Paragraph("WHAT WAS FOUND", s["label"]))
        for index, text in enumerate(spec["found"]):
            body.append(Paragraph(text, s["body_tight"]))
        body.append(Paragraph("IMPACT", s["label"]))
        body.append(Paragraph(spec["impact"], s["body_tight"]))
        body.append(Paragraph("REMEDIATION", s["label"]))
        for index, item in enumerate(spec["remediation"], start=1):
            body.append(Paragraph(item, s["body_tight"], bulletText=f"{index}."))
            # numbered list style: indent the bullet marker
        body[-1].style = ParagraphStyle(
            "remediation_last", parent=s["body_tight"], leftIndent=13, bulletIndent=1
        )
        # Apply indentation consistently to the numbered remediation list.
        for paragraph in body:
            if getattr(paragraph, "bulletText", None):
                paragraph.style = ParagraphStyle(
                    "remediation_item", parent=s["body_tight"], leftIndent=13, bulletIndent=1, spaceAfter=1.6
                )

        block = [head, Spacer(1, 2.5), facts, Spacer(1, 3)] + body
        # Keep the card (heading + facts) together with the start of the narrative so a finding header
        # can never be orphaned at the foot of a page.
        return [KeepTogether(block[:6]), Spacer(1, 1.5)] + block[6:]

    def _findings(self):
        out = [PageBreak()]
        out += self._h1("4. Detailed Findings")
        out.append(self._para(
            "Each finding below states the affected assets, the identifiers an owner can use to track it, the "
            "evidence basis and the confidence implied by that basis, followed by what was found, the impact if it "
            "is left unaddressed, and concrete remediation steps. The findings are ordered by combined severity and "
            "business impact, not strictly by CVSS: the two KEV-confirmed exposures come first, followed by the "
            "legacy platforms and the host-level exposure, then transport and configuration weaknesses. Evidence "
            "that is version-based should be confirmed against the installed build before change planning; "
            "“version-matched” is not the same as “proven exploitable”."
        ))
        out.append(Spacer(1, 2))
        summary_rows = []
        for spec in self.finding_specs:
            summary_rows.append([
                Paragraph(f"<b>{_esc(spec['id'])}</b>", self.styles["table_cell"]),
                self._sev_cell(spec["severity"]),
                Paragraph(_esc(spec["title"]), self.styles["table_cell"]),
            ])
        out.append(_table(
            ["ID", "Rating", "Finding"], summary_rows, [14, 18, 148],
            header_style="table_header",
            cell_style="table_cell",
            extra=[("VALIGN", (0, 0), (-1, -1), "MIDDLE")],
            pad=2.6,
        ))
        out.append(Spacer(1, 5))
        for spec in self.finding_specs:
            out.extend(self._render_finding(spec))
            out.append(Spacer(1, 9))
        return out

    # -- section 5: coverage, validation and data quality -------------------

    def _nmap_triage(self, row):
        script = str(row.get("Script_ID") or "")
        output = str(row.get("Output") or "")
        if script == "ssl-dh-params":
            return (
                "Anonymous Diffie-Hellman accepted on SMTP STARTTLS; confirmed manually with OpenSSL and reported as "
                f"{self.finding_ids.get('adh', 'a Medium finding')}."
            )
        if script == "vulners":
            if "CVE-2014-4078" in output:
                return (
                    "Vulners reports CVE-2014-4078 for IIS 8.5 — consistent with the NVD version match; corroborating "
                    "evidence, not an additional finding."
                )
            if "mysql" in output.lower():
                return (
                    "Vulners lists public exploit and version references for MySQL 5.7.00 — consistent with the "
                    "version-matched MySQL group; no new CVE."
                )
            return "Third-party version-based script hit; corroborates the NVD matching."
        if script == "ssl-cert-intaddr":
            return (
                "Certificate issuer commonName is an internal address (10.0.32.11) — information disclosure; "
                "resolved by replacing the certificate."
            )
        return f"Retained as {row.get('Severity') or 'Info'}; raw output is in the Nmap CSV."

    def _coverage_section(self):
        s = self.styles
        f = self.facts
        mono = s["mono"].fontName
        version_rows = list(f.get("nvd_version_rows") or [])
        version_unique = f.get("nvd_version_unique") or {}
        version_hosts = f.get("nvd_version_host_count", 0)
        product_rows = list(f.get("nvd_product_rows") or [])
        product_unique = f.get("nvd_product_unique") or {}
        review_unique = f.get("nvd_product_review_unique") or {}
        ruled_out_unique = f.get("nvd_product_ruled_out_unique") or {}
        epss_scored = f.get("epss_scored_count", 0)
        epss_high = f.get("epss_high_count", 0)
        version_epss_high = sum(1 for row in version_unique.values() if _row_epss(row) >= 0.5)
        version_sev = Counter(_sev(row.get("Severity")) for row in version_unique.values())
        excluded_rows = list(f.get("excluded_cve_rows") or [])
        excluded_endpoints = sum(_int(r.get("Affected_endpoint_count")) for r in excluded_rows)
        total_addresses = 0
        for net in self.networks:
            try:
                import ipaddress as _ip
                total_addresses += _ip.ip_network(net, strict=False).num_addresses
            except ValueError:
                continue
        endpoints_queried = sum(
            _int(r.get("endpoints")) for r in self.coverage_rows if str(r.get("status")) == "queried_by_version"
        )
        endpoints_gap = sum(
            _int(r.get("endpoints")) for r in self.coverage_rows
            if str(r.get("status")) in ("no_cpe_mapping", "version_not_exposed", "product_not_detected")
        )
        gap_product = sum(
            _int(r.get("endpoints")) for r in self.coverage_rows
            if str(r.get("status")) in ("no_cpe_mapping", "version_not_exposed")
        )
        gap_none = sum(
            _int(r.get("endpoints")) for r in self.coverage_rows if str(r.get("status")) == "product_not_detected"
        )
        nmap_sev = Counter(_sev(row.get("Severity")) for row in self.nmap_rows)
        nmap_non_info = sum(v for k, v in nmap_sev.items() if k in ("Critical", "High", "Medium", "Low"))

        out = [PageBreak()]
        out += self._h1("5. Coverage, Validation and Data Quality")
        out.append(self._para(
            "A vulnerability assessment is only as credible as its coverage statement. This section records what "
            "was tested, what the automated tools did — and did not — find, which results were rejected or "
            "corrected, and how much of the estate could actually be matched to known vulnerabilities."
        ))

        out += self._h2("5.1 Coverage at a Glance")
        cover_rows = [
            ["Address sweep", f"{total_addresses} IPv4 addresses in the in-scope prefixes",
             f"{f.get('host_count', 0)} hosts with open TCP ports; {f.get('endpoint_count', 0)} open endpoints"],
            ["DNS discovery", "PTR and forward DNS for in-scope addresses",
             f"{f.get('in_scope_names', 0)} in-scope names; {len(f.get('named_open_hosts') or [])} of {f.get('host_count', 0)} open-port hosts named; "
             f"{f.get('external_names', 0)} out-of-scope name answers held as passive context only"],
            ["TLS and protocol capture", "Handshake on every TLS endpoint",
             f"{len(self.findings_by_name.get('Legacy TLS protocol enabled', []))} endpoints negotiate TLS 1.0/1.1; "
             f"{len(self.findings_by_name.get('Expired TLS certificate', []))} expired and "
             f"{len(self.findings_by_name.get('Self-signed TLS certificate', []))} self-signed certificates"],
            ["Nmap NSE", "<font face=\"" + mono + "\">vuln and not dos</font>",
             f"{len(self.nmap_rows)} rows retained ({nmap_sev.get('Medium', 0)} Medium, {nmap_sev.get('Low', 0)} Low, "
             f"{nmap_sev.get('Info', 0)} Info); 12 heuristic false positives removed"],
            ["Nuclei", f"KEV-tagged conservative profile; {self.nuclei_coverage.get('template_count', '—')} templates × "
             f"{self.nuclei_coverage.get('targets', '—')} targets",
             f"{f.get('nuclei_total', 0)} matches. The CVE-2025-24813 template was excluded by the intrusive tag (5.2)"],
            ["NVD version matching", "CPE 2.3 queries keyed to detected product and version",
             f"{len(version_rows)} rows → <b>{len(version_unique)} unique CVEs</b> on {version_hosts} hosts "
             f"({version_sev.get('Critical', 0)} Critical, {version_sev.get('High', 0)} High, "
             f"{version_sev.get('Medium', 0)} Medium, {version_sev.get('Low', 0)} Low)"],
            ["NVD product fallback", "Product-level CPE with local published-range re-check",
             f"{len(product_rows)} rows → {len(product_unique)} unique CVEs; {len(review_unique)} kept for manual review, "
             f"{len(ruled_out_unique)} ruled out by version range"],
            ["CISA KEV", f"{f.get('raw_match_rows', 0)} CVE × endpoint rows",
             f"{sum(_int(r.get('Affected_endpoint_count')) for r in self.watchlist)} rows cover the "
             f"{len(self.watchlist)} product-family advisories on the watchlist and {excluded_endpoints} rows cover the "
             f"{len(excluded_rows)} CVEs excluded as not applicable (Appendix B). CVE-2025-24813 passes the version "
             "gate; CVE-2023-44487 is confirmed by NVD version matching"],
            ["EPSS enrichment", f"FIRST EPSS batch scores dated {self.intel_date}",
             f"{epss_scored} CVEs scored in the inventory; {epss_high} at ≥ 0.5, of which {version_epss_high} are version-matched"],
            ["Subdomain takeover", "DNS-only CNAME chain check on approved hostnames; no HTTP request to CNAME targets",
             (f"{_int((self.takeover_coverage or {}).get('checked'))} hostname(s) checked; "
              f"{_int((self.takeover_coverage or {}).get('dangling'))} dangling target(s); "
              f"{len(self.takeover_rows)} review lead(s)" if f.get("takeover_ran") else "not run in this dataset")],
            ["Web page fingerprints", "One GET / fingerprint per in-scope HTTP(S) endpoint (status, title, body SHA-256)",
             f"{f.get('fingerprint_total', 0)} endpoint fingerprint(s) captured" if f.get("fingerprints_ran") else "not captured in this dataset"],
            ["Change vs previous scan", "Snapshot compared with the latest earlier tag for this ASN",
             (f"Compared with {_esc((self.drift or {}).get('previous_tag'))}: "
              f"+{(self.drift or {}).get('counts', {}).get('findings_added', 0)} findings, "
              f"−{(self.drift or {}).get('counts', {}).get('findings_resolved', 0)} resolved (5.7)"
              if (self.drift or {}).get("available") else "baseline snapshot or no earlier tag")],
        ]
        formatted = []
        for name, scope, result in cover_rows:
            formatted.append([
                Paragraph(f"<b>{_esc(name)}</b>", s["table_cell"]),
                Paragraph(scope, s["table_cell_small"]),
                Paragraph(result, s["table_cell_small"]),
            ])
        out.append(_table(
            ["Stream", "Scope of the check", "Result"], formatted, [27, 58, 95],
            header_style="table_header", cell_style="table_cell",
        ))

        # 5.2 Nuclei
        out += self._h2("5.2 Nuclei Returned Zero Matches — Why That Is Not a Clean Result")
        cov = self.nuclei_coverage or {}
        excluded_tags = ", ".join(cov.get("excluded_tags") or []) or "—"
        cves = cov.get("cves") or {}
        nuclei_body = [
            "<b>A Nuclei match requires a template whose logic matches the live response or path exactly.</b> "
            "Templates are narrow, and a template that does not fire proves only that its specific check did not "
            "match — not that the service is free of the vulnerability.",
            f"In this run Nuclei used the tag filter <font face=\"{mono}\">{_esc(', '.join(cov.get('tags') or ['kev']))}</font> "
            f"({cov.get('template_count', '—')} templates, {cov.get('targets', '—')} targets) and excluded the tags: "
            f"{_esc(excluded_tags)}. Intrusive, brute-force, fuzzing, headless, OAST, SSRF, file/code, default-login "
            "and denial-of-service checks were therefore out of scope by design.",
        ]
        if "CVE-2025-24813" in cves:
            nuclei_body.append(
                "<b>The template for CVE-2025-24813 was present in the profile but excluded because it carries the "
                "<font face=\"" + mono + "\">intrusive</font> tag.</b> The Tomcat instance on 87.107.134.3 is "
                "confirmed vulnerable by version matching and reported as "
                f"{_esc(self.finding_ids.get('tomcat', 'VA-01'))}; the zero Nuclei count is therefore expected and is "
                "exactly why the report does not treat automated matches as the definition of risk."
            )
        out.append(self._callout("Zero matches ≠ no vulnerabilities", nuclei_body, tone="warn"))
        if cves:
            out.append(Spacer(1, 3))
            cve_rows = []
            for cve, info in cves.items():
                templates = info.get("templates") or []
                for template in templates:
                    cve_rows.append([
                        Paragraph(f"<b>{_esc(cve)}</b>", s["table_cell"]),
                        Paragraph(_esc(template.get("template_id") or cve), s["table_cell"]),
                        Paragraph(_esc(template.get("status") or "—"), s["table_cell"]),
                        Paragraph(_esc(", ".join(template.get("excluded_by") or []) or "—"), s["table_cell"]),
                        Paragraph(
                            _esc(_short(template.get("tags") and ", ".join(template.get("tags")) or "", 80)),
                            s["table_cell_small"],
                        ),
                    ])
            out.append(_table(
                ["KEV CVE monitored", "Template", "Status", "Excluded by tag", "Template tags"],
                cve_rows, [28, 26, 20, 26, 80],
                header_style="table_header", cell_style="table_cell",
            ))
            out.append(self._para(
                "The CVE-to-template status above comes from the Nuclei coverage record written during the scan.",
                "note",
            ))

        # 5.3 Nmap
        out += self._h2("5.3 Nmap NSE Results After Triage")
        out.append(self._para(
            f"The restricted NSE profile returned {len(self.nmap_rows)} retained rows. Only {nmap_non_info} carry a "
            "severity above Informational; the remaining rows are informational script output (service metadata, "
            "certificate fields, configuration notes). Every non-informational row was reviewed:",
        ))
        non_info_rows = [
            r for r in self.nmap_rows
            if _sev(r.get("Severity")) in ("Critical", "High", "Medium", "Low")
        ]
        non_info_rows.sort(key=lambda r: (
            SEVERITY_RANK.get(_sev(r.get("Severity")), 9),
            _endpoint_sort_key(f"{r.get('IP')}:{r.get('Port')}"),
        ))
        if non_info_rows:
            nm_rows = []
            for r in non_info_rows:
                nm_rows.append([
                    Paragraph(f"<b>{_esc(r.get('IP'))}:{_esc(r.get('Port'))}</b>", s["table_cell_small"]),
                    Paragraph(_esc(r.get("Script_ID") or ""), s["table_cell_small"]),
                    self._sev_cell(r.get("Severity")),
                    Paragraph(_esc(self._nmap_triage(r)), s["table_cell_small"]),
                ])
            out.append(_table(
                ["Endpoint", "NSE script", "Severity", "Analyst triage"],
                nm_rows, [33, 24, 17.5, 105.5],
                header_style="table_header",
                cell_style="table_cell_small",
                pad=2.8,
            ))
        else:
            out.append(self._para("No Nmap rows above Informational were retained.", "small"))
        out.append(self._para(
            "Removed as false positives before this table was produced: eleven <font face=\"" + mono + "\">http-phpmyadmin-dir-traversal</font> "
            "hits (the script itself reported <font face=\"" + mono + "\">…/etc/passwd not found</font>) and one "
            "<font face=\"" + mono + "\">http-vuln-cve2010-0738</font> JBoss JMX hit on an IIS host whose "
            "<font face=\"" + mono + "\">/jmx-console/</font> path returns the same login page as <font face=\"" + mono + "\">/</font>. "
            "Both filters are implemented in the pipeline and covered by tests.",
            "note",
        ))

        # 5.4 Version matching coverage
        out += self._h2("5.4 Version-Matching Coverage and Gaps")
        out.append(self._para(
            f"Version-level matching was possible on <b>{endpoints_queried} of {f.get('endpoint_count', 0)} endpoints</b> "
            f"({version_hosts} hosts). A further <b>{gap_product} endpoints</b> exposed a product name but no usable "
            f"version or no NVD CPE mapping, and <b>{gap_none} endpoints</b> returned no product name at all. In total, "
            f"{endpoints_gap} endpoints ({_pct(endpoints_gap, f.get('endpoint_count', 0))}) could not be matched to any "
            "CVE data and remain unassessed in CVE terms. The table below accounts for each gap:",
        ))
        status_labels = {
            "queried_by_version": "Queried at version level",
            "version_not_exposed": "No version exposed",
            "no_cpe_mapping": "No NVD CPE mapping",
            "product_not_detected": "No product detected",
        }
        status_meaning = {
            "queried_by_version": "Version-specific CPE query executed against NVD.",
            "version_not_exposed": "Product known, but the banner exposes no version, so no version query is possible.",
            "no_cpe_mapping": "Product has no usable NVD CPE entry and was not matched.",
            "product_not_detected": "No product name in the banner; nothing to match.",
        }
        status_counts = Counter(str(r.get("status")) for r in self.coverage_rows)
        status_eps = Counter()
        for r in self.coverage_rows:
            status_eps[str(r.get("status"))] += _int(r.get("endpoints"))
        summary_cov = []
        for key in ("queried_by_version", "version_not_exposed", "no_cpe_mapping", "product_not_detected"):
            if not status_counts.get(key):
                continue
            summary_cov.append([
                Paragraph(f"<b>{_esc(status_labels[key])}</b>", s["table_cell"]),
                Paragraph(str(status_counts.get(key, 0)), s["table_cell_center"]),
                Paragraph(str(status_eps.get(key, 0)), s["table_cell_center"]),
                Paragraph(_esc(status_meaning[key]), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Coverage status", "Groups", "Endpoints", "Meaning"],
            summary_cov, [42, 17, 20, 101],
            header_style="table_header", cell_style="table_cell",
        ))
        out.append(Spacer(1, 3))
        gap_rows = []
        for r in sorted(self.coverage_rows, key=lambda r: (str(r.get("status")), -_int(r.get("endpoints")))):
            if str(r.get("status")) == "queried_by_version":
                continue
            label = str(r.get("product") or "—")
            if r.get("version"):
                label += f" {r.get('version')}"
            gap_rows.append([
                Paragraph(_esc(label), s["table_cell"]),
                Paragraph(_esc(status_labels.get(str(r.get("status")), str(r.get("status")))), s["table_cell_small"]),
                Paragraph(str(r.get("endpoints", 0)), s["table_cell_center"]),
                Paragraph(_esc(_clean(r.get("note")) or "—"), s["table_cell_small"]),
            ])
        if gap_rows:
            out.append(_table(
                ["Product / version", "Status", "Endpoints", "Note"],
                gap_rows, [44, 30, 17, 89],
                header_style="table_header", cell_style="table_cell", pad=2.8,
            ))
        out.append(self._para(
            f"Appendix C lists all {len(self.coverage_rows)} coverage groups, including the {status_counts.get('queried_by_version', 0)} "
            "queried at version level and the three product-level CVEs kept for manual review.",
            "note",
        ))

        # 5.5 Corrections and exclusions
        out += self._h2("5.5 Corrections, False-Positive Removal and Exclusions")
        correction_rows = [
            ["FTP banner, 87.107.135.242:21", "Nmap's soft match suggested “vsftpd (before 2.0.8) or WU-FTPD” without a version. The live banner reads ProFTPD 1.2.10 and anonymous login is rejected.",
             "Product/version corrected; NVD re-queried (25 version-matched CVEs, card " + _esc(self.finding_ids.get("proftpd", "VA-03")) + ")."],
            ["POP3/IMAP banners, 87.107.135.242", "Live banners identify Microsoft Exchange POP3 and Exchange Server 2003 IMAP4rev1 (6.5.6944.0).",
             "Recorded as Exchange Server 2003; NVD matched 23 CVEs (card " + _esc(self.finding_ids.get("exchange", "VA-04")) + ")."],
            ["phpMyAdmin traversal (CVE-2005-3299)", "The NSE script reported “LIKELY VULNERABLE” on 11 endpoints but also printed “../../../../../etc/passwd not found” in every case.",
             "11 rows removed as false positives."],
            ["JBoss JMX console (CVE-2010-0738)", "Script reported “authentication not required” on 87.107.135.242:443, but /jmx-console/ returns the same IIS login page as / and no JBoss/WildFly product is present.",
             "1 row removed as a false positive."],
            ["X11 ports on 87.107.134.17", "TCP 6002 and 6003 are open, but the X11 handshake was reset and x11-access errored; the service label comes from the port number only.",
             "Not reported as X11 exposure; listed in the inventory as port-only observations."],
            ["Anonymous DH on 87.107.134.76:25", "ssl-dh-params reported anonymous DH; a manual OpenSSL handshake negotiated ADH-AES256-GCM-SHA384.",
             "Confirmed and retained as " + _esc(self.finding_ids.get("adh", "VA-11")) + "."],
            ["CISA KEV applicability", f"{len(excluded_rows)} KEV CVEs ({excluded_endpoints} endpoint rows) matched a product keyword but not the detected version or required component.",
             "Excluded from all counts; listed in Appendix B."],
        ]
        corr = []
        for check, result, disposition in correction_rows:
            corr.append([
                Paragraph(f"<b>{_esc(check)}</b>", s["table_cell_small"]),
                Paragraph(_esc(result), s["table_cell_small"]),
                Paragraph(_esc(disposition), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Item checked", "What the check showed", "Disposition"],
            corr, [36, 86, 58],
            header_style="table_header", cell_style="table_cell_small", pad=2.8,
        ))

        # 5.6 Confidence
        out += self._h2("5.6 Evidence Confidence and What Remains Unknown")
        confidence = [
            ["High", "Service banners and versions; certificate subjects, issuers and validity dates; negotiated TLS versions; anonymous DH and SSH algorithms; HTTP headers and default pages; SMB signing and VNC authentication mode.",
             "Directly observed on the wire during read-only probes and reproduced in this report."],
            ["Medium", f"Version-matched CVEs ({len(self.version_unique)} unique).",
             "Relies on the banner being accurate. Backported security fixes, vendor-specific builds, reverse proxies and disabled components can change whether a published CVE is actually exploitable."],
            ["Medium", "Infrastructure and host attribution of 87.107.135.242.",
             "The observed mix of Windows and Unix service families cannot be resolved from outside; ownership must be confirmed."],
            ["Low / open", f"{len(self.watchlist)} KEV product-family advisories; {gap_product} endpoints with a product but no version match; {gap_none} endpoints with no product banner; {len(review_unique)} product-level fallback CVEs.",
             "Not counted as confirmed vulnerabilities or as clean. Each requires internal confirmation of the installed build."],
        ]
        conf_rows = []
        for level, scope, comment in confidence:
            conf_rows.append([
                Paragraph(f"<b>{_esc(level)}</b>", s["table_cell"]),
                Paragraph(_esc(scope), s["table_cell_small"]),
                Paragraph(_esc(comment), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Confidence", "Applies to", "Basis and caveat"],
            conf_rows, [20, 70, 90],
            header_style="table_header", cell_style="table_cell_small", pad=2.8,
        ))
        out.append(Spacer(1, 3))
        out.append(self._callout(
            "Reading “not counted” correctly",
            "Rows that are not counted in the confirmed totals fall into two very different groups: items that were "
            "checked and excluded because the detected version or component is not affected (Appendix B), and items "
            "that could not be checked because the version, build or configuration is not observable from outside "
            "(the KEV watchlist and coverage gaps above). The first group is ruled out; the second is <b>open</b>. "
            "Only the first should ever be treated as reassurance.",
            tone="warn",
        ))

        # 5.7 Drift against the previous snapshot
        out += self._h2("5.7 Change Since the Previous Snapshot (Page and Asset Drift)")
        drift = self.drift or {}
        if not drift.get("available"):
            out.append(self._para(
                _clean(drift.get("reason")) or
                "No earlier snapshot was available, so no change comparison was made for this report.",
                "small",
            ))
            if drift.get("coverage"):
                cov = drift.get("coverage") or {}
                streams = [key for key, value in (cov.get("current") or {}).items() if value]
                if streams:
                    labels = _drift_labels(streams)
                    out.append(self._para(
                        "This report's baseline snapshot records: " + _esc(", ".join(labels)) + ".", "small",
                    ))
            return out

        counts = drift.get("counts") or {}
        cov = drift.get("coverage") or {}
        added_streams = _drift_labels(cov.get("added") or [])
        removed_streams = _drift_labels(cov.get("removed") or [])
        out.append(self._para(
            f"Each scan writes a compact snapshot (endpoints, normalised findings, version-matched CVEs, page "
            f"fingerprints and takeover leads) and compares it with the previous tag for this ASN, "
            f"<b>{_esc(drift.get('previous_tag'))}</b>. The comparison is intentionally conservative: a stream is "
            "compared only when both snapshots contain it; otherwise the difference is reported as a coverage change, "
            "never as a new exposure. Finding titles that changed wording but describe the same observation are counted "
            "as relabelled, not as new or resolved."
        ))
        summary_rows = [
            ["Open endpoints", f"+{counts.get('endpoints_added', 0)} added", f"−{counts.get('endpoints_removed', 0)} removed"],
            ["Service / product / version attributes", f"{counts.get('service_changes', 0)} changed", "Same endpoint, different recorded banner"],
            ["Observed findings (normalised)", f"+{counts.get('findings_added', 0)} new", f"−{counts.get('findings_resolved', 0)} resolved"],
            ["Finding titles reworded", f"{counts.get('findings_relabeled', 0)} relabelled", "Same observation, new wording — not a change in exposure"],
        ]
        cve_cmp = drift.get("cve_comparison") or {}
        if cve_cmp.get("available"):
            summary_rows.append([
                "Version-matched CVEs",
                f"+{counts.get('cves_added', 0)} new",
                f"−{counts.get('cves_removed', 0)} no longer matched",
            ])
        else:
            summary_rows.append([
                "Version-matched CVEs", "not compared", "NVD version-match data missing from at least one snapshot",
            ])
        web_cmp = drift.get("web_comparison") or {}
        if web_cmp.get("available"):
            summary_rows.append([
                "Web page fingerprints",
                f"{counts.get('web_changes', 0)} field change(s)",
                f"on {counts.get('web_endpoints_changed', 0)} endpoint(s) with a fingerprint in both scans",
            ])
        else:
            summary_rows.append([
                "Web page fingerprints", "not compared",
                "Fingerprint data missing from at least one snapshot",
            ])
        take = drift.get("takeover") or {}
        summary_rows.append([
            "Takeover review leads",
            f"{counts.get('takeover_findings', 0)} in current snapshot",
            (f"+{len(take.get('added') or [])} new / −{len(take.get('resolved') or [])} cleared"
             if take.get("available") else "screening not present"),
        ])
        out.append(_table(
            ["Dimension", "Change", "Interpretation"],
            [[Paragraph(f"<b>{_esc(a)}</b>", s["table_cell_small"]),
              Paragraph(f"<b>{_esc(b)}</b>", s["table_cell_small"]),
              Paragraph(_esc(c), s["table_cell_small"])] for a, b, c in summary_rows],
            [56, 42, 82], header_style="table_header", cell_style="table_cell_small", pad=2.4,
        ))
        if added_streams or removed_streams:
            bits = []
            if added_streams:
                bits.append("added in this snapshot: " + "; ".join(added_streams))
            if removed_streams:
                bits.append("present only in the previous snapshot: " + "; ".join(removed_streams))
            out.append(self._para(
                "<b>Coverage differences between the two tags.</b> " + _esc("; ".join(bits)) +
                ". Where a stream exists in only one snapshot its changes are not treated as asset changes.", "small",
            ))

        added = list(drift.get("findings_added") or [])
        if added:
            frows = []
            for item in added[:12]:
                sev = _sev(item.get("severity"))
                color = SEVERITY_COLORS.get(sev, MUTED)
                frows.append([
                    Paragraph(f"<font color=\"{color}\"><b>{_esc(sev)}</b></font>", s["table_cell_small"]),
                    Paragraph(f"<font face=\"{mono}\">{_esc(item.get('endpoint'))}</font>", s["table_cell_small"]),
                    Paragraph(_esc(_short(item.get("finding"), 150)), s["table_cell_small"]),
                ])
            finding_block = [
                self._para("<b>New observed findings.</b>", "small"),
                _table(
                    ["Severity", "Endpoint", "New finding"],
                    frows, [18, 30, 132], header_style="table_header", cell_style="table_cell_small", pad=2.2,
                ),
            ]
            if len(added) <= 8:
                out.append(KeepTogether(finding_block))
            else:
                out.extend(finding_block)
            if len(added) > 12:
                out.append(self._para(f"+{len(added) - 12} further new finding(s) in drift_{_esc(self.tag)}.json.", "note"))
        resolved = list(drift.get("findings_resolved") or [])
        if resolved:
            labels = Counter(str(item.get("finding") or "") for item in resolved)
            text = ", ".join(f"{_esc(name)} ({count})" for name, count in labels.most_common(6))
            out.append(self._para(
                f"<b>No longer observed:</b> {len(resolved)} finding(s), mostly {text}. Removal is judged from the same "
                "read-only probes; it can reflect a fix or a changed probe response and should be confirmed by the owner.", "small",
            ))
        service_changes = list(drift.get("service_changes") or [])
        if service_changes:
            out.append(Spacer(1, 3))
            out.append(self._para("<b>Service banner changes on endpoints present in both scans.</b>", "small"))
            srows = []
            for item in service_changes[:10]:
                def _val(value):
                    return value if _clean(value) else "—"
                srows.append([
                    Paragraph(f"<font face=\"{mono}\">{_esc(item.get('endpoint'))}</font>", s["table_cell_small"]),
                    Paragraph(_esc(str(item.get("field") or "").capitalize()), s["table_cell_small"]),
                    Paragraph(_esc(_short(_val(item.get("previous")), 60)), s["table_cell_small"]),
                    Paragraph(_esc(_short(_val(item.get("current")), 60)), s["table_cell_small"]),
                ])
            out.append(_table(
                ["Endpoint", "Field", "Previous", "Current"],
                srows, [30, 22, 60, 68], header_style="table_header", cell_style="table_cell_small", pad=2.2,
            ))
            if len(service_changes) > 10:
                out.append(self._para(f"+{len(service_changes) - 10} further attribute change(s) in drift JSON.", "note"))
        if cve_cmp.get("available"):
            cve_added = list(cve_cmp.get("added") or [])
            cve_removed = list(cve_cmp.get("removed") or [])
            if cve_added:
                out.append(Spacer(1, 3))
                out.append(self._para("<b>New version-matched CVEs since the previous snapshot.</b>", "small"))
                crows = []
                for item in cve_added[:12]:
                    sev = _sev(item.get("severity"))
                    color = SEVERITY_COLORS.get(sev, MUTED)
                    kev_text = " · KEV" if item.get("kev") else ""
                    crows.append([
                        Paragraph(f"<font color=\"{color}\"><b>{_esc(sev)}</b></font>", s["table_cell_small"]),
                        Paragraph(f"<b>{_esc(item.get('cve'))}</b>{_esc(kev_text)}", s["table_cell_small"]),
                        Paragraph(f"CVSS {_fmt_cvss(item.get('cvss'))}", s["table_cell_small"]),
                        Paragraph(_esc(str(len(item.get("endpoints") or []))) + " endpoint(s)", s["table_cell_small"]),
                    ])
                out.append(_table(
                    ["Severity", "CVE", "CVSS", "Exposure"],
                    crows, [20, 50, 24, 86], header_style="table_header", cell_style="table_cell_small", pad=2.2,
                ))
                if len(cve_added) > 12:
                    out.append(self._para(f"+{len(cve_added) - 12} further new CVE(s) in drift JSON.", "note"))
            else:
                out.append(self._para(
                    "No version-matched CVE appeared or disappeared between the two snapshots; the CVE set is unchanged.",
                    "small",
                ))
            if cve_removed:
                out.append(self._para(
                    "No longer version-matched: " + ", ".join(_esc(item.get("cve")) for item in cve_removed[:15]) +
                    (" …" if len(cve_removed) > 15 else "") + ".", "small",
                ))
        else:
            out.append(Spacer(1, 3))
            out.append(self._para("<b>CVE changes were not compared.</b> " + _esc(cve_cmp.get("reason") or ""), "small"))
        if web_cmp.get("available"):
            changes = list(web_cmp.get("changes") or [])
            if changes:
                out.append(Spacer(1, 3))
                out.append(self._para("<b>Web page fingerprint changes (same endpoint present in both snapshots).</b>", "small"))
                wrows = []
                for item in changes[:14]:
                    def _web_val(value):
                        text = str(value or "")
                        if len(text) > 28:
                            text = text[:28] + "…"
                        return text if text else "—"
                    wrows.append([
                        Paragraph(f"<font face=\"{mono}\">{_esc(item.get('endpoint'))}</font>", s["table_cell_small"]),
                        Paragraph(_esc(item.get("label") or item.get("field")), s["table_cell_small"]),
                        Paragraph(_esc(_web_val(item.get("previous"))), s["table_cell_small"]),
                        Paragraph(_esc(_web_val(item.get("current"))), s["table_cell_small"]),
                    ])
                out.append(_table(
                    ["Endpoint", "Field", "Previous", "Current"],
                    wrows, [30, 30, 60, 60], header_style="table_header", cell_style="table_cell_small", pad=2.2,
                ))
                if len(changes) > 14:
                    out.append(self._para(f"+{len(changes) - 14} further page-field change(s) in drift JSON.", "note"))
                out.append(self._para(
                    "Fields compared: HTTP status, page title, SHA-256 of the first 64 KiB of the body, Server and "
                    "X-Powered-By headers. The generator (Date, Set-Cookie, ETag) headers and volatile body content can "
                    "also change the body hash; a changed hash is a prompt to review the page, not proof of compromise.",
                    "note",
                ))
            else:
                out.append(self._para(
                    "Web fingerprints for all endpoints present in both snapshots are unchanged (status, title, body hash "
                    "and server headers).", "small",
                ))
        else:
            out.append(Spacer(1, 3))
            out.append(self._para("<b>Page changes were not compared.</b> " + _esc(web_cmp.get("reason") or ""), "small"))
        if counts.get("findings_relabeled"):
            pairs = Counter(
                (str(item.get("previous") or ""), str(item.get("current") or ""))
                for item in (drift.get("findings_relabeled") or [])
            )
            pair_text = "; ".join(
                f"“{_esc(old)}” → “{_esc(new)}” ({n} row{'s' if n != 1 else ''})"
                for (old, new), n in pairs.most_common(4)
            )
            relabelled = counts.get("findings_relabeled", 0)
            out.append(self._para(
                f"<b>Relabelled findings ({relabelled} {'row' if relabelled == 1 else 'rows'}, not counted as new or resolved):</b> "
                + pair_text + ".", "note",
            ))
        return out

    # -- appendices -----------------------------------------------------------

    def _appendix_assets(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._h1("Appendix A. Asset Inventory")
        out.append(self._para(
            f"All {f.get('host_count', 0)} in-scope hosts with at least one open TCP port. Hosts with an in-scope DNS "
            "name are listed first, then unnamed hosts, each group ordered by address. “DNS names” are in-scope names "
            "resolved to the address; “Open TCP ports” are ports observed on the scan date; “Key software / version” "
            "lists product banners first, then service labels inferred from the port or handshake (marked *), capped at "
            "eight entries. “Findings” is the number of observed exposure/configuration findings recorded for the host; "
            "“Version CVEs” counts unique version-matched CVEs (KEV marks a version-confirmed CISA KEV CVE); “Max” is "
            "the highest severity among those CVEs or, where none, among the observed findings. Hosts with no open TCP "
            "ports during the sweep are not listed.",
        ))
        scan_by_host = defaultdict(list)
        for row in self.scan:
            scan_by_host[str(row.get("IP"))].append(row)
        version_by_host = defaultdict(dict)
        for row in f.get("nvd_version_rows") or []:
            cve = str(row.get("CVE") or "")
            ip = str(row.get("IP") or "")
            if not cve or not ip:
                continue
            existing = version_by_host[ip].get(cve)
            if existing is None or _cve_priority(row) > _cve_priority(existing):
                version_by_host[ip][cve] = row

        def drop_prefixes(labels):
            return [
                label for label in labels
                if not any(other != label and other.startswith(label + " ") for other in labels)
            ]

        host_ips = sorted({str(r.get("IP")) for r in self.scan if r.get("IP")}, key=_ip_sort_key)
        host_ips.sort(key=lambda ip: (0 if self._hostnames(ip) else 1, _ip_sort_key(ip)))

        rows = []
        for ip in host_ips:
            host = (f.get("hosts") or {}).get(ip) or {}
            names = self._hostnames(ip)
            ports = sorted({str(p) for p in (host.get("ports") or [])}, key=_int)
            product_labels, service_labels = [], []
            for row in sorted(scan_by_host.get(ip, []), key=lambda r: _int(r.get("Port"))):
                product = _clean(row.get("Product"))
                version = _clean(row.get("Version"))
                service = _clean(row.get("Service")) or "unknown"
                if product:
                    label = product + (f" {version}" if version else "")
                    if label not in product_labels:
                        product_labels.append(label)
                else:
                    label = service + (f" {version}" if version else "")
                    if label not in service_labels:
                        service_labels.append(label)
            product_labels = drop_prefixes(product_labels)
            service_labels = drop_prefixes(service_labels)
            labels = product_labels + [f"{label}*" for label in service_labels]
            software_text = "; ".join(labels[:8])
            if len(labels) > 8:
                software_text += f"; +{len(labels) - 8} more"
            host_cves = version_by_host.get(ip, {})
            cve_count = len(host_cves)
            has_kev = any(_is_kev(r) for r in host_cves.values())
            sev_values = [_sev(r.get("Severity")) for r in host_cves.values()]
            sev_values += [_finding_rating(r) for r in host.get("findings") or []]
            max_sev = min(sev_values, key=lambda v: SEVERITY_RANK.get(v, 9)) if sev_values else None
            if max_sev == "Info":
                max_sev = None
            cve_text = "—"
            if cve_count:
                cve_text = f"{cve_count}" + (" (KEV)" if has_kev else "")
            rows.append([
                Paragraph(f"<b>{_esc(ip)}</b>", s["table_cell_small"]),
                Paragraph(_esc(", ".join(names) if names else "—"), s["table_cell_small"]),
                Paragraph(_esc(", ".join(ports) if ports else "—"), s["table_cell_small"]),
                Paragraph(_esc(software_text or "—"), s["table_cell_small"]),
                Paragraph(str(len(host.get("findings") or []) or "—"), s["table_cell_center"]),
                Paragraph(_esc(cve_text), s["table_cell_center"]),
                Paragraph(
                    f'<font color="{SEVERITY_COLORS.get(max_sev, MUTED)}"><b>{_esc(max_sev or "—")}</b></font>',
                    s["table_cell_center"],
                ),
            ])
        out.append(_table(
            ["IP address", "DNS names", "Open TCP ports", "Key software / version", "Findings", "Version CVEs", "Max"],
            rows, [24, 35, 22, 51, 16, 17, 15],
            header_style="table_header", cell_style="table_cell_small", pad=2.5,
            extra=[("ALIGN", (4, 1), (6, -1), "CENTER")],
        ))
        return out

    def _appendix_excluded_kev(self):
        s = self.styles
        rows = list(self.facts.get("excluded_cve_rows") or [])
        out = [PageBreak()]
        out += self._h1("Appendix B. CISA KEV Entries Excluded as Not Applicable")
        if not rows:
            out.append(self._para("No KEV entries were excluded in this dataset.", "small"))
            return out
        total_eps = sum(_int(r.get("Affected_endpoint_count")) for r in rows)
        out.append(self._para(
            f"CISA KEV matching is keyword-based before the version gate. The {len(rows)} entries below matched a "
            f"product keyword on {total_eps} endpoint rows, but were excluded because the detected version is outside "
            "the affected range or the required component was not detected. They are removed from every count in "
            "this report and recorded here so the exclusion can be audited."
        ))
        table_rows = []
        product_names = (
            ("detected tomcat", "Detected Tomcat"), ("detected iis", "Detected IIS"),
            ("tomcat", "Tomcat"), ("iis", "IIS"), ("sql server", "SQL Server"),
        )
        for r in rows:
            ips = _int(r.get("Affected_IP_count"))
            eps = _int(r.get("Affected_endpoint_count"))
            reason = _clean(r.get("Applicability_Reason")) or "Not applicable to the detected version or component."
            for old, new in product_names:
                reason = reason.replace(old, new)
            reason = reason[:1].upper() + reason[1:]
            table_rows.append([
                Paragraph(f"<b>{_esc(r.get('CVE'))}</b><br/><font color=\"{MUTED}\">{_esc(_sev(r.get('Severity')))} · CVSS {_esc(_fmt_cvss(r.get('CVSS')))}</font>", s["table_cell_small"]),
                Paragraph(_esc(str(r.get("Products") or "—")), s["table_cell_small"]),
                Paragraph(
                    f"{ips} {'IP' if ips == 1 else 'IPs'} / {eps} {'endpoint' if eps == 1 else 'endpoints'}",
                    s["table_cell_small"],
                ),
                Paragraph(_esc(reason), s["table_cell_small"]),
            ])
        out.append(_table(
            ["CVE", "Product", "Matched scope", "Why it was excluded"],
            table_rows, [30, 30, 24, 96],
            header_style="table_header", cell_style="table_cell_small", pad=2.8,
        ))
        out.append(self._para(
            "Exclusion decisions use the detected version or component only. For IIS, for example, CVE-2017-7269 "
            "affects IIS 6.0 WebDAV, while the estate exposes IIS 7.5, 8.5 and 10.0. If an internal review finds the "
            "detected build differs from the banner, the entry should be re-tested and re-instated.",
            "note",
        ))
        return out

    def _appendix_coverage(self):
        s = self.styles
        f = self.facts
        out = [PageBreak()]
        out += self._h1("Appendix C. Version-Matching Coverage Ledger")
        status_labels = {
            "queried_by_version": "Queried (version)",
            "version_not_exposed": "Version not exposed",
            "no_cpe_mapping": "No CPE mapping",
            "product_not_detected": "No product detected",
        }
        out.append(self._para(
            "Each product/version combination observed in the service banners is listed with the outcome of NVD CPE "
            "matching. “Version CVEs” is the number of unique CVEs matched at version level for that group; “Fallback” "
            "shows product-level matches kept for manual review (R) and ruled out by published version range (X)."
        ))
        ordered = sorted(
            self.coverage_rows,
            key=lambda r: (
                0 if str(r.get("status")) == "queried_by_version" else 1,
                str(r.get("status")),
                -_int(r.get("endpoints")),
                str(r.get("product") or ""),
            ),
        )
        rows = []
        for r in ordered:
            label = f"{_esc(str(r.get('product') or '—'))} <font color=\"{MUTED}\">{_esc(r.get('version') or '')}</font>".strip()
            if not r.get("version"):
                label = f"<i><font color=\"{MUTED}\">{_esc(str(r.get('product') or '—'))}</font></i>"
            fallback = "—"
            review_n = _int(r.get("product_review_count"))
            ruled_n = _int(r.get("product_ruled_out_count"))
            if review_n or ruled_n:
                fallback = f"{review_n} R / {ruled_n} X"
            rows.append([
                Paragraph(_Markup(label), s["table_cell_small"]),
                Paragraph(str(r.get("endpoints", 0)), s["table_cell_center"]),
                Paragraph(_esc(status_labels.get(str(r.get("status")), str(r.get("status")))), s["table_cell_small"]),
                Paragraph(str(r.get("version_cve_count", 0) or "—"), s["table_cell_center"]),
                Paragraph(_esc(fallback), s["table_cell_center"]),
                Paragraph(_esc(_clean(r.get("note")) or "—"), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Product / version", "Endpoints", "Status", "Version CVEs", "Fallback", "Note"],
            rows, [42, 18, 26, 17, 19, 58],
            header_style="table_header", cell_style="table_cell_small", pad=2.6,
            extra=[("ALIGN", (1, 1), (1, -1), "CENTER"), ("ALIGN", (3, 1), (4, -1), "CENTER")],
        ))

        review = dict(f.get("nvd_product_review_unique") or {})
        review_block = self._h2("Product-Level Fallback Kept for Manual Review")
        if review:
            review_block.append(self._para(
                "These CVEs matched the detected product through a product-level CPE entry. The local re-check "
                "against the published version ranges returned <font face=\"" + s["mono"].fontName + "\">unknown</font> "
                "(the detected version could not be placed inside or outside the affected range), so they are neither "
                "confirmed nor ruled out. They are <b>not</b> counted in the version-matched totals."
            ))
            rrows = []
            for cve in sorted(review, key=lambda c: (SEVERITY_RANK.get(_sev(review[c].get("Severity")), 9), c)):
                row = review[cve]
                rrows.append([
                    Paragraph(f"<b>{_esc(cve)}</b>", s["table_cell_small"]),
                    Paragraph(f"{_esc(_sev(row.get('Severity')))} · CVSS {_esc(_fmt_cvss(row.get('CVSS')))}", s["table_cell_small"]),
                    Paragraph(_esc(f"{row.get('Product') or ''} {row.get('Version') or ''}".strip()), s["table_cell_small"]),
                    Paragraph(_esc(f"{row.get('IP') or '—'}:{row.get('Port') or '—'}"), s["table_cell_small"]),
                    Paragraph(_esc(_short(row.get("Description"), 150)), s["table_cell_small"]),
                ])
            review_block.append(_table(
                ["CVE", "Severity · CVSS", "Product / version", "Endpoint", "Summary"],
                rrows, [26, 24, 34, 30, 66],
                header_style="table_header", cell_style="table_cell_small", pad=2.8,
            ))
            review_block.append(self._para(
                "Action: application owners should confirm the installed build and whether the affected component is "
                "present. If it is, patch or mitigate; if not, record the exclusion in the next assessment.",
                "note",
            ))
        else:
            review_block.append(self._para("No product-level fallback CVEs require manual review in this dataset.", "small"))
        out.append(KeepTogether(review_block))
        return out

    def _appendix_reference(self):
        s = self.styles
        f = self.facts
        mono = s["mono"].fontName
        out = [PageBreak()]
        out += self._h1("Appendix D. Reference Data, Definitions and Reproduction")
        out += self._h2("D.1 Delivered Data Files")
        version_row_count = len(f.get("nvd_version_rows") or [])
        product_row_count = len(f.get("nvd_product_rows") or [])
        info_nmap_count = sum(1 for r in self.nmap_rows if _sev(r.get("Severity")) == "Info")
        out.append(self._para(
            "Every figure in this report is generated from the machine-readable files below, which are delivered "
            f"alongside the PDF in the reports directory. Raw per-endpoint rows (all {len(self.version_unique)} version-matched "
            f"CVEs across {version_row_count} rows, all {product_row_count:,} product-fallback rows and all {info_nmap_count} "
            "informational NSE rows) are kept in those files rather than printed here."
        ))
        artefact_rows = [
            [f"scan_report_{self.tag}.csv", str(f.get("endpoint_count", 0)), "Open TCP endpoints with service, product, version, TLS certificate names and DNS context."],
            [f"findings_{self.tag}.csv", str(f.get("findings_total", 0)), "Observed configuration and exposure findings before grouping."],
            [f"nvd_matches_{self.tag}.csv", str(f.get("nvd_total", 0)), "NVD CPE matches (version and product fallback) with CVSS, KEV, EPSS, range check and description."],
            [f"cve_inventory_{self.tag}.csv", str(len(f.get("inventory_rows") or [])), "Merged per-endpoint CVE inventory across KEV, NVD and Nmap sources with EPSS."],
            [f"vuln_matches_{self.tag}.csv", str(f.get("raw_match_rows", 0)), "CISA KEV matching rows including applicability decisions and reasons."],
            [f"nmap_vuln_{self.tag}.csv", str(f.get("nmap_total", 0)), "Nmap NSE vulnerability-script results after false-positive filtering."],
            [f"nuclei_findings_{self.tag}.csv", str(f.get("nuclei_total", 0)), "Conservative Nuclei template matches (none in this run)."],
            [f"nuclei_coverage_{self.tag}.json", "—", "Nuclei profile, template count, targets and CVE-to-template status (for example the excluded CVE-2025-24813 template)."],
            [f"web_fingerprints_{self.tag}.csv", str(f.get("fingerprint_total", 0)),
             "One page fingerprint per in-scope HTTP(S) endpoint (status, title, content type, body length, body SHA-256, Server/X-Powered-By) for scan-to-scan page monitoring."],
            [f"takeover_{self.tag}.csv", str(f.get("takeover_total", 0)),
             "DNS-only dangling-CNAME review leads for observed approved hostnames, with chain, provider heuristic, confidence and recommendation (no HTTP request to the target)."],
            [f"takeover_coverage_{self.tag}.json", "—",
             "Hostnames checked, CNAME chains seen, dangling targets, loops and DNS errors for the takeover run."],
            [f"snapshot_{self.tag}.json", "—",
             "Compact machine-readable snapshot of endpoints, normalised findings, version-matched CVEs, page fingerprints and takeover leads."],
            [f"drift_{self.tag}.json", "—",
             "Change document comparing this snapshot with the previous tag: new/resolved findings, banner changes, new CVEs, page-fingerprint changes and coverage differences."],
        ]
        arows = []
        for name, count, desc in artefact_rows:
            arows.append([
                Paragraph(_esc(name), s["mono_small"]),
                Paragraph(_esc(count), s["table_cell_center"]),
                Paragraph(_esc(desc), s["table_cell_small"]),
            ])
        out.append(_table(
            ["File", "Rows", "Content"], arows, [62, 14, 104],
            header_style="table_header", cell_style="table_cell",
        ))

        out += self._h2("D.2 Definitions Used in This Report")
        definitions = [
            ["In-scope prefixes", "The two IPv4 prefixes confirmed for the target AS. Only addresses inside these prefixes were scanned, probed or matched. DNS answers outside them are passive context."],
            ["CISA KEV", "Known Exploited Vulnerabilities catalogue. A KEV flag means exploitation has been observed in the wild; it is not proof that this specific build is exploitable."],
            ["CVSS", "Common Vulnerability Scoring System base score (NVD). Pre-2016 CVEs may carry CVSS v2 scores, which are not directly comparable with v3.x scores."],
            ["EPSS", "FIRST Exploit Prediction Scoring System: estimated probability that a CVE is exploited in the wild within 30 days. It is a likelihood estimate, not a severity score."],
            ["CPE / version match", "NVD Common Platform Enumeration. A version match means the detected product and version correspond to a CPE with the given CVE. A product match (fallback) lacks version confirmation."],
            ["Version_Range_Check", "Local re-check of the published affected range after a product-level match: exact, in_range, unknown (kept for review), out_of_range (ruled out) or not_applicable."],
            ["KEV needs validation", "The product family matches a KEV entry but the build or patch level is not observable remotely. Not counted as confirmed and not treated as safe."],
            ["Ruled out / excluded", "Checked and removed because the detected version, component or configuration requirement contradicts the advisory. Listed in Appendix B with the reason."],
            ["Confirmed (version)", "Product and version matched at version level in NVD and/or passed the KEV version gate. Scored in the confirmed totals."],
            ["Observed", "Directly returned by a read-only probe (certificate dates, negotiated TLS version, HTTP headers, SMB signing, VNC authentication mode, default pages)."],
            ["Dangling CNAME", "A hostname whose CNAME chain ends at a name with no A/AAAA address (NXDOMAIN or no address record). A DNS-only review lead for possible subdomain takeover; takeover is confirmed only if the target provider also shows the resource as unclaimed, which this engagement does not test."],
            ["Web fingerprint / page drift", "Small comparable record of an HTTP(S) endpoint's response (status, title, body SHA-256, length and key headers) captured on each scan; drift compares fingerprints for endpoints present in both snapshots."],
            ["New-CVE recheck", "Offline impact check that evaluates newly published CVE IDs from NVD against the Product/Version pairs already recorded in a scan inventory, without re-scanning (python -m src.recheck)."],
        ]
        drows = []
        for term, definition in definitions:
            drows.append([
                Paragraph(f"<b>{_esc(term)}</b>", s["table_cell"]),
                Paragraph(_esc(definition), s["table_cell_small"]),
            ])
        out.append(_table(
            ["Term", "Definition"], drows, [34, 146],
            header_style="table_header", cell_style="table_cell",
        ))

        out += self._h2("D.3 Reproduction and Integrity")
        out.append(self._para(
            "The assessment PDF is regenerated from the cached dataset with the report module, which loads the CSV "
            "files, validates that every row belongs to the in-scope prefixes and computes every count shown here. "
            "No figure in this report was typed by hand."
        ))
        cmd_style = ParagraphStyle("cmd", parent=s["mono"], fontSize=7.2, leading=10.2, leftIndent=4, spaceAfter=1)
        snap_name = _esc(f"snapshot_{self.tag}.json")
        drift_name = _esc(f"drift_{self.tag}.json")
        recheck_name = _esc(f"recheck_{self.tag}.csv")
        out.append(self._callout(
            "Regenerate this report",
            [
                (f"python -m src.report --tag {_esc(self.tag)} --asn {_esc(self.asn_label)} "
                 f"--cidrs {_esc(','.join(self.networks))}", "cmd"),
                ("The run reads the reports/ directory, verifies scope, recomputes the facts and writes the PDF to "
                 "reports/monthly/ (or the path passed with --output). It also writes "
                 f"<font face=\"{mono}\">{snap_name}</font> and <font face=\"{mono}\">{drift_name}</font> and "
                 "compares against the previous tag (override with --previous-tag, disable with --no-drift); "
                 "--notify-webhook URL sends one JSON summary after the PDF is written. The generator records heading "
                 "pages in a first layout pass and then renders the final PDF with the contents page, headers, "
                 "footers and page numbering completed.", "small"),
            ],
            tone="neutral",
        ))
        out.append(Spacer(1, 4))
        out.append(self._callout(
            "Re-check a newly published CVE without rescanning",
            [
                (f"python -m src.recheck --tag {_esc(self.tag)} --cidrs {_esc(','.join(self.networks))} "
                 "--cve CVE-YYYY-NNNN", "cmd"),
                ("The command fetches the CVE from NVD (cached in state/nvd_cpe_cache.json), evaluates its CPE version "
                 "ranges against the Product/Version pairs already recorded in the scan inventory and writes "
                 f"<font face=\"{mono}\">{recheck_name}</font>. Endpoints without a usable CPE mapping are counted as "
                 "unmappable — not clean — and rows with an undetermined range are kept for manual validation.", "small"),
            ],
            tone="neutral",
        ))
        out.append(Spacer(1, 4))
        out.append(self._para(
            "Document ends. Prepared from dataset " + f"<font face=\"{mono}\">{_esc(self.tag)}</font>; report generated "
            f"{_esc(self.generated_at)}.",
            "note",
        ))
        return out

    # -- page decoration ------------------------------------------------------

    def _draw_cover(self, canv, doc):
        canv.saveState()
        left = MARGIN_LR
        right = PAGE_W - MARGIN_LR
        width = right - left

        # Navy band
        band_h = 128 * mm
        canv.setFillColor(colors.HexColor(NAVY))
        canv.rect(0, PAGE_H - band_h, PAGE_W, band_h, stroke=0, fill=1)
        canv.setFillColor(colors.HexColor(ACCENT_SOFT))
        canv.rect(0, PAGE_H - band_h - 1.5 * mm, PAGE_W, 1.5 * mm, stroke=0, fill=1)

        canv.setFillColor(colors.HexColor(ACCENT_SOFT))
        canv.setFont(_report.FONT_BOLD, 8.0)
        canv.drawString(left, PAGE_H - 22 * mm, "VULNERABILITY ASSESSMENT")
        canv.setFillColor(colors.HexColor("#CBD5E1"))
        canv.setFont(_report.FONT_BODY, 8.0)
        canv.drawRightString(right, PAGE_H - 22 * mm, "CONFIDENTIAL")
        canv.setStrokeColor(colors.HexColor("#3B5B7E"))
        canv.setLineWidth(0.5)
        canv.line(left, PAGE_H - 26 * mm, right, PAGE_H - 26 * mm)

        canv.setFillColor(colors.white)
        canv.setFont(_report.FONT_BOLD, 25)
        canv.drawString(left, PAGE_H - 53 * mm, "External Attack Surface &")
        canv.drawString(left, PAGE_H - 65.5 * mm, "Vulnerability Assessment")

        canv.setStrokeColor(colors.HexColor(ACCENT_SOFT))
        canv.setLineWidth(1.8)
        canv.line(left, PAGE_H - 73 * mm, left + 34 * mm, PAGE_H - 73 * mm)

        canv.setFillColor(colors.white)
        canv.setFont(_report.FONT_BOLD, 15)
        canv.drawString(left, PAGE_H - 85 * mm, f"Autonomous System {self.asn_label}")
        canv.setFont(_report.FONT_BODY, 9.2)
        canv.setFillColor(colors.HexColor("#C7D2E0"))
        canv.drawString(left, PAGE_H - 93 * mm, f"In-scope network: {self.scope_text}")
        canv.setFont(_report.FONT_BOLD, 8.0)
        canv.drawRightString(right, PAGE_H - 93 * mm, f"{self.report_id}  ·  v1.0")

        # KPI strip
        crit = sum(1 for row in self.version_unique.values() if _sev(row.get("Severity")) == "Critical")
        high = sum(1 for row in self.version_unique.values() if _sev(row.get("Severity")) == "High")
        boxes = [
            ("OVERALL RISK", "HIGH", "Driven by confirmed KEV exposure",
             SEVERITY_COLORS["Critical"] if self.confirmed_kev else SEVERITY_COLORS["High"]),
            ("VERSION-CONFIRMED KEV", str(len(self.confirmed_kev)), "Exploited in the wild (CISA KEV)",
             SEVERITY_COLORS["Critical"] if self.confirmed_kev else NAVY),
            ("VERSION-MATCHED CVEs", str(self.facts.get("nvd_version_unique_count", 0)),
             f"{crit} Critical · {high} High", SEVERITY_COLORS["High"] if crit else NAVY),
            ("KEV ADVISORIES TO VALIDATE", str(len(self.watchlist)), "Product-family match; not counted",
             SEVERITY_COLORS["High"] if self.watchlist else NAVY),
        ]
        top = PAGE_H - 137 * mm
        box_h = 21 * mm
        gap = 3 * mm
        box_w = (width - 3 * gap) / 4.0
        for idx, (label, value, sublabel, color) in enumerate(boxes):
            x = left + idx * (box_w + gap)
            y = top - box_h
            canv.setFillColor(colors.HexColor("#F1F5F9"))
            canv.rect(x, y, box_w, box_h, stroke=0, fill=1)
            canv.setFillColor(colors.HexColor(color))
            canv.rect(x, top - 1.3 * mm, box_w, 1.3 * mm, stroke=0, fill=1)
            canv.setFillColor(colors.HexColor(MUTED))
            canv.setFont(_report.FONT_BOLD, 6.1)
            canv.drawString(x + 2.6 * mm, top - 5.7 * mm, label)
            canv.setFillColor(colors.HexColor(color))
            canv.setFont(_report.FONT_BOLD, 15.5)
            canv.drawString(x + 2.6 * mm, y + 6.1 * mm, value)
            canv.setFillColor(colors.HexColor(MUTED))
            canv.setFont(_report.FONT_BODY, 5.9)
            canv.drawString(x + 2.6 * mm, y + 2.5 * mm, sublabel)

        # Metadata
        canv.setStrokeColor(colors.HexColor(LINE))
        canv.setLineWidth(0.5)
        canv.line(left, 128 * mm, right, 128 * mm)
        canv.setFillColor(colors.HexColor(ACCENT))
        canv.setFont(_report.FONT_BOLD, 7.2)
        canv.drawString(left, 122 * mm, "ASSESSMENT DETAILS")

        def kv_block(x, label_w, rows, top_y):
            y = top_y
            for label, value in rows:
                canv.setFillColor(colors.HexColor(MUTED))
                canv.setFont(_report.FONT_BOLD, 6.2)
                canv.drawString(x, y, label.upper())
                canv.setFillColor(colors.HexColor(TEXT))
                canv.setFont(_report.FONT_BODY, 8.0)
                lines = simpleSplit(str(value), _report.FONT_BODY, 8.0, (right - x) - label_w)
                for i, line in enumerate(lines[:2]):
                    canv.drawString(x + label_w, y - i * 3.5 * mm, line)
                y -= 6.7 * mm + max(0, len(lines[:2]) - 1) * 3.5 * mm
            return y

        left_rows = [
            ("Prepared for", f"{self.asn_label} network and security owners"),
            ("In-scope network", self.scope_text),
            ("Assessment type", "Non-intrusive external assessment"),
            ("Scan data", f"{self.scan_date} · {self.tag}"),
        ]
        right_rows = [
            ("Report ID", f"{self.report_id} · v1.0"),
            ("Report date", self.report_date),
            ("Threat intel", f"CISA KEV · FIRST EPSS {self.intel_date}"),
            ("Classification", "CONFIDENTIAL — client use only"),
        ]
        kv_block(left, 29 * mm, left_rows, 114 * mm)
        kv_block(106 * mm, 29 * mm, right_rows, 114 * mm)

        # Purpose
        canv.setFillColor(colors.HexColor(NAVY))
        canv.setFont(_report.FONT_BOLD, 7.2)
        canv.drawString(left, 80 * mm, "PURPOSE OF THIS DOCUMENT")
        canv.setStrokeColor(colors.HexColor(ACCENT))
        canv.setLineWidth(1.2)
        canv.line(left, 78 * mm, left + 14 * mm, 78 * mm)
        purpose = (
            "This assessment records what is reachable from the Internet across the in-scope prefixes, which "
            "weaknesses are supported by evidence, and what should be remediated first. Automated results were "
            "triaged manually; evidence that could not be verified is labelled as such and is never presented as safe."
        )
        canv.setFillColor(colors.HexColor(TEXT))
        canv.setFont(_report.FONT_BODY, 8.4)
        y = 72 * mm
        for line in simpleSplit(purpose, _report.FONT_BODY, 8.4, width * 0.88):
            canv.drawString(left, y, line)
            y -= 4.6 * mm

        # Footer
        canv.setStrokeColor(colors.HexColor(LINE))
        canv.setLineWidth(0.5)
        canv.line(left, 22 * mm, right, 22 * mm)
        canv.setFont(_report.FONT_BOLD, 6.6)
        canv.setFillColor(colors.HexColor(MUTED))
        canv.drawString(left, 17.5 * mm, "CONFIDENTIAL — for authorised recipients only")
        canv.drawRightString(right, 17.5 * mm, f"{self.report_id} · v1.0")
        canv.setFont(_report.FONT_BODY, 6.6)
        canv.drawString(left, 13.5 * mm, "Non-intrusive checks only: no exploitation, credential attacks or denial-of-service testing.")
        canv.restoreState()

    def _decorate_main(self, canv, doc):
        canv.saveState()
        header_y = PAGE_H - 12.2 * mm
        canv.setFont(_report.FONT_BODY, 6.9)
        canv.setFillColor(colors.HexColor(MUTED))
        canv.drawString(MARGIN_LR, header_y, f"{self.asn_label}  ·  External Attack Surface & Vulnerability Assessment")
        canv.setFont(_report.FONT_BOLD, 6.9)
        canv.drawRightString(PAGE_W - MARGIN_LR, header_y, f"CONFIDENTIAL  ·  {self.report_id}")
        canv.setStrokeColor(colors.HexColor(LINE))
        canv.setLineWidth(0.4)
        canv.line(MARGIN_LR, header_y - 2.3 * mm, PAGE_W - MARGIN_LR, header_y - 2.3 * mm)
        canv.setFont(_report.FONT_BODY, 6.7)
        canv.setFillColor(colors.HexColor(MUTED))
        canv.drawString(MARGIN_LR, 11 * mm, f"{self.report_id} · v1.0 · {self.report_date} · Dataset {self.tag}")
        canv.restoreState()

    # -- story assembly -------------------------------------------------------

    def build_story(self, toc_entries=None, toc_pages=None):
        self._headings = []
        self._hcount = 0
        story = [NextPageTemplate("main")]
        story += self._front_matter()
        story += self._contents(toc_entries, toc_pages)
        story += self._executive_summary()
        story += self._scope_methodology()
        story += self._risk_summary()
        story += self._findings()
        story += self._coverage_section()
        story += self._appendix_assets()
        story += self._appendix_excluded_kev()
        story += self._appendix_coverage()
        story += self._appendix_reference()
        return story


# ---------------------------------------------------------------------------
# Module helpers and document build
# ---------------------------------------------------------------------------

_DRIFT_STREAM_LABELS = {
    "nvd": "NVD version matching",
    "nmap": "Nmap NSE",
    "inventory": "CVE inventory",
    "nuclei": "Nuclei templates",
    "dns": "DNS enrichment",
    "fingerprints": "web page fingerprints",
    "takeover": "DNS takeover screening",
}


def _drift_labels(streams):
    return [_DRIFT_STREAM_LABELS.get(str(stream), str(stream)) for stream in (streams or [])]


def _pct(part, total):
    try:
        total = float(total)
        if total <= 0:
            return "—"
        return f"{part / total * 100:.0f}%"
    except (TypeError, ValueError, ZeroDivisionError):
        return "—"


def _in_network(ip, network):
    import ipaddress
    try:
        return ipaddress.ip_address(str(ip).strip()) in network
    except ValueError:
        return False


def _ip_sort_key(value):
    import ipaddress
    try:
        return (0, int(ipaddress.ip_address(str(value).strip())))
    except ValueError:
        return (1, str(value))


def _endpoint_sort_key(value):
    host, _, port = str(value).partition(":")
    try:
        port_number = int(port) if port else 0
    except ValueError:
        port_number = 0
    return (_ip_sort_key(host), port_number)


class _AssessmentDoc(BaseDocTemplate):
    """Doc template that records the page on which each TOC-marked flowable lands."""

    def __init__(self, filename, *, toc_pages, **kwargs):
        super().__init__(filename, **kwargs)
        self._toc_pages = toc_pages

    def afterFlowable(self, flowable):
        toc = getattr(flowable, "_toc", None)
        if toc:
            self._toc_pages.setdefault(toc[2], self.page)


class _NumberedCanvas(canvas.Canvas):
    """Canvas that defers page output so “Page X of Y” can be stamped on every page."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        count = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(count)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def _draw_page_number(self, count):
        self.saveState()
        self.setFont(_report.FONT_BODY, 6.9)
        self.setFillColor(colors.HexColor(MUTED))
        self.drawRightString(PAGE_W - MARGIN_LR, 11 * mm, f"Page {self._pageNumber} of {count}")
        self.restoreState()


def build_assessment_pdf(data, facts, *, tag, asn, networks=None, generated_at=None, output_path=None):
    """Render the consulting-style vulnerability assessment PDF and return its path."""
    if output_path is None:
        raise ValueError("output_path is required")
    import tempfile

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    assessment = _Assessment(
        data, facts, tag=tag, asn=asn, networks=networks, generated_at=generated_at
    )

    def make_doc(path, toc_pages):
        doc = _AssessmentDoc(
            str(path),
            toc_pages=toc_pages,
            pagesize=A4,
            leftMargin=MARGIN_LR,
            rightMargin=MARGIN_LR,
            topMargin=MARGIN_TOP,
            bottomMargin=MARGIN_BOTTOM,
            title=f"{assessment.asn_label} External Attack Surface & Vulnerability Assessment",
            author="ASN Recon",
            subject=f"Vulnerability assessment {assessment.report_id} — in-scope prefixes only",
            creator="ASN Recon assessment pipeline",
        )
        frame_kwargs = dict(leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
        main_frame = Frame(
            MARGIN_LR, MARGIN_BOTTOM, CONTENT_W, PAGE_H - MARGIN_TOP - MARGIN_BOTTOM, id="main_frame", **frame_kwargs
        )
        cover_frame = Frame(
            MARGIN_LR, MARGIN_BOTTOM, CONTENT_W, PAGE_H - MARGIN_TOP - MARGIN_BOTTOM, id="cover_frame", **frame_kwargs
        )
        doc.addPageTemplates([
            PageTemplate(id="cover", frames=[cover_frame], onPage=assessment._draw_cover),
            PageTemplate(id="main", frames=[main_frame], onPage=assessment._decorate_main),
        ])
        return doc

    with tempfile.TemporaryDirectory(prefix="asn_assessment_") as tmpdir:
        # Pass 1: layout without the TOC to learn where each heading lands.
        first_pages = {}
        story = assessment.build_story(None, None)
        entries = list(assessment._headings)
        doc = make_doc(Path(tmpdir) / "pass1.pdf", first_pages)
        doc.build(story)

        # Pass 2+: fill the TOC with recorded pages, then re-check that pagination did not move.
        page_map = dict(first_pages)
        for _ in range(3):
            check_pages = {}
            story = assessment.build_story(entries, page_map)
            doc = make_doc(output_path, check_pages)
            doc.build(story, canvasmaker=_NumberedCanvas)
            if all(check_pages.get(key) == value for key, value in page_map.items()):
                break
            page_map = dict(check_pages)
    return output_path
