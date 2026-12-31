"""Active vulnerability-scanner adapters for the mapper.

The CLI already has two conservative, scope-aware active checks:

* Nuclei HTTP templates (CVE/KEV focused, intrusive/OAST/brute-force tags
  excluded); and
* Nmap NSE ``vuln`` scripts (DoS scripts excluded).

This module adapts mapper service rows to those interfaces and re-checks that
only in-scope IPs are scanned.  Scanner matches are review leads, not proof
of compromise.
"""

from __future__ import annotations

import ipaddress
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import nmap_vuln, nuclei_scan  # noqa: E402

VULN_ENGINES = ("nuclei", "nmap")
VULN_ENGINE_LABELS = {
    "nuclei": "Nuclei HTTP templates",
    "nmap": "Nmap NSE vulnerability scripts",
}
DEFAULT_NUCLEI_TAGS = "cve,kev"
DEFAULT_NMAP_SCRIPTS = nmap_vuln.DEFAULT_SCRIPT_EXPR


def parse_engines(value) -> list[str]:
    """Normalise a scanner selection to known engines, preserving order."""
    if isinstance(value, str):
        raw = [part.strip().lower() for part in value.replace(";", ",").split(",")]
    else:
        raw = [str(part).strip().lower() for part in (value or [])]
    engines = []
    for engine in raw:
        if engine in VULN_ENGINES and engine not in engines:
            engines.append(engine)
    return engines


def _networks(networks):
    result = []
    for value in networks or []:
        network = value if hasattr(value, "num_addresses") else ipaddress.ip_network(str(value), strict=False)
        if network.version == 4:
            result.append(network)
    return result


def in_scope(ip, networks) -> bool:
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    nets = _networks(networks)
    return any(address.version == network.version and address in network for network in nets)


def nuclei_scan_rows(services, networks) -> list[dict]:
    """Convert mapper service rows to the row shape expected by nuclei_scan."""
    nets = _networks(networks)
    rows = []
    for service in services or []:
        ip = str(service.get("ip") or "").strip()
        if not in_scope(ip, nets):
            continue
        try:
            port = int(service.get("port"))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        tunnel = str(service.get("tunnel") or "").strip().lower()
        service_name = str(service.get("service") or "").strip()
        if not service_name and tunnel in ("ssl", "tls"):
            service_name = "https"
        cert_names = ""
        if tunnel in ("ssl", "tls"):
            cert_names = ", ".join(str(name) for name in service.get("tls_names") or []) or "present"
        rows.append({
            "IP": ip,
            "Port": str(port),
            "Service": service_name,
            "TLS_certificate_names_on_this_port": cert_names,
        })
    return rows


def nmap_scan_rows(services, networks) -> list[dict]:
    nets = _networks(networks)
    rows = []
    for service in services or []:
        ip = str(service.get("ip") or "").strip()
        if not in_scope(ip, nets):
            continue
        try:
            port = int(service.get("port"))
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            rows.append({"IP": ip, "Port": str(port)})
    return rows


def options_from_config(config) -> dict:
    """Collect scanner tuning options from the Flask/JobRunner config mapping."""
    def _int(name, default):
        try:
            return int(config.get(name, default))
        except (TypeError, ValueError):
            return int(default)

    return {
        "nuclei_bin": config.get("MAPPER_NUCLEI_BIN") or None,
        "nuclei_templates": config.get("MAPPER_NUCLEI_TEMPLATES") or None,
        "nuclei_tags": str(config.get("MAPPER_NUCLEI_TAGS") or DEFAULT_NUCLEI_TAGS),
        "nuclei_rate_limit": _int("MAPPER_NUCLEI_RATE_LIMIT", 50),
        "nuclei_concurrency": _int("MAPPER_NUCLEI_CONCURRENCY", 15),
        "nuclei_request_timeout": _int("MAPPER_NUCLEI_REQUEST_TIMEOUT", 10),
        "nuclei_timeout": _int("MAPPER_NUCLEI_TIMEOUT", 1800),
        "nmap_bin": config.get("MAPPER_NMAP_BIN") or None,
        "nmap_scripts": str(config.get("MAPPER_NMAP_SCRIPTS") or DEFAULT_NMAP_SCRIPTS),
        "nmap_script_timeout": str(config.get("MAPPER_NMAP_SCRIPT_TIMEOUT") or "90s"),
        "nmap_host_timeout": str(config.get("MAPPER_NMAP_HOST_TIMEOUT") or "20m"),
        "nmap_timeout": _int("MAPPER_NMAP_TIMEOUT", 7200),
    }


def run_engine(engine: str, services, networks, *, progress=None,
               options=None) -> dict:
    """Run one vulnerability-scan engine against in-scope observed services.

    Returns ``{"engine", "rows", "targets", "target_basis"}``.  Targets with no
    suitable HTTP endpoint or open port return an empty result without
    spawning a scanner process.
    """
    engine = str(engine or "").strip().lower()
    if engine not in VULN_ENGINES:
        raise ValueError(f"Unknown vulnerability-scan engine: {engine!r}")
    opts = dict(options or {})
    nets = _networks(networks)

    def report(fraction):
        if progress is not None:
            try:
                progress(max(0.0, min(1.0, float(fraction))))
            except Exception:
                pass

    if engine == "nuclei":
        rows = nuclei_scan_rows(services, nets)
        targets = nuclei_scan.build_targets(rows, nets)
        if not targets:
            return {
                "engine": engine, "rows": [], "targets": 0,
                "target_basis": "in-scope HTTP(S) endpoints",
            }
        report(0.05)
        results = nuclei_scan.run_nuclei(
            rows, nets,
            nuclei_bin=opts.get("nuclei_bin"),
            template_root=opts.get("nuclei_templates"),
            tags=opts.get("nuclei_tags") or DEFAULT_NUCLEI_TAGS,
            rate_limit=int(opts.get("nuclei_rate_limit") or 50),
            concurrency=int(opts.get("nuclei_concurrency") or 15),
            request_timeout=int(opts.get("nuclei_request_timeout") or 10),
            timeout=int(opts.get("nuclei_timeout") or 1800),
        )
        report(0.95)
        return {
            "engine": engine, "rows": results, "targets": len(targets),
            "target_basis": "in-scope HTTP(S) endpoints",
        }

    rows = nmap_scan_rows(services, nets)
    targets = nmap_vuln.build_targets(rows, nets)
    port_count = sum(len(ports) for ports in targets.values())
    if not targets:
        return {
            "engine": engine, "rows": [], "targets": 0,
            "target_basis": "in-scope open ports",
        }
    report(0.05)
    with tempfile.TemporaryDirectory(prefix="asn_mapper_nmap_vuln_") as directory:
        xml_path = Path(directory) / "nmap_vuln.xml"
        nmap_vuln.run_scan(
            rows, nets, xml_path,
            nmap_bin=opts.get("nmap_bin"),
            script_expr=opts.get("nmap_scripts") or DEFAULT_NMAP_SCRIPTS,
            script_timeout=str(opts.get("nmap_script_timeout") or "90s"),
            host_timeout=str(opts.get("nmap_host_timeout") or "20m"),
            timeout=int(opts.get("nmap_timeout") or 7200),
        )
        results = nmap_vuln.parse_results(xml_path, rows, nets)
    report(0.95)
    return {
        "engine": engine, "rows": results, "targets": port_count,
        "target_basis": "in-scope open ports",
    }


__all__ = [
    "DEFAULT_NMAP_SCRIPTS", "DEFAULT_NUCLEI_TAGS", "VULN_ENGINES",
    "VULN_ENGINE_LABELS", "in_scope", "nmap_scan_rows", "nuclei_scan_rows",
    "options_from_config", "parse_engines", "run_engine",
]
