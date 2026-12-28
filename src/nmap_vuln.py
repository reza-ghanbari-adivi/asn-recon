"""Active service vulnerability checks with Nmap NSE scripts.

This is the non-template active check used alongside (or instead of) Nuclei.
It runs Nmap's ``vuln`` script category against the in-scope ports already
discovered in the inventory and records the raw script output. Nmap's boolean
script selector lets us keep intrusive checks while excluding ``dos`` scripts,
so the profile is "intrusive allowed, denial-of-service excluded".

A script result is a review lead: Nmap scripts verify one specific condition
and can produce false positives or false negatives. Confirm any hit manually.
"""

import ipaddress
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

NMAP_VULN_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version",
    "Script_ID", "Severity", "Confidence", "CVEs", "Output", "Source",
]

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Nmap outputs that mean "nothing was found / the check could not run".
NOISE_PATTERNS = (
    re.compile(r"script execution failed", re.IGNORECASE),
    re.compile(r"\bnot vulnerable\b", re.IGNORECASE),
    re.compile(r"no reply from server", re.IGNORECASE),
    re.compile(r"couldn'?t find any", re.IGNORECASE),
    re.compile(r"state:\s*unknown", re.IGNORECASE),
    re.compile(r"unable to test", re.IGNORECASE),
    re.compile(r"could not negotiate", re.IGNORECASE),
    re.compile(r"returned less data", re.IGNORECASE),
)

# Nmap script selector: all vulnerability checks except denial-of-service ones.
DEFAULT_SCRIPT_EXPR = "vuln and not dos"


class NmapUnavailable(RuntimeError):
    """Raised when the Nmap executable cannot be found."""


def find_nmap_binary(explicit=None):
    candidate = explicit or shutil.which("nmap") or "/usr/bin/nmap"
    if not candidate or not Path(candidate).exists():
        raise NmapUnavailable(
            "Nmap was not found. Install it or pass --nmap-bin PATH."
        )
    return str(candidate)


def _in_scope(ip, networks):
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(
        address.version == network.version and address in network
        for network in networks
    )


def build_targets(rows, networks):
    """Return ``{ip: sorted_ports}`` for in-scope endpoints."""
    networks = [
        network if hasattr(network, "num_addresses")
        else ipaddress.ip_network(str(network), strict=False)
        for network in networks
    ]
    targets = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        port = str(row.get("Port") or "").strip()
        if not ip or not port.isdigit():
            continue
        if not _in_scope(ip, networks):
            continue
        targets.setdefault(ip, set()).add(int(port))
    return {ip: sorted(ports) for ip, ports in targets.items()}


def build_command(nmap, targets, output_xml, script_expr=DEFAULT_SCRIPT_EXPR,
                  script_timeout="90s", host_timeout="20m", extra_args=None):
    """Build the Nmap command for the given ``{ip: ports}`` mapping."""
    if not targets:
        raise ValueError("no in-scope targets for the Nmap active scan")
    ports = sorted({port for values in targets.values() for port in values})
    command = [
        str(nmap),
        "-Pn", "-n", "-sV",
        "--open",
        "--script", script_expr,
        "--script-timeout", str(script_timeout),
        "--host-timeout", str(host_timeout),
        "--max-retries", "2",
        "-oX", str(output_xml),
        "-p", ",".join(str(port) for port in ports),
    ]
    command.extend(str(arg) for arg in (extra_args or []))
    command.extend(sorted(targets))
    return command


def run_scan(rows, networks, output_xml, nmap_bin=None,
             script_expr=DEFAULT_SCRIPT_EXPR, script_timeout="90s",
             host_timeout="20m", extra_args=None, timeout=7200):
    """Run one Nmap NSE scan and return the XML path."""
    nmap = find_nmap_binary(nmap_bin)
    targets = build_targets(rows, networks)
    command = build_command(
        nmap, targets, output_xml, script_expr=script_expr,
        script_timeout=script_timeout, host_timeout=host_timeout,
        extra_args=extra_args,
    )
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise NmapUnavailable(f"Nmap active scan timed out: {exc}") from exc
    if completed.returncode not in (0, 1):
        tail = (completed.stderr or completed.stdout or "").strip()[-400:]
        raise NmapUnavailable(f"Nmap returned {completed.returncode}: {tail}")
    return Path(output_xml)


def is_noise(output, script_id="", product=""):
    """True when an NSE result indicates no finding or a failed check."""
    text = str(output or "").strip()
    if not text:
        return True
    if any(pattern.search(text) for pattern in NOISE_PATTERNS):
        return True
    identifier = str(script_id or "").lower()
    if identifier.startswith("http-litespeed") and re.search(
        r"<!doctype|<html", text, re.IGNORECASE
    ):
        # The script echoed the HTML page, not PHP source: known false positive.
        return True
    if identifier.startswith("http-phpmyadmin-dir-traversal") and re.search(
        r"not found", text, re.IGNORECASE
    ):
        # The script reports LIKELY VULNERABLE whenever the traversal request
        # returns HTTP 500; on IIS this is a generic error page and the target
        # file is explicitly "not found", so the LFI was not demonstrated.
        return True
    if identifier.startswith("http-vuln-cve2010-0738") and re.search(
        r"authentication (was|is) not required", text, re.IGNORECASE
    ):
        # The script only checks for HTTP 200 on /jmx-console/. A catch-all
        # login page or SPA returns 200 for every path; require a detected
        # JBoss/WildFly/Tomcat product before treating this as a finding.
        product_text = str(product or "").lower()
        if not any(token in product_text for token in ("jboss", "wildfly", "tomcat")):
            return True
    return False


def classify_severity(script_id, output):
    """Best-effort severity for one NSE result (always a review lead)."""
    text = str(output or "").upper()
    identifier = str(script_id or "").lower()
    if identifier == "http-enum":
        return "Info"
    if "LIKELY VULNERABLE" in text:
        return "Low"
    if "AUTHENTICATION WAS NOT REQUIRED" in text:
        return "Medium"
    if "VULNERABLE" in text or CVE_PATTERN.search(text or ""):
        return "Medium"
    if identifier.startswith(("http-vuln", "ssl-", "smb-vuln", "ftp-vuln")):
        return "Low"
    return "Info"


def classify_confidence(script_id, output):
    """How strongly the NSE output supports the result."""
    text = str(output or "").upper()
    if "LIKELY VULNERABLE" in text:
        return "Low (heuristic)"
    if "AUTHENTICATION WAS NOT REQUIRED" in text:
        return "High"
    if "VULNERABLE" in text:
        return "High"
    if CVE_PATTERN.search(text or ""):
        return "Low (version reference)"
    return "Informational"


def _script_cves(output):
    return sorted({match.upper() for match in CVE_PATTERN.findall(str(output or ""))})


def parse_results(xml_path, rows=None, networks=None):
    """Parse an Nmap XML file into active-check rows, scope-filtered."""
    xml_path = Path(xml_path)
    if not xml_path.is_file():
        return []
    scope = None
    if rows is not None and networks is not None:
        networks = [
            network if hasattr(network, "num_addresses")
            else ipaddress.ip_network(str(network), strict=False)
            for network in networks
        ]
        scope = {
            (str(row.get("IP") or "").strip(), str(row.get("Port") or "").strip())
            for row in rows
            if _in_scope(str(row.get("IP") or "").strip(), networks)
        }
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError):
        return []

    results = []
    for host in root.findall("host"):
        address = host.find("address")
        ip = address.get("addr", "") if address is not None else ""
        if not ip:
            continue
        if scope is not None and not any(key[0] == ip for key in scope):
            continue
        host_script_outputs = _host_scripts(host)
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            number = str(port.get("portid") or "")
            if scope is not None and (ip, number) not in scope:
                continue
            protocol = str(port.get("protocol") or "tcp")
            service = port.find("service")
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            name = service.get("name", "") if service is not None else ""
            for script in port.findall("script"):
                row = _script_row(
                    ip, number, protocol, name, product, version, script
                )
                if row:
                    results.append(row)
        for script in host_script_outputs:
            row = _script_row(ip, "", "tcp", "", "", "", script)
            if row and (scope is None or any(key[0] == ip for key in scope)):
                results.append(row)

    unique = {}
    for row in results:
        key = (row["IP"], row["Port"], row["Script_ID"])
        unique.setdefault(key, row)
    return sorted(
        unique.values(),
        key=lambda row: (
            {"Medium": 0, "Low": 1, "Info": 2}.get(row["Severity"], 3),
            row["IP"], row["Port"], row["Script_ID"],
        ),
    )


def _host_scripts(host):
    scripts = []
    container = host.find("hostscript")
    if container is not None:
        scripts.extend(container.findall("script"))
    return scripts


def _script_row(ip, port, protocol, service, product, version, script):
    script_id = str(script.get("id") or "").strip()
    output = str(script.get("output") or "").strip()
    if not script_id or not output or is_noise(output, script_id, product):
        return None
    cves = _script_cves(output)
    return {
        "IP": ip,
        "Port": port,
        "Protocol": protocol,
        "Service": service,
        "Product": product,
        "Version": version,
        "Script_ID": script_id,
        "Severity": classify_severity(script_id, output),
        "Confidence": classify_confidence(script_id, output),
        "CVEs": "; ".join(cves),
        "Output": output[:8000],
        "Source": "nmap-nse",
    }
