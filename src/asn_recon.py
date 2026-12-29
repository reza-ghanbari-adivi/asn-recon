#!/usr/bin/env python3
"""
Authorized ASN reconnaissance.

Workflow:
1. ASN -> IPv4 CIDRs
2. Explicit ASN CIDR authorization
3. Naabu port discovery
4. Nmap service and TLS certificate detection
5. PTR and candidate apex discovery
6. Explicit domain authorization
7. Passive Subfinder enumeration
8. DNS resolution and ASN scope mapping
9. Optional external infrastructure scanning

External targets require a separate explicit IP/CIDR allowlist.
A hostname resolving to an IP does not grant authorization.
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver
import dns.reversename
import tldextract
from dotenv import load_dotenv

try:
    from src import findings as exposure
except ImportError:  # executed directly as src/asn_recon.py
    import findings as exposure

try:
    from src import vuln_match
except ImportError:  # executed directly as src/asn_recon.py
    import vuln_match

try:
    from src import cve_rules
except ImportError:  # executed directly as src/asn_recon.py
    import cve_rules

try:
    from src import report as pdf_report
except ImportError:  # executed directly as src/asn_recon.py
    import report as pdf_report

try:
    from src import nuclei_scan
except ImportError:  # executed directly as src/asn_recon.py
    import nuclei_scan

try:
    from src import nvd_match
except ImportError:  # executed directly as src/asn_recon.py
    import nvd_match

try:
    from src import nmap_vuln
except ImportError:  # executed directly as src/asn_recon.py
    import nmap_vuln

try:
    from src import cve_inventory
except ImportError:  # executed directly as src/asn_recon.py
    import cve_inventory

try:
    from src import epss
except ImportError:  # executed directly as src/asn_recon.py
    import epss

try:
    from src import takeover
except ImportError:  # executed directly as src/asn_recon.py
    import takeover

try:
    from src import fingerprint as webfp
except ImportError:  # executed directly as src/asn_recon.py
    import fingerprint as webfp


ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
STATE = ROOT / "state"
REPORTS = ROOT / "reports"


EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SCAN_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "Extra",
    "Domain", "PTR_names_for_IP",
    "TLS_certificate_names_on_this_port",
]

MAP_COLUMNS = [
    "Hostname", "IP", "Record_type", "In_ASN_scope",
    "Source",
]

EXTERNAL_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product",
    "Version", "Extra", "Scope",
]

DNS_COLUMNS = [
    "IP", "Source", "Observed_ports", "PTR_names",
    "Forward_confirmed_PTR", "PTR_forward_IPs",
    "Origin_ASN", "Origin_Prefix", "Origin_Country", "Origin_AS_name",
]

SUMMARY_COLUMNS = [
    "IP", "Observed", "PTR", "Forward_confirmed_PTR",
    "Origin_ASN", "Origin_AS_name", "Origin_Prefix", "Origin_Country",
    "Open_ports", "Service_count", "Services", "Technologies",
    "Finding_count", "Findings_High", "Findings_Medium", "Findings_Low",
    "Findings_Info", "Highest_finding_severity",
    "CVE_count", "CVE_Critical", "CVE_High", "CVE_Medium", "CVE_Low",
    "CVE_Unknown", "Highest_CVE_severity", "Max_CVSS", "CVEs",
    "CVE_Details", "Highest_severity",
]

PORT_REPORT_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version",
    "Domain", "PTR", "TLS_certificate_names",
    "Severity", "Finding_count", "Findings",
    "CVE_count", "CVE_Highest_severity", "Max_CVSS", "CVEs",
    "Vulnerability_Names",
]

VULN_REPORT_COLUMNS = [
    "CVE", "Severity", "CVSS", "CVSS_Vector", "CWE", "Vulnerability_Name",
    "Description", "Required_Action", "Affected_Versions", "Ransomware_Use",
    "Date_Added", "Due_Date", "Published", "Reference",
    "Affected_IP_count", "Affected_endpoint_count", "Affected_endpoints",
    "Vendors", "Products", "KEV_Products", "Confidence", "Match_Basis",
    "Version_Check", "Applicability", "Applicability_Reason",
    "Evidence_Level", "Source",
]

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
FINDING_SEVERITIES = ("High", "Medium", "Low", "Info")
CVE_SEVERITIES = ("Critical", "High", "Medium", "Low")

# Iranian public DNS resolvers used for PTR (reverse) lookups and all other DNS
# queries. Override with --dns-servers or IRAN_DNS_SERVERS (comma-separated).
IRANIAN_DNS_SERVERS = (
    "178.22.122.100",   # Shecan
    "185.51.200.2",     # Shecan
    "185.55.226.26",    # Begzar
    "217.218.155.155",  # TCI
    "217.218.127.127",  # TCI
    "185.55.225.25",    # Begzar backup
)
DNS_TIMEOUT_SECONDS = 2
DNS_LIFETIME_SECONDS = 8
_dns_servers = list(IRANIAN_DNS_SERVERS)
_dns_system_fallback = True


def fail(message):
    raise RuntimeError(message)


def parse_dns_servers(value):
    """Parse a comma/space separated DNS server list and validate IPs."""
    if isinstance(value, str):
        parts = re.split(r"[,\s]+", value.strip())
    else:
        parts = [str(item).strip() for item in (value or [])]
    servers = []
    for part in parts:
        if not part:
            continue
        try:
            ipaddress.ip_address(part)
        except ValueError as exc:
            raise ValueError(f"Invalid DNS server address: {part}") from exc
        if part not in servers:
            servers.append(part)
    if not servers:
        raise ValueError("At least one DNS server address is required.")
    return servers


def configure_dns(servers=None, system_fallback=True):
    """Select the resolvers used by every DNS lookup in this process."""
    global _dns_servers, _dns_system_fallback
    if servers is not None:
        _dns_servers = parse_dns_servers(servers)
    _dns_system_fallback = bool(system_fallback)
    return list(_dns_servers)


def dns_servers():
    """Return the currently configured DNS resolver IPs."""
    return list(_dns_servers)


def _build_resolver(nameservers):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [str(server) for server in nameservers]
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_LIFETIME_SECONDS
    resolver.search = []
    return resolver


def _build_system_resolver():
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_LIFETIME_SECONDS
    return resolver


def resolve_answers(name, record_type):
    """Resolve with the configured Iranian DNS, else fall back to system DNS."""
    resolvers = []
    if _dns_servers:
        resolvers.append(lambda: _build_resolver(_dns_servers))
    if _dns_system_fallback:
        resolvers.append(_build_system_resolver)
    for build_resolver in resolvers:
        try:
            return list(build_resolver().resolve(name, record_type))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, ValueError):
            continue
    return []


def run_command(args, *, timeout=600, output=False, env=None):
    """Run a program without shell interpolation."""
    try:
        result = subprocess.run(
            [str(x) for x in args],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=env or os.environ.copy(),
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        fail(f"Required executable not found: {args[0]}")
    except subprocess.TimeoutExpired:
        fail(f"{args[0]} timed out after {timeout} seconds")

    if result.returncode != 0:
        fail(
            f"{args[0]} failed with exit code {result.returncode}:\n"
            f"{result.stderr.strip()}"
        )

    return result.stdout if output else ""


def normalize_asn(value):
    value = value.strip().upper()

    if not value.startswith("AS"):
        value = "AS" + value

    if not re.fullmatch(r"AS[0-9]+", value):
        fail(f"Invalid ASN: {value}")

    return value


def read_lines(path):
    if not path.exists():
        return []

    result = []

    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.split("#", 1)[0].strip()
        if value:
            result.append(value)

    return result


def inside(ip, networks):
    address = ipaddress.ip_address(ip)
    return any(address.version == n.version and address in n for n in networks)


def load_networks(path):
    networks = []

    for line in read_lines(path):
        try:
            networks.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            fail(f"Invalid network in {path}: {line}")

    return networks


def approve_asn_networks(discovered):
    path = CONFIG / "approved_cidrs.txt"
    approved = load_networks(path)

    if not approved:
        print("\n[!] No approved CIDRs configured.")
        print("[!] The following ASN networks were discovered:")

        for network in discovered:
            print(f"    {network}")

        answer = input(
            "\nType AUTHORIZE only if you are authorized to scan "
            "these networks: "
        ).strip()

        if answer != "AUTHORIZE":
            fail("ASN scan authorization was not provided.")

        return discovered

    selected = [
        network for network in discovered
        if any(
            network.version == allowed.version
            and network.subnet_of(allowed)
            for allowed in approved
        )
    ]

    if not selected:
        fail("No discovered ASN networks match approved_cidrs.txt.")

    print(f"[+] Authorized ASN networks: {len(selected)}")
    return selected


def lookup_asn(asn):
    print(f"\n[+] Looking up {asn}...")

    api_key = os.getenv("PDCP_API_KEY", "").strip()

    if not api_key:
        fail("PDCP_API_KEY is missing from your .env file.")

    env = os.environ.copy()
    env["PDCP_API_KEY"] = api_key

    output = run_command(
        ["asnmap", "-a", asn, "-silent"],
        timeout=120,
        output=True,
        env=env,
    )

    networks = set()

    for line in output.splitlines():
        try:
            network = ipaddress.ip_network(line.strip(), strict=False)
            if network.version == 4:
                networks.add(network)
        except ValueError:
            continue

    if not networks:
        fail("asnmap returned no IPv4 CIDRs.")

    result = sorted(
        networks,
        key=lambda n: (int(n.network_address), n.prefixlen),
    )

    for network in result:
        print(f"    {network}")

    return result


def check_scope_size(networks):
    maximum = int(os.getenv("MAX_SCAN_IPS", "9999"))
    total = sum(network.num_addresses for network in networks)

    if total > maximum:
        fail(
            f"Scope contains {total} addresses, exceeding "
            f"MAX_SCAN_IPS={maximum}. Review your authorized scope "
            "and adjust the limit deliberately if appropriate."
        )


def choose_ports():
    print("\nPort selection:")
    print("  1. Top 100")
    print("  2. Top 1000")
    print("  3. Common web ports")
    print("  4. All TCP ports")
    print("  5. Custom ports")

    choice = input("Choose [1-5, default 2]: ").strip() or "2"

    if choice == "1":
        return ["-top-ports", "100"]

    if choice == "2":
        return ["-top-ports", "1000"]

    if choice == "3":
        return ["-p", "80,443,8080,8443,3000,8000,8888"]

    if choice == "4":
        return ["-p", "1-65535"]

    if choice == "5":
        ports = input("Ports, e.g. 22,80,443,8000-8010: ").strip()

        if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", ports):
            fail("Invalid port format.")

        for item in ports.split(","):
            bounds = [int(x) for x in item.split("-")]

            if any(x < 1 or x > 65535 for x in bounds):
                fail("Port number out of range.")

            if len(bounds) == 2 and bounds[0] > bounds[1]:
                fail("Invalid port range.")

        return ["-p", ports]

    fail("Invalid port selection.")


def parse_port_selection(value):
    """Translate a --ports value into Naabu port options."""
    text = str(value or "").strip().lower()

    if not text or text in ("top1000", "top-1000", "default", "1000"):
        return ["-top-ports", "1000"]

    if text in ("top100", "top-100"):
        return ["-top-ports", "100"]

    if text in ("all", "full", "-", "1-65535"):
        return ["-p", "1-65535"]

    if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", text):
        fail(
            "Invalid --ports value: use top100, top1000, all, "
            "or a list/range such as 22,80,443,8000-8010"
        )

    for item in text.split(","):
        bounds = [int(part) for part in item.split("-")]

        if any(number < 1 or number > 65535 for number in bounds):
            fail("Port number out of range in --ports.")

        if len(bounds) == 2 and bounds[0] > bounds[1]:
            fail("Invalid port range in --ports.")

    return ["-p", text]


def naabu_scan(networks, port_options, tag, targets=None, rate=None):
    """Scan either approved ASN CIDRs or a supplied approved IP list."""
    print("\n[+] Running Naabu...")

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False
    ) as handle:
        target_file = Path(handle.name)

        if targets is not None:
            handle.write("\n".join(sorted(targets)) + "\n")
        else:
            handle.write("\n".join(map(str, networks)) + "\n")

    output_file = STATE / f"naabu_{tag}.txt"

    try:
        if rate is None:
            rate = os.getenv("NAABU_RATE", "1000")

        run_command(
            [
                "naabu",
                "-list", target_file,
                *port_options,
                "-rate", str(rate),
                "-silent",
                "-o", output_file,
            ],
            timeout=7200,
        )
    finally:
        target_file.unlink(missing_ok=True)

    endpoints = set()

    if not output_file.exists():
        return endpoints

    for line in output_file.read_text(encoding="utf-8").splitlines():
        try:
            ip_text, port_text = line.strip().rsplit(":", 1)
            ip = ipaddress.ip_address(ip_text)
            port = int(port_text)

            if not 1 <= port <= 65535:
                continue

            if targets is not None:
                if str(ip) not in targets:
                    continue
            elif not inside(ip, networks):
                continue

            endpoints.add((str(ip), port))

        except ValueError:
            continue

    print(f"[+] Naabu found {len(endpoints)} endpoint(s).")
    return endpoints


def certificate_names(port_node):
    names = set()

    for script in port_node.findall("./script"):
        if script.get("id") != "ssl-cert":
            continue

        text = script.get("output", "")

        for value in re.findall(r"\bDNS:([*]?[A-Za-z0-9.-]+)", text):
            name = clean_name(value)

            if name:
                names.add(value.lower().rstrip("."))

        for element in script.iter("elem"):
            if element.get("key") == "commonName":
                name = clean_name(element.text or "")

                if name:
                    names.add(name)

    return names


def clean_name(value):
    name = str(value or "").strip().lower().rstrip(".")

    if name.startswith("*."):
        name = name[2:]

    if len(name) > 253:
        return ""

    labels = name.split(".")

    if len(labels) < 2:
        return ""

    if not all(
        re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        )
        for label in labels
    ):
        return ""

    return name


def apex_of(value):
    name = clean_name(value)

    if not name:
        return ""

    result = EXTRACTOR(name)

    if not result.domain or not result.suffix:
        return ""

    return f"{result.domain}.{result.suffix}"


def nmap_scan(endpoints, networks, tag, scope_label="ASN"):
    if not endpoints:
        return []

    print(f"\n[+] Nmap service detection: {scope_label}")

    ips = sorted(
        {ip for ip, _ in endpoints},
        key=ipaddress.ip_address,
    )

    ports = sorted({port for _, port in endpoints})

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False
    ) as handle:
        target_file = Path(handle.name)
        handle.write("\n".join(ips) + "\n")

    xml_file = STATE / f"nmap_{scope_label}_{tag}.xml"

    try:
        run_command(
            [
                "nmap",
                "-iL", target_file,
                "-p", ",".join(map(str, ports)),
                "-Pn", "-n", "-sV", "--version-light",
                "--script", "ssl-cert",
                "--open", "-T3",
                "-oX", xml_file,
            ],
            timeout=7200,
        )
    finally:
        target_file.unlink(missing_ok=True)

    if not xml_file.exists():
        fail("Nmap did not create its XML report.")

    root = ET.parse(xml_file).getroot()
    rows = []

    for host in root.findall("./host"):
        address = host.find("./address[@addrtype='ipv4']")

        if address is None:
            continue

        ip = address.get("addr", "")

        if networks is not None and not inside(ip, networks):
            continue

        for node in host.findall("./ports/port"):
            state = node.find("./state")

            if state is None or state.get("state") != "open":
                continue

            port = int(node.get("portid", "0"))

            if (ip, port) not in endpoints:
                continue

            service = node.find("./service")
            attributes = service.attrib if service is not None else {}

            rows.append({
                "IP": ip,
                "Port": port,
                "Protocol": node.get("protocol", "tcp"),
                "Service": attributes.get("name", ""),
                "Product": attributes.get("product", ""),
                "Version": attributes.get("version", ""),
                "Extra": attributes.get("extrainfo", ""),
                "Domain": "",
                "PTR_names_for_IP": "",
                "TLS_certificate_names_on_this_port":
                    "; ".join(sorted(certificate_names(node))),
                "Scope": scope_label,
            })

    print(f"[+] Nmap returned {len(rows)} service row(s).")
    return rows


def dns_query(name, record_type):
    return [
        str(answer).strip().rstrip(".")
        for answer in resolve_answers(name, record_type)
    ]


def ptr_for_ip(ip):
    try:
        reverse = dns.reversename.from_address(ip)
        return [
            clean_name(value)
            for value in dns_query(str(reverse), "PTR")
            if clean_name(value)
        ]
    except ValueError:
        return []


def enrich_ptr(rows):
    ips = sorted({row["IP"] for row in rows})

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = dict(zip(ips, pool.map(ptr_for_ip, ips)))

    for row in rows:
        row["PTR_names_for_IP"] = "; ".join(results.get(row["IP"], []))


def candidate_apexes(rows):
    candidates = set()

    for row in rows:
        values = [
            row.get("Domain", ""),
            row.get("PTR_names_for_IP", ""),
            row.get("TLS_certificate_names_on_this_port", ""),
        ]

        for value in values:
            for name in value.split(";"):
                apex = apex_of(name)

                if apex:
                    candidates.add(apex)

    return sorted(candidates)


def approve_domains(candidates):
    path = CONFIG / "approved_domains.txt"
    entries = read_lines(path)

    if entries:
        approved = set()

        for entry in entries:
            apex = apex_of(entry)

            if not apex or clean_name(entry) != apex:
                fail(f"Only apex domains are allowed in {path}: {entry}")

            approved.add(apex)

        selected = sorted(set(candidates) & approved)

    else:
        print("\n[!] Candidate domains are NOT proof of authorization.")

        for domain in candidates:
            print(f"    {domain}")

        raw = input(
            "\nEnter authorized apex domains from this list, "
            "comma-separated (Enter to skip): "
        ).strip()

        selected = sorted({
            clean_name(x)
            for x in re.split(r"[\s,]+", raw)
            if x.strip()
        })

        invalid = set(selected) - set(candidates)

        if invalid:
            fail(f"Unrecognized candidate domains: {sorted(invalid)}")

    print(f"[+] Approved apex domains: {selected}")
    return selected


def discover_subdomains(domains):
    print("\n[+] Running passive Subfinder enumeration...")

    results = defaultdict(set)
    chaos_key = os.getenv("CHAOS_API_KEY", "").strip()

    with tempfile.TemporaryDirectory(prefix="asn_recon_") as directory:
        provider_file = Path(directory) / "provider-config.yaml"
        provider_options = []

        if chaos_key:
            provider_file.write_text(
                f"chaos:\n  - {chaos_key}\n",
                encoding="utf-8",
            )
            os.chmod(provider_file, 0o600)
            provider_options = ["-pc", str(provider_file)]

        for apex in domains:
            results[apex].add("approved_apex")

            try:
                output = run_command(
                    [
                        "subfinder",
                        "-d", apex,
                        "-silent",
                        "-max-time", "2",
                        *provider_options,
                    ],
                    timeout=180,
                    output=True,
                )
            except RuntimeError as exc:
                print(f"[!] Subfinder error for {apex}: {exc}")
                continue

            count = 0

            for line in output.splitlines():
                name = clean_name(line)

                if name and name != apex and name.endswith("." + apex):
                    results[name].add("subfinder")
                    count += 1

            print(f"[+] {apex}: {count} subdomain(s).")

    return results


def resolve_host(name):
    records = []

    for record_type in ("A", "AAAA"):
        for ip in dns_query(name, record_type):
            try:
                ipaddress.ip_address(ip)
                records.append((record_type, ip))
            except ValueError:
                continue

    return name, records


def map_names(names, asn_networks):
    print(f"\n[+] Resolving {len(names)} hostname(s)...")


    mapped = []

    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [
            pool.submit(resolve_host, name)
            for name in sorted(names)
        ]

        for future in as_completed(futures):
            name, records = future.result()

            for record_type, ip in records:
                mapped.append({
                    "Hostname": name,
                    "IP": ip,
                    "Record_type": record_type,
                    "In_ASN_scope":
                        "yes" if inside(ip, asn_networks) else "no",
                    "Source": "; ".join(sorted(names[name])),
                })

    mapped.sort(key=lambda row: (row["Hostname"], row["IP"]))

    print(f"[+] Resolved {len(mapped)} DNS record(s).")

    return mapped


def parse_origin_txt(text):
    """Parse a Team Cymru origin TXT answer; only single-origin answers count."""
    parts = [part.strip() for part in str(text).split("|")]

    if len(parts) < 4:
        return None

    numbers = parts[0].split()

    if len(numbers) != 1 or not numbers[0].isdecimal():
        return None

    number = int(numbers[0])

    if number <= 0:
        return None

    return {
        "asn": f"AS{number}",
        "prefix": parts[1],
        "country": parts[2],
        "registry": parts[3],
    }


def parse_as_name_txt(text):
    parts = [part.strip() for part in str(text).split("|")]

    if len(parts) < 5:
        return ""

    return parts[-1]


def _txt_answers(query):
    values = []

    for answer in resolve_answers(query, "TXT"):
        try:
            values.append(b"".join(answer.strings).decode("ascii"))
        except (UnicodeError, AttributeError):
            continue

    return values


def team_cymru_origin(ip):
    """Return origin ASN/prefix/country for a global IP, or None."""
    addr = ipaddress.ip_address(ip)

    if not addr.is_global:
        return None

    suffix = "in-addr.arpa" if addr.version == 4 else "ip6.arpa"
    zone = "origin.asn.cymru.com." if addr.version == 4 else "origin6.asn.cymru.com."
    query = addr.reverse_pointer[:-len(suffix)] + zone

    for text in _txt_answers(query):
        origin = parse_origin_txt(text)
        if origin:
            return origin

    return None


def team_cymru_as_name(asn):
    """Return the AS name from Team Cymru, or an empty string."""
    try:
        number = int(str(asn).upper().replace("AS", ""))
    except ValueError:
        return ""

    for text in _txt_answers(f"AS{number}.asn.cymru.com"):
        name = parse_as_name_txt(text)
        if name:
            return name

    return ""


def forward_ips(name):
    found = set()

    for record_type in ("A", "AAAA"):
        for value in dns_query(name, record_type):
            try:
                found.add(str(ipaddress.ip_address(value)))
            except ValueError:
                continue

    return sorted(found)


def _scope_addresses(networks):
    addresses = []

    for network in networks:
        if network.version != 4:
            continue
        addresses.extend(str(address) for address in network.hosts())

    return addresses


def build_dns_enrichment(rows, networks, sweep_all=False, workers=16):
    """Map discovered IPs to PTR, forward-confirmed names and routing origin."""
    entries = {}

    for row in rows:
        ip = row["IP"]

        if not inside(ip, networks):
            continue

        entry = entries.setdefault(
            ip, {"ports": set(), "ptr": set(), "sources": set()}
        )
        entry["ports"].add(str(row["Port"]))
        entry["sources"].add("open_port")

        for name in str(row.get("PTR_names_for_IP") or "").split(";"):
            name = clean_name(name)

            if name:
                entry["ptr"].add(name)

    if sweep_all:
        addresses = _scope_addresses(networks)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            found = dict(zip(addresses, pool.map(ptr_for_ip, addresses)))

        for ip, names in found.items():
            if not names:
                continue
            entry = entries.setdefault(
                ip, {"ports": set(), "ptr": set(), "sources": set()}
            )
            entry["sources"].add("reverse_dns_sweep")
            entry["ptr"].update(names)

    all_names = sorted({
        name for entry in entries.values() for name in entry["ptr"]
    })

    with ThreadPoolExecutor(max_workers=workers) as pool:
        forward = dict(zip(all_names, pool.map(forward_ips, all_names)))

    asn_names = {}
    records = []
    dns_info = {}

    for ip in sorted(entries, key=ipaddress.ip_address):
        entry = entries[ip]
        names = sorted(entry["ptr"])
        confirmed = [name for name in names if ip in forward.get(name, [])]
        forwarded_ips = sorted({
            value for name in names for value in forward.get(name, [])
        })
        origin = team_cymru_origin(ip) or {}
        asn = origin.get("asn", "")

        if asn and asn not in asn_names:
            asn_names[asn] = team_cymru_as_name(asn)

        records.append({
            "IP": ip,
            "Source": "; ".join(sorted(entry["sources"])),
            "Observed_ports": "; ".join(sorted(entry["ports"], key=int)),
            "PTR_names": "; ".join(names),
            "Forward_confirmed_PTR": "; ".join(confirmed),
            "PTR_forward_IPs": "; ".join(forwarded_ips),
            "Origin_ASN": asn,
            "Origin_Prefix": origin.get("prefix", ""),
            "Origin_Country": origin.get("country", ""),
            "Origin_AS_name": asn_names.get(asn, ""),
        })
        dns_info[ip] = {"ptr_names": names, "confirmed": confirmed}

    return records, dns_info


def severity_label(value):
    text = str(value or "").strip().capitalize()
    return "Medium" if text == "Moderate" else text


def highest_severity(values):
    known = [
        value for value in (severity_label(item) for item in values)
        if value in SEVERITY_RANK
    ]
    if not known:
        return ""
    return min(known, key=lambda value: SEVERITY_RANK[value])


def build_ip_summary(
    rows, networks, dns_records=None, findings_rows=None,
    vuln_matches=None, include_empty=True,
):
    """Build one consolidated summary row per in-scope IP address."""
    entries = {}

    def entry_for(ip):
        if ip not in entries:
            entries[ip] = {
                "ports": set(), "services": set(), "technologies": set(),
                "findings": Counter(), "cves": {},
            }
        return entries[ip]

    def in_scope_ip(value):
        ip = str(value or "")
        if not ip:
            return None
        try:
            return ip if inside(ip, networks) else None
        except ValueError:
            return None

    for row in rows or []:
        ip = in_scope_ip(row.get("IP"))
        if ip is None:
            continue
        entry = entry_for(ip)
        port = str(row.get("Port") or "")
        protocol = str(row.get("Protocol") or "").strip()
        service = str(row.get("Service") or "").strip()
        product = str(row.get("Product") or "").strip()
        version = str(row.get("Version") or "").strip()
        entry["ports"].add(port)
        entry["services"].add(" ".join(part for part in (
            f"{port}/{protocol}" if protocol else port,
            service, product, version,
        ) if part))
        if product:
            entry["technologies"].add(f"{product} {version}".strip())

    dns_by_ip = {}
    for record in dns_records or []:
        ip = in_scope_ip(record.get("IP"))
        if ip is None:
            continue
        dns_by_ip[ip] = record
        entry_for(ip)

    for finding in findings_rows or []:
        ip = in_scope_ip(finding.get("IP"))
        if ip is None:
            continue
        entry_for(ip)["findings"][severity_label(finding.get("Severity"))] += 1

    for match in vuln_match.reportable_matches(vuln_matches or []):
        ip = in_scope_ip(match.get("IP"))
        if ip is None:
            continue
        if not cve_rules.is_version_candidate(match):
            continue
        cve = str(match.get("CVE") or "").strip()
        if not cve:
            continue
        entry = entry_for(ip)
        severity = severity_label(match.get("Severity")) or "Unknown"
        cvss = match.get("CVSS", "")
        try:
            score = float(cvss)
        except (TypeError, ValueError):
            score = None
        previous = entry["cves"].get(cve)
        rank = (
            SEVERITY_RANK.get(severity, 9),
            -(score if score is not None else -1.0),
        )
        if previous is None or rank < previous["rank"]:
            entry["cves"][cve] = {
                "severity": severity, "cvss": cvss, "score": score, "rank": rank,
                "name": str(match.get("Vulnerability_Name") or ""),
                "description": str(match.get("Description") or ""),
                "cwe": str(match.get("CWE") or ""),
                "ransomware": str(match.get("Ransomware_Use") or ""),
                "action": str(match.get("Required_Action") or ""),
                "reference": str(match.get("Reference") or ""),
            }

    if include_empty:
        for network in networks:
            if network.version != 4 or network.num_addresses > 65536:
                continue
            for address in network.hosts():
                if str(address) not in entries:
                    entry_for(str(address))

    summary = []

    for ip in sorted(
        entries,
        key=lambda value: (
            ipaddress.ip_address(value).version,
            int(ipaddress.ip_address(value)),
        ),
    ):
        entry = entries[ip]
        dns = dns_by_ip.get(ip, {})
        ports = sorted(
            entry["ports"],
            key=lambda value: int(value) if str(value).isdigit() else 0,
        )
        finding_counts = {
            severity: entry["findings"].get(severity, 0)
            for severity in FINDING_SEVERITIES
        }
        finding_total = sum(entry["findings"].values())
        finding_severities = [
            severity for severity, count in finding_counts.items() if count
        ]
        cve_severities = Counter(
            info["severity"] for info in entry["cves"].values()
        )
        cve_labels = []
        cve_details = []

        for cve in sorted(
            entry["cves"],
            key=lambda value: (entry["cves"][value]["rank"], value),
        ):
            info = entry["cves"][cve]
            label = info["severity"]
            if info["score"] is not None:
                label += f" {info['score']:.1f}"
            cve_labels.append(f"{cve} ({label})")

            parts = [f"{cve} [{label}]"]
            for field, prefix in (
                ("name", ""), ("description", ""), ("cwe", "CWE: "),
                ("ransomware", "Ransomware: "), ("action", "Action: "),
                ("reference", "Ref: "),
            ):
                if info.get(field):
                    parts.append(prefix + info[field])
            cve_details.append(" | ".join(parts))

        highest_finding = highest_severity(finding_severities)
        highest_cve = highest_severity(
            info["severity"] for info in entry["cves"].values()
        )
        if entry["cves"] and not highest_cve:
            highest_cve = "Unknown"
        highest = highest_severity([highest_finding, highest_cve]) or highest_cve

        if ports:
            observed = "open_ports"
        elif dns.get("PTR_names") or dns.get("Forward_confirmed_PTR"):
            observed = "dns_only"
        else:
            observed = "no_open_ports_observed"

        scores = [
            info["score"] for info in entry["cves"].values()
            if info["score"] is not None
        ]
        summary.append({
            "IP": ip,
            "Observed": observed,
            "PTR": dns.get("PTR_names", ""),
            "Forward_confirmed_PTR": dns.get("Forward_confirmed_PTR", ""),
            "Origin_ASN": dns.get("Origin_ASN", ""),
            "Origin_AS_name": dns.get("Origin_AS_name", ""),
            "Origin_Prefix": dns.get("Origin_Prefix", ""),
            "Origin_Country": dns.get("Origin_Country", ""),
            "Open_ports": "; ".join(ports),
            "Service_count": len(entry["services"]),
            "Services": "; ".join(sorted(entry["services"])),
            "Technologies": "; ".join(sorted(entry["technologies"])),
            "Finding_count": finding_total,
            **{f"Findings_{severity}": finding_counts[severity]
               for severity in FINDING_SEVERITIES},
            "Highest_finding_severity": highest_finding,
            "CVE_count": len(entry["cves"]),
            **{f"CVE_{severity}": cve_severities.get(severity, 0)
               for severity in CVE_SEVERITIES},
            "CVE_Unknown": len(entry["cves"]) - sum(
                cve_severities.get(severity, 0) for severity in CVE_SEVERITIES
            ),
            "Highest_CVE_severity": highest_cve,
            "Max_CVSS": f"{max(scores):.1f}" if scores else "",
            "CVEs": "; ".join(cve_labels),
            "CVE_Details": "; ".join(cve_details),
            "Highest_severity": highest,
        })

    return summary


def _cvss_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return -1.0


def _format_cvss(value):
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return ""


def _cve_label(cve, match):
    severity = severity_label(match.get("Severity")) or "Unknown"
    score = _format_cvss(match.get("CVSS"))
    return f"{cve} ({severity} {score})" if score else f"{cve} ({severity})"


def _endpoint_sort(value):
    ip, _, port = str(value).partition(":")
    try:
        return (int(ipaddress.ip_address(ip)), int(port) if port.isdigit() else 0)
    except ValueError:
        return (0, 0)


def _scope_ip(value, networks):
    text = str(value or "")
    if not text:
        return None
    try:
        return text if inside(text, networks) else None
    except ValueError:
        return None


def build_port_report(rows, networks, findings_rows=None, vuln_matches=None):
    """One row per in-scope open port with severity, findings and CVEs."""
    entries = {}

    for row in rows or []:
        ip = _scope_ip(row.get("IP"), networks)
        if ip is None:
            continue
        key = (ip, str(row.get("Port") or ""))
        entries.setdefault(key, {"row": row, "findings": [], "cves": {}})

    for finding in findings_rows or []:
        ip = _scope_ip(finding.get("IP"), networks)
        key = (ip, str(finding.get("Port") or ""))
        if ip is None or key not in entries:
            continue
        entries[key]["findings"].append(finding)

    for match in vuln_match.reportable_matches(vuln_matches or []):
        ip = _scope_ip(match.get("IP"), networks)
        key = (ip, str(match.get("Port") or ""))
        if ip is None or key not in entries:
            continue
        if not cve_rules.is_version_candidate(match):
            continue
        cve = str(match.get("CVE") or "").strip()
        if cve:
            entries[key]["cves"].setdefault(cve, match)

    report = []

    for (ip, port), entry in sorted(
        entries.items(),
        key=lambda item: (
            int(ipaddress.ip_address(item[0][0])),
            int(item[0][1]) if item[0][1].isdigit() else 0,
        ),
    ):
        row = entry["row"]
        findings = entry["findings"]
        cves = entry["cves"]
        severities = [
            severity_label(finding.get("Severity")) for finding in findings
        ] + [severity_label(match.get("Severity")) for match in cves.values()]
        highest = highest_severity(severities)
        if not highest and (findings or cves):
            highest = "Unknown"
        scores = [_cvss_number(match.get("CVSS")) for match in cves.values()]
        scores = [score for score in scores if score >= 0]

        finding_labels = sorted(
            (
                (SEVERITY_RANK.get(severity_label(f.get("Severity")), 9),
                 f"[{severity_label(f.get('Severity'))}] {f.get('Finding', '')}")
                for f in findings
            ),
            key=lambda item: (item[0], item[1]),
        )
        cve_labels = sorted(
            (
                (SEVERITY_RANK.get(severity_label(m.get("Severity")), 9),
                 _cve_label(cve, m))
                for cve, m in cves.items()
            ),
            key=lambda item: (item[0], item[1]),
        )

        report.append({
            "IP": ip,
            "Port": port,
            "Protocol": row.get("Protocol", ""),
            "Service": row.get("Service", ""),
            "Product": row.get("Product", ""),
            "Version": row.get("Version", ""),
            "Domain": row.get("Domain", ""),
            "PTR": row.get("PTR_names_for_IP", ""),
            "TLS_certificate_names": row.get("TLS_certificate_names_on_this_port", ""),
            "Severity": highest,
            "Finding_count": len(findings),
            "Findings": "; ".join(label for _, label in finding_labels),
            "CVE_count": len(cves),
            "CVE_Highest_severity": highest_severity(
                severity_label(match.get("Severity")) for match in cves.values()
            ),
            "Max_CVSS": f"{max(scores):.1f}" if scores else "",
            "CVEs": "; ".join(label for _, label in cve_labels),
            "Vulnerability_Names": "; ".join(sorted({
                str(match.get("Vulnerability_Name") or "").strip()
                for match in cves.values()
                if str(match.get("Vulnerability_Name") or "").strip()
            })),
        })

    return report


def build_vulnerability_report(vuln_matches):
    """One row per unique matched CVE with full details and affected endpoints."""
    entries = {}

    for match in vuln_matches or []:
        cve = str(match.get("CVE") or "").strip()
        if not cve:
            continue
        entry = entries.setdefault(cve, {
            "match": match, "ips": set(), "endpoints": set(), "vendors": set(),
            "products": set(), "csv_products": set(), "confidences": set(),
            "bases": set(), "version_checks": set(), "applicabilities": set(),
            "reasons": set(), "evidence_levels": set(),
        })
        entry["ips"].add(str(match.get("IP") or ""))
        entry["endpoints"].add(f"{match.get('IP', '')}:{match.get('Port', '')}")
        for field, target in (
            ("Vendor", "vendors"), ("Product", "products"),
            ("CSV_Product", "csv_products"), ("Confidence", "confidences"),
            ("Match_Basis", "bases"), ("Version_Check", "version_checks"),
            ("Applicability", "applicabilities"),
            ("Applicability_Reason", "reasons"),
        ):
            value = str(match.get(field) or "").strip()
            if value:
                entry[target].add(value)
        entry["evidence_levels"].add(cve_rules.row_evidence_level(match))

        current_rank = (
            SEVERITY_RANK.get(severity_label(entry["match"].get("Severity")), 9),
            -_cvss_number(entry["match"].get("CVSS")),
        )
        candidate_rank = (
            SEVERITY_RANK.get(severity_label(match.get("Severity")), 9),
            -_cvss_number(match.get("CVSS")),
        )
        if candidate_rank < current_rank:
            entry["match"] = match

    report = []

    for cve, entry in entries.items():
        match = entry["match"]
        statuses = entry["applicabilities"]
        if "Applicable" in statuses:
            applicability = "Applicable"
        elif "Needs validation" in statuses:
            applicability = "Needs validation"
        elif statuses:
            applicability = "Not applicable"
        else:
            applicability = ""
        reasons = sorted(entry["reasons"])
        if len(reasons) > 1 and all(
            "outside the affected version range" in reason for reason in reasons
        ):
            reason_text = (
                "detected versions are outside the affected version range for this "
                "KEV entry"
            )
        elif len(reasons) > 1 and all("patch level" in reason for reason in reasons):
            reason_text = reasons[0]
        else:
            reason_text = "; ".join(reasons)
            if len(reason_text) > 600:
                reason_text = (
                    reasons[0] + f" (+{len(reasons) - 1} more version-specific variants)"
                )
        report.append({
            "CVE": cve,
            "Severity": severity_label(match.get("Severity")) or "Unknown",
            "CVSS": _format_cvss(match.get("CVSS")),
            "CVSS_Vector": match.get("CVSS_Vector", ""),
            "CWE": match.get("CWE", ""),
            "Vulnerability_Name": match.get("Vulnerability_Name", ""),
            "Description": match.get("Description", ""),
            "Required_Action": match.get("Required_Action", ""),
            "Affected_Versions": match.get("Affected_Versions", ""),
            "Ransomware_Use": match.get("Ransomware_Use", ""),
            "Date_Added": match.get("Date_Added", ""),
            "Due_Date": match.get("Due_Date", ""),
            "Published": match.get("Published", ""),
            "Reference": match.get("Reference", ""),
            "Affected_IP_count": len(entry["ips"]),
            "Affected_endpoint_count": len(entry["endpoints"]),
            "Affected_endpoints": "; ".join(sorted(entry["endpoints"], key=_endpoint_sort)),
            "Vendors": "; ".join(sorted(entry["vendors"])),
            "Products": "; ".join(sorted(entry["products"])),
            "KEV_Products": "; ".join(sorted(entry["csv_products"])),
            "Confidence": "; ".join(sorted(entry["confidences"])),
            "Match_Basis": "; ".join(sorted(entry["bases"])),
            "Version_Check": "; ".join(sorted(entry["version_checks"])),
            "Applicability": applicability,
            "Applicability_Reason": reason_text,
            "Evidence_Level": (
                "version" if "version" in entry["evidence_levels"] else "family"
            ),
            "Source": match.get("Source", ""),
        })

    report.sort(key=lambda row: (
        SEVERITY_RANK.get(row["Severity"], 9),
        -_cvss_number(row["CVSS"]),
        row["CVE"],
    ))
    return report


def other_asn_rows(mapped, target_asn, discovered_networks):
    result = []
    origins = {}
    for row in mapped:
        ip = row["IP"]
        addr = ipaddress.ip_address(ip)
        if not addr.is_global or inside(ip, discovered_networks):
            continue
        if ip not in origins:
            origin = team_cymru_origin(ip)
            origins[ip] = origin["asn"] if origin else None
        origin = origins[ip]
        if origin is not None and int(origin[2:]) != int(target_asn[2:]):
            result.append({"Hostname": row["Hostname"], "IP": ip, "Origin_ASN": origin})
    return result


def external_scan(mapped, port_options, tag, asn_networks):
    """
    Scan only discovered IP addresses that also match the separate
    approved_external_ips.txt allowlist.
    """
    allowlist = load_networks(CONFIG / "approved_external_ips.txt")

    if not allowlist:
        print("[!] No external allowlist configured. Skipping external scan.")
        return []

    discovered = {
        row["IP"]
        for row in mapped
        if inside(row["IP"], allowlist)
        and not inside(row["IP"], asn_networks)
    }

    if not discovered:
        print("[+] No discovered external IPs match the external allowlist.")
        return []

    print("\n[!] External infrastructure candidates:")
    for ip in sorted(discovered, key=lambda ip: (ipaddress.ip_address(ip).version, int(ipaddress.ip_address(ip)))):
        print(f"    {ip}")

    print(
        "\n[!] These targets will be scanned only because they match "
        "your separate external allowlist."
    )

    answer = input(
        "Do you explicitly authorize scanning these external IPs? [y/N]: "
    ).strip().lower()

    if answer != "y":
        print("[+] External scanning skipped.")
        return []

    print("[+] External scan authorization confirmed.")

    endpoints = naabu_scan(
        [],
        port_options,
        tag + "_external",
        targets=discovered,
    )

    # The allowlist is checked again before Nmap.
    endpoints = {
        (ip, port)
        for ip, port in endpoints
        if inside(ip, allowlist)
        and not inside(ip, asn_networks)
    }

    rows = nmap_scan(
        endpoints,
        allowlist,
        tag + "_external",
        scope_label="EXTERNAL_AUTHORIZED",
    )

    return rows


def safe_csv(value):
    text = str(value if value is not None else "")

    if text[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + text

    return text


def write_csv(path, columns, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=columns,
            extrasaction="ignore",
        )

        writer.writeheader()

        for row in rows:
            writer.writerow({
                key: safe_csv(row.get(key, ""))
                for key in columns
            })

    print(f"[+] Saved: {path}")


def review_other_origins(mappings, asn, networks, tag, auto_save=False):
    findings = other_asn_rows(mappings, asn, networks)
    if not findings:
        print("[+] No confirmed different-origin mappings. No review needed.")
        return

    print("\\nHostnames with a confirmed different routing ASN:")
    for row in findings:
        print(f"  {row['Hostname']} -> {row['IP']} ({row['Origin_ASN']})")
    try:
        answer = "y" if auto_save else input("Save these findings to a separate review CSV? [y/N]: ")
    except EOFError:
        answer = ""
    if answer.strip().lower() != "y":
        print("Skipped. The primary reports are unchanged.")
        return
    write_csv(REPORTS / f"external_origin_review_{tag}.csv",
              ["Hostname", "IP", "Origin_ASN"], findings)


def main():
    load_dotenv(ROOT / ".env")
    parser = argparse.ArgumentParser(
        description="Authorized ASN and subdomain reconnaissance"
    )

    parser.add_argument(
        "-a", "--asn",
        help="Target ASN, for example AS62367",
    )

    parser.add_argument(
        "--rate",
        type=int,
        default=None,
        help="Naabu packets per second (default: NAABU_RATE or 1000)",
    )
    parser.add_argument(
        "--ports",
        default="top1000",
        help="Ports for Naabu: top100, top1000 (default), all (every TCP port 1-65535), or a list/range such as 22,80,443,8000-8010",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm the displayed scope and save origin-review findings without prompting; use only when authorized",
    )
    parser.add_argument(
        "--ptr-all",
        action="store_true",
        help="Also reverse-resolve every address in the confirmed scope (more DNS queries)",
    )
    parser.add_argument(
        "--dns-servers",
        help=(
            "Comma-separated DNS resolver IPs (default: Iranian public resolvers "
            "Shecan/Begzar/TCI; overrides IRAN_DNS_SERVERS)"
        ),
    )
    parser.add_argument(
        "--skip-checks",
        action="store_true",
        help="Skip the TLS/HTTP exposure checks and service probes",
    )
    parser.add_argument(
        "--skip-service-probes",
        action="store_true",
        help="Skip the read-only protocol probes for Redis, Memcached, Docker, Elasticsearch, CouchDB, etcd, Kubelet, Kubernetes, VNC, SSH and SMB",
    )
    parser.add_argument(
        "--skip-web-probes",
        action="store_true",
        help="Skip the extra HTTP surface probes (sensitive paths, admin consoles and OPTIONS method check)",
    )
    parser.add_argument(
        "--skip-takeover",
        action="store_true",
        help="Skip DNS-only subdomain-takeover screening (dangling CNAME check) for approved hostnames",
    )
    parser.add_argument(
        "--vuln-csv",
        help="Local vulnerability CSV to match against (default: cached CISA KEV CSV)",
    )
    parser.add_argument(
        "--refresh-vuln-csv",
        action="store_true",
        help="Re-download the CISA KEV CSV before matching",
    )
    parser.add_argument(
        "--skip-vuln-match",
        action="store_true",
        help="Skip matching services against the vulnerability CSV",
    )
    parser.add_argument(
        "--skip-cvss",
        action="store_true",
        help="Skip the NVD CVSS severity lookup for matched CVEs",
    )
    parser.add_argument(
        "--pdf-report",
        action="store_true",
        help="Build one consolidated PDF attack-surface report from this run (requires reportlab)",
    )
    parser.add_argument(
        "--no-drift",
        action="store_true",
        help="Do not write the scan snapshot or compare it with the previous scan tag",
    )
    parser.add_argument(
        "--notify-webhook",
        help="POST one JSON summary to this webhook after the PDF report is built (default: NOTIFY_WEBHOOK_URL)",
    )
    parser.add_argument(
        "--nuclei",
        action="store_true",
        help=(
            "Also run Nuclei active HTTP templates on in-scope HTTP(S) endpoints "
            "(conservative profile: intrusive/fuzz/DoS/brute-force/OAST tags excluded)"
        ),
    )
    parser.add_argument(
        "--nuclei-templates",
        help="Nuclei templates directory (default: ~/nuclei-templates or NUCLEI_TEMPLATES_DIR)",
    )
    parser.add_argument(
        "--nuclei-tags",
        default="kev",
        help=(
            "Comma-separated Nuclei template tags for --nuclei "
            "(default: kev; 'all' disables the tag filter - review the "
            "excluded-tag profile before using it)"
        ),
    )
    parser.add_argument(
        "--nuclei-rate-limit",
        type=int,
        default=50,
        help="Maximum Nuclei requests per second (default: 50)",
    )
    parser.add_argument(
        "--nuclei-concurrency",
        type=int,
        default=15,
        help="Nuclei template concurrency (default: 15)",
    )
    parser.add_argument(
        "--nmap-vuln",
        action="store_true",
        help=(
            "Run Nmap NSE vulnerability checks (script category 'vuln', DoS "
            "scripts excluded) on in-scope open ports and record raw output"
        ),
    )
    parser.add_argument(
        "--nmap-bin",
        help="Nmap executable for --nmap-vuln (default: nmap on PATH)",
    )
    parser.add_argument(
        "--nmap-vuln-scripts",
        default=nmap_vuln.DEFAULT_SCRIPT_EXPR,
        help="Nmap --script expression for --nmap-vuln (default: 'vuln and not dos')",
    )
    parser.add_argument(
        "--nmap-vuln-script-timeout",
        default="90s",
        help="Per-script timeout for --nmap-vuln (default: 90s)",
    )
    parser.add_argument(
        "--nmap-vuln-host-timeout",
        default="20m",
        help="Per-host timeout for --nmap-vuln (default: 20m)",
    )
    parser.add_argument(
        "--nvd",
        action="store_true",
        help=(
            "Match detected product/version pairs against ALL NVD CVEs using "
            "CPE version ranges (not just CISA KEV); cached in state/"
        ),
    )
    parser.add_argument(
        "--skip-nvd",
        action="store_true",
        help="Explicitly skip the NVD version-based CVE match",
    )
    parser.add_argument(
        "--skip-epss",
        action="store_true",
        help=(
            "Skip FIRST EPSS exploit-likelihood enrichment of the CVE "
            "inventory and NVD CSV (cached in state/)"
        ),
    )

    args = parser.parse_args()
    env_dns_servers = os.getenv("IRAN_DNS_SERVERS", "").strip()
    try:
        configure_dns(args.dns_servers or env_dns_servers or None)
    except ValueError as exc:
        fail(str(exc))
    print("[+] DNS resolvers: " + ", ".join(dns_servers()))
    rate = args.rate if args.rate is not None else int(os.getenv("NAABU_RATE", "1000"))

    if not 1 <= rate <= 10000:
        fail("Naabu rate must be between 1 and 10000.")

    for directory in (STATE, REPORTS):
        directory.mkdir(parents=True, exist_ok=True)

    for program in ("asnmap", "naabu", "nmap", "subfinder"):
        if not shutil.which(program):
            fail(f"Missing executable: {program}")

    asn = normalize_asn(
        args.asn or input("Enter ASN (example AS62367): ")
    )

    tag = (
        asn + "_"
        + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    )

    print("\n=== Authorized ASN Reconnaissance ===")


    networks = lookup_asn(asn)
    check_scope_size(networks)
    print(f"\nInitial inventory for {asn}:")
    for network in networks:
        print(f"  {network}")
    print(f"Addresses across listed prefixes: {sum(n.num_addresses for n in networks)}")
    if args.yes:
        answer = "y"
        print("Authorized to inventory ALL listed prefixes? [y/N]: y (--yes)")
    else:
        try:
            answer = input("Authorized to inventory ALL listed prefixes? [y/N]: ")
        except EOFError:
            answer = ""
    if answer.strip().lower() != "y":
        print("Cancelled. No port scan started.")
        return

    port_options = parse_port_selection(args.ports)

    endpoints = naabu_scan(
        networks,
        port_options,
        tag,
        rate=rate,
    )

    rows = nmap_scan(
        endpoints,
        networks,
        tag,
    )

    enrich_ptr(rows)

    print("\n[+] Building DNS enrichment for discovered IPs...")
    dns_records, dns_info = build_dns_enrichment(
        rows, networks, sweep_all=args.ptr_all
    )
    print(f"[+] DNS enrichment rows: {len(dns_records)}")

    findings_rows = []
    fingerprint_rows = []
    fingerprints_ran = False

    if args.skip_checks:
        print("[+] Exposure checks skipped (--skip-checks).")
    else:
        print("\n[+] Running TLS/HTTP exposure checks on in-scope endpoints...")
        findings_rows = exposure.collect_findings(
            rows, networks, dns_info,
            service_probes=not args.skip_service_probes,
            web_probes=not args.skip_web_probes,
            fingerprints=fingerprint_rows,
        )
        fingerprints_ran = True
        counts = Counter(row["Severity"] for row in findings_rows)
        summary = ", ".join(
            f"{severity}={counts.get(severity, 0)}"
            for severity in ("High", "Medium", "Low", "Info")
        )
        print(
            f"[+] {len(findings_rows)} finding(s): {summary}; "
            f"{len(fingerprint_rows)} web fingerprint(s) captured for change monitoring"
        )

    nuclei_rows = []
    nuclei_ran = False

    if args.nuclei:
        print("\n[+] Running Nuclei active HTTP templates on in-scope endpoints...")
        try:
            targets = nuclei_scan.build_targets(rows, networks)
            nuclei_rows = nuclei_scan.run_nuclei(
                rows, networks,
                template_root=args.nuclei_templates,
                tags=args.nuclei_tags,
                rate_limit=args.nuclei_rate_limit,
                concurrency=args.nuclei_concurrency,
            )
            nuclei_ran = True
            counts = Counter(row["Severity"] for row in nuclei_rows)
            print(
                f"[+] Nuclei: {len(targets)} target(s), {len(nuclei_rows)} result(s) "
                f"({', '.join(f'{sev}={counts.get(sev, 0)}' for sev in nuclei_scan.SEVERITY_ORDER)})"
            )
        except (nuclei_scan.NucleiUnavailable, RuntimeError, OSError) as exc:
            print(f"[!] Nuclei active scan skipped: {exc}")

    nmap_rows = []
    nmap_ran = False

    if args.nmap_vuln:
        print("\n[+] Running Nmap NSE active vulnerability checks on in-scope ports...")
        try:
            xml_path = REPORTS / f"nmap_vuln_{tag}.xml"
            nmap_vuln.run_scan(
                rows, networks, xml_path,
                nmap_bin=args.nmap_bin,
                script_expr=args.nmap_vuln_scripts,
                script_timeout=args.nmap_vuln_script_timeout,
                host_timeout=args.nmap_vuln_host_timeout,
            )
            nmap_rows = nmap_vuln.parse_results(xml_path, rows, networks)
            nmap_ran = True
            counts = Counter(row["Severity"] for row in nmap_rows)
            print(
                f"[+] Nmap NSE: {len(nmap_rows)} result(s) "
                f"({', '.join(f'{sev}={counts.get(sev, 0)}' for sev in ('Medium', 'Low', 'Info'))})"
            )
        except (nmap_vuln.NmapUnavailable, OSError, ValueError) as exc:
            print(f"[!] Nmap active scan skipped: {exc}")

    vuln_matches = []

    if args.skip_vuln_match:
        print("[+] Vulnerability CSV matching skipped (--skip-vuln-match).")
    else:
        try:
            csv_path = vuln_match.resolve_vulnerability_csv(
                args.vuln_csv,
                state_dir=STATE,
                refresh=args.refresh_vuln_csv,
            )
            records = vuln_match.load_vulnerability_records(csv_path)
            vuln_matches = vuln_match.match_vulnerabilities(
                rows, networks, records, source=csv_path.name,
                tech_hints=vuln_match.web_tech_hints(findings_rows),
            )
            unique_cves = len({entry["CVE"] for entry in vuln_matches})
            affected = len({(entry["IP"], entry["Port"]) for entry in vuln_matches})
            reportable = vuln_match.reportable_matches(vuln_matches)
            excluded = vuln_match.excluded_matches(vuln_matches)
            print(
                "[+] Vulnerability CSV matches for in-scope services: "
                f"{len(vuln_matches)} row(s), {unique_cves} CVE(s), "
                f"{affected} service(s) ({csv_path.name})"
            )
            print(
                "[+] Applicability gating: "
                f"{len({entry['CVE'] for entry in reportable})} reportable CVE(s), "
                f"{len({entry['CVE'] for entry in excluded})} excluded as not "
                f"applicable ({len(excluded)} row(s))"
            )

            if reportable and not args.skip_cvss:
                cve_ids = sorted({entry["CVE"] for entry in reportable})
                print(f"[+] Looking up CVSS severity on NVD for {len(cve_ids)} CVE(s)...")
                try:
                    vuln_match.enrich_matches_with_nvd(
                        vuln_matches,
                        cache_path=STATE / "nvd_cvss_cache.json",
                        api_key=os.getenv("NVD_API_KEY") or None,
                    )
                except OSError as exc:
                    print(f"[!] NVD severity lookup incomplete: {exc}")

                cve_severity = {}
                for entry in reportable:
                    cve_severity.setdefault(
                        entry["CVE"], entry.get("Severity") or "Unknown"
                    )
                counts = Counter(cve_severity.values())
                print(
                    "[+] Matched CVEs by severity: " + ", ".join(
                        f"{label}={counts[label]}"
                        for label in ("Critical", "High", "Medium", "Low", "Unknown")
                        if counts.get(label)
                    )
                )
        except (RuntimeError, OSError, csv.Error, ValueError) as exc:
            print(f"[!] Vulnerability CSV matching skipped: {exc}")

    vuln_matches = vuln_match.sort_matches(vuln_matches)

    nvd_rows = []
    if args.nvd and not args.skip_nvd:
        print("\n[+] Matching detected versions against the full NVD CVE set...")
        try:
            kev_path = vuln_match.resolve_vulnerability_csv(None, state_dir=STATE)
            nvd_rows = nvd_match.match_versions(
                rows, networks,
                api_key=os.getenv("NVD_API_KEY") or None,
                cache_path=STATE / "nvd_cpe_cache.json",
                kev_ids=nvd_match.load_kev_ids(kev_path),
            )
            unique, by_sev, _ = nvd_match.summarize(nvd_rows)
            print(
                f"[+] NVD: {len(nvd_rows)} row(s), {len(unique)} unique CVE(s) "
                f"({', '.join(f'{k}={v}' for k, v in sorted(by_sev.items()))})"
            )
        except (nvd_match.NvdUnavailable, OSError, ValueError) as exc:
            print(f"[!] NVD matching skipped: {exc}")

    scope_pairs = {
        (str(row.get("IP") or "").strip(), str(row.get("Port") or "").strip())
        for row in rows
        if str(row.get("IP") or "").strip()
        and inside(str(row.get("IP") or "").strip(), networks)
    }
    inventory_rows = cve_inventory.build_inventory(
        kev_matches=vuln_matches,
        nvd_rows=nvd_rows,
        nmap_rows=nmap_rows,
        nuclei_rows=nuclei_rows,
        scope=scope_pairs,
    )
    if inventory_rows:
        unique_inventory, by_host, by_severity, sources = (
            cve_inventory.summarize_inventory(inventory_rows)
        )
        print(
            f"[+] CVE inventory: {len(inventory_rows)} row(s), "
            f"{len(unique_inventory)} unique CVE(s) across {len(by_host)} host(s), "
            f"sources: {', '.join(sorted(sources))}"
        )

    if inventory_rows and not args.skip_epss:
        print("\n[+] Enriching CVEs with FIRST EPSS exploit-likelihood scores...")
        try:
            epss_scores = epss.fetch_epss(
                (row.get("CVE") for row in inventory_rows),
                cache_path=STATE / "epss_cache.json",
            )
            epss.annotate_rows(inventory_rows, epss_scores)
            epss.annotate_rows(nvd_rows, epss_scores)
            scored, high, epss_date = epss.summarize(epss_scores)
            print(
                f"[+] EPSS: {scored} CVE(s) scored, {high} with EPSS >= "
                f"{epss.HIGH_EPSS_THRESHOLD:.1f}"
                + (f" (as of {epss_date})" if epss_date else "")
            )
        except (epss.EpssUnavailable, OSError, ValueError) as exc:
            print(f"[!] EPSS enrichment skipped: {exc}")

    candidates = candidate_apexes(rows)

    print(f"\n[+] Candidate apex domains: {candidates}")

    approved_domains = candidates  # Passive enumeration and DNS mapping only.

    observed = defaultdict(set)

    for row in rows:
        for field, source in (
            ("Domain", "report_domain"),
            ("PTR_names_for_IP", "PTR"),
            ("TLS_certificate_names_on_this_port", "TLS_certificate"),
        ):
            for value in row.get(field, "").split(";"):
                name = clean_name(value)

                if name and apex_of(name) in approved_domains:
                    observed[name].add(source)

    if approved_domains:
        discovered_names = discover_subdomains(approved_domains)

        for name, sources in discovered_names.items():
            observed[name].update(sources)

    mappings = map_names(observed, networks) if observed else []

    takeover_rows = []
    takeover_coverage = {}
    if args.skip_takeover:
        print("[+] Subdomain takeover screening skipped (--skip-takeover).")
    else:
        print("\n[+] Screening observed hostnames for dangling CNAMEs (DNS-only)...")
        takeover_query = takeover.make_dns_query(
            nameservers=dns_servers(), system_fallback=_dns_system_fallback,
        )
        takeover_rows, takeover_coverage = takeover.check_hostnames(
            observed.keys(), approved_domains=approved_domains, query=takeover_query,
        )
        print(
            f"[+] Takeover screening: {takeover_coverage.get('checked', 0)} hostname(s), "
            f"{takeover_coverage.get('with_cname', 0)} with CNAME, "
            f"{takeover_coverage.get('dangling', 0)} dangling, "
            f"{len(takeover_rows)} review lead(s)"
        )

    in_scope_mapped = sum(1 for row in mappings if inside(row["IP"], networks))
    outside_mapped = len(mappings) - in_scope_mapped
    print(
        f"[+] Hostname map: {in_scope_mapped} in-scope record(s), "
        f"{outside_mapped} external record(s) recorded for review only. "
        "Port scans, exposure checks, and vulnerability matching run only on in-scope IPs."
    )

    # Save the ASN reports separately.
    write_csv(
        REPORTS / f"scan_report_{tag}.csv",
        SCAN_COLUMNS,
        rows,
    )

    write_csv(
        REPORTS / f"subdomain_ip_map_{tag}.csv",
        MAP_COLUMNS,
        mappings,
    )

    write_csv(
        REPORTS / f"dns_enrichment_{tag}.csv",
        DNS_COLUMNS,
        dns_records,
    )

    write_csv(
        REPORTS / f"findings_{tag}.csv",
        exposure.FINDING_COLUMNS,
        findings_rows,
    )

    if fingerprints_ran:
        write_csv(
            REPORTS / f"web_fingerprints_{tag}.csv",
            webfp.FINGERPRINT_COLUMNS,
            fingerprint_rows,
        )

    if not args.skip_takeover:
        write_csv(
            REPORTS / f"takeover_{tag}.csv",
            takeover.TAKEOVER_COLUMNS,
            takeover_rows,
        )
        (REPORTS / f"takeover_coverage_{tag}.json").write_text(
            json.dumps(takeover_coverage, indent=2), encoding="utf-8",
        )

    if nuclei_ran:
        write_csv(
            REPORTS / f"nuclei_findings_{tag}.csv",
            nuclei_scan.NUCLEI_COLUMNS,
            nuclei_rows,
        )

    if nmap_ran:
        write_csv(
            REPORTS / f"nmap_vuln_{tag}.csv",
            nmap_vuln.NMAP_VULN_COLUMNS,
            nmap_rows,
        )

    if args.nvd and not args.skip_nvd:
        write_csv(
            REPORTS / f"nvd_matches_{tag}.csv",
            nvd_match.NVD_MATCH_COLUMNS,
            nvd_rows,
        )

    write_csv(
        REPORTS / f"cve_inventory_{tag}.csv",
        cve_inventory.INVENTORY_COLUMNS,
        inventory_rows,
    )

    write_csv(
        REPORTS / f"vuln_matches_{tag}.csv",
        vuln_match.MATCH_COLUMNS,
        vuln_matches,
    )

    summary_rows = build_ip_summary(
        rows, networks, dns_records, findings_rows, vuln_matches
    )
    write_csv(
        REPORTS / f"ip_summary_{tag}.csv",
        SUMMARY_COLUMNS,
        summary_rows,
    )
    print(f"[+] IP summary rows: {len(summary_rows)}")

    port_rows = build_port_report(rows, networks, findings_rows, vuln_matches)
    write_csv(
        REPORTS / f"port_report_{tag}.csv",
        PORT_REPORT_COLUMNS,
        port_rows,
    )

    vulnerability_rows = build_vulnerability_report(vuln_matches)
    write_csv(
        REPORTS / f"vulnerabilities_{tag}.csv",
        VULN_REPORT_COLUMNS,
        vulnerability_rows,
    )

    if nuclei_ran:
        try:
            candidate_cves = [
                row.get("CVE") for row in vulnerability_rows
                if str(row.get("Applicability") or "").strip().lower()
                != "not applicable"
                and str(row.get("Evidence_Level") or "").strip().lower()
                == "version"
            ]
            coverage = nuclei_scan.template_coverage(
                candidate_cves,
                template_root=args.nuclei_templates,
                tags=args.nuclei_tags,
            )
            coverage.update({
                "targets": len(nuclei_scan.build_targets(rows, networks)),
                "results": len(nuclei_rows),
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
            (REPORTS / f"nuclei_coverage_{tag}.json").write_text(
                json.dumps(coverage, indent=2), encoding="utf-8",
            )
            print(
                f"[+] Nuclei coverage: {coverage['template_count']} template(s) in the "
                f"active profile, {len(candidate_cves)} candidate CVE(s) checked"
            )
        except (nuclei_scan.NucleiUnavailable, OSError, ValueError) as exc:
            print(f"[!] Nuclei coverage summary skipped: {exc}")

    print("\n[+] Initial inventory and hostname enumeration finished. Primary reports saved.")
    review_other_origins(mappings, asn, networks, tag, auto_save=args.yes)

    if args.pdf_report:
        print("[+] Building consolidated PDF attack-surface report...")
        try:
            report_path = pdf_report.build_report(
                REPORTS, tag, asn, networks=networks,
                drift_enabled=not args.no_drift,
                notify_url=args.notify_webhook or os.getenv("NOTIFY_WEBHOOK_URL") or None,
            )
        except RuntimeError as exc:
            fail(f"PDF report failed: {exc}")
        print(f"[+] PDF attack-surface report: {report_path}")

    print("[+] Done. No external IP or second ASN was scanned.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ET.ParseError, csv.Error) as exc:
        print(f"\n[-] {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[-] Interrupted.", file=sys.stderr)
        sys.exit(130)
