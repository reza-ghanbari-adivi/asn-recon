"""Attack-surface mapping engine used by the local web dashboard.

Everything here is independent of Flask so it can be unit-tested and run in a
background worker thread. The engine:

1. validates requested root domains / IP ranges against an authorized scope,
2. reverse-resolves the requested IP ranges and forward-resolves hostnames
   through the Iranian public DNS resolvers (Shecan, Begzar, TCI),
3. optionally discovers open ports and service versions with Naabu + Nmap
   inside the authorized range only,
4. derives URLs for every discovered address and builds a graph model for the
   interactive diagram.

Observed services are mapped by IP only inside the authorized scope. Hostnames
that resolve outside the authorized ranges are kept as passive nodes and are
never probed.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import shutil
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import dns.reversename
import tldextract

# Iranian public resolvers, matching src/asn_recon.py.
IRANIAN_DNS_SERVERS = (
    "178.22.122.100",   # Shecan
    "185.51.200.2",     # Shecan
    "185.55.226.26",    # Begzar
    "217.218.155.155",  # TCI
    "217.218.127.127",  # TCI
    "185.55.225.25",    # Begzar backup
)

DNS_SERVER_LABELS = {
    "178.22.122.100": "Shecan",
    "185.51.200.2": "Shecan",
    "185.55.226.26": "Begzar",
    "217.218.155.155": "TCI",
    "217.218.127.127": "TCI",
    "185.55.225.25": "Begzar",
    "10.202.10.202": "403.online",
    "10.202.10.102": "403.online",
}

RISK_ORDER = {"High": 4, "Medium": 3, "Low": 2, "Info": 1}

HIGH_RISK_PORTS = {
    21: "FTP", 23: "Telnet", 135: "MS RPC", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 1521: "Oracle", 2375: "Docker API", 2376: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 5986: "WinRM", 6379: "Redis", 9200: "Elasticsearch",
    9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
    27018: "MongoDB",
}

HIGH_RISK_SERVICES = {
    "ftp", "telnet", "microsoft-ds", "netbios-ssn", "ms-wbt-server", "vnc",
    "redis", "mongodb", "elasticsearch", "memcached", "ms-sql-s", "mysql",
    "postgresql", "oracle-tns", "docker", "winrm", "msrpc",
}

MEDIUM_RISK_PORTS = {
    22, 25, 53, 110, 143, 161, 389, 636, 993, 995, 3000, 5000, 8000, 8008,
    8080, 8081, 8082, 8088, 8443, 8888, 9000, 9090, 9443, 10000, 15672, 50000,
}

MEDIUM_RISK_SERVICES = {
    "ssh", "smtp", "domain", "pop3", "imap", "snmp", "ldap", "ldaps",
    "http-proxy", "http-alt", "https-alt",
}

WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9443}
HTTPS_PORTS = {443, 8443, 9443}

EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class MappingError(ValueError):
    """Raised when mapper input or execution violates a limit or the scope."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# -- basic parsing ----------------------------------------------------------

def split_terms(text) -> list[str]:
    if isinstance(text, (list, tuple)):
        raw = [str(item) for item in text]
    else:
        raw = re.split(r"[\s,;]+", str(text or "").strip())
    return [part.strip() for part in raw if part and part.strip()]


def clean_hostname(value) -> str:
    """Normalise a domain/hostname or URL host; return '' if invalid."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except ValueError:
            return ""
    else:
        text = text.split("/")[0]
        if text.count(":") == 1:
            text = text.split(":")[0]
    text = text.strip().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    if not text or len(text) > 253 or "." not in text:
        return ""
    labels = text.split(".")
    if any(not LABEL_RE.match(label) for label in labels):
        return ""
    if all(label.isdigit() for label in labels):
        return ""
    return text


def parse_domain_list(text) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    errors: list[str] = []
    for term in split_terms(text):
        name = clean_hostname(term)
        if not name:
            errors.append(f"Invalid root domain or hostname: {term!r}")
            continue
        if name not in domains:
            domains.append(name)
    return domains, errors


def parse_cidr_list(text) -> tuple[list, list[str]]:
    """Parse IPv4 CIDRs, single addresses and ``start-end`` ranges."""
    networks = []
    errors = []
    for term in split_terms(text):
        token = term.strip()
        try:
            if "-" in token and "/" not in token:
                start_text, end_text = token.split("-", 1)
                start = ipaddress.ip_address(start_text.strip())
                end = ipaddress.ip_address(end_text.strip())
                if start.version != 4 or end.version != 4:
                    raise ValueError("only IPv4 ranges are supported")
                if int(start) > int(end):
                    raise ValueError("range start is after range end")
                networks.extend(ipaddress.summarize_address_range(start, end))
            else:
                network = ipaddress.ip_network(token, strict=False)
                if network.version != 4:
                    raise ValueError("only IPv4 ranges are supported")
                networks.append(network)
        except ValueError as exc:
            errors.append(f"Invalid IPv4 range or address {term!r}: {exc}")
    if networks:
        try:
            networks = list(ipaddress.collapse_addresses(networks))
        except TypeError:
            pass
    return networks, errors


def parse_dns_servers(value) -> list[str]:
    if isinstance(value, str):
        parts = re.split(r"[\s,]+", value.strip())
    else:
        parts = [str(item).strip() for item in (value or [])]
    servers: list[str] = []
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


def dns_server_rows(servers) -> list[dict]:
    rows = []
    for server in servers or []:
        rows.append({
            "ip": str(server),
            "label": DNS_SERVER_LABELS.get(str(server), "Custom DNS"),
        })
    return rows


def domain_in_roots(name: str, roots) -> bool:
    return any(name == root or name.endswith("." + root) for root in (roots or []))

def domain_within_domain(name: str, parent: str) -> bool:
    return bool(name) and bool(parent) and (name == parent or name.endswith("." + parent))


def apex_of(name: str) -> str:
    try:
        extracted = EXTRACTOR(name)
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
    except Exception:
        pass
    parts = str(name or "").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else str(name or "")


def _to_networks(values) -> list:
    networks = []
    for value in values or []:
        if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            network = value
        else:
            network = ipaddress.ip_network(str(value).strip(), strict=False)
        if network.version != 4:
            raise MappingError(f"IPv6 ranges are not supported: {value}")
        networks.append(network)
    return networks


def count_addresses(networks) -> int:
    total = 0
    for network in _to_networks(networks):
        if network.prefixlen >= 31:
            total += network.num_addresses
        else:
            total += network.num_addresses - 2
    return total


def expand_networks(networks, limit: int = 4096) -> list[str]:
    networks = _to_networks(networks)
    total = count_addresses(networks)
    if total > int(limit):
        raise MappingError(
            f"Target IP ranges expand to {total} addresses, above the limit of {limit}. "
            "Narrow the ranges."
        )
    addresses: list[str] = []
    seen: set[str] = set()
    for network in networks:
        for address in network.hosts():
            text = str(address)
            if text not in seen:
                seen.add(text)
                addresses.append(text)
    return addresses


def ip_in_networks(ip: str, networks) -> bool:
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    for network in networks or []:
        if address.version == network.version and address in network:
            return True
    return False


def ip_sort_key(value: str):
    try:
        return (0, ipaddress.ip_address(str(value)))
    except ValueError:
        return (1, str(value))


def ensure_networks_subset(networks, allowed) -> list[str]:
    """Return error messages for networks not contained in the allowed list."""
    errors = []
    for network in networks:
        if not any(
            network.subnet_of(parent)
            for parent in allowed
            if network.version == parent.version
        ):
            errors.append(
                f"IP range {network} is outside this scope profile's authorized ranges."
            )
    return errors


def resolve_targets(
    scope_domains,
    scope_networks,
    domains_text="",
    cidrs_text="",
    seeds_text="",
) -> tuple[dict | None, list[str]]:
    """Validate requested targets against an authorized scope profile.

    An empty domains field and an empty CIDR field together mean "map the
    whole scope profile". If only one field is empty, that field means "not
    targeted". Every requested value must fall inside the scope profile.
    """
    scope_roots, _ = parse_domain_list(list(scope_domains or [])) if not isinstance(scope_domains, str) else parse_domain_list(scope_domains)
    scope_nets = _to_networks(scope_networks)

    raw_domains = [t for t in split_terms(domains_text)]
    raw_cidrs = [t for t in split_terms(cidrs_text)]
    raw_seeds = [t for t in split_terms(seeds_text)]
    errors: list[str] = []

    if not raw_domains and not raw_cidrs and not raw_seeds:
        if not scope_roots and not scope_nets:
            return None, ["This scope profile has no root domains or IP ranges yet."]
        return {
            "domains": list(scope_roots),
            "networks": list(scope_nets),
            "seeds": [],
            "whole_scope": True,
        }, []

    domains, domain_errors = parse_domain_list(raw_domains)
    errors.extend(domain_errors)
    for name in domains:
        if not scope_roots:
            errors.append(
                "This scope profile has no authorized root domains. Ask an administrator to add them first."
            )
            break
        if not domain_in_roots(name, scope_roots):
            errors.append(
                f"Domain {name} is outside this scope profile's authorized root domains "
                f"({', '.join(scope_roots)})."
            )

    networks, cidr_errors = parse_cidr_list(raw_cidrs)
    errors.extend(cidr_errors)
    if networks:
        if not scope_nets:
            errors.append(
                "This scope profile has no authorized IP ranges. Ask an administrator to add them first."
            )
        else:
            errors.extend(ensure_networks_subset(networks, scope_nets))

    seeds, seed_errors = parse_domain_list(raw_seeds)
    errors.extend(seed_errors)
    if raw_seeds and not seeds and not seed_errors:
        errors.append("Seed hostnames are invalid.")
    if seeds:
        allowed_roots = domains or scope_roots
        if not allowed_roots:
            errors.append("Seed hostnames need an authorized root domain in the scope profile.")
        else:
            for seed in seeds:
                if not domain_in_roots(seed, allowed_roots):
                    errors.append(
                        f"Seed hostname {seed} is outside the targeted root domains "
                        f"({', '.join(allowed_roots)})."
                    )

    if not domains and not networks and not seeds:
        errors.append("Provide at least one root domain, IP range, or seed hostname.")
        return None, errors

    if errors:
        return None, errors
    return {
        "domains": domains,
        "networks": networks,
        "seeds": seeds,
        "whole_scope": False,
    }, []


# -- DNS client -------------------------------------------------------------

class DnsClient:
    """Small thread-safe DNS wrapper using the configured Iranian resolvers."""

    def __init__(self, servers=None, *, system_fallback: bool = True,
                 timeout: float = 2.0, lifetime: float = 4.0):
        self.servers = parse_dns_servers(servers or IRANIAN_DNS_SERVERS)
        self.system_fallback = bool(system_fallback)
        self.timeout = float(timeout)
        self.lifetime = float(lifetime)
        self._local = threading.local()
        self._lock = threading.Lock()
        self.queries = 0
        self.failures = 0

    def _build(self, servers):
        if servers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(servers)
        else:
            resolver = dns.resolver.Resolver()
        resolver.timeout = self.timeout
        resolver.lifetime = self.lifetime
        if servers:
            resolver.search = []
        return resolver

    def _resolvers(self):
        cached = getattr(self._local, "resolvers", None)
        if cached is None:
            cached = (self._build(self.servers), self._build(None) if self.system_fallback else None)
            self._local.resolvers = cached
        return cached

    def stats(self) -> dict:
        with self._lock:
            return {"queries": self.queries, "failures": self.failures}

    def resolve(self, name: str, rdtype: str) -> list[str]:
        primary, fallback = self._resolvers()
        with self._lock:
            self.queries += 1
        for index, resolver in enumerate((primary, fallback)):
            if resolver is None:
                continue
            try:
                answers = resolver.resolve(name, rdtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except (dns.exception.DNSException, ValueError, OSError):
                if index == 0 and fallback is not None:
                    continue
                with self._lock:
                    self.failures += 1
                return []
            values = []
            for answer in answers:
                value = answer.target if hasattr(answer, "target") else answer
                text = str(value).strip().rstrip(".")
                if text:
                    values.append(text)
            return values
        return []


def ptr_names(client, ip: str) -> list[str]:
    try:
        reverse = str(dns.reversename.from_address(str(ip)))
    except ValueError:
        return []
    names: list[str] = []
    for raw in client.resolve(reverse, "PTR"):
        name = clean_hostname(raw)
        if name and name not in names:
            names.append(name)
    return names


def forward_records(client, name: str) -> dict:
    cnames: list[str] = []
    current = name
    seen = {name}
    for _ in range(5):
        targets = []
        for raw in client.resolve(current, "CNAME"):
            target = clean_hostname(raw)
            if target and target not in targets:
                targets.append(target)
        if not targets:
            break
        next_name = targets[0]
        if next_name in seen:
            break
        seen.add(next_name)
        cnames.append(next_name)
        current = next_name
    ips: list[str] = []
    for raw in client.resolve(name, "A"):
        try:
            address = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if address.version == 4 and str(address) not in ips:
            ips.append(str(address))
    return {"a": ips, "cname": cnames}


# -- passive subdomain enumeration -----------------------------------------

def subfinder_lookup(domain: str, timeout: int = 120) -> list[str]:
    executable = shutil.which("subfinder")
    if not executable:
        raise RuntimeError("subfinder is not installed or not on PATH")
    try:
        completed = subprocess.run(
            [executable, "-d", domain, "-silent", "-max-time", "2"],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"subfinder timed out after {timeout}s for {domain}") from exc
    names: list[str] = []
    for line in (completed.stdout or "").splitlines():
        name = clean_hostname(line)
        if (
            name
            and domain_within_domain(name, domain)
            and name not in names
        ):
            names.append(name)
    if completed.returncode != 0 and not names:
        raise RuntimeError(f"subfinder exited with code {completed.returncode} for {domain}")
    return names


# -- active service discovery ----------------------------------------------

def parse_ports(value) -> tuple[list[str], str]:
    text = str(value or "top100").strip().lower()
    if not text or text in ("top100", "top-100"):
        return ["-top-ports", "100"], "top100"
    if text in ("top1000", "top-1000"):
        return ["-top-ports", "1000"], "top1000"
    if text in ("web", "common-web"):
        return ["-p", "80,443,8080,8443,3000,8000,8888"], "web"
    if not re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", text):
        raise MappingError(
            "Ports must be top100, top1000, web, or a comma/range list such as 22,80,443,8000-8010."
        )
    for item in text.split(","):
        bounds = [int(part) for part in item.split("-")]
        if any(number < 1 or number > 65535 for number in bounds):
            raise MappingError("Port number out of range (1-65535).")
        if len(bounds) == 2 and bounds[0] > bounds[1]:
            raise MappingError("Invalid port range: start is after end.")
    return ["-p", text], text


def validate_rate(value) -> int:
    try:
        rate = int(str(value).strip())
    except (TypeError, ValueError):
        raise MappingError("Rate must be a whole number between 1 and 1000.")
    if not 1 <= rate <= 1000:
        raise MappingError("Rate must be between 1 and 1000 packets per second.")
    return rate


def port_risk(port, service: str = "", tunnel: str = "") -> tuple[str, str]:
    try:
        number = int(port)
    except (TypeError, ValueError):
        return "Info", "Other open service"
    name = str(service or "").strip().lower()
    if number in HIGH_RISK_PORTS:
        return "High", f"Exposed {HIGH_RISK_PORTS[number]} port"
    if name in HIGH_RISK_SERVICES:
        return "High", f"Exposed {name} service"
    if number in MEDIUM_RISK_PORTS:
        return "Medium", f"Administration, mail or alternate web port {number}"
    if name in MEDIUM_RISK_SERVICES:
        return "Medium", f"Exposed {name} service"
    if number in (80, 443) or "http" in name:
        return "Low", "Standard web service"
    return "Info", "Other open service"


def service_web_scheme(port, service: str = "", tunnel: str = "") -> str:
    try:
        number = int(port)
    except (TypeError, ValueError):
        return ""
    name = str(service or "").strip().lower()
    tun = str(tunnel or "").strip().lower()
    is_web = "http" in name or number in WEB_PORTS or tun == "ssl"
    if not is_web:
        return ""
    if tun in ("ssl", "tls") or "https" in name or number in HTTPS_PORTS:
        return "https"
    if "http" in name or number in WEB_PORTS:
        return "http"
    return ""


def _service_row(ip, port, protocol, service_el, risk, reason, tls_names):
    attrs = service_el.attrib if service_el is not None else {}
    return {
        "ip": str(ip),
        "port": int(port),
        "protocol": str(protocol or "tcp"),
        "service": str(attrs.get("name") or ""),
        "product": str(attrs.get("product") or ""),
        "version": str(attrs.get("version") or ""),
        "extra": str(attrs.get("extrainfo") or ""),
        "tunnel": str(attrs.get("tunnel") or ""),
        "risk": risk,
        "risk_reason": reason,
        "tls_names": sorted(set(tls_names or [])),
    }


def parse_ssl_cert_names(port_node) -> list[str]:
    names: list[str] = []
    for script in port_node.findall("./script"):
        if script.get("id") != "ssl-cert":
            continue
        text = script.get("output", "") or ""
        for raw in re.findall(r"DNS:([A-Za-z0-9*._-]+)", text):
            name = clean_hostname(raw)
            if name and name not in names:
                names.append(name)
        for element in script.iter("elem"):
            if element.get("key") == "commonName":
                name = clean_hostname(element.text or "")
                if name and name not in names:
                    names.append(name)
    return names


def parse_nmap_xml(xml_path, endpoints) -> list[dict]:
    root = ET.parse(str(xml_path)).getroot()
    rows: dict[tuple[str, int], dict] = {}
    endpoint_set = {(str(ip), int(port)) for ip, port in endpoints}
    for host in root.findall("./host"):
        address = host.find("./address[@addrtype='ipv4']")
        if address is None:
            continue
        ip = str(address.get("addr") or "").strip()
        for node in host.findall("./ports/port"):
            state = node.find("./state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port = int(node.get("portid", "0"))
            except (TypeError, ValueError):
                continue
            if (ip, port) not in endpoint_set:
                continue
            service_el = node.find("./service")
            service_name = service_el.get("name", "") if service_el is not None else ""
            tunnel = service_el.get("tunnel", "") if service_el is not None else ""
            risk, reason = port_risk(port, service_name, tunnel)
            rows[(ip, port)] = _service_row(
                ip, port, node.get("protocol") or "tcp", service_el,
                risk, reason, parse_ssl_cert_names(node),
            )
    # Keep ports that Naabu saw open even when Nmap could not identify them.
    for ip, port in sorted(endpoint_set):
        if (ip, port) in rows:
            continue
        risk, reason = port_risk(port)
        rows[(ip, port)] = {
            "ip": ip, "port": port, "protocol": "tcp", "service": "",
            "product": "", "version": "", "extra": "", "tunnel": "",
            "risk": risk,
            "risk_reason": reason + " (observed open by Naabu; Nmap could not identify the service)",
            "tls_names": [],
        }
    return sorted(
        rows.values(),
        key=lambda row: (-RISK_ORDER.get(row["risk"], 0), ip_sort_key(row["ip"]), row["port"]),
    )


def scan_services_active(ips, ports="top100", rate=300, progress=None,
                         timeout: int = 1800, max_services: int = 3000) -> list[dict]:
    """Run Naabu for open ports and Nmap -sV/ssl-cert on the discovered ports."""
    def report(fraction):
        if progress is not None:
            try:
                progress(max(0.0, min(1.0, float(fraction))))
            except Exception:
                pass

    for tool in ("naabu", "nmap"):
        if not shutil.which(tool):
            raise RuntimeError(f"{tool} is not installed or not on PATH; active service discovery is unavailable")
    port_args, _ = parse_ports(ports)
    rate_value = validate_rate(rate)
    targets = sorted({str(ip) for ip in ips}, key=ip_sort_key)
    if not targets:
        return []
    target_set = set(targets)

    with tempfile.TemporaryDirectory(prefix="asn_mapper_") as directory:
        tmp = Path(directory)
        ip_file = tmp / "ips.txt"
        ip_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
        naabu_out = tmp / "naabu.txt"
        report(0.05)
        try:
            subprocess.run(
                [
                    "naabu", "-list", str(ip_file), *port_args,
                    "-rate", str(rate_value), "-silent", "-o", str(naabu_out),
                ],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("naabu is not installed or not on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Naabu timed out after {timeout}s") from exc

        endpoints = set()
        if naabu_out.exists():
            for line in naabu_out.read_text(encoding="utf-8", errors="replace").splitlines():
                text = line.strip()
                if not text:
                    continue
                try:
                    ip_text, port_text = text.rsplit(":", 1)
                    ip = ipaddress.ip_address(ip_text.strip())
                    port = int(port_text.strip())
                except ValueError:
                    continue
                if str(ip) not in target_set or not 1 <= port <= 65535:
                    continue
                endpoints.add((str(ip), port))

        if not endpoints:
            report(1.0)
            return []

        # Bound the Nmap stage; keep the riskiest and lowest addresses first.
        ordered = sorted(
            endpoints,
            key=lambda item: (-RISK_ORDER.get(port_risk(item[1])[0], 0), ip_sort_key(item[0]), item[1]),
        )
        if max_services and len(ordered) > max_services:
            ordered = ordered[:max_services]
        endpoints = set(ordered)
        report(0.45)

        hosts = sorted({ip for ip, _ in endpoints}, key=ip_sort_key)
        hosts_file = tmp / "hosts.txt"
        hosts_file.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        ports_csv = ",".join(str(port) for port in sorted({port for _, port in endpoints}))
        xml_file = tmp / "nmap.xml"
        try:
            subprocess.run(
                [
                    "nmap", "-iL", str(hosts_file), "-p", ports_csv,
                    "-Pn", "-n", "-sV", "--version-light",
                    "--script", "ssl-cert", "--open", "-T3",
                    "-oX", str(xml_file),
                ],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("nmap is not installed or not on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Nmap timed out after {timeout}s") from exc

        if not xml_file.exists():
            raise RuntimeError("Nmap did not produce an XML report")
        report(0.9)
        rows = parse_nmap_xml(xml_file, endpoints)
        report(1.0)
        return rows


# -- job execution ----------------------------------------------------------

def _dedupe(values):
    result = []
    seen = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def run_mapping_job(params, *, dns_factory=None, subfinder=None,
                    active_scanner=None, log=None, progress=None) -> dict:
    """Run one mapping job and return the JSON-serialisable result document."""
    dns_factory = dns_factory or DnsClient
    subfinder = subfinder or subfinder_lookup
    active_scanner = active_scanner or scan_services_active

    logs: list[dict] = []

    def add_log(message: str) -> None:
        entry = {"ts": now_iso(), "message": str(message)}
        logs.append(entry)
        if log is not None:
            try:
                log(entry["message"])
            except Exception:
                pass

    def report(pct, stage=None) -> None:
        if progress is not None:
            try:
                progress(max(0, min(100, int(pct))), stage)
            except Exception:
                pass

    target_domains = _dedupe(
        name for name in (clean_hostname(d) for d in (params.get("domains") or [])) if name
    )
    target_networks = _to_networks(params.get("networks") or [])
    scope_domains = _dedupe(
        name for name in (clean_hostname(d) for d in (params.get("scope_domains") or [])) if name
    )
    scope_networks = _to_networks(params.get("scope_networks") or [])
    seeds = _dedupe(
        name for name in (clean_hostname(s) for s in (params.get("seeds") or [])) if name
    )
    active_requested = bool(params.get("active_scan"))
    passive_requested = bool(params.get("passive_subdomains", True))
    ports_label = str(params.get("ports") or "top100").strip().lower() or "top100"
    parse_ports(ports_label)  # validate before doing any work
    rate = validate_rate(params.get("rate") or 300)
    dns_servers = parse_dns_servers(params.get("dns_servers") or IRANIAN_DNS_SERVERS)
    max_ips = int(params.get("max_ips") or 4096)
    max_active_ips = int(params.get("max_active_ips") or 1024)
    max_hostnames = int(params.get("max_hostnames") or 1000)
    workers = max(1, int(params.get("workers") or 16))

    report(3, "Preparing targets")
    range_ips = expand_networks(target_networks, limit=max_ips) if target_networks else []
    if target_networks:
        add_log(
            f"[*] Reverse-resolving {len(range_ips)} address(es) across "
            f"{len(target_networks)} target range(s) through Iranian DNS."
        )
    if target_domains:
        add_log("[*] Target root domains: " + ", ".join(target_domains))
    if not range_ips and target_domains:
        add_log("[*] No IP ranges targeted: active service discovery covers only in-scope IPs resolved from DNS.")

    client = dns_factory(dns_servers)

    hostnames: dict[str, dict] = {}
    ip_records: dict[str, dict] = {}
    edge_sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    dns_confirmed: set[tuple[str, str]] = set()
    resolved_names: set[str] = set()

    def add_hostname(name: str, source: str | None = None) -> dict:
        record = hostnames.get(name)
        if record is None:
            record = {"name": name, "sources": set(), "ips": set(), "cname": set(), "ptr": False}
            hostnames[name] = record
        if source:
            record["sources"].add(source)
        return record

    def add_ip(ip: str) -> dict:
        record = ip_records.get(ip)
        if record is None:
            record = {"ip": ip, "ptr": set(), "hostnames": set()}
            ip_records[ip] = record
        return record

    def link(name: str, ip: str, source: str, confirmed: bool = False) -> None:
        host = add_hostname(name)
        address = add_ip(ip)
        host["ips"].add(address["ip"])
        address["hostnames"].add(host["name"])
        edge_sources[(host["name"], address["ip"])].add(source)
        if confirmed:
            dns_confirmed.add((host["name"], address["ip"]))

    # -- 1. PTR sweep of the targeted IP ranges ----------------------------
    if range_ips:
        report(10, "Reverse DNS (PTR)")
        def one_ptr(ip):
            try:
                return ip, ptr_names(client, ip)
            except Exception:
                return ip, []
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(range_ips)))) as pool:
            ptr_results = dict(pool.map(one_ptr, range_ips))
        ptr_found = 0
        ptr_answered = 0
        for ip, names in ptr_results.items():
            if names:
                ptr_answered += 1
            for name in names:
                record = add_hostname(name, "ptr")
                record["ptr"] = True
                add_ip(ip)["ptr"].add(name)
                link(name, ip, "ptr", confirmed=False)
                ptr_found += 1
        add_log(
            f"[+] PTR lookup returned {ptr_found} name(s) for {ptr_answered} address(es)."
        )

    # -- 2. Candidate hostnames for targeted root domains ------------------
    candidate_sources: dict[str, set[str]] = defaultdict(set)
    for domain in target_domains:
        candidate_sources[domain].add("root")
        candidate_sources["www." + domain].add("common")
    for seed in seeds:
        candidate_sources[seed].add("seed")

    def resolve_names(names) -> None:
        pending = [name for name in _dedupe(names) if name not in resolved_names]
        if not pending:
            return
        def one(name):
            try:
                return name, forward_records(client, name)
            except Exception:
                return name, {"a": [], "cname": []}
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(pending)))) as pool:
            results = list(pool.map(one, pending))
        for name, records in results:
            resolved_names.add(name)
            record = add_hostname(name)
            for target in records.get("cname") or []:
                record["cname"].add(target)
            for ip in records.get("a") or []:
                link(name, ip, "forward", confirmed=True)

    if passive_requested and target_domains:
        report(20, "Passive subdomain discovery")
        for domain in target_domains:
            try:
                found = subfinder(domain) or []
            except Exception as exc:
                add_log(f"[!] Passive enumeration skipped for {domain}: {exc}")
                continue
            added = 0
            for raw in found:
                name = clean_hostname(raw)
                if not name or not domain_within_domain(name, domain):
                    continue
                if name not in candidate_sources:
                    added += 1
                candidate_sources[name].add("subfinder")
            add_log(f"[+] Passive enumeration for {domain}: {added} new hostname(s).")

    handled = 0
    for name in list(candidate_sources):
        if handled >= max_hostnames:
            add_log(f"[!] Hostname cap reached ({max_hostnames}); remaining candidates were skipped.")
            break
        record = add_hostname(name)
        record["sources"].update(candidate_sources[name])
        handled += 1

    # -- 3. Forward DNS for every hostname seen so far ---------------------
    if hostnames:
        report(35, "Forward DNS resolution")
        add_log(f"[*] Resolving {len(hostnames)} hostname(s) through Iranian DNS.")
        resolve_names(list(hostnames))
        add_log(
            f"[+] Forward DNS produced {len(ip_records)} unique IPv4 address(es) "
            f"from {len(resolved_names)} hostname(s)."
        )

    # -- 4. Optional active service discovery ------------------------------
    active_info = {
        "requested": active_requested,
        "ran": False,
        "scanned_ips": 0,
        "endpoints": 0,
        "dropped": 0,
        "error": "",
        "ports": ports_label,
        "rate": rate,
        "target_basis": "",
    }
    services_raw: list[dict] = []
    active_targets: list[str] = []
    if active_requested:
        def in_scope_ip(ip):
            return ip_in_networks(ip, scope_networks)

        if range_ips:
            active_targets = [ip for ip in range_ips if in_scope_ip(ip)]
            active_info["target_basis"] = "target IP ranges"
        else:
            active_targets = sorted(
                {ip for ip in ip_records if in_scope_ip(ip)}, key=ip_sort_key
            )
            active_info["target_basis"] = "in-scope IPs resolved from DNS"
        if not active_targets:
            active_info["error"] = "No in-scope IPv4 addresses were available for active service discovery."
            add_log("[!] " + active_info["error"])
        elif len(active_targets) > max_active_ips:
            active_info["error"] = (
                f"Active scan skipped: {len(active_targets)} addresses exceed the limit of "
                f"{max_active_ips}. Narrow the target ranges."
            )
            add_log("[!] " + active_info["error"])
        else:
            report(55, "Active service discovery (Naabu + Nmap)")
            def scan_progress(fraction):
                report(55 + int(max(0.0, min(1.0, float(fraction))) * 28), "Active service discovery (Naabu + Nmap)")
            try:
                services_raw = active_scanner(list(active_targets), ports_label, rate, scan_progress) or []
            except Exception as exc:
                active_info["error"] = str(exc)
                add_log(f"[!] Active service discovery failed: {exc}")
                services_raw = []
            else:
                active_info["ran"] = True
                active_info["scanned_ips"] = len(active_targets)
                add_log(
                    f"[+] Active service discovery targeted {len(active_targets)} in-scope "
                    f"address(es) ({ports_label}, rate {rate})."
                )

    services: list[dict] = []
    cert_names: set[str] = set()
    seen_endpoints: set[tuple[str, int]] = set()
    active_set = set(active_targets)
    for row in services_raw:
        ip = str(row.get("ip") or "").strip()
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            active_info["dropped"] += 1
            continue
        if ip not in active_set or not ip_in_networks(ip, scope_networks) or not 1 <= port <= 65535:
            active_info["dropped"] += 1
            continue
        if (ip, port) in seen_endpoints:
            continue
        seen_endpoints.add((ip, port))
        service_name = str(row.get("service") or "").strip()
        tunnel = str(row.get("tunnel") or "").strip()
        computed_risk, computed_reason = port_risk(port, service_name, tunnel)
        risk = str(row.get("risk") or computed_risk)
        if risk not in RISK_ORDER:
            risk = computed_risk
        reason = str(row.get("risk_reason") or computed_reason)
        tls_names = []
        for raw_name in row.get("tls_names") or []:
            name = clean_hostname(raw_name)
            if name and name not in tls_names:
                tls_names.append(name)
                cert_names.add(name)
        services.append({
            "ip": ip, "port": port,
            "protocol": str(row.get("protocol") or "tcp"),
            "service": service_name,
            "product": str(row.get("product") or ""),
            "version": str(row.get("version") or ""),
            "extra": str(row.get("extra") or ""),
            "tunnel": tunnel,
            "risk": risk, "risk_reason": reason,
            "tls_names": sorted(tls_names),
            "urls": [],
        })
        add_ip(ip)
        for name in tls_names:
            add_hostname(name, "tls-cert")
            link(name, ip, "tls-cert", confirmed=False)

    if active_info["dropped"]:
        add_log(
            f"[!] Dropped {active_info['dropped']} active-scan row(s) outside the authorized scope."
        )
    if active_requested and active_info["ran"] and not services:
        add_log("[*] Active service discovery returned no open endpoints.")
    if cert_names:
        report(86, "Resolving TLS certificate names")
        slots = max(0, max_hostnames - len(resolved_names))
        to_resolve = []
        for name in sorted(cert_names):
            if name in resolved_names:
                continue
            if slots <= 0:
                add_log(f"[!] Hostname cap reached ({max_hostnames}); extra TLS names were not resolved.")
                break
            to_resolve.append(name)
            slots -= 1
        resolve_names(to_resolve)

    services.sort(key=lambda item: (-RISK_ORDER.get(item["risk"], 0), ip_sort_key(item["ip"]), item["port"]))
    active_info["endpoints"] = len(services)

    # -- 5. Hostnames, IPs, URLs -------------------------------------------
    report(90, "Building URLs and graph")

    def match_root(name: str) -> tuple[str, bool]:
        best = ""
        for root in target_domains:
            if domain_within_domain(name, root) and len(root) > len(best):
                best = root
        if best:
            return best, True
        for root in scope_domains:
            if domain_within_domain(name, root) and len(root) > len(best):
                best = root
        if best:
            return best, True
        return (apex_of(name) or name), False

    hostnames_by_ip: dict[str, set[str]] = defaultdict(set)
    for name, record in hostnames.items():
        for ip in record["ips"]:
            hostnames_by_ip[ip].add(name)

    url_map: dict[str, dict] = {}

    def add_url(url: str, ip: str, source: str, scheme: str, host: str,
                port, observed: bool) -> dict:
        entry = url_map.get(url)
        if entry is None:
            entry = {
                "url": url, "scheme": scheme, "host": host, "port": port,
                "ips": set(), "sources": set(), "observed": False,
            }
            url_map[url] = entry
        entry["ips"].add(ip)
        entry["sources"].add(source)
        entry["observed"] = entry["observed"] or observed
        return entry

    def make_url(scheme: str, host: str, port) -> tuple[str, int | None]:
        default_port = 80 if scheme == "http" else 443
        if port is None or int(port) == default_port:
            return f"{scheme}://{host}", None
        return f"{scheme}://{host}:{int(port)}", int(port)

    for service in services:
        scheme = service_web_scheme(service["port"], service["service"], service["tunnel"])
        if not scheme:
            continue
        targets = sorted(hostnames_by_ip.get(service["ip"], ()))
        hosts_for_url = targets if targets else [service["ip"]]
        for host in hosts_for_url:
            url, effective_port = make_url(scheme, host, service["port"])
            add_url(url, service["ip"], "observed", scheme, host, effective_port, True)
            service["urls"].append(url)

    for name in sorted(hostnames):
        record = hostnames[name]
        for ip in record["ips"]:
            for scheme in ("http", "https"):
                url, _ = make_url(scheme, name, None)
                add_url(url, ip, "dns", scheme, name, None, False)

    url_rows = []
    for url in sorted(url_map.values(), key=lambda item: (not item["observed"], item["url"])):
        url_rows.append({
            "url": url["url"], "scheme": url["scheme"], "host": url["host"],
            "port": url["port"], "observed": bool(url["observed"]),
            "ips": sorted(url["ips"], key=ip_sort_key),
            "sources": sorted(url["sources"]),
        })
    ip_urls: dict[str, list[str]] = defaultdict(list)
    for row in url_rows:
        for ip in row["ips"]:
            ip_urls[ip].append(row["url"])
    host_urls: dict[str, list[str]] = defaultdict(list)
    for row in url_rows:
        host_urls[row["host"]].append(row["url"])
    for service in services:
        service["urls"] = sorted(set(service["urls"]))

    hostname_rows = []
    for name in sorted(hostnames):
        record = hostnames[name]
        root, authorized = match_root(name)
        ips_sorted = sorted(record["ips"], key=ip_sort_key)
        in_scope = bool(
            authorized or any(ip_in_networks(ip, scope_networks) for ip in ips_sorted)
        )
        record["root"] = root
        record["domain_authorized"] = authorized
        record["in_scope"] = in_scope
        hostname_rows.append({
            "name": name,
            "domain": root,
            "domain_authorized": authorized,
            "in_scope": in_scope,
            "sources": sorted(record["sources"]),
            "ptr": bool(record["ptr"]),
            "ips": ips_sorted,
            "cname": sorted(record["cname"]),
            "urls": sorted(set(host_urls.get(name, []))),
            "url_count": len(set(host_urls.get(name, []))),
        })

    services_by_ip: dict[str, list[dict]] = defaultdict(list)
    for service in services:
        services_by_ip[service["ip"]].append(service)

    ip_rows = []
    for ip in sorted(ip_records, key=ip_sort_key):
        record = ip_records[ip]
        ip_services = services_by_ip.get(ip, [])
        risk = ""
        if ip_services:
            risk = max(ip_services, key=lambda item: RISK_ORDER.get(item["risk"], 0))["risk"]
        urls = sorted(set(ip_urls.get(ip, [])))
        ip_rows.append({
            "ip": ip,
            "in_scope": ip_in_networks(ip, scope_networks),
            "authorized": ip_in_networks(ip, scope_networks),
            "in_range": bool(target_networks) and ip_in_networks(ip, target_networks),
            "ptr_names": sorted(record["ptr"]),
            "hostnames": sorted(record["hostnames"]),
            "ports": sorted({service["port"] for service in ip_services}),
            "service_count": len(ip_services),
            "risk": risk,
            "urls": urls,
        })
    ip_row_map = {row["ip"]: row for row in ip_rows}

    domain_summary: dict[str, dict] = {}
    for row in hostname_rows:
        entry = domain_summary.setdefault(
            row["domain"],
            {"name": row["domain"], "authorized": bool(row["domain_authorized"]),
             "hostnames": 0, "ips": set()},
        )
        entry["authorized"] = entry["authorized"] or bool(row["domain_authorized"])
        entry["hostnames"] += 1
        entry["ips"].update(row["ips"])
    domain_rows = [
        {
            "name": entry["name"],
            "authorized": bool(entry["authorized"]),
            "in_scope": bool(entry["authorized"]),
            "hostname_count": entry["hostnames"],
            "ip_count": len(entry["ips"]),
        }
        for entry in sorted(domain_summary.values(), key=lambda item: item["name"])
    ]

    # -- 6. Graph model -----------------------------------------------------
    nodes = []
    edges = []
    for domain in domain_rows:
        nodes.append({
            "id": f"domain:{domain['name']}", "type": "domain", "label": domain["name"],
            "in_scope": domain["authorized"], "authorized": domain["authorized"],
            "hostname_count": domain["hostname_count"], "ip_count": domain["ip_count"],
        })
    for row in hostname_rows:
        nodes.append({
            "id": f"hostname:{row['name']}", "type": "hostname", "label": row["name"],
            "in_scope": row["in_scope"], "domain": row["domain"],
            "ips": row["ips"], "sources": row["sources"], "ptr": row["ptr"],
            "url_count": row["url_count"], "cname": row["cname"],
        })
        edges.append({
            "source": f"domain:{row['domain']}", "target": f"hostname:{row['name']}",
            "kind": "contains", "sources": ["domain"], "confirmed": True,
        })
    for row in ip_rows:
        nodes.append({
            "id": f"ip:{row['ip']}", "type": "ip", "label": row["ip"],
            "in_scope": row["in_scope"], "in_range": row["in_range"],
            "hostnames": row["hostnames"], "ptr_names": row["ptr_names"],
            "ports": row["ports"], "service_count": row["service_count"],
            "risk": row["risk"], "url_count": len(row["urls"]),
        })
    for (name, ip), sources in sorted(edge_sources.items()):
        if name not in hostnames or ip not in ip_records:
            continue
        edges.append({
            "source": f"hostname:{name}", "target": f"ip:{ip}",
            "kind": "dns", "sources": sorted(sources),
            "confirmed": (name, ip) in dns_confirmed,
        })
    for service in services:
        nodes.append({
            "id": f"service:{service['ip']}:{service['port']}", "type": "service",
            "label": f"{service['port']}/{service['service'] or 'open'}",
            "in_scope": ip_row_map[service["ip"]]["in_scope"],
            "ip": service["ip"], "port": service["port"],
            "service": service["service"], "product": service["product"],
            "version": service["version"], "risk": service["risk"],
            "risk_reason": service["risk_reason"],
            "tls_names": service["tls_names"], "url_count": len(service["urls"]),
        })
        edges.append({
            "source": f"ip:{service['ip']}",
            "target": f"service:{service['ip']}:{service['port']}",
            "kind": "exposes", "sources": ["naabu", "nmap"], "confirmed": True,
        })

    risk_counts = {
        name: sum(1 for service in services if service["risk"] == name)
        for name in ("High", "Medium", "Low", "Info")
    }
    stats = client.stats() if hasattr(client, "stats") else {}
    counts = {
        "domains": len(domain_rows),
        "authorized_domains": sum(1 for row in domain_rows if row["authorized"]),
        "hostnames": len(hostname_rows),
        "in_scope_hostnames": sum(1 for row in hostname_rows if row["in_scope"]),
        "external_hostnames": sum(1 for row in hostname_rows if not row["in_scope"]),
        "ips": len(ip_rows),
        "in_scope_ips": sum(1 for row in ip_rows if row["in_scope"]),
        "external_ips": sum(1 for row in ip_rows if not row["in_scope"]),
        "range_addresses": len(range_ips),
        "services": len(services),
        "open_ips": len(services_by_ip),
        "urls": len(url_rows),
        "observed_urls": sum(1 for row in url_rows if row["observed"]),
        "dns_queries": int(stats.get("queries") or 0),
        "dns_failures": int(stats.get("failures") or 0),
        "graph_nodes": len(nodes),
        "graph_edges": len(edges),
    }

    report(100, "Done")
    return {
        "generated_at": now_iso(),
        "engine": "asn-recon-mapper-v1",
        "params": {
            "domains": target_domains,
            "cidrs": [str(network) for network in target_networks],
            "seeds": seeds,
            "active_scan": active_requested,
            "passive_subdomains": passive_requested,
            "ports": ports_label,
            "rate": rate,
            "dns_servers": dns_servers,
            "max_ips": max_ips,
            "max_active_ips": max_active_ips,
            "max_hostnames": max_hostnames,
        },
        "dns": {
            "servers": dns_server_rows(dns_servers),
            "queries": int(stats.get("queries") or 0),
            "failures": int(stats.get("failures") or 0),
        },
        "counts": counts,
        "risk": risk_counts,
        "active": active_info,
        "domains": domain_rows,
        "hostnames": hostname_rows,
        "ips": ip_rows,
        "services": services,
        "urls": url_rows,
        "graph": {
            "nodes": nodes, "edges": edges,
            "node_counts": {
                kind: sum(1 for node in nodes if node["type"] == kind)
                for kind in ("domain", "hostname", "ip", "service")
            },
        },
        "log": logs,
    }


# -- CSV exports ------------------------------------------------------------

EXPORT_COLUMNS = {
    "hostnames": [
        "Hostname", "Domain", "In_Scope", "Sources", "PTR", "IPs", "CNAME", "URLs",
    ],
    "ips": [
        "IP", "In_Scope", "In_Target_Ranges", "PTR_Names", "Hostnames",
        "Open_Ports", "Service_Count", "Risk", "URLs",
    ],
    "services": [
        "IP", "Port", "Protocol", "Service", "Product", "Version",
        "Risk", "Risk_Reason", "TLS_Names", "URLs",
    ],
    "urls": ["URL", "Scheme", "Host", "Port", "Observed", "IPs", "Sources"],
}


def export_csv(result: dict, kind: str) -> tuple[str, str]:
    """Return ``(filename, csv_text)`` for one result table."""
    kind = str(kind or "").strip().lower()
    if kind not in EXPORT_COLUMNS:
        raise ValueError(f"Unknown export kind: {kind}")
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS[kind])
    if kind == "hostnames":
        for row in result.get("hostnames") or []:
            writer.writerow([
                row.get("name", ""), row.get("domain", ""),
                "yes" if row.get("in_scope") else "no",
                "; ".join(row.get("sources") or []),
                "yes" if row.get("ptr") else "no",
                "; ".join(row.get("ips") or []),
                "; ".join(row.get("cname") or []),
                "; ".join(row.get("urls") or []),
            ])
    elif kind == "ips":
        for row in result.get("ips") or []:
            writer.writerow([
                row.get("ip", ""),
                "yes" if row.get("in_scope") else "no",
                "yes" if row.get("in_range") else "no",
                "; ".join(row.get("ptr_names") or []),
                "; ".join(row.get("hostnames") or []),
                "; ".join(str(port) for port in row.get("ports") or []),
                row.get("service_count", 0), row.get("risk", ""),
                "; ".join(row.get("urls") or []),
            ])
    elif kind == "services":
        for row in result.get("services") or []:
            writer.writerow([
                row.get("ip", ""), row.get("port", ""), row.get("protocol", ""),
                row.get("service", ""), row.get("product", ""), row.get("version", ""),
                row.get("risk", ""), row.get("risk_reason", ""),
                "; ".join(row.get("tls_names") or []),
                "; ".join(row.get("urls") or []),
            ])
    else:
        for row in result.get("urls") or []:
            writer.writerow([
                row.get("url", ""), row.get("scheme", ""), row.get("host", ""),
                row.get("port") or "",
                "yes" if row.get("observed") else "no",
                "; ".join(row.get("ips") or []),
                "; ".join(row.get("sources") or []),
            ])
    return f"mapper_{kind}.csv", output.getvalue()


__all__ = [
    "DNS_SERVER_LABELS", "EXPORT_COLUMNS", "IRANIAN_DNS_SERVERS", "MappingError",
    "RISK_ORDER", "DnsClient", "apex_of", "clean_hostname", "count_addresses",
    "dns_server_rows", "domain_in_roots", "domain_within_domain", "expand_networks",
    "export_csv", "forward_records", "ip_in_networks", "ip_sort_key", "now_iso",
    "parse_cidr_list", "parse_dns_servers", "parse_domain_list", "parse_ports",
    "port_risk", "ptr_names", "resolve_targets", "run_mapping_job",
    "scan_services_active", "service_web_scheme", "split_terms",
    "subfinder_lookup", "validate_rate",
]
