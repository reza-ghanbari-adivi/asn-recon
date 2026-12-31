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

FINDING_SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
FINDING_SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}
VULN_ENGINES = ("nuclei", "nmap")
DEFAULT_VULN_ENGINES = ("nuclei", "nmap")

# Exposure review rules for observed services. These are heuristics derived
# from the port/service pair; they are review leads, not exploit results.
PORT_SERVICE_TOKENS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 110: "pop3",
    111: "rpcbind", 139: "smb", 143: "imap", 161: "snmp", 389: "ldap",
    445: "smb", 636: "ldaps", 873: "rsync", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2181: "zookeeper", 2375: "docker", 2376: "docker",
    2379: "etcd", 2380: "etcd", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 5984: "couchdb", 5985: "winrm",
    5986: "winrm", 6379: "redis", 6443: "kubernetes", 8009: "ajp",
    8200: "vault", 8500: "consul", 9042: "cassandra", 9092: "kafka",
    9200: "elasticsearch", 9300: "elasticsearch", 10250: "kubelet",
    10255: "kubelet", 11211: "memcached", 15672: "rabbitmq",
    27017: "mongodb", 27018: "mongodb",
}

SERVICE_TOKEN_ALIASES = {
    "ftp": "ftp", "telnet": "telnet", "rpcbind": "rpcbind", "nfs": "nfs",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "netbios-ns": "smb",
    "smb": "smb", "ldap": "ldap", "ldaps": "ldaps", "rsync": "rsync",
    "ms-sql-s": "mssql", "oracle-tns": "oracle", "docker": "docker",
    "etcd": "etcd", "mysql": "mysql", "ms-wbt-server": "rdp", "rdp": "rdp",
    "postgresql": "postgresql", "vnc": "vnc", "wsman": "winrm",
    "winrm": "winrm", "redis": "redis", "kubernetes": "kubernetes",
    "kubelet": "kubelet", "ajp13": "ajp", "elasticsearch": "elasticsearch",
    "memcached": "memcached", "mongodb": "mongodb", "zookeeper": "zookeeper",
    "couchdb": "couchdb", "consul": "consul", "vault": "vault",
    "cassandra": "cassandra", "kafka": "kafka", "rabbitmq": "rabbitmq",
    "amqp": "rabbitmq", "ssh": "ssh", "smtp": "smtp", "domain": "dns",
    "pop3": "pop3", "imap": "imap", "snmp": "snmp",
}

# token -> (severity, title, category, impact, recommendation)
EXPOSURE_FINDINGS = {
    "ftp": ("High", "FTP service exposed", "Exposed file sharing",
            "FTP sends credentials and data in clear text.",
            "Use SFTP/FTPS or restrict FTP to trusted management networks; disable it if unused."),
    "ssh": ("Medium", "SSH service exposed", "Exposed remote access",
            "SSH is reachable from the scanned address space.",
            "Restrict SSH to trusted management networks, disable password authentication and monitor for brute force."),
    "telnet": ("High", "Telnet service exposed", "Exposed remote access",
               "Telnet provides unencrypted remote administration.",
               "Disable Telnet and use SSH from trusted networks."),
    "smtp": ("Medium", "SMTP service exposed", "Exposed mail/DNS",
             "Mail submission/relay is reachable from the scanned address space.",
             "Restrict relaying, require TLS and disable open relay behaviour."),
    "dns": ("Medium", "DNS service exposed", "Exposed mail/DNS",
            "A DNS server is reachable from the scanned address space.",
            "Restrict recursion to trusted clients and keep the resolver patched."),
    "pop3": ("Medium", "POP3 service exposed", "Exposed mail/DNS",
             "POP3 mail access is reachable from the scanned address space.",
             "Require POP3S/TLS and restrict access to trusted networks."),
    "imap": ("Medium", "IMAP service exposed", "Exposed mail/DNS",
             "IMAP mail access is reachable from the scanned address space.",
             "Require IMAPS/TLS and restrict access to trusted networks."),
    "snmp": ("Medium", "SNMP service exposed", "Exposed service",
             "SNMP is reachable and may expose device configuration or community strings.",
             "Disable SNMP if unused, use SNMPv3 and restrict access."),
    "smb": ("High", "SMB file sharing exposed", "Exposed file sharing",
            "SMB file sharing is reachable from the scanned address space.",
            "Restrict SMB to trusted networks, require signing and disable it if unused."),
    "ldap": ("Medium", "LDAP directory exposed", "Exposed directory",
             "LDAP is reachable; simple binds may traverse the network unprotected.",
             "Restrict LDAP, require LDAPS/StartTLS and enforce strong authentication."),
    "ldaps": ("Medium", "LDAPS directory exposed", "Exposed directory",
              "LDAPS is reachable from the scanned address space.",
              "Restrict LDAPS to trusted networks."),
    "rsync": ("Medium", "rsync service exposed", "Exposed file sharing",
              "The rsync daemon is reachable from the scanned address space.",
              "Restrict rsync to trusted hosts or use rsync over SSH with authentication."),
    "mssql": ("High", "Microsoft SQL Server exposed", "Exposed database",
              "SQL Server is reachable from the scanned address space.",
              "Restrict SQL Server to trusted hosts and enforce strong authentication."),
    "oracle": ("High", "Oracle TNS listener exposed", "Exposed database",
               "The Oracle database listener is reachable from the scanned address space.",
               "Restrict the listener, enforce strong authentication and keep it patched."),
    "nfs": ("Medium", "NFS service exposed", "Exposed file sharing",
            "NFS exports may be reachable from the scanned address space.",
            "Restrict NFS exports by host and use Kerberos or strong authentication."),
    "zookeeper": ("Medium", "ZooKeeper service exposed", "Exposed messaging",
                  "ZooKeeper is reachable; unauthenticated clients may read or modify cluster state.",
                  "Restrict ZooKeeper to trusted hosts and enable authentication."),
    "docker": ("High", "Docker Engine API exposed", "Exposed container/API",
               "The Docker API is reachable; unauthenticated access can allow container and host control.",
               "Disable remote Docker API access or protect it with mutual TLS and network controls."),
    "etcd": ("High", "etcd service exposed", "Exposed container/API",
             "etcd is reachable; unauthenticated clients could read or modify cluster data.",
             "Restrict etcd to control-plane networks and enable client TLS."),
    "mysql": ("High", "MySQL service exposed", "Exposed database",
              "MySQL is reachable from the scanned address space.",
              "Restrict MySQL to application hosts and require strong credentials and TLS."),
    "rdp": ("High", "RDP service exposed", "Exposed remote access",
            "Remote Desktop is reachable from the scanned address space.",
            "Restrict RDP to VPN/bastion hosts and enforce MFA and account lockout."),
    "postgresql": ("High", "PostgreSQL service exposed", "Exposed database",
                   "PostgreSQL is reachable from the scanned address space.",
                   "Restrict PostgreSQL to application hosts and require strong authentication."),
    "vnc": ("High", "VNC service exposed", "Exposed remote access",
            "VNC remote desktop is reachable from the scanned address space.",
            "Restrict VNC to trusted networks and require strong authentication."),
    "couchdb": ("High", "CouchDB HTTP API exposed", "Exposed database",
                "CouchDB is reachable; open instances can expose or modify databases.",
                "Require authentication, bind to internal interfaces and restrict access."),
    "winrm": ("High", "WinRM service exposed", "Exposed remote access",
              "Windows Remote Management is reachable from the scanned address space.",
              "Restrict WinRM to trusted management networks."),
    "redis": ("High", "Redis service exposed", "Exposed database",
              "Redis is reachable; unauthenticated instances can expose or modify data.",
              "Require authentication, bind to internal interfaces and restrict network access."),
    "kubernetes": ("Medium", "Kubernetes API exposed", "Exposed container/API",
                   "The Kubernetes API server is reachable from the scanned address space.",
                   "Restrict API server access to trusted networks and require strong authentication."),
    "ajp": ("Medium", "AJP connector exposed", "Exposed service",
            "The AJP connector is reachable; AJP should not be exposed directly.",
            "Bind AJP to localhost or restrict access to the web server."),
    "vault": ("Medium", "Vault API exposed", "Exposed container/API",
              "The HashiCorp Vault API is reachable from the scanned address space.",
              "Restrict Vault to trusted networks and keep it behind an authenticated proxy."),
    "consul": ("Medium", "Consul service exposed", "Exposed container/API",
               "The Consul HTTP/API interface is reachable from the scanned address space.",
               "Restrict Consul to trusted networks and enable ACL tokens."),
    "cassandra": ("Medium", "Cassandra service exposed", "Exposed database",
                  "The Cassandra native protocol is reachable from the scanned address space.",
                  "Restrict Cassandra to application hosts and enable authentication."),
    "kafka": ("Medium", "Kafka service exposed", "Exposed messaging",
              "Kafka is reachable from the scanned address space.",
              "Restrict Kafka to trusted clients and enable authentication/TLS."),
    "elasticsearch": ("High", "Elasticsearch HTTP API exposed", "Exposed database",
                      "The Elasticsearch API is reachable from the scanned address range.",
                      "Require authentication, restrict API access to trusted hosts and keep it patched."),
    "kubelet": ("High", "Kubelet API exposed", "Exposed container/API",
                "The Kubelet API is reachable; anonymous access can expose pod and node information.",
                "Restrict Kubelet API access to the control plane and disable anonymous authentication."),
    "memcached": ("High", "Memcached service exposed", "Exposed database",
                  "Memcached is reachable; it has no authentication by design and can leak cached data.",
                  "Bind to loopback/internal interfaces and filter access."),
    "rabbitmq": ("Medium", "RabbitMQ management/AMQP exposed", "Exposed messaging",
                 "RabbitMQ management or AMQP is reachable from the scanned address space.",
                 "Restrict access to trusted networks and replace default credentials."),
    "mongodb": ("High", "MongoDB service exposed", "Exposed database",
                "MongoDB is reachable; unauthenticated databases expose data.",
                "Enable authentication, bind to internal interfaces and restrict access."),
}

# Title text observed by Nmap http-title -> review lead.
HTTP_TITLE_RULES = (
    ("phpinfo", "High", "Information disclosure", "phpinfo() page exposed",
     "phpinfo() can expose configuration, paths and secrets.",
     "Remove phpinfo() from reachable code."),
    ("tomcat manager", "High", "Exposed admin interface", "Apache Tomcat manager exposed",
     "The Tomcat manager is reachable and may allow application deployment.",
     "Restrict the Tomcat manager to trusted networks and require strong authentication."),
    ("manager app", "High", "Exposed admin interface", "Apache Tomcat manager exposed",
     "The Tomcat manager is reachable and may allow application deployment.",
     "Restrict the Tomcat manager to trusted networks and require strong authentication."),
    ("phpmyadmin", "Medium", "Exposed admin interface", "phpMyAdmin interface exposed",
     "The database administration interface is reachable over HTTP.",
     "Restrict phpMyAdmin to trusted networks or an authenticated proxy."),
    ("jenkins", "Medium", "Exposed admin interface", "Jenkins interface exposed",
     "A CI/CD administration interface is reachable.",
     "Restrict Jenkins to trusted networks and require strong authentication."),
    ("grafana", "Medium", "Exposed admin interface", "Grafana interface exposed",
     "A monitoring administration interface is reachable.",
     "Restrict Grafana to trusted networks and require strong authentication."),
    ("kibana", "Medium", "Exposed admin interface", "Kibana interface exposed",
     "A log analytics interface is reachable.",
     "Restrict Kibana to trusted networks and require strong authentication."),
    ("solr", "Medium", "Exposed admin interface", "Apache Solr interface exposed",
     "The Solr search administration interface is reachable.",
     "Restrict Solr to trusted networks and require strong authentication."),
    ("portainer", "Medium", "Exposed admin interface", "Portainer interface exposed",
     "A container management interface is reachable.",
     "Restrict Portainer to trusted networks and require strong authentication."),
    ("index of /", "Medium", "Directory listing", "Directory listing exposed",
     "Directory indexing can reveal files and application structure.",
     "Disable directory listing and remove unnecessary files from web roots."),
    ("welcome to nginx", "Low", "Default page", "Default nginx page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the default page with the intended site or return 404."),
    ("iis windows server", "Low", "Default page", "Default IIS page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the IIS default page and remove unused default bindings."),
    ("apache2 ubuntu default page", "Low", "Default page", "Default Apache page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the default page with the intended site or return 404."),
    ("apache2 debian default page", "Low", "Default page", "Default Apache page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the default page with the intended site or return 404."),
    ("test page for the apache http server", "Low", "Default page", "Default Apache page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the Apache test page and remove unused default virtual hosts."),
    ("apache tomcat", "Low", "Default page", "Default Apache Tomcat page exposed",
     "A default application server page indicates an unconfigured or placeholder application.",
     "Remove default/example applications and conceal version banners."),
    ("it works!", "Low", "Default page", "Default web server page exposed",
     "A default web server page indicates an unconfigured or placeholder virtual host.",
     "Replace the default page with the intended site or return 404."),
    ("whitelabel error page", "Low", "Information disclosure", "Spring Boot default error page exposed",
     "Framework error pages can reveal stack traces or application paths.",
     "Disable detailed error pages in production."),
    ("swagger", "Low", "Information disclosure", "API documentation interface exposed",
     "Interactive API documentation can reveal available endpoints.",
     "Restrict API documentation to trusted networks or authenticated users."),
)

# Version banners that are known-vulnerable candidates. Distributions often
# backport fixes, so these stay candidates until the build/patch level is confirmed.
VERSION_REVIEW_RULES = (
    {
        "products": ("vsftpd",), "version_re": r"^2\.3\.4(?:\D|$)",
        "severity": "High", "title": "vsftpd 2.3.4 backdoor candidate",
        "impact": "The 2.3.4 release is associated with a known backdoor (CVE-2011-2523).",
        "recommendation": "Verify the package source and upgrade vsftpd; do not rely on the banner alone.",
        "references": ["CVE-2011-2523"],
    },
    {
        "products": ("proftpd",), "version_re": r"^1\.3\.5(?:\D|$)",
        "severity": "High", "title": "ProFTPD 1.3.5 mod_copy candidate",
        "impact": "ProFTPD 1.3.5 may allow unauthenticated file copy through mod_copy (CVE-2015-3306).",
        "recommendation": "Verify the build and patch level, disable mod_copy if unused and upgrade ProFTPD.",
        "references": ["CVE-2015-3306"],
    },
    {
        "products": ("apache httpd", "apache"),
        "version_re": r"^2\.4\.(?:49|50)(?:\D|$)",
        "severity": "High",
        "title": "Apache httpd 2.4.49/2.4.50 path traversal/RCE candidate",
        "impact": "These releases are associated with path traversal and RCE issues (CVE-2021-41773, CVE-2021-42013).",
        "recommendation": "Upgrade Apache httpd and verify whether the server was patched downstream.",
        "references": ["CVE-2021-41773", "CVE-2021-42013"],
    },
    {
        "products": ("exim",), "version_re": r"^4\.(?:87|88|89|90|91)(?:\D|$)",
        "severity": "High", "title": "Exim 4.87-4.91 RCE candidate",
        "impact": "These Exim releases are associated with a remote command execution issue (CVE-2019-10149).",
        "recommendation": "Upgrade Exim and verify the package patch level.",
        "references": ["CVE-2019-10149"],
    },
)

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

    def parse(output) -> list[str]:
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        names: list[str] = []
        for line in str(output or "").splitlines():
            name = clean_hostname(line)
            if (
                name
                and domain_within_domain(name, domain)
                and name not in names
            ):
                names.append(name)
        return names

    try:
        completed = subprocess.run(
            [executable, "-d", domain, "-silent", "-max-time", "2"],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        # Keep whatever Subfinder already printed: a bounded preview lookup
        # can still show partial results instead of throwing everything away.
        names = parse(exc.stdout)
        if names:
            return names
        raise RuntimeError(f"subfinder timed out after {timeout}s for {domain}") from exc
    names = parse(completed.stdout)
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


def service_tokens(port, service: str = "") -> list[str]:
    """Return exposure-review tokens for a port/service pair."""
    tokens: list[str] = []
    try:
        number = int(port)
    except (TypeError, ValueError):
        number = 0
    token = PORT_SERVICE_TOKENS.get(number)
    if token:
        tokens.append(token)
    alias = SERVICE_TOKEN_ALIASES.get(str(service or "").strip().lower())
    if alias and alias not in tokens:
        tokens.append(alias)
    return tokens


def classify_service(port, service: str = "", tunnel: str = "") -> str:
    """Group an observed service for charts and assessment categories."""
    tokens = service_tokens(port, service)
    for token in tokens:
        rule = EXPOSURE_FINDINGS.get(token)
        if rule:
            return rule[2]
    if service_web_scheme(port, service, tunnel):
        return "Web"
    if str(service or "").strip().lower() in ("http", "https", "http-proxy", "http-alt", "https-alt"):
        return "Web"
    return "Other"


def _service_row(ip, port, protocol, service_el, risk, reason, tls_names,
                 tls_details=None, http_title=""):
    attrs = service_el.attrib if service_el is not None else {}
    details = tls_details or {}
    service_name = str(attrs.get("name") or "")
    tunnel = str(attrs.get("tunnel") or "")
    return {
        "ip": str(ip),
        "port": int(port),
        "protocol": str(protocol or "tcp"),
        "service": service_name,
        "product": str(attrs.get("product") or ""),
        "version": str(attrs.get("version") or ""),
        "extra": str(attrs.get("extrainfo") or ""),
        "tunnel": tunnel,
        "category": classify_service(port, service_name, tunnel),
        "http_title": str(http_title or ""),
        "risk": risk,
        "risk_reason": reason,
        "tls_names": sorted(set(tls_names or [])),
        "tls_subject": str(details.get("subject") or ""),
        "tls_issuer": str(details.get("issuer") or ""),
        "tls_not_before": str(details.get("not_before") or ""),
        "tls_not_after": str(details.get("not_after") or ""),
        "tls_self_signed": bool(details.get("self_signed")),
    }


def _parse_cert_date(value):
    text = str(value or "").strip()
    if not text:
        return None
    normalized = text.replace("Z", "+00:00")
    parsed = None
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _cert_output_value(output: str, label: str) -> str:
    match = re.search(rf"^{re.escape(label)}:\s*(.+)$", output or "", re.MULTILINE)
    return match.group(1).strip() if match else ""


def parse_ssl_cert_details(port_node) -> dict:
    """Extract certificate names, subject/issuer, validity and self-signed hint."""
    details = {
        "names": [], "subject": "", "issuer": "",
        "not_before": "", "not_after": "", "self_signed": False,
    }
    names = details["names"]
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
        for table in script.findall("./table"):
            key = table.get("key") or ""
            elems = {
                (element.get("key") or ""): (element.text or "").strip()
                for element in table.findall("./elem")
            }
            if key == "subject" and not details["subject"]:
                details["subject"] = elems.get("commonName") or elems.get("organizationName") or ""
            elif key == "issuer" and not details["issuer"]:
                details["issuer"] = elems.get("commonName") or elems.get("organizationName") or ""
            elif key == "validity":
                if not details["not_before"]:
                    details["not_before"] = elems.get("notBefore") or ""
                if not details["not_after"]:
                    details["not_after"] = elems.get("notAfter") or ""
        if not details["subject"]:
            subject_line = _cert_output_value(text, "Subject")
            match = re.search(r"commonName=([^/,\n]+)", subject_line)
            if match:
                details["subject"] = match.group(1).strip()
        if not details["issuer"]:
            issuer_line = _cert_output_value(text, "Issuer")
            match = re.search(r"commonName=([^/,\n]+)", issuer_line)
            if match:
                details["issuer"] = match.group(1).strip()
        if not details["not_before"]:
            details["not_before"] = _cert_output_value(text, "Not valid before")
        if not details["not_after"]:
            details["not_after"] = _cert_output_value(text, "Not valid after")
    for key in ("not_before", "not_after"):
        parsed = _parse_cert_date(details[key])
        details[key] = parsed.isoformat() if parsed else ""
    subject_norm = re.sub(r"[\s,]+", "", details["subject"] or "").lower()
    issuer_norm = re.sub(r"[\s,]+", "", details["issuer"] or "").lower()
    details["self_signed"] = bool(subject_norm and issuer_norm and subject_norm == issuer_norm)
    return details


def parse_ssl_cert_names(port_node) -> list[str]:
    return sorted(set(parse_ssl_cert_details(port_node)["names"]))


def parse_http_title(port_node) -> str:
    for script in port_node.findall("./script"):
        if script.get("id") != "http-title":
            continue
        text = (script.get("output") or "").strip()
        if not text:
            continue
        first = text.splitlines()[0].strip()
        if first.lower().startswith("site doesn't have a title"):
            return ""
        return first[:200]
    return ""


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
            cert_details = parse_ssl_cert_details(node)
            rows[(ip, port)] = _service_row(
                ip, port, node.get("protocol") or "tcp", service_el,
                risk, reason, cert_details["names"],
                tls_details=cert_details, http_title=parse_http_title(node),
            )
    # Keep ports that Naabu saw open even when Nmap could not identify them.
    for ip, port in sorted(endpoint_set):
        if (ip, port) in rows:
            continue
        risk, reason = port_risk(port)
        rows[(ip, port)] = {
            "ip": ip, "port": port, "protocol": "tcp", "service": "",
            "product": "", "version": "", "extra": "", "tunnel": "",
            "category": classify_service(port),
            "http_title": "",
            "risk": risk,
            "risk_reason": reason + " (observed open by Naabu; Nmap could not identify the service)",
            "tls_names": [], "tls_subject": "", "tls_issuer": "",
            "tls_not_before": "", "tls_not_after": "", "tls_self_signed": False,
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
                    "--script", "ssl-cert,http-title", "--open", "-T3",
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


# -- vulnerability assessment ----------------------------------------------

def hostname_matches_pattern(pattern: str, hostname: str) -> bool:
    pattern = str(pattern or "").strip().lower().rstrip(".")
    hostname = str(hostname or "").strip().lower().rstrip(".")
    if not pattern or not hostname:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return hostname.endswith(suffix) and hostname.count(".") == pattern.count(".")
    return pattern == hostname


def _finding_slug(value) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")


SCANNER_CATEGORIES = ("Nuclei template", "Nmap NSE check")


def _reference_list(value) -> list[str]:
    if isinstance(value, (list, tuple)):
        raw = [str(item) for item in value]
    else:
        raw = re.split(r"[;,\s]+", str(value or ""))
    refs = []
    for item in raw:
        text = str(item).strip().strip(";,")
        if text and text not in refs:
            refs.append(text[:500])
    return refs


def _scanner_severity(value) -> str:
    text = str(value or "").strip().lower()
    for name in FINDING_SEVERITIES:
        if text == name.lower():
            return name
    return "Info"


def normalise_scanner_findings(scanner_results, services=None) -> list[dict]:
    """Convert Nuclei and Nmap-NSE result rows into finding candidates.

    Only endpoints that were actually observed as open services are accepted;
    anything else is discarded as a scope/consistency guard.
    """
    scanner_results = scanner_results or {}
    valid_ips = set()
    valid_endpoints = set()
    for service in services or []:
        ip = str(service.get("ip") or "").strip()
        if not ip:
            continue
        valid_ips.add(ip)
        try:
            port = int(service.get("port"))
        except (TypeError, ValueError):
            continue
        if port:
            valid_endpoints.add((ip, port))

    def accepted(ip: str, port: int) -> bool:
        if not ip or ip not in valid_ips:
            return False
        if port:
            return (ip, port) in valid_endpoints
        return True

    findings: list[dict] = []
    for row in scanner_results.get("nuclei") or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("IP") or row.get("ip") or "").strip()
        port_text = str(row.get("Port") or row.get("port") or "").strip()
        port = int(port_text) if port_text.isdigit() else 0
        if not accepted(ip, port):
            continue
        template_id = str(row.get("Template_ID") or row.get("template-id") or "").strip()
        template_name = str(row.get("Template_Name") or "").strip()
        if not template_id and not template_name:
            continue
        title = template_name or template_id
        if template_name and template_id and template_id.lower() not in template_name.lower():
            title = f"{template_name} ({template_id})"
        matched_at = str(row.get("Matched_At") or "").strip()
        matcher = str(row.get("Matcher_Name") or "").strip()
        extracted = str(row.get("Extracted_Results") or "").strip()
        tags = str(row.get("Tags") or "").strip()
        matched_target = matched_at or (f"{ip}:{port}" if port else ip)
        evidence_parts = [f"Nuclei template {template_id or title} matched {matched_target}"]
        if matcher:
            evidence_parts.append(f"matcher={matcher}")
        if extracted:
            evidence_parts.append(f"extracted={extracted}")
        if tags:
            evidence_parts.append(f"tags={tags}")
        description = str(row.get("Description") or "").strip()
        remediation = str(row.get("Remediation") or "").strip() or (
            "Validate the template match manually, identify the affected software and version, "
            "and apply the vendor fix or mitigation."
        )
        findings.append({
            "severity": _scanner_severity(row.get("Severity")),
            "category": "Nuclei template",
            "title": title[:240],
            "target": f"{ip}:{port}" if port else ip,
            "ip": ip,
            "port": port or None,
            "service": str(row.get("Service") or "").strip(),
            "confidence": "Active template match; validate manually",
            "evidence": "; ".join(evidence_parts)[:1500],
            "impact": (description or (
                "The active HTTP template matched this endpoint. A template match is a validation "
                "lead and does not by itself prove exploitability."
            ))[:1500],
            "remediation": remediation[:1500],
            "references": _reference_list(row.get("Reference")),
        })

    for row in scanner_results.get("nmap") or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("IP") or row.get("ip") or "").strip()
        port_text = str(row.get("Port") or row.get("port") or "").strip()
        port = int(port_text) if port_text.isdigit() else 0
        if not accepted(ip, port):
            continue
        script_id = str(row.get("Script_ID") or "").strip()
        output = str(row.get("Output") or "").strip()
        if not script_id or not output:
            continue
        cves = str(row.get("CVEs") or "").strip()
        product = " ".join(part for part in (
            str(row.get("Product") or "").strip(),
            str(row.get("Version") or "").strip(),
        ) if part)
        evidence = f"Nmap NSE script {script_id}"
        if product:
            evidence += f" on {product}"
        if cves:
            evidence += f" (CVEs: {cves})"
        evidence += f": {output}"
        refs = _reference_list(cves) if cves else []
        doc_url = f"https://nmap.org/nsedoc/scripts/{script_id}.html"
        if doc_url not in refs:
            refs.append(doc_url)
        findings.append({
            "severity": _scanner_severity(row.get("Severity")),
            "category": "Nmap NSE check",
            "title": f"Nmap NSE: {script_id}"[:240],
            "target": f"{ip}:{port}" if port else ip,
            "ip": ip,
            "port": port or None,
            "service": str(row.get("Service") or "").strip(),
            "confidence": str(row.get("Confidence") or "Nmap NSE script output")[:120],
            "evidence": evidence[:1500],
            "impact": (
                "The Nmap NSE vulnerability script reported a condition on this endpoint. "
                "Script output can be a false positive or false negative; confirm it manually "
                "before treating it as a confirmed vulnerability."
            ),
            "remediation": (
                "Confirm the affected software/version and configuration, then apply the vendor "
                "fix, upgrade or compensating control."
            ),
            "references": refs,
        })
    return findings


def build_assessment(services, hostnames, *, active_info=None, now=None,
                      scanner_results=None) -> dict:
    """Turn observed service, TLS and HTTP evidence into review findings.

    Findings are derived only from what the job already observed. They do not
    prove exploitability: authentication, exploit payloads and brute force are
    never attempted by the mapper.
    """
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    active_info = active_info or {}
    hostnames_by_ip: dict[str, list[str]] = defaultdict(list)
    for row in hostnames or []:
        for ip in row.get("ips") or []:
            if row.get("name") and row["name"] not in hostnames_by_ip[ip]:
                hostnames_by_ip[ip].append(row["name"])

    findings: list[dict] = []
    seen: set[str] = set()

    def add_finding(severity, category, title, ip, port, service_name,
                    confidence, evidence, impact, remediation,
                    references=None):
        target = f"{ip}:{port}" if port else str(ip)
        fid = f"{_finding_slug(category)}:{target}:{_finding_slug(title)}"
        if fid in seen:
            return
        seen.add(fid)
        findings.append({
            "id": fid,
            "severity": severity if severity in FINDING_SEVERITIES else "Info",
            "category": category,
            "title": title,
            "target": target,
            "ip": str(ip or ""),
            "port": int(port) if port else None,
            "service": str(service_name or ""),
            "confidence": confidence,
            "evidence": evidence,
            "impact": impact,
            "remediation": remediation,
            "references": list(references or []),
        })

    for service in services or []:
        ip = str(service.get("ip") or "")
        port = int(service.get("port") or 0)
        service_name = str(service.get("service") or "")
        product = str(service.get("product") or "")
        version = str(service.get("version") or "")
        banner = " ".join(part for part in (service_name, product, version) if part).strip()
        banner_text = f" ({banner})" if banner else ""

        for token in service_tokens(port, service_name):
            rule = EXPOSURE_FINDINGS.get(token)
            if not rule:
                continue
            severity, title, category, impact, recommendation = rule
            confidence = (
                "Service identified by active scan" if service_name
                else "Inferred from open port"
            )
            add_finding(
                severity, category, title, ip, port, service_name, confidence,
                f"Open TCP port {port} on {ip} was observed{banner_text}. "
                "Authentication and exploitability were not tested.",
                impact, recommendation,
            )

        # TLS certificate checks from Nmap ssl-cert metadata.
        tls_names = [str(name) for name in service.get("tls_names") or [] if name]
        not_after = _parse_cert_date(service.get("tls_not_after"))
        if not_after is not None:
            days = (not_after - now).days
            if not_after <= now:
                add_finding(
                    "High", "TLS certificate", "Expired TLS certificate",
                    ip, port, service_name, "Certificate validity observed in TLS handshake",
                    f"The certificate on {ip}:{port} expired on {not_after:%Y-%m-%d} "
                    f"({abs(days)} day(s) ago).",
                    "Clients receive trust errors and may be trained to bypass warnings.",
                    "Renew or replace the certificate and automate renewal monitoring.",
                )
            elif days <= 30:
                add_finding(
                    "Medium", "TLS certificate", "TLS certificate expires soon",
                    ip, port, service_name, "Certificate validity observed in TLS handshake",
                    f"The certificate on {ip}:{port} expires on {not_after:%Y-%m-%d} "
                    f"({days} day(s) remaining).",
                    "The service will present an expired certificate after the expiry date.",
                    "Renew the certificate before expiration and automate renewal monitoring.",
                )
        subject = str(service.get("tls_subject") or "")
        issuer = str(service.get("tls_issuer") or "")
        self_signed = bool(service.get("tls_self_signed")) or (
            bool(subject and issuer)
            and re.sub(r"[\s,]+", "", subject).lower() == re.sub(r"[\s,]+", "", issuer).lower()
        )
        if self_signed:
            add_finding(
                "Medium", "TLS certificate", "Self-signed TLS certificate",
                ip, port, service_name, "Certificate subject/issuer compared from TLS handshake",
                f"The certificate on {ip}:{port} has matching subject and issuer "
                f"('{subject or issuer}').",
                "Clients cannot verify the service identity through a trusted CA.",
                "Use a certificate issued by a trusted certificate authority.",
            )
        linked_hosts = sorted(hostnames_by_ip.get(ip, []))
        if tls_names and linked_hosts and not any(
            hostname_matches_pattern(pattern, host)
            for pattern in tls_names for host in linked_hosts
        ):
            add_finding(
                "Medium", "TLS certificate", "Certificate names do not match linked hostnames",
                ip, port, service_name, "Certificate names compared with linked DNS hostnames",
                f"Certificate names on {ip}:{port} are {', '.join(tls_names)}; "
                f"linked hostnames are {', '.join(linked_hosts)}.",
                "Users may receive hostname mismatch warnings or connect to the wrong site identity.",
                "Install a certificate whose names include the service hostnames.",
            )

        # HTTP title checks from Nmap http-title.
        http_title = str(service.get("http_title") or "").strip()
        if http_title:
            lower_title = http_title.lower()
            for needle, severity, category, title, impact, recommendation in HTTP_TITLE_RULES:
                if needle in lower_title:
                    add_finding(
                        severity, category, title, ip, port, service_name,
                        "HTTP title observed by active scan",
                        f"HTTP title on {ip}:{port} is \"{http_title}\".",
                        impact, recommendation,
                    )
                    break

        # Unidentified open ports are kept as an assessment item.
        if not service_name and not product:
            add_finding(
                "Info", "Service identification", "Unidentified open port",
                ip, port, service_name, "Observed open port; service not identified",
                f"TCP port {port} on {ip} accepted connections during active scanning, "
                "but Nmap could not identify the service.",
                "The port may expose an undocumented or forgotten service that was not fingerprinted.",
                "Confirm the service owner, restrict access, or close the port if it is not needed.",
            )

        # Version-based known-risk candidates (explicitly candidates).
        product_lower = product.lower()
        version_text = version.strip()
        if product_lower and version_text:
            for rule in VERSION_REVIEW_RULES:
                if not any(name in product_lower for name in rule["products"]):
                    continue
                if not re.match(rule["version_re"], version_text):
                    continue
                add_finding(
                    rule["severity"], "Version review", rule["title"],
                    ip, port, service_name,
                    f"Version banner match; candidate only ({product} {version})",
                    f"{ip}:{port} reported {product} {version}. Distributions often "
                    "backport fixes, so verify the exact build and patch level.",
                    rule["impact"], rule["recommendation"], rule["references"],
                )

    scanner_candidates = normalise_scanner_findings(scanner_results, services)
    for item in scanner_candidates:
        add_finding(
            item["severity"], item["category"], item["title"], item["ip"],
            item["port"], item["service"], item["confidence"], item["evidence"],
            item["impact"], item["remediation"], item["references"],
        )

    findings.sort(key=lambda item: (
        -FINDING_SEVERITY_ORDER.get(item["severity"], 0),
        ip_sort_key(item["ip"]),
        int(item["port"] or 0),
        item["title"],
    ))
    by_severity = {
        name: sum(1 for finding in findings if finding["severity"] == name)
        for name in FINDING_SEVERITIES
    }
    category_counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        category_counts[finding["category"]] += 1
    by_category = dict(sorted(category_counts.items(), key=lambda item: (-item[1], item[0])))

    tls_services = 0
    versioned_services = 0
    http_titles = 0
    cert_validities = 0
    for service in services or []:
        if service.get("product") or service.get("version"):
            versioned_services += 1
        if service.get("http_title"):
            http_titles += 1
        if service.get("tls_not_after"):
            cert_validities += 1
        if (
            service.get("tls_names") or service.get("tls_not_after")
            or service.get("tls_subject") or service.get("tunnel")
            or service.get("port") in HTTPS_PORTS
            or "https" in str(service.get("service") or "").lower()
        ):
            tls_services += 1

    return {
        "version": 1,
        "total": len(findings),
        "by_severity": by_severity,
        "by_category": by_category,
        "findings": findings,
        "coverage": {
            "services_assessed": len(services or []),
            "versioned_services": versioned_services,
            "tls_services": tls_services,
            "certificates_with_validity": cert_validities,
            "http_titles_observed": http_titles,
            "active_scan_ran": bool(active_info.get("ran")),
            "scanner_matches": len(scanner_candidates),
            "nuclei_matches": sum(
                1 for finding in findings if finding["category"] == "Nuclei template"
            ),
            "nmap_nse_matches": sum(
                1 for finding in findings if finding["category"] == "Nmap NSE check"
            ),
            "services_with_findings": len({
                finding["target"] for finding in findings
                if finding["port"] is not None and finding["category"] != "Service identification"
            }),
        },
        "methodology": [
            "Findings come from active-scan service/version banners, TLS certificate metadata, "
            "observed HTTP titles, the open-port list and opt-in Nuclei/Nmap NSE active checks. "
            "DNS-only jobs produce no service findings.",
            "Exposure ratings are heuristics based on the exposed service type, not proof that a "
            "vulnerability is exploitable. Authentication, brute force and exploit payloads are never tested by the mapper.",
            "TLS certificate expiry, self-signed status and hostname matching are evaluated from Nmap ssl-cert output; "
            "the presented certificate can vary by SNI hostname.",
            "Version review candidates compare the Nmap version banner with a small built-in list of known "
            "vulnerable releases. Vendors often backport fixes, so confirm the build and patch level before acting.",
            "Nuclei template matches use a conservative HTTP profile (intrusive, fuzz, brute-force, OAST, "
            "headless, file and code tags excluded). Nmap NSE runs the 'vuln and not dos' script category "
            "against discovered ports. Both are review leads, not exploit proof; validate each match manually.",
            "External IPs and hostnames are context only and are never assessed or probed.",
        ],
    }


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
                    active_scanner=None, transparency=None, vuln_runner=None,
                    log=None, progress=None) -> dict:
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
    passive_requested = bool(params.get("passive_subdomains", True))
    vuln_requested = bool(params.get("vuln_scan"))
    raw_engines = params.get("vuln_engines") or []
    if isinstance(raw_engines, str):
        raw_engines = [part.strip().lower() for part in raw_engines.replace(";", ",").split(",")]
    vuln_engines = []
    for raw_engine in raw_engines:
        engine = str(raw_engine).strip().lower()
        if engine in VULN_ENGINES and engine not in vuln_engines:
            vuln_engines.append(engine)
    if vuln_requested and not vuln_engines:
        vuln_engines = list(DEFAULT_VULN_ENGINES)
    if not vuln_requested:
        vuln_engines = []
    active_requested = bool(params.get("active_scan")) or vuln_requested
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

        if transparency is not None:
            for domain in target_domains:
                try:
                    found_ct = transparency(domain) or []
                except Exception as exc:
                    add_log(f"[!] Certificate-transparency lookup skipped for {domain}: {exc}")
                    continue
                added = 0
                for raw in found_ct:
                    name = clean_hostname(raw)
                    if not name or not domain_within_domain(name, domain):
                        continue
                    if name not in candidate_sources:
                        added += 1
                    candidate_sources[name].add("crt.sh")
                add_log(f"[+] Certificate transparency for {domain}: {added} new hostname(s).")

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
            "category": str(row.get("category") or classify_service(port, service_name, tunnel)),
            "http_title": str(row.get("http_title") or "")[:200],
            "risk": risk, "risk_reason": reason,
            "tls_names": sorted(tls_names),
            "tls_subject": str(row.get("tls_subject") or ""),
            "tls_issuer": str(row.get("tls_issuer") or ""),
            "tls_not_before": str(row.get("tls_not_before") or ""),
            "tls_not_after": str(row.get("tls_not_after") or ""),
            "tls_self_signed": bool(row.get("tls_self_signed")),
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

    # -- 4b. Optional active vulnerability checks ---------------------------
    vuln_info = {
        "requested": vuln_requested,
        "engines_requested": list(vuln_engines),
        "engines_ran": [],
        "ran": False,
        "results": {"nuclei": 0, "nmap": 0},
        "dropped": 0,
        "errors": {engine: "" for engine in vuln_engines},
        "coverage": {},
        "error": "",
    }
    scanner_results: dict[str, list[dict]] = {"nuclei": [], "nmap": []}
    if vuln_requested:
        report(88, "Vulnerability checks")
        add_log(
            "[*] Active vulnerability checks requested: "
            + ", ".join(vuln_engines)
            + " (Nuclei HTTP templates and Nmap NSE common-vulnerability scripts)."
        )
        if not active_info["ran"]:
            vuln_info["error"] = (
                active_info.get("error")
                or "Active service discovery did not run, so vulnerability checks were skipped."
            )
            add_log("[!] " + vuln_info["error"])
        elif not services:
            vuln_info["error"] = (
                "Active service discovery found no open services, so vulnerability checks "
                "had nothing to test."
            )
            add_log("[*] " + vuln_info["error"])
        else:
            if vuln_runner is None:
                from . import vulnscan as _vulnscan

                def vuln_runner(engine, engine_services, networks, progress=None):
                    return _vulnscan.run_engine(
                        engine, engine_services, networks, progress=progress,
                    )

            observed_endpoints = {(service["ip"], int(service["port"])) for service in services}
            observed_ips = {service["ip"] for service in services}

            def clean_engine_rows(raw_rows):
                cleaned = []
                dropped = 0
                for raw in raw_rows or []:
                    if not isinstance(raw, dict):
                        dropped += 1
                        continue
                    row = dict(raw)
                    ip = str(row.get("IP") or row.get("ip") or "").strip()
                    port_text = str(row.get("Port") if row.get("Port") not in (None, "") else row.get("port") or "").strip()
                    port = int(port_text) if port_text.isdigit() else 0
                    if (
                        not ip
                        or ip not in observed_ips
                        or ip not in active_set
                        or not ip_in_networks(ip, scope_networks)
                        or (port_text and not port_text.isdigit())
                        or (port and (ip, port) not in observed_endpoints)
                    ):
                        dropped += 1
                        continue
                    row["IP"] = ip
                    row["Port"] = str(port) if port else ""
                    row.pop("ip", None)
                    row.pop("port", None)
                    cleaned.append(row)
                return cleaned, dropped

            for engine in vuln_engines:
                def engine_progress(fraction, engine_name=engine):
                    report(
                        88 + int(max(0.0, min(1.0, float(fraction))) * 2),
                        f"Vulnerability checks ({engine_name})",
                    )
                try:
                    engine_output = vuln_runner(
                        engine, list(services), scope_networks,
                        progress=engine_progress,
                    )
                except Exception as exc:
                    vuln_info["errors"][engine] = str(exc)[:1000] or exc.__class__.__name__
                    add_log(f"[!] {engine} vulnerability checks failed: {exc}")
                    continue
                if isinstance(engine_output, dict):
                    raw_rows = engine_output.get("rows") or []
                    targets = int(engine_output.get("targets") or 0)
                    basis = str(engine_output.get("target_basis") or "")
                else:
                    raw_rows = engine_output or []
                    targets = 0
                    basis = ""
                cleaned, dropped = clean_engine_rows(raw_rows)
                vuln_info["dropped"] += dropped
                if dropped:
                    add_log(
                        f"[!] Dropped {dropped} {engine} row(s) outside observed in-scope endpoints."
                    )
                scanner_results[engine] = cleaned
                vuln_info["results"][engine] = len(cleaned)
                vuln_info["engines_ran"].append(engine)
                vuln_info["coverage"][engine] = {
                    "targets": targets, "target_basis": basis,
                }
                add_log(
                    f"[+] {engine} vulnerability checks completed: {len(cleaned)} result(s), "
                    f"{targets} target(s) ({basis or 'observed endpoints'})."
                )
            vuln_info["ran"] = bool(vuln_info["engines_ran"])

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

    # -- 5b. Vulnerability assessment from observed evidence ----------------
    assessment = build_assessment(
        services, hostname_rows, active_info=active_info,
        scanner_results=scanner_results,
    )
    service_finding_counts: dict[tuple[str, int], list[dict]] = defaultdict(list)
    ip_finding_counts: dict[str, list[dict]] = defaultdict(list)
    for finding in assessment["findings"]:
        ip_finding_counts[finding["ip"]].append(finding)
        if finding.get("port"):
            service_finding_counts[(finding["ip"], int(finding["port"]))].append(finding)
    for service in services:
        matched = service_finding_counts.get((service["ip"], int(service["port"])), [])
        service["finding_count"] = len(matched)
        service["finding_severity"] = max(
            (finding["severity"] for finding in matched),
            key=lambda name: FINDING_SEVERITY_ORDER.get(name, 0),
            default="",
        )
    for row in ip_rows:
        matched = ip_finding_counts.get(row["ip"], [])
        row["finding_count"] = len(matched)
        row["finding_severity"] = max(
            (finding["severity"] for finding in matched),
            key=lambda name: FINDING_SEVERITY_ORDER.get(name, 0),
            default="",
        )
    if assessment["total"]:
        add_log(
            f"[+] Vulnerability assessment produced {assessment['total']} finding(s): "
            f"{assessment['by_severity']['Critical']} critical, "
            f"{assessment['by_severity']['High']} high, {assessment['by_severity']['Medium']} medium, "
            f"{assessment['by_severity']['Low']} low, {assessment['by_severity']['Info']} info."
        )
    else:
        add_log("[*] Vulnerability assessment produced no service findings for this job.")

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
            "finding_count": row.get("finding_count", 0),
            "finding_severity": row.get("finding_severity", ""),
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
            "category": service.get("category", ""),
            "http_title": service.get("http_title", ""),
            "finding_count": service.get("finding_count", 0),
            "finding_severity": service.get("finding_severity", ""),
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
        "findings": assessment["total"],
        "critical_findings": assessment["by_severity"]["Critical"],
        "high_findings": assessment["by_severity"]["High"],
        "medium_findings": assessment["by_severity"]["Medium"],
        "low_findings": assessment["by_severity"]["Low"],
        "info_findings": assessment["by_severity"]["Info"],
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
            "vuln_scan": vuln_requested,
            "vuln_engines": list(vuln_engines),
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
        "assessment": assessment,
        "active": active_info,
        "vuln_scan": vuln_info,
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
    "findings": [
        "Severity", "Category", "Finding", "Target", "IP", "Port", "Service",
        "Confidence", "Evidence", "Impact", "Remediation", "References",
    ],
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
    elif kind == "findings":
        assessment = result.get("assessment") or {}
        for row in assessment.get("findings") or []:
            writer.writerow([
                row.get("severity", ""), row.get("category", ""),
                row.get("title", ""), row.get("target", ""),
                row.get("ip", ""), row.get("port") or "",
                row.get("service", ""), row.get("confidence", ""),
                row.get("evidence", ""), row.get("impact", ""),
                row.get("remediation", ""),
                "; ".join(row.get("references") or []),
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


# -- comparison between mapping jobs ---------------------------------------

DIFF_SETTING_LABELS = {
    "active_scan": "Active service discovery",
    "passive_subdomains": "Passive subdomain enumeration",
    "vuln_scan": "Vulnerability checks",
    "vuln_engines": "Vulnerability scanners",
    "ports": "Ports",
    "rate": "Rate",
}


def _meta_view(meta) -> dict:
    meta = meta or {}
    return {
        "id": meta.get("id"),
        "scope_id": meta.get("scope_id"),
        "scope_name": str(meta.get("scope_name") or ""),
        "created_at": str(meta.get("created_at") or ""),
        "finished_at": str(meta.get("finished_at") or ""),
    }


def _set_diff(label: str, old_values, new_values) -> list[str]:
    old_set = {str(value) for value in (old_values or [])}
    new_set = {str(value) for value in (new_values or [])}
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    parts = []
    if added:
        parts.append(f"{label} added: {', '.join(added)}")
    if removed:
        parts.append(f"{label} removed: {', '.join(removed)}")
    return parts


def _risk_direction(previous: str, current: str) -> str:
    old_rank = RISK_ORDER.get(previous, 0)
    new_rank = RISK_ORDER.get(current, 0)
    if new_rank > old_rank:
        return "up"
    if new_rank < old_rank:
        return "down"
    return "same"


def _finding_key(finding: dict) -> str:
    if finding.get("id"):
        return str(finding["id"])
    return "|".join(str(finding.get(key) or "") for key in ("category", "target", "title"))


def compare_results(previous: dict, current: dict, previous_meta=None,
                    current_meta=None) -> dict:
    """Compare two stored mapping results and return a structured diff."""
    previous = previous or {}
    current = current or {}
    prev_meta = _meta_view(previous_meta)
    cur_meta = _meta_view(current_meta)

    # -- hostnames ---------------------------------------------------------
    def host_item(row):
        return {
            "name": row.get("name", ""),
            "domain": row.get("domain", ""),
            "in_scope": bool(row.get("in_scope")),
            "sources": list(row.get("sources") or []),
            "ptr": bool(row.get("ptr")),
            "ips": list(row.get("ips") or []),
            "cname": list(row.get("cname") or []),
            "urls": list(row.get("urls") or []),
            "url_count": int(row.get("url_count") or 0),
        }

    prev_hosts = {row.get("name"): row for row in previous.get("hostnames") or [] if row.get("name")}
    cur_hosts = {row.get("name"): row for row in current.get("hostnames") or [] if row.get("name")}
    host_added = [host_item(cur_hosts[name]) for name in sorted(set(cur_hosts) - set(prev_hosts))]
    host_removed = [host_item(prev_hosts[name]) for name in sorted(set(prev_hosts) - set(cur_hosts))]
    host_changed = []
    for name in sorted(set(prev_hosts) & set(cur_hosts)):
        before, after = host_item(prev_hosts[name]), host_item(cur_hosts[name])
        changes = []
        changes.extend(_set_diff("IPs", before["ips"], after["ips"]))
        changes.extend(_set_diff("CNAME", before["cname"], after["cname"]))
        if before["in_scope"] != after["in_scope"]:
            changes.append(
                f"Scope: {'in scope' if before['in_scope'] else 'external'} → "
                f"{'in scope' if after['in_scope'] else 'external'}"
            )
        if changes:
            host_changed.append({"name": name, "before": before, "after": after, "changes": changes})

    # -- IPs ---------------------------------------------------------------
    def ip_item(row):
        return {
            "ip": row.get("ip", ""),
            "in_scope": bool(row.get("in_scope")),
            "in_range": bool(row.get("in_range")),
            "ptr_names": list(row.get("ptr_names") or []),
            "hostnames": list(row.get("hostnames") or []),
            "ports": list(row.get("ports") or []),
            "service_count": int(row.get("service_count") or 0),
            "risk": row.get("risk", ""),
            "urls": list(row.get("urls") or []),
            "finding_count": int(row.get("finding_count") or 0),
            "finding_severity": row.get("finding_severity", ""),
        }

    prev_ips = {row.get("ip"): row for row in previous.get("ips") or [] if row.get("ip")}
    cur_ips = {row.get("ip"): row for row in current.get("ips") or [] if row.get("ip")}
    ip_added = [ip_item(cur_ips[ip]) for ip in sorted(set(cur_ips) - set(prev_ips), key=ip_sort_key)]
    ip_removed = [ip_item(prev_ips[ip]) for ip in sorted(set(prev_ips) - set(cur_ips), key=ip_sort_key)]
    ip_changed = []
    for ip in sorted(set(prev_ips) & set(cur_ips), key=ip_sort_key):
        before, after = ip_item(prev_ips[ip]), ip_item(cur_ips[ip])
        changes = []
        changes.extend(_set_diff("Open ports", before["ports"], after["ports"]))
        if before["risk"] != after["risk"]:
            changes.append(f"Risk: {before['risk'] or '—'} → {after['risk'] or '—'}")
        changes.extend(_set_diff("Hostnames", before["hostnames"], after["hostnames"]))
        if changes:
            ip_changed.append({
                "ip": ip, "before": before, "after": after, "changes": changes,
                "risk_direction": _risk_direction(before["risk"], after["risk"]),
            })

    # -- services ----------------------------------------------------------
    def service_key(row) -> str:
        return f"{row.get('ip', '')}:{row.get('port', '')}"

    def service_item(row):
        return {
            "ip": row.get("ip", ""),
            "port": row.get("port"),
            "protocol": row.get("protocol", ""),
            "service": row.get("service", ""),
            "product": row.get("product", ""),
            "version": row.get("version", ""),
            "extra": row.get("extra", ""),
            "tunnel": row.get("tunnel", ""),
            "category": row.get("category", ""),
            "http_title": row.get("http_title", ""),
            "risk": row.get("risk", ""),
            "risk_reason": row.get("risk_reason", ""),
            "tls_names": list(row.get("tls_names") or []),
            "tls_not_after": row.get("tls_not_after", ""),
            "tls_self_signed": bool(row.get("tls_self_signed")),
            "urls": list(row.get("urls") or []),
            "finding_count": int(row.get("finding_count") or 0),
            "finding_severity": row.get("finding_severity", ""),
        }

    prev_services = {service_key(row): row for row in previous.get("services") or [] if row.get("ip")}
    cur_services = {service_key(row): row for row in current.get("services") or [] if row.get("ip")}
    service_added = [
        service_item(cur_services[key])
        for key in sorted(set(cur_services) - set(prev_services), key=lambda k: ip_sort_key(k.rsplit(":", 1)[0]))
    ]
    service_removed = [
        service_item(prev_services[key])
        for key in sorted(set(prev_services) - set(cur_services), key=lambda k: ip_sort_key(k.rsplit(":", 1)[0]))
    ]
    service_changed = []
    for key in sorted(set(prev_services) & set(cur_services), key=lambda k: ip_sort_key(k.rsplit(":", 1)[0])):
        before, after = service_item(prev_services[key]), service_item(cur_services[key])
        changes = []
        for field, label in (
            ("service", "Service"), ("product", "Product"), ("version", "Version"),
            ("tunnel", "Tunnel"), ("category", "Category"), ("risk", "Risk"),
            ("http_title", "HTTP title"), ("tls_not_after", "TLS expiry"),
        ):
            if before[field] != after[field]:
                changes.append(f"{label}: {before[field] or '—'} → {after[field] or '—'}")
        changes.extend(_set_diff("TLS names", before["tls_names"], after["tls_names"]))
        if before["tls_self_signed"] != after["tls_self_signed"]:
            changes.append(
                "Self-signed: " + ("yes → no" if before["tls_self_signed"] else "no → yes")
            )
        if changes:
            service_changed.append({
                "key": key, "ip": after["ip"], "port": after["port"],
                "before": before, "after": after, "changes": changes,
                "risk_direction": _risk_direction(before["risk"], after["risk"]),
            })

    # -- URLs --------------------------------------------------------------
    def url_item(row):
        return {
            "url": row.get("url", ""),
            "scheme": row.get("scheme", ""),
            "host": row.get("host", ""),
            "port": row.get("port"),
            "observed": bool(row.get("observed")),
            "ips": list(row.get("ips") or []),
            "sources": list(row.get("sources") or []),
        }

    prev_urls = {row.get("url"): row for row in previous.get("urls") or [] if row.get("url")}
    cur_urls = {row.get("url"): row for row in current.get("urls") or [] if row.get("url")}
    url_added = [url_item(cur_urls[url]) for url in sorted(set(cur_urls) - set(prev_urls))]
    url_removed = [url_item(prev_urls[url]) for url in sorted(set(prev_urls) - set(cur_urls))]
    url_changed = []
    for url in sorted(set(prev_urls) & set(cur_urls)):
        before, after = url_item(prev_urls[url]), url_item(cur_urls[url])
        changes = []
        if before["observed"] != after["observed"]:
            changes.append(
                "Observation: DNS-derived → observed open port" if after["observed"]
                else "Observation: observed open port → DNS-derived"
            )
        changes.extend(_set_diff("IPs", before["ips"], after["ips"]))
        if changes:
            url_changed.append({"url": url, "before": before, "after": after, "changes": changes})

    # -- findings ----------------------------------------------------------
    def finding_item(row):
        return {
            "id": row.get("id", ""),
            "severity": row.get("severity", "Info"),
            "category": row.get("category", ""),
            "title": row.get("title", ""),
            "target": row.get("target", ""),
            "ip": row.get("ip", ""),
            "port": row.get("port"),
            "service": row.get("service", ""),
            "confidence": row.get("confidence", ""),
            "evidence": row.get("evidence", ""),
            "impact": row.get("impact", ""),
            "remediation": row.get("remediation", ""),
            "references": list(row.get("references") or []),
        }

    prev_findings_raw = ((previous.get("assessment") or {}).get("findings")) or []
    cur_findings_raw = ((current.get("assessment") or {}).get("findings")) or []
    prev_findings = {_finding_key(row): finding_item(row) for row in prev_findings_raw}
    cur_findings = {_finding_key(row): finding_item(row) for row in cur_findings_raw}
    finding_new = [cur_findings[key] for key in sorted(set(cur_findings) - set(prev_findings))]
    finding_resolved = [prev_findings[key] for key in sorted(set(prev_findings) - set(cur_findings))]
    finding_changed = []
    for key in sorted(set(prev_findings) & set(cur_findings)):
        before, after = prev_findings[key], cur_findings[key]
        changes = []
        if before["severity"] != after["severity"]:
            changes.append(f"Severity: {before['severity']} → {after['severity']}")
        if before["evidence"] != after["evidence"]:
            changes.append("Evidence updated")
        if before["remediation"] != after["remediation"]:
            changes.append("Remediation updated")
        if changes:
            finding_changed.append({
                "key": key, "before": before, "after": after, "changes": changes,
                "severity_direction": _finding_risk_direction(before["severity"], after["severity"]),
            })
    finding_new.sort(key=lambda row: (
        -FINDING_SEVERITY_ORDER.get(row["severity"], 0), ip_sort_key(row["ip"]), row["title"],
    ))
    finding_resolved.sort(key=lambda row: (
        -FINDING_SEVERITY_ORDER.get(row["severity"], 0), ip_sort_key(row["ip"]), row["title"],
    ))

    # -- count / risk deltas ----------------------------------------------
    def count_view(result):
        counts = result.get("counts") or {}
        assessment = result.get("assessment") or {}
        by_sev = assessment.get("by_severity") or {}
        findings_list = assessment.get("findings") or []
        risk = result.get("risk") or {}
        result_counts = {
            "hostnames": int(counts.get("hostnames", len(result.get("hostnames") or []))),
            "in_scope_hostnames": int(counts.get("in_scope_hostnames", 0)),
            "external_hostnames": int(counts.get("external_hostnames", 0)),
            "ips": int(counts.get("ips", len(result.get("ips") or []))),
            "in_scope_ips": int(counts.get("in_scope_ips", 0)),
            "external_ips": int(counts.get("external_ips", 0)),
            "services": int(counts.get("services", len(result.get("services") or []))),
            "urls": int(counts.get("urls", len(result.get("urls") or []))),
            "observed_urls": int(counts.get("observed_urls", 0)),
            "findings": int(counts.get("findings", len(findings_list))),
            "critical_findings": int(counts.get("critical_findings", by_sev.get("Critical", 0))),
            "high_findings": int(counts.get("high_findings", by_sev.get("High", 0))),
            "medium_findings": int(counts.get("medium_findings", by_sev.get("Medium", 0))),
            "low_findings": int(counts.get("low_findings", by_sev.get("Low", 0))),
            "info_findings": int(counts.get("info_findings", by_sev.get("Info", 0))),
            "high_risk_services": int(risk.get("High", 0)),
            "medium_risk_services": int(risk.get("Medium", 0)),
            "low_risk_services": int(risk.get("Low", 0)),
        }
        risk_view = {
            name: int(risk.get(name, 0)) for name in ("High", "Medium", "Low", "Info")
        }
        return result_counts, risk_view

    prev_counts, prev_risk = count_view(previous)
    cur_counts, cur_risk = count_view(current)
    count_delta = {key: cur_counts[key] - prev_counts[key] for key in cur_counts}
    risk_delta = {key: cur_risk[key] - prev_risk[key] for key in prev_risk}

    # -- context -----------------------------------------------------------
    prev_params = previous.get("params") or {}
    cur_params = current.get("params") or {}
    if prev_meta["scope_id"] is not None or cur_meta["scope_id"] is not None:
        same_scope = (
            prev_meta["scope_id"] is not None
            and prev_meta["scope_id"] == cur_meta["scope_id"]
        )
    elif prev_meta["scope_name"] or cur_meta["scope_name"]:
        same_scope = prev_meta["scope_name"] == cur_meta["scope_name"]
    else:
        same_scope = True
    same_targets = all(
        sorted(str(value) for value in (prev_params.get(key) or []))
        == sorted(str(value) for value in (cur_params.get(key) or []))
        for key in ("domains", "cidrs", "seeds")
    )
    settings_changes = []
    for field in ("active_scan", "passive_subdomains", "vuln_scan", "vuln_engines", "ports", "rate"):
        if field == "vuln_scan":
            prev_value = bool(prev_params.get("vuln_scan", False))
            cur_value = bool(cur_params.get("vuln_scan", False))
        elif field == "vuln_engines":
            prev_value = sorted(str(value) for value in (prev_params.get("vuln_engines") or []))
            cur_value = sorted(str(value) for value in (cur_params.get("vuln_engines") or []))
        else:
            prev_value = prev_params.get(field)
            cur_value = cur_params.get(field)
        if prev_value != cur_value:
            settings_changes.append({
                "field": field,
                "label": DIFF_SETTING_LABELS.get(field, field.replace("_", " ").title()),
                "previous": prev_value,
                "current": cur_value,
            })
    target_changes = []
    for field, label in (("domains", "Root domains"), ("cidrs", "IP ranges"), ("seeds", "Seed hostnames")):
        added = sorted(set(cur_params.get(field) or []) - set(prev_params.get(field) or []))
        removed = sorted(set(prev_params.get(field) or []) - set(cur_params.get(field) or []))
        if added or removed:
            target_changes.append({"label": label, "added": added, "removed": removed})

    summary = {
        "added_hostnames": len(host_added),
        "removed_hostnames": len(host_removed),
        "changed_hostnames": len(host_changed),
        "added_ips": len(ip_added),
        "removed_ips": len(ip_removed),
        "changed_ips": len(ip_changed),
        "added_services": len(service_added),
        "removed_services": len(service_removed),
        "changed_services": len(service_changed),
        "added_urls": len(url_added),
        "removed_urls": len(url_removed),
        "changed_urls": len(url_changed),
        "new_findings": len(finding_new),
        "resolved_findings": len(finding_resolved),
        "changed_findings": len(finding_changed),
        "persisted_findings": len(set(prev_findings) & set(cur_findings)),
    }
    summary["total_changes"] = sum(
        summary[key] for key in (
            "added_hostnames", "removed_hostnames", "changed_hostnames",
            "added_ips", "removed_ips", "changed_ips",
            "added_services", "removed_services", "changed_services",
            "added_urls", "removed_urls", "changed_urls",
            "new_findings", "resolved_findings", "changed_findings",
        )
    )
    summary["has_changes"] = summary["total_changes"] > 0

    return {
        "generated_at": now_iso(),
        "previous": prev_meta,
        "current": cur_meta,
        "context": {
            "same_scope": same_scope,
            "same_targets": same_targets,
            "settings_changes": settings_changes,
            "target_changes": target_changes,
        },
        "summary": summary,
        "counts": {
            "previous": prev_counts, "current": cur_counts, "delta": count_delta,
        },
        "risk": {
            "previous": prev_risk, "current": cur_risk, "delta": risk_delta,
        },
        "findings": {
            "by_severity": {
                "previous": {
                    name: prev_counts[f"{name.lower()}_findings"]
                    for name in FINDING_SEVERITIES
                },
                "current": {
                    name: cur_counts[f"{name.lower()}_findings"]
                    for name in FINDING_SEVERITIES
                },
                "delta": {
                    name: cur_counts[f"{name.lower()}_findings"] - prev_counts[f"{name.lower()}_findings"]
                    for name in FINDING_SEVERITIES
                },
            },
            "new": finding_new,
            "resolved": finding_resolved,
            "changed": finding_changed,
            "persisted": summary["persisted_findings"],
        },
        "hostnames": {"added": host_added, "removed": host_removed, "changed": host_changed},
        "ips": {"added": ip_added, "removed": ip_removed, "changed": ip_changed},
        "services": {"added": service_added, "removed": service_removed, "changed": service_changed},
        "urls": {"added": url_added, "removed": url_removed, "changed": url_changed},
    }


def _finding_risk_direction(previous: str, current: str) -> str:
    old_rank = FINDING_SEVERITY_ORDER.get(previous, 0)
    new_rank = FINDING_SEVERITY_ORDER.get(current, 0)
    if new_rank > old_rank:
        return "up"
    if new_rank < old_rank:
        return "down"
    return "same"


def export_diff_csv(diff: dict) -> tuple[str, str]:
    """Flatten a comparison document into CSV rows."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["Entity", "Change", "Target", "Detail"])
    diff = diff or {}
    for key, entity in (("hostnames", "Hostname"), ("ips", "IP"), ("urls", "URL")):
        section = diff.get(key) or {}
        target_field = "name" if key == "hostnames" else ("ip" if key == "ips" else "url")
        for row in section.get("added") or []:
            detail = "; ".join(
                str(value)
                for value in (row.get("ips") or row.get("ports") or row.get("sources") or [])
            )
            writer.writerow([entity, "added", row.get(target_field, ""), detail])
        for row in section.get("removed") or []:
            detail = "; ".join(
                str(value)
                for value in (row.get("ips") or row.get("ports") or row.get("sources") or [])
            )
            writer.writerow([entity, "removed", row.get(target_field, ""), detail])
        for row in section.get("changed") or []:
            writer.writerow([entity, "changed", row.get(target_field, ""), "; ".join(row.get("changes") or [])])
    services = diff.get("services") or {}
    for change, rows in (("added", services.get("added") or []),
                         ("removed", services.get("removed") or []),
                         ("changed", services.get("changed") or [])):
        for row in rows:
            if change == "changed":
                item = row.get("after") or {}
                detail = "; ".join(row.get("changes") or [])
            else:
                item = row
                detail = f"{item.get('service', '')} {item.get('product', '')} {item.get('version', '')}".strip()
            writer.writerow([
                "Service", change, f"{item.get('ip', '')}:{item.get('port', '')}", detail,
            ])
    findings = diff.get("findings") or {}
    for change, rows in (("new", findings.get("new") or []),
                         ("resolved", findings.get("resolved") or []),
                         ("changed", findings.get("changed") or [])):
        for row in rows:
            if change == "changed":
                item = row.get("after") or {}
                detail = "; ".join(row.get("changes") or [])
            else:
                item = row
                detail = f"[{item.get('severity', '')}] {item.get('evidence', '')}"
            title = item.get("title", "")
            writer.writerow(["Finding", change, f"{item.get('target', '')} {title}".strip(), detail])
    return "mapper_diff.csv", output.getvalue()


__all__ = [
    "DNS_SERVER_LABELS", "EXPORT_COLUMNS", "FINDING_SEVERITIES", "FINDING_SEVERITY_ORDER",
    "IRANIAN_DNS_SERVERS", "MappingError", "RISK_ORDER", "DnsClient", "apex_of",
    "build_assessment", "classify_service", "clean_hostname", "compare_results",
    "count_addresses", "dns_server_rows", "domain_in_roots", "domain_within_domain",
    "expand_networks", "export_csv", "export_diff_csv", "forward_records",
    "hostname_matches_pattern", "ip_in_networks", "ip_sort_key", "now_iso",
    "parse_cidr_list", "parse_dns_servers", "parse_domain_list", "parse_ports",
    "parse_ssl_cert_details", "parse_ssl_cert_names", "parse_http_title",
    "port_risk", "ptr_names", "resolve_targets", "run_mapping_job",
    "scan_services_active", "service_tokens", "service_web_scheme", "split_terms",
    "subfinder_lookup", "validate_rate",
]
