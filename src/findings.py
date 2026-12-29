"""Non-intrusive exposure checks for in-scope ASN inventory rows.

These checks only read what a service publicly presents:

* open-port / service classification from the inventory
* TLS certificate metadata and a legacy-protocol handshake test
* one HTTP GET / for response headers, banners, default pages and anonymous
  access to Elasticsearch/CouchDB/Docker/etcd/Kubelet/Kubernetes APIs
* one HTTP GET each for sensitive files and admin consoles (/.git/HEAD,
  /.env, Actuator, Tomcat manager, phpMyAdmin, Solr, Jenkins, Grafana,
  Swagger), plus OPTIONS / to list advertised HTTP methods
* one read-only protocol request to Redis (INFO server), Memcached
  (version), VNC (RFB security-type negotiation only), SSH (KEXINIT
  algorithm listing) and SMB (SMB2 negotiate for signing requirements)

They never authenticate, brute-force, submit forms, or send exploit payloads.
A finding is a review lead, not proof that a service is vulnerable.
"""

import gzip
import http.client
import ipaddress
import json
import re
import socket
import ssl
import warnings
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID

try:
    from src import fingerprint as webfp
except ImportError:  # executed directly as src/findings.py
    import fingerprint as webfp


SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}

FINDING_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Severity",
    "Category", "Finding", "Evidence", "Recommendation",
]

# Ports mapped to the service token used for the exposure review.
PORT_TO_RISKY = {
    21: "ftp", 23: "telnet", 111: "rpcbind", 139: "smb", 445: "smb",
    389: "ldap", 636: "ldaps", 873: "rsync", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 2181: "zookeeper", 2375: "docker",
    2376: "docker", 2379: "etcd", 2380: "etcd", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 5984: "couchdb",
    5985: "winrm", 5986: "winrm", 6379: "redis", 6443: "kubernetes",
    8009: "ajp", 8200: "vault", 8500: "consul", 9042: "cassandra",
    9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch",
    10250: "kubelet", 10255: "kubelet", 11211: "memcached",
    15672: "rabbitmq", 27017: "mongodb",
}

# Nmap service names mapped to the same tokens.
SERVICE_ALIASES = {
    "ftp": "ftp", "telnet": "telnet", "rpcbind": "rpcbind", "nfs": "nfs",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
    "ldap": "ldap", "ldaps": "ldaps", "rsync": "rsync", "ms-sql-s": "mssql",
    "oracle-tns": "oracle", "docker": "docker", "etcd": "etcd",
    "mysql": "mysql", "ms-wbt-server": "rdp", "rdp": "rdp",
    "postgresql": "postgresql", "vnc": "vnc", "wsman": "winrm",
    "winrm": "winrm", "redis": "redis", "kubernetes": "kubernetes",
    "kubelet": "kubelet", "ajp13": "ajp", "elasticsearch": "elasticsearch",
    "memcached": "memcached", "mongodb": "mongodb", "zookeeper": "zookeeper",
    "couchdb": "couchdb", "consul": "consul", "vault": "vault",
    "cassandra": "cassandra", "kafka": "kafka", "rabbitmq": "rabbitmq",
    "amqp": "rabbitmq", "ssh": "ssh",
}

# token -> (severity, finding, why it matters, recommendation)
RISK_INFO = {
    "ftp": (
        "Medium", "FTP service exposed",
        "FTP sends credentials and data in clear text.",
        "Use SFTP/FTPS or restrict FTP to trusted management networks; disable if unused.",
    ),
    "telnet": (
        "High", "Telnet service exposed",
        "Telnet provides unencrypted remote administration.",
        "Disable Telnet and use SSH from trusted networks.",
    ),
    "smb": (
        "Medium", "SMB service exposed",
        "SMB file sharing is reachable from the scanned address space.",
        "Restrict SMB to trusted networks, require signing, and disable if unused.",
    ),
    "rdp": (
        "Medium", "RDP service exposed",
        "Remote Desktop is reachable from the scanned address space.",
        "Restrict RDP to VPN/bastion hosts and enforce MFA and account lockout.",
    ),
    "vnc": (
        "Medium", "VNC service exposed",
        "VNC remote desktop is reachable from the scanned address space.",
        "Restrict VNC to trusted networks and require strong authentication.",
    ),
    "winrm": (
        "Medium", "WinRM service exposed",
        "Windows Remote Management is reachable from the scanned address space.",
        "Restrict WinRM to trusted management networks.",
    ),
    "docker": (
        "High", "Docker Engine API exposed",
        "The Docker API is reachable; unauthenticated access can allow container and host control.",
        "Disable remote Docker API access or protect it with mutual TLS and network controls.",
    ),
    "kubelet": (
        "High", "Kubelet API exposed",
        "The Kubelet API is reachable; anonymous access can expose pod and node information.",
        "Restrict Kubelet API access to the control plane and disable anonymous authentication.",
    ),
    "kubernetes": (
        "Medium", "Kubernetes API exposed",
        "The Kubernetes API server is reachable from the scanned address space.",
        "Restrict API server access to trusted networks and require strong authentication.",
    ),
    "etcd": (
        "High", "etcd service exposed",
        "etcd is reachable; unauthenticated clients could read or modify cluster data.",
        "Restrict etcd to control-plane networks and enable client TLS.",
    ),
    "redis": (
        "High", "Redis service exposed",
        "Redis is reachable; unauthenticated instances can expose or modify data.",
        "Require authentication, bind to internal interfaces, and restrict network access.",
    ),
    "mongodb": (
        "High", "MongoDB service exposed",
        "MongoDB is reachable; unauthenticated databases expose data.",
        "Enable authentication, bind to internal interfaces, and restrict access.",
    ),
    "elasticsearch": (
        "Medium", "Elasticsearch service exposed",
        "The Elasticsearch HTTP API is reachable from the scanned address range.",
        "Require authentication, restrict Elasticsearch API access to trusted hosts, and keep it patched.",
    ),
    "memcached": (
        "High", "Memcached service exposed",
        "Memcached is reachable; it has no authentication by design and can leak cached data.",
        "Bind to loopback/internal interfaces and filter access.",
    ),
    "mysql": (
        "Medium", "MySQL service exposed",
        "MySQL is reachable from the scanned address range.",
        "Restrict MySQL to application hosts and require strong credentials and TLS.",
    ),
    "postgresql": (
        "Medium", "PostgreSQL service exposed",
        "PostgreSQL is reachable from the scanned address range.",
        "Restrict PostgreSQL to application hosts and require strong authentication.",
    ),
    "mssql": (
        "Medium", "MSSQL service exposed",
        "Microsoft SQL Server is reachable from the scanned address range.",
        "Restrict SQL Server to trusted hosts and enforce strong authentication.",
    ),
    "oracle": (
        "Medium", "Oracle TNS listener exposed",
        "The Oracle database listener is reachable from the scanned address range.",
        "Restrict the listener, enforce strong authentication, and keep it patched.",
    ),
    "ldap": (
        "Medium", "LDAP service exposed",
        "LDAP directory service is reachable; simple binds may traverse the network unprotected.",
        "Restrict LDAP, require TLS/LDAPS, and enforce strong authentication.",
    ),
    "ldaps": (
        "Medium", "LDAPS service exposed",
        "LDAPS directory service is reachable from the scanned address range.",
        "Restrict LDAPS to trusted networks.",
    ),
    "rsync": (
        "Medium", "rsync service exposed",
        "The rsync daemon is reachable from the scanned address range.",
        "Restrict rsync to trusted hosts or require authentication over SSH.",
    ),
    "nfs": (
        "Medium", "NFS service exposed",
        "NFS exports may be reachable from the scanned address range.",
        "Restrict NFS exports by host and use strong authentication/Kerberos.",
    ),
    "rpcbind": (
        "Medium", "rpcbind service exposed",
        "rpcbind is reachable and advertises RPC services.",
        "Restrict rpcbind to trusted networks or disable unused RPC services.",
    ),
    "ajp": (
        "Medium", "AJP connector exposed",
        "The AJP connector is reachable; AJP should not be exposed directly.",
        "Bind AJP to localhost or restrict access to the web server.",
    ),
    "couchdb": (
        "High", "CouchDB HTTP API exposed",
        "CouchDB is reachable; open instances can expose or modify databases.",
        "Require authentication, bind to internal interfaces, and restrict access.",
    ),
    "consul": (
        "Medium", "Consul service exposed",
        "The Consul HTTP/API interface is reachable from the scanned address range.",
        "Restrict Consul to trusted networks and enable ACL tokens.",
    ),
    "vault": (
        "Medium", "Vault service exposed",
        "The HashiCorp Vault API is reachable from the scanned address range.",
        "Restrict Vault to trusted networks and keep it behind an authenticated proxy.",
    ),
    "cassandra": (
        "Medium", "Cassandra service exposed",
        "The Cassandra native protocol is reachable from the scanned address range.",
        "Restrict Cassandra to application hosts and enable authentication.",
    ),
    "zookeeper": (
        "Medium", "ZooKeeper service exposed",
        "ZooKeeper is reachable; unauthenticated clients may read or modify cluster state.",
        "Restrict ZooKeeper to trusted hosts and enable authentication.",
    ),
    "kafka": (
        "Medium", "Kafka service exposed",
        "Kafka is reachable from the scanned address range.",
        "Restrict Kafka to trusted clients and enable authentication/TLS.",
    ),
    "rabbitmq": (
        "Medium", "RabbitMQ management/AMQP exposed",
        "RabbitMQ management or AMQP is reachable from the scanned address range.",
        "Restrict access to trusted networks and replace default credentials.",
    ),
}

TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 2376, 6443, 8443, 9443, 10250}
HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888}

# Services given a single read-only, unauthenticated protocol probe. These
# checks only report what the service freely answers (never credentials or
# write operations). Result: "Anonymous access" findings when it answers.
SPECIAL_PROBE_TOKENS = (
    "redis", "memcached", "docker", "elasticsearch", "couchdb",
    "kubelet", "etcd", "kubernetes", "vnc", "ssh", "smb",
)

SECURITY_HEADERS = [
    ("content-security-policy", "Content-Security-Policy"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("x-frame-options", "X-Frame-Options"),
    ("referrer-policy", "Referrer-Policy"),
]

# needle in body/title -> (severity, category, finding, recommendation)
PAGE_CHECKS = [
    (
        "phpinfo()", "High", "Information disclosure", "phpinfo() page exposed",
        "Remove phpinfo() from reachable code; it can expose configuration, paths and secrets.",
    ),
    (
        "tomcat manager", "High", "Information disclosure", "Tomcat manager interface exposed",
        "Restrict the Tomcat manager to trusted networks and require strong authentication.",
    ),
    (
        "apache tomcat", "Medium", "Default page", "Apache Tomcat default page exposed",
        "Remove default/example applications and conceal version banners.",
    ),
    (
        "welcome to nginx!", "Low", "Default page", "Default nginx page exposed",
        "Replace the default page with the intended site or return 404.",
    ),
    (
        "iis windows server", "Low", "Default page", "Default IIS page exposed",
        "Replace the IIS default page and remove unused default bindings.",
    ),
    (
        "test page for the apache http server", "Low", "Default page", "Apache default test page exposed",
        "Replace the Apache test page and remove unused default vhosts.",
    ),
    (
        "it works!", "Low", "Default page", "Apache default page exposed",
        "Replace the default page with the intended site or return 404.",
    ),
]

HTML_HINTS = ("<html", "<!doctype html", "<head", "<body")

# Additional single-GET checks for commonly exposed files and admin consoles.
# Only a positive technology-specific signature becomes a finding; ordinary
# 404/403 responses or generic login pages are ignored. Credentials are never
# submitted; a reachable login prompt is reported as attack surface only.
PATH_PROBES = (
    "/.git/HEAD",
    "/.env",
    "/server-status",
    "/actuator/env",
    "/manager/html",
    "/host-manager/html",
    "/phpmyadmin/",
    "/solr/",
    "/jenkins/",
    "/grafana/",
    "/v2/api-docs",
    "/swagger-ui/index.html",
)

SENSITIVE_ENV_KEY = re.compile(
    r"(PASS|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE|APP_KEY|DB_|DATABASE|AWS_|CREDENTIAL)",
    re.IGNORECASE,
)

RISKY_HTTP_METHODS = ("PUT", "DELETE", "TRACE", "PROPFIND", "MKCOL", "COPY", "MOVE")

# VNC/RFB security type identifiers (RFB protocol specification).
VNC_SECURITY_TYPES = {
    1: "None",
    2: "VNC Authentication",
    16: "Tight",
    18: "TLS",
    19: "VeNCrypt",
    20: "SASL",
    21: "MD5",
    22: "xvp",
    30: "Apple Remote Desktop",
}

SSH_LEGACY_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group14-sha1",
}
SSH_LEGACY_HOST_KEYS = {"ssh-dss", "ssh-rsa"}
SSH_LEGACY_CIPHERS = {
    "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "blowfish-cbc", "cast128-cbc", "arcfour", "rc4",
}
SSH_LEGACY_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-sha1"}

SMB_DIALECTS = {
    0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0",
    0x0302: "3.0.2", 0x0311: "3.1.1",
}


def hostname_matches(pattern, hostname):
    """Return True if a certificate DNS name matches a hostname."""
    pattern = str(pattern or "").strip().lower().rstrip(".")
    hostname = str(hostname or "").strip().lower().rstrip(".")

    if not pattern or not hostname:
        return False

    if pattern.startswith("*."):
        suffix = pattern[1:]
        return hostname.endswith(suffix) and hostname.count(".") == pattern.count(".")

    return pattern == hostname


def item(severity, category, finding, evidence, recommendation):
    return {
        "Severity": severity,
        "Category": category,
        "Finding": finding,
        "Evidence": evidence,
        "Recommendation": recommendation,
    }


def service_tokens(row):
    """Return the exposure tokens for one inventory row (port and service)."""
    port = int(row.get("Port") or 0)
    service = str(row.get("Service") or "").strip()
    tokens = []

    token = PORT_TO_RISKY.get(port)
    if token:
        tokens.append(token)

    alias = SERVICE_ALIASES.get(service.lower())
    if alias and alias not in tokens:
        tokens.append(alias)

    return tokens


def risky_service_findings(row):
    """Flag open ports or detected services that deserve exposure review."""
    port = int(row.get("Port") or 0)
    service = str(row.get("Service") or "").strip()
    tokens = service_tokens(row)

    results = []

    for token in tokens:
        if token not in RISK_INFO:
            continue
        severity, finding, reason, recommendation = RISK_INFO[token]
        results.append(item(
            severity,
            "Exposed service",
            finding,
            f"Open TCP port {port} observed as '{service or 'unknown'}': {reason} Authentication was not tested.",
            recommendation,
        ))

    return results


def analyze_certificate(cert, ptr_names=None, now=None):
    """Return findings for one parsed certificate dict."""
    now = now or datetime.now(timezone.utc)
    results = []
    not_after = cert.get("not_after")

    if not_after is not None:
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)

        days = (not_after - now).days

        if not_after <= now:
            results.append(item(
                "High", "TLS certificate", "Expired TLS certificate",
                f"Certificate expired on {not_after:%Y-%m-%d} ({abs(days)} day(s) ago).",
                "Renew or replace the certificate.",
            ))
        elif days <= 30:
            results.append(item(
                "Medium", "TLS certificate", "TLS certificate expires soon",
                f"Certificate expires on {not_after:%Y-%m-%d} ({days} day(s) remaining).",
                "Renew the certificate before expiration.",
            ))

    if cert.get("self_signed"):
        results.append(item(
            "Medium", "TLS certificate", "Self-signed TLS certificate",
            f"Subject and issuer are both '{cert.get('subject', '')}'.",
            "Use a certificate issued by a trusted certificate authority.",
        ))

    names = [str(name) for name in cert.get("names", []) if name]
    hosts = [str(host) for host in (ptr_names or []) if host]

    if names and hosts and not any(
        hostname_matches(name, host) for name in names for host in hosts
    ):
        results.append(item(
            "Medium", "TLS certificate", "Certificate does not match PTR hostname",
            f"Certificate names: {', '.join(names)}; PTR: {', '.join(hosts)}.",
            "Install a certificate whose names include the service hostname.",
        ))

    return results


def looks_html(headers, body):
    content_type = str(headers.get("content-type", "")).lower()
    if "html" in content_type:
        return True
    snippet = (body or "")[:2000].lower()
    return any(hint in snippet for hint in HTML_HINTS)


# Banner values that reveal nothing (placeholders or deliberate obfuscation).
_PLACEHOLDER_BANNERS = re.compile(
    r"^(?:x+|no\s+thanks|none|unknown|redacted|hidden|n/?a|not\s+set|"
    r"removed|disabled|obfuscated|private)$",
    re.IGNORECASE,
)


def _meaningful_banner(value):
    """True when a Server/X-Powered-By value actually names software."""
    text = str(value or "").strip().strip("\"'")
    if not text:
        return False
    if _PLACEHOLDER_BANNERS.fullmatch(text):
        return False
    if re.fullmatch(r"[\W_]+", text):
        return False
    return bool(re.search(r"[A-Za-z]", text))


def analyze_http(status, headers, body, tls):
    """Return findings for a single harmless GET / response."""
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body = body or ""
    low = body[:65536].lower()
    results = []

    if looks_html(headers, body):
        missing = [
            pretty for key, pretty in SECURITY_HEADERS
            if not headers.get(key)
        ]
        if tls and not headers.get("strict-transport-security"):
            missing.append("Strict-Transport-Security")
        if missing:
            results.append(item(
                "Low", "HTTP hardening", "Missing HTTP security headers",
                "Missing: " + ", ".join(missing) + ".",
                "Add the listed security headers to responses.",
            ))

    banners = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        value = headers.get(key, "").strip()
        if value and _meaningful_banner(value):
            banners.append(f"{key}: {value}")

    if banners:
        evidence = "; ".join(banners)
        has_version = bool(re.search(r"\d", evidence))
        results.append(item(
            "Low" if has_version else "Info",
            "Information disclosure",
            (
                "Server banner discloses software and version"
                if has_version else
                "Server banner discloses software name"
            ),
            evidence + ".",
            "Suppress or genericize version banners where practical.",
        ))

    if re.search(r"<title>\s*(index of|directory listing for)", low) or "index of /" in low[:2000]:
        results.append(item(
            "Medium", "Information exposure", "Directory listing enabled",
            "The HTTP response contains a directory index listing.",
            "Disable automatic directory indexes and remove sensitive files.",
        ))

    for needle, severity, category, finding, recommendation in PAGE_CHECKS:
        if needle in low:
            results.append(item(
                severity, category, finding,
                f"Response body matched '{needle}' (HTTP {status}).",
                recommendation,
            ))

    return results


def _header(headers, name):
    name = str(name).lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            return str(value)
    return ""


def _allowed_methods(headers):
    allow = _header(headers, "allow")
    if not allow:
        return []
    return [part.strip().upper() for part in allow.split(",") if part.strip()]


def analyze_http_methods(status, headers):
    """Report write-capable HTTP methods OPTIONS advertises (never exercised)."""
    advertised = [
        method for method in _allowed_methods(headers)
        if method in RISKY_HTTP_METHODS and method != "TRACE"
    ]
    if not advertised:
        return None

    return item(
        "Low", "HTTP configuration", "Write-capable HTTP methods advertised",
        f"OPTIONS / returned HTTP {status} advertising {', '.join(advertised)}; "
        "these methods were not exercised.",
        "Confirm these methods are required; disable WebDAV/write methods that are "
        "not needed and require authentication for the rest.",
    )


def analyze_trace_response(status, headers, body):
    """Report TRACE only when a single safe TRACE request is actually echoed."""
    text = str(body or "")
    echoed = "TRACE /" in text or "TRACE *" in text
    if int(status or 0) == 200 and echoed:
        return item(
            "Medium", "HTTP configuration", "HTTP TRACE method enabled",
            "TRACE / returned HTTP 200 and echoed the request, confirming the "
            "method is enabled.",
            "Disable TRACE at the web server or reverse proxy.",
        )
    return None


def analyze_path_response(path, status, headers, body):
    """Return one finding for a sensitive-path GET response, or None."""
    body = body or ""
    low = body[:16384].lower()
    status = int(status or 0)
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    if path == "/.git/HEAD":
        if status == 200 and re.match(
            r"^(ref:\s+refs/|[0-9a-f]{40}\s*$)", body.strip()
        ):
            return item(
                "High", "Web exposure", "Git repository metadata exposed",
                "GET /.git/HEAD returned a Git HEAD reference.",
                "Block /.git/ at the web server, remove repository metadata from web roots, and rotate secrets committed to history.",
            )
        return None

    if path == "/.env":
        if status != 200 or looks_html(headers, body):
            return None
        names = []
        for line in body.splitlines():
            match = re.match(
                r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=(.*)$", line
            )
            if not match:
                continue
            name, value = match.group(1), match.group(2).strip()
            if value and (
                SENSITIVE_ENV_KEY.search(name)
                or SENSITIVE_ENV_KEY.search(value[:80])
            ):
                names.append(name)
        if names:
            unique_names = sorted(set(names))
            return item(
                "High", "Web exposure", "Environment file (.env) exposed",
                f"GET /.env returned 200 with {len(unique_names)} sensitive-looking variable(s): "
                f"{', '.join(unique_names[:8])} (values redacted).",
                "Remove .env from the web root, block dotfiles, and rotate every exposed credential.",
            )
        return None

    if path == "/actuator/env":
        if status == 200 and '"propertysources"' in low:
            return item(
                "High", "Web exposure", "Spring Boot Actuator env endpoint exposed",
                "GET /actuator/env returned 200 JSON containing propertySources.",
                "Restrict Actuator endpoints to an internal management port, require authentication, and rotate exposed secrets.",
            )
        return None

    if path == "/server-status":
        if status == 200 and "apache server status" in low:
            return item(
                "Medium", "Web exposure", "Apache server-status page exposed",
                "GET /server-status returned the Apache status page.",
                "Restrict /server-status to localhost or trusted admin networks.",
            )
        return None

    if path in ("/manager/html", "/host-manager/html"):
        realm = headers.get("www-authenticate", "").lower()
        if path == "/manager/html":
            hit = (
                status == 200 and "tomcat web application manager" in low
            ) or (
                status == 401 and "tomcat" in realm and "manager" in realm
                and "host" not in realm
            )
            label = "Tomcat manager interface reachable"
        else:
            hit = (
                status == 200 and "tomcat web application manager" in low
                and "host manager" in low
            ) or (
                status == 401 and "tomcat" in realm and "host" in realm
            )
            label = "Tomcat host-manager interface reachable"
        if hit:
            detail = (
                "HTTP 401 (authentication required; no credentials were attempted)"
                if status == 401 else "HTTP 200"
            )
            return item(
                "Medium", "Admin interface", label,
                f"GET {path} returned {detail}.",
                "Restrict Tomcat management applications to trusted admin networks, remove default users, and require strong authentication.",
            )
        return None

    if path == "/phpmyadmin/":
        if status == 200 and "phpmyadmin" in low:
            return item(
                "Medium", "Admin interface", "phpMyAdmin interface reachable",
                "GET /phpmyadmin/ returned a phpMyAdmin page (HTTP 200).",
                "Restrict phpMyAdmin to trusted admin networks or disable it when unused.",
            )
        return None

    if path == "/solr/":
        if status == 200 and "solr admin" in low:
            return item(
                "Medium", "Admin interface", "Apache Solr admin interface reachable",
                "GET /solr/ returned the Solr Admin page (HTTP 200).",
                "Restrict Solr to trusted networks and require authentication.",
            )
        return None

    if path == "/jenkins/":
        if status in (200, 401, 403) and (
            headers.get("x-jenkins") or "dashboard [jenkins]" in low
        ):
            return item(
                "Medium", "Admin interface", "Jenkins interface reachable",
                f"GET /jenkins/ returned HTTP {status} with a Jenkins-specific response.",
                "Restrict Jenkins to trusted networks, require authentication, and keep it patched.",
            )
        return None

    if path == "/grafana/":
        if status == 200 and "grafana" in low and (
            "login" in low or "grafana labs" in low
        ):
            return item(
                "Medium", "Admin interface", "Grafana interface reachable",
                "GET /grafana/ returned a Grafana page (HTTP 200).",
                "Restrict Grafana to trusted networks and require strong authentication.",
            )
        return None

    if path in ("/v2/api-docs", "/swagger-ui/index.html"):
        if status == 200 and (
            '"swagger"' in low or "swagger-ui" in low or "swagger ui" in low
        ):
            return item(
                "Low", "Information disclosure", "API documentation exposed",
                f"GET {path} returned HTTP 200 with Swagger/OpenAPI content.",
                "Restrict API documentation to authenticated or internal users.",
            )
        return None

    return None


def analyze_vnc_security(info):
    """Turn a VNC security-type negotiation result into findings."""
    if not info:
        return []

    types = [int(value) for value in info.get("types") or []]
    version = info.get("version", "?")

    if not types:
        reason = str(info.get("reason") or "").strip()
        if reason:
            return [item(
                "Info", "Exposed service", "VNC refused security-type negotiation",
                f"RFB {version} server returned no security types: {reason[:200]}.",
                "Restrict VNC to trusted admin networks and confirm authentication requirements.",
            )]
        return []

    labels = [
        f"{value} ({VNC_SECURITY_TYPES.get(value, 'unknown')})"
        for value in types
    ]

    if 1 in types:
        return [item(
            "High", "Anonymous access", "VNC allows unauthenticated access",
            f"RFB {version} server offered security type 1 (None). Offered: "
            + ", ".join(labels) + ".",
            "Disable the None security type, require authentication, and restrict VNC to trusted admin networks.",
        )]

    return [item(
        "Info", "Exposed service", "VNC requires authentication",
        f"RFB {version} server requires one of: " + ", ".join(labels) + ".",
        "Restrict VNC to trusted admin networks and enforce a strong, rate-limited password.",
    )]


def is_tls_endpoint(port, service, cert_names=""):
    service = str(service or "").lower()
    if str(cert_names or "").strip():
        return True
    if any(token in service for token in ("https", "ssl", "tls")):
        return True
    return port in TLS_PORTS


def is_http_endpoint(port, service):
    service = str(service or "").lower()
    if "http" in service:
        return True
    return port in HTTP_PORTS


def fetch_certificate(ip, port, sni=None, timeout=6):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni or None) as wrapped:
                der = wrapped.getpeercert(binary_form=True)
                negotiated = wrapped.version()
    except (OSError, ssl.SSLError, ValueError):
        return None

    if not der:
        return None

    try:
        with warnings.catch_warnings():
            # Some appliances ship certificates with non-positive serial
            # numbers; parsing them still works, the warning is just noise.
            warnings.simplefilter("ignore")
            certificate = x509.load_der_x509_certificate(der)
        not_after = getattr(certificate, "not_valid_after_utc", None)
        if not_after is None:
            not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        names = set()
        for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            value = str(attribute.value).strip().lower().rstrip(".")
            if value:
                names.add(value)
        try:
            extension = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            for value in extension.get_values_for_type(x509.DNSName):
                value = str(value).strip().lower().rstrip(".")
                if value:
                    names.add(value)
        except x509.ExtensionNotFound:
            pass
    except ValueError:
        return None

    return {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "not_after": not_after,
        "names": sorted(names),
        "self_signed": certificate.issuer == certificate.subject,
        "tls_version": negotiated,
    }


def legacy_tls_versions(ip, port, sni=None, timeout=4):
    """Best-effort check for TLS 1.0/1.1 support; returns enabled labels."""
    enabled = []

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)

        for label, version in (
            ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
            ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ):
            if version is None:
                continue

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            try:
                context.minimum_version = version
                context.maximum_version = version
                context.set_ciphers("ALL:@SECLEVEL=0")
            except (ssl.SSLError, ValueError):
                continue

            try:
                with socket.create_connection((ip, port), timeout=timeout) as raw:
                    with context.wrap_socket(raw, server_hostname=sni or None):
                        enabled.append(label)
            except (OSError, ssl.SSLError, ValueError):
                pass

    return enabled


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to IP but sends the given SNI name."""

    def __init__(self, host, port, *, sni=None, context=None, timeout=8):
        super().__init__(host, port, timeout=timeout, context=context)
        self._sni = sni

    def connect(self):
        raw = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(
            raw, server_hostname=self._sni or self.host
        )


def fetch_http(ip, port, tls, host_name=None, timeout=8):
    """Make one GET / request and return status/headers/body, or None."""
    default_port = 443 if tls else 80
    host_header = host_name or ip
    if port != default_port:
        host_header = f"{host_header}:{port}"

    headers = {
        "Host": host_header,
        "User-Agent": "asn-recon/1.0 (authorized exposure checks)",
        "Accept": "*/*",
        "Connection": "close",
    }
    connection = None

    try:
        if tls:
            connection = _SNIHTTPSConnection(
                ip, port, sni=host_name,
                context=ssl._create_unverified_context(),
                timeout=timeout,
            )
        else:
            connection = http.client.HTTPConnection(ip, port, timeout=timeout)

        connection.request("GET", "/", headers=headers)
        response = connection.getresponse()
        body = response.read(65536).decode("utf-8", errors="replace")
        response_headers = {}
        for key, value in response.getheaders():
            key = key.lower()
            if key in response_headers:
                response_headers[key] += "; " + value
            else:
                response_headers[key] = value
        return {
            "status": response.status,
            "headers": response_headers,
            "body": body,
        }
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass


def _tcp_probe(ip, port, payload, timeout=4, limit=16384, settle=0.25):
    """Send one short read-only request and return the reply text, or ''."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except (OSError, ValueError):
        return ""

    data = b""
    try:
        sock.settimeout(timeout)
        sock.sendall(payload)
        while len(data) < limit:
            try:
                chunk = sock.recv(min(4096, limit - len(data)))
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            data += chunk
            # After the first reply chunk, only briefly wait for more.
            sock.settimeout(settle)
    except (OSError, ValueError):
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return data.decode("utf-8", errors="replace")


def _http_json_probe(ip, port, path, tls=False, timeout=5, limit=65536):
    """One GET request returning (status, parsed JSON or None, text)."""
    headers = {
        "Host": ip,
        "User-Agent": "asn-recon/1.0 (authorized exposure checks)",
        "Accept": "application/json, */*",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    connection = None

    try:
        if tls:
            connection = _SNIHTTPSConnection(
                ip, port, sni=None,
                context=ssl._create_unverified_context(), timeout=timeout,
            )
        else:
            connection = http.client.HTTPConnection(ip, port, timeout=timeout)
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        raw = response.read(limit)
        encoding = str(response.getheader("content-encoding") or "").lower()
        status = response.status
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None, None, ""
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass

    if "gzip" in encoding:
        try:
            raw = gzip.decompress(raw)
        except (OSError, EOFError, zlib.error):
            pass
    elif "deflate" in encoding:
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            try:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
            except zlib.error:
                pass

    body = raw.decode("utf-8", errors="replace")

    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = None

    return status, parsed, body


def _http_request(ip, port, tls, method, path, sni=None, timeout=5, limit=16384):
    """One HTTP request to an in-scope endpoint; returns status/headers/body."""
    host_header = sni or ip
    if port != (443 if tls else 80):
        host_header = f"{host_header}:{port}"

    headers = {
        "Host": host_header,
        "User-Agent": "asn-recon/1.0 (authorized exposure checks)",
        "Accept": "*/*",
        "Connection": "close",
    }
    connection = None

    try:
        if tls:
            connection = _SNIHTTPSConnection(
                ip, port, sni=sni,
                context=ssl._create_unverified_context(),
                timeout=timeout,
            )
        else:
            connection = http.client.HTTPConnection(ip, port, timeout=timeout)
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        body = response.read(limit).decode("utf-8", errors="replace")
        response_headers = {}
        for key, value in response.getheaders():
            key = key.lower()
            if key in response_headers:
                response_headers[key] += "; " + value
            else:
                response_headers[key] = value
        return {
            "status": response.status,
            "headers": response_headers,
            "body": body,
        }
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass


def probe_web_surface(ip, port, tls, sni=None, timeout=5):
    """Safe GET checks for sensitive paths/admin consoles plus OPTIONS /."""
    results = []

    for path in PATH_PROBES:
        response = _http_request(
            ip, port, tls, "GET", path, sni=sni, timeout=timeout
        )
        if not response:
            continue
        entry = analyze_path_response(
            path, response["status"], response["headers"], response["body"]
        )
        if entry:
            results.append(entry)

    options = _http_request(
        ip, port, tls, "OPTIONS", "/", sni=sni, timeout=timeout, limit=4096
    )
    if options:
        entry = analyze_http_methods(options["status"], options["headers"])
        if entry:
            results.append(entry)
        advertised = set(_allowed_methods(options["headers"]))
        if "TRACE" in advertised:
            trace = _http_request(
                ip, port, tls, "TRACE", "/", sni=sni, timeout=timeout, limit=4096
            )
            if trace:
                entry = analyze_trace_response(
                    trace["status"], trace["headers"], trace["body"]
                )
                if entry:
                    results.append(entry)

    return results


def _recv_exact(sock, size, timeout):
    sock.settimeout(timeout)
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _vnc_security_info(ip, port, timeout=4):
    """Read the security types offered by a VNC server (no auth attempt)."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except (OSError, ValueError):
        return None

    try:
        sock.settimeout(timeout)
        banner = b""
        while b"\n" not in banner and len(banner) < 64:
            chunk = sock.recv(64)
            if not chunk:
                break
            banner += chunk

        match = re.match(rb"RFB\s+(\d{3})\.(\d{3})\s*\n", banner)
        if not match or int(match.group(1)) != 3:
            return None

        minor = int(match.group(2))
        if minor >= 8:
            sock.sendall(b"RFB 003.008\n")
        elif minor == 7:
            sock.sendall(b"RFB 003.007\n")
        else:
            sock.sendall(b"RFB 003.003\n")

        types = []
        reason = ""

        if minor >= 7:
            count_data = _recv_exact(sock, 1, timeout)
            if len(count_data) != 1:
                return {"version": f"3.{minor}", "types": [], "reason": ""}
            count = count_data[0]
            if count == 0:
                length_data = _recv_exact(sock, 4, timeout)
                if len(length_data) == 4:
                    length = int.from_bytes(length_data, "big")
                    reason = _recv_exact(
                        sock, min(length, 512), timeout
                    ).decode("utf-8", errors="replace")
            else:
                types = list(_recv_exact(sock, count, timeout))
        else:
            data = _recv_exact(sock, 4, timeout)
            if len(data) == 4:
                value = int.from_bytes(data, "big")
                if value:
                    types = [value]
                else:
                    length_data = _recv_exact(sock, 4, timeout)
                    if len(length_data) == 4:
                        length = int.from_bytes(length_data, "big")
                        reason = _recv_exact(
                            sock, min(length, 512), timeout
                        ).decode("utf-8", errors="replace")

        return {"version": f"3.{minor}", "types": types, "reason": reason}
    except (OSError, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def analyze_ssh_algorithms(info):
    """Report legacy SSH KEX/host-key/cipher/MAC algorithms offered."""
    if not info:
        return []

    legacy = {}
    for key, label, weak in (
        ("kex", "KEX", SSH_LEGACY_KEX),
        ("host_keys", "host keys", SSH_LEGACY_HOST_KEYS),
        ("ciphers", "ciphers", SSH_LEGACY_CIPHERS),
        ("macs", "MACs", SSH_LEGACY_MACS),
    ):
        found = sorted(set(info.get(key) or []) & weak)
        if found:
            legacy[label] = found

    if not legacy:
        return []

    parts = [
        f"{label}: {', '.join(legacy[label])}"
        for label in ("KEX", "host keys", "ciphers", "MACs")
        if label in legacy
    ]
    banner = str(info.get("banner") or "").strip()
    prefix = f"SSH banner '{banner}': " if banner else ""
    return [item(
        "Medium", "SSH configuration", "SSH offers legacy algorithms",
        prefix + "; ".join(parts) + ".",
        "Disable legacy SHA-1/MD5, CBC and DH group1 algorithms; use modern KEX, AEAD ciphers and SHA-2 MACs.",
    )]


def analyze_smb_signing(info):
    """Report SMB signing not required or disabled (relay/tampering risk)."""
    if not info:
        return []

    dialect = info.get("dialect", "?")
    enabled = bool(info.get("signing_enabled"))
    required = bool(info.get("signing_required"))

    if required:
        return []

    evidence = (
        f"SMB {dialect} negotiate response: signing enabled={enabled}, "
        f"required={required}."
    )

    if not enabled:
        return [item(
            "High", "SMB configuration", "SMB signing disabled",
            evidence,
            "Require SMB signing on the server and clients to prevent relay and tampering attacks.",
        )]

    return [item(
        "Medium", "SMB configuration", "SMB signing not required",
        evidence,
        "Configure SMB signing as required on the server and clients to prevent relay and tampering attacks.",
    )]


def _probe_ssh(ip, port, timeout):
    return analyze_ssh_algorithms(_ssh_kex_info(ip, port, timeout=timeout))


def _probe_smb(ip, port, timeout):
    if port != 445:
        return []
    return analyze_smb_signing(_smb2_negotiate_info(ip, port, timeout=timeout))


def _probe_vnc(ip, port, timeout):
    return analyze_vnc_security(
        _vnc_security_info(ip, port, timeout=timeout)
    )


def _ssh_kex_info(ip, port, timeout=4):
    """Read the SSH server banner and KEXINIT algorithm name-lists."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except (OSError, ValueError):
        return None

    try:
        sock.settimeout(timeout)
        banner = b""
        while b"\n" not in banner and len(banner) < 256:
            chunk = sock.recv(256 - len(banner))
            if not chunk:
                break
            banner += chunk

        if not banner.startswith(b"SSH-"):
            return None

        sock.sendall(b"SSH-2.0-asn-recon_1.0\r\n")
        length_data = _recv_exact(sock, 4, timeout)
        if len(length_data) != 4:
            return None

        packet_length = int.from_bytes(length_data, "big")
        if packet_length < 6 or packet_length > 35000:
            return None

        packet = _recv_exact(sock, packet_length, timeout)
        if len(packet) != packet_length:
            return None

        padding = packet[0]
        payload = packet[1:packet_length - padding]
        if not payload or payload[0] != 20:
            return None

        position = 17  # message code + 16-byte cookie
        names = []
        for _ in range(10):
            if position + 4 > len(payload):
                return None
            size = int.from_bytes(payload[position:position + 4], "big")
            position += 4
            if position + size > len(payload):
                return None
            value = payload[position:position + size].decode(
                "ascii", errors="replace"
            )
            position += size
            names.append([entry for entry in value.split(",") if entry])

        return {
            "banner": banner.decode("utf-8", errors="replace").strip()[:120],
            "kex": names[0],
            "host_keys": names[1],
            "ciphers": sorted(set(names[2]) | set(names[3])),
            "macs": sorted(set(names[4]) | set(names[5])),
        }
    except (OSError, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _smb2_negotiate_packet():
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    header = (
        b"\xfeSMB"
        + (64).to_bytes(2, "little")
        + (0).to_bytes(2, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(2, "little")
        + (1).to_bytes(2, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(8, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0).to_bytes(8, "little")
        + b"\x00" * 16
    )
    body = (
        (36).to_bytes(2, "little")
        + len(dialects).to_bytes(2, "little")
        + (1).to_bytes(2, "little")  # SecurityMode: signing enabled
        + (0).to_bytes(2, "little")
        + (0).to_bytes(4, "little")
        + b"\x00" * 16
        + (0).to_bytes(8, "little")
        + b"".join(dialect.to_bytes(2, "little") for dialect in dialects)
    )
    message = header + body
    return len(message).to_bytes(4, "big") + message


def _smb2_negotiate_info(ip, port, timeout=4):
    """Read the SMB2 NEGOTIATE response signing requirements."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except (OSError, ValueError):
        return None

    try:
        sock.settimeout(timeout)
        sock.sendall(_smb2_negotiate_packet())
        length_data = _recv_exact(sock, 4, timeout)
        if len(length_data) != 4:
            return None

        length = int.from_bytes(length_data, "big")
        if length < 68 or length > 65536:
            return None

        data = _recv_exact(sock, length, timeout)
        if len(data) < 68 or data[:4] != b"\xfeSMB":
            return None

        if int.from_bytes(data[8:12], "little") != 0:
            return None

        if int.from_bytes(data[12:14], "little") != 0:
            return None

        security_mode = int.from_bytes(data[66:68], "little")
        dialect_value = int.from_bytes(data[68:70], "little")
        return {
            "dialect": SMB_DIALECTS.get(dialect_value, hex(dialect_value)),
            "signing_enabled": bool(security_mode & 0x0001),
            "signing_required": bool(security_mode & 0x0002),
        }
    except (OSError, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_redis(ip, port, timeout):
    text = _tcp_probe(ip, port, b"INFO server\r\n", timeout=timeout)
    if "redis_version:" not in text.lower():
        return []

    version = re.search(r"redis_version:([^\r\n]+)", text, re.IGNORECASE)
    label = f" (Redis {version.group(1).strip()})" if version else ""
    return [item(
        "High", "Anonymous access", "Redis allows unauthenticated access",
        f"INFO server succeeded without authentication{label}.",
        "Require authentication, bind Redis to internal interfaces, and restrict network access.",
    )]


def _probe_memcached(ip, port, timeout):
    text = _tcp_probe(ip, port, b"version\r\n", timeout=timeout)
    match = re.search(r"(?im)^VERSION\s+(\S+)", text)
    if not match:
        return []

    return [item(
        "High", "Anonymous access", "Memcached allows unauthenticated access",
        f"version returned VERSION {match.group(1)} without authentication.",
        "Bind Memcached to loopback/internal interfaces and filter network access.",
    )]


def _probe_docker(ip, port, timeout):
    status, data, _ = _http_json_probe(ip, port, "/version", tls=port == 2376, timeout=timeout)
    if status != 200 or not isinstance(data, dict):
        return []
    if "Version" not in data and "ApiVersion" not in data:
        return []

    evidence = (
        f"GET /version returned 200: Docker {data.get('Version', '?')} "
        f"(API {data.get('ApiVersion', '?')})."
    )
    return [item(
        "High", "Anonymous access", "Docker Engine API accessible without authentication",
        evidence,
        "Disable remote Docker API access or protect it with mutual TLS and network controls.",
    )]


def _probe_elasticsearch(ip, port, timeout):
    status, data = None, None
    scheme = "HTTP"
    body = ""
    for tls in (False, True):
        status, data, body = _http_json_probe(
            ip, port, "/", tls=tls, timeout=timeout
        )
        if status is not None:
            scheme = "HTTPS" if tls else "HTTP"
            break

    if status == 200 and isinstance(data, dict) and data.get("version"):
        version = data.get("version")
        number = version.get("number", "") if isinstance(version, dict) else str(version)
        evidence = (
            f"GET / over {scheme} returned 200: cluster_name="
            f"{data.get('cluster_name', '')}, version={number}."
        )
        return [item(
            "High", "Anonymous access",
            "Elasticsearch HTTP API accessible without authentication",
            evidence,
            "Enable Elasticsearch security features, require authentication, and "
            "restrict network access.",
        )]

    lowered = (body or "").lower()
    if status in (401, 403) and (
        "security_exception" in lowered
        or "elasticsearch" in lowered
        or "security" in _header_from_probe(data)
    ):
        return [item(
            "Info", "Exposed service", "Elasticsearch API requires authentication",
            f"GET / over {scheme} returned HTTP {status} with an Elasticsearch "
            "security response; no credentials were submitted.",
            "Keep authentication enabled and restrict the Elasticsearch API to "
            "trusted hosts.",
        )]

    return []


def _header_from_probe(data):
    if isinstance(data, dict):
        error = data.get("error")
        if isinstance(error, dict):
            header = error.get("header") or {}
            if isinstance(header, dict):
                return " ".join(str(value) for value in header.values())
    return ""


def _probe_couchdb(ip, port, timeout):
    status, data, _ = _http_json_probe(ip, port, "/", timeout=timeout)
    if status != 200 or not isinstance(data, dict):
        return []
    if str(data.get("couchdb", "")).lower() != "welcome":
        return []

    evidence = f"GET / returned 200: CouchDB {data.get('version', '?')}."
    return [item(
        "High", "Anonymous access", "CouchDB HTTP API accessible without authentication",
        evidence,
        "Require authentication, bind CouchDB to internal interfaces, and restrict access.",
    )]


def _probe_kubelet(ip, port, timeout):
    tls = port == 10250
    status, data, _ = _http_json_probe(ip, port, "/pods", tls=tls, timeout=timeout)
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return []

    evidence = f"GET /pods returned 200 with {len(data['items'])} pod(s)."
    return [item(
        "High", "Anonymous access", "Kubelet API allows anonymous pod listing",
        evidence,
        "Disable anonymous authentication/authorization in Kubelet and restrict access to the control plane.",
    )]


def _probe_etcd(ip, port, timeout):
    status, data, _ = _http_json_probe(ip, port, "/version", timeout=timeout)
    if status is None:
        status, data, _ = _http_json_probe(ip, port, "/version", tls=True, timeout=timeout)
    if status != 200 or not isinstance(data, dict) or "etcdserver" not in data:
        return []

    evidence = (
        f"GET /version returned 200: etcdserver {data.get('etcdserver', '?')}, "
        f"etcdcluster {data.get('etcdcluster', '?')}."
    )
    return [item(
        "High", "Anonymous access", "etcd API accessible without authentication",
        evidence,
        "Restrict etcd to control-plane networks and enable client certificate authentication.",
    )]


def _probe_kubernetes(ip, port, timeout):
    status, data, _ = _http_json_probe(ip, port, "/version", tls=True, timeout=timeout)
    if status is None:
        status, data, _ = _http_json_probe(ip, port, "/version", tls=False, timeout=timeout)
    if status != 200 or not isinstance(data, dict):
        return []
    if "gitVersion" not in data or "major" not in data:
        return []

    evidence = (
        f"GET /version returned 200: Kubernetes {data.get('gitVersion', '?')} "
        "(version endpoint answered anonymously)."
    )
    return [item(
        "Medium", "Anonymous access", "Kubernetes API version endpoint accessible anonymously",
        evidence,
        "Restrict the API server to trusted networks and review anonymous authorization bindings.",
    )]


SPECIAL_PROBES = {
    "redis": _probe_redis,
    "memcached": _probe_memcached,
    "docker": _probe_docker,
    "elasticsearch": _probe_elasticsearch,
    "couchdb": _probe_couchdb,
    "kubelet": _probe_kubelet,
    "etcd": _probe_etcd,
    "kubernetes": _probe_kubernetes,
    "vnc": _probe_vnc,
    "ssh": _probe_ssh,
    "smb": _probe_smb,
}


def probe_service(ip, port, tokens, timeout=4):
    """Run read-only anonymous-access probes for the given service tokens."""
    results = []

    for token in tokens:
        probe = SPECIAL_PROBES.get(token)
        if not probe:
            continue
        try:
            for entry in probe(ip, port, timeout):
                if entry not in results:
                    results.append(entry)
        except (OSError, ValueError, re.error):
            continue

    return results


def _wrap(ip, port, protocol, service, entry):
    return {
        "IP": ip,
        "Port": port,
        "Protocol": protocol or "tcp",
        "Service": service or "",
        **entry,
    }


def _endpoint_findings(ip, port, protocol, service, ptr_names, confirmed, tls, http, tokens=(), web_probes=True, fingerprints=None):
    results = []
    sni = (confirmed or ptr_names or [None])[0]

    for entry in probe_service(ip, port, tokens):
        results.append(_wrap(ip, port, protocol, service, entry))

    if tls:
        certificate = fetch_certificate(ip, port, sni)
        if certificate:
            for entry in analyze_certificate(certificate, ptr_names):
                results.append(_wrap(ip, port, protocol, service, entry))

            legacy = legacy_tls_versions(ip, port, sni)
            if legacy:
                results.append(_wrap(ip, port, protocol, service, item(
                    "Medium", "TLS configuration", "Legacy TLS protocol enabled",
                    "Server negotiated: " + ", ".join(legacy) + ".",
                    "Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
                )))

    if http:
        response = fetch_http(ip, port, tls, sni)
        if response:
            if fingerprints is not None:
                entry = webfp.fingerprint_response(
                    ip, port, protocol, service, tls, response
                )
                if entry:
                    fingerprints.append(entry)
            for entry in analyze_http(
                response["status"], response["headers"], response["body"], tls
            ):
                results.append(_wrap(ip, port, protocol, service, entry))

            if web_probes:
                for entry in probe_web_surface(ip, port, tls, sni):
                    results.append(_wrap(ip, port, protocol, service, entry))

    return results


def _inside(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in networks)


def collect_findings(rows, networks, dns_info=None, workers=16, service_probes=True, web_probes=True, fingerprints=None):
    """Run exposure checks on in-scope inventory rows only.

    When ``fingerprints`` is a list, one page-monitoring fingerprint per
    HTTP(S) endpoint is appended from the GET / response already fetched.
    """
    results = []
    endpoints = {}
    dns_info = dns_info or {}

    for row in rows:
        ip = row.get("IP", "")
        if not _inside(ip, networks):
            continue

        port = int(row.get("Port") or 0)
        service = str(row.get("Service") or "")
        protocol = row.get("Protocol", "tcp")

        for entry in risky_service_findings(row):
            results.append(_wrap(ip, port, protocol, service, entry))

        row_tokens = [
            token for token in service_tokens(row)
            if token in SPECIAL_PROBE_TOKENS
        ] if service_probes else []

        dns = dns_info.get(ip, {})
        ptr_names = list(dns.get("ptr_names") or [])
        for value in str(row.get("PTR_names_for_IP") or "").split(";"):
            value = value.strip()
            if value and value not in ptr_names:
                ptr_names.append(value)
        confirmed = list(dns.get("confirmed") or [])

        cert_names = row.get("TLS_certificate_names_on_this_port") or ""
        tls = is_tls_endpoint(port, service, cert_names)
        http = is_http_endpoint(port, service)

        key = (ip, port)
        if key not in endpoints:
            endpoints[key] = {
                "ip": ip, "port": port, "protocol": protocol, "service": service,
                "ptr": set(ptr_names), "confirmed": set(confirmed),
                "tls": tls, "http": http, "tokens": set(row_tokens),
            }
        else:
            current = endpoints[key]
            current["ptr"].update(ptr_names)
            current["confirmed"].update(confirmed)
            current["tls"] = current["tls"] or tls
            current["http"] = current["http"] or http
            current["tokens"].update(row_tokens)

    probes = [
        endpoint for endpoint in endpoints.values()
        if endpoint["tls"] or endpoint["http"] or endpoint["tokens"]
    ]

    if probes:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    _endpoint_findings,
                    endpoint["ip"], endpoint["port"], endpoint["protocol"],
                    endpoint["service"], sorted(endpoint["ptr"]),
                    sorted(endpoint["confirmed"]), endpoint["tls"], endpoint["http"],
                    sorted(endpoint["tokens"]), web_probes, fingerprints,
                )
                for endpoint in probes
            ]
            for future in as_completed(futures):
                try:
                    results.extend(future.result())
                except Exception:
                    continue

    unique = {}
    for entry in results:
        key = (entry["IP"], entry["Port"], entry["Category"], entry["Finding"])
        unique.setdefault(key, entry)

    return sorted(
        unique.values(),
        key=lambda entry: (
            SEVERITY_ORDER.get(entry["Severity"], 9),
            int(ipaddress.ip_address(entry["IP"])),
            entry["Port"],
            entry["Finding"],
        ),
    )


def _fingerprint_endpoints(rows, networks, dns_info):
    """Return unique in-scope HTTP(S) endpoints eligible for a GET / fingerprint."""
    endpoints = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip or not _inside(ip, networks):
            continue
        try:
            port = int(str(row.get("Port") or "").strip())
        except ValueError:
            continue
        service = str(row.get("Service") or "")
        cert_names = row.get("TLS_certificate_names_on_this_port") or ""
        if not is_http_endpoint(port, service):
            continue
        tls = is_tls_endpoint(port, service, cert_names)
        dns = (dns_info or {}).get(ip, {})
        ptr_names = list(dns.get("ptr_names") or [])
        for value in str(row.get("PTR_names_for_IP") or "").split(";"):
            value = value.strip()
            if value and value not in ptr_names:
                ptr_names.append(value)
        confirmed = list(dns.get("confirmed") or [])
        key = (ip, port)
        entry = endpoints.setdefault(key, {
            "ip": ip, "port": port,
            "protocol": str(row.get("Protocol") or "tcp"),
            "service": service, "ptr": [], "confirmed": [], "tls": False,
        })
        for value in ptr_names:
            if value not in entry["ptr"]:
                entry["ptr"].append(value)
        for value in confirmed:
            if value not in entry["confirmed"]:
                entry["confirmed"].append(value)
        entry["tls"] = entry["tls"] or tls
        entry["service"] = entry["service"] or service
    return endpoints


def collect_web_fingerprints(rows, networks, dns_info=None, workers=16, timeout=6):
    """Capture one GET / page fingerprint per in-scope HTTP(S) endpoint.

    This is the standalone variant used to backfill or refresh a snapshot
    without running the other exposure checks. It honours the same scope and
    non-intrusive request profile as :func:`collect_findings`.
    """
    endpoints = _fingerprint_endpoints(rows, networks, dns_info)

    def one(endpoint):
        sni = (sorted(endpoint["confirmed"]) or sorted(endpoint["ptr"]) or [None])[0]
        response = fetch_http(
            endpoint["ip"], endpoint["port"], endpoint["tls"], sni, timeout=timeout
        )
        if not response:
            return None
        return webfp.fingerprint_response(
            endpoint["ip"], endpoint["port"], endpoint["protocol"],
            endpoint["service"], endpoint["tls"], response,
        )

    results = []
    if endpoints:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for value in pool.map(one, endpoints.values()):
                if value:
                    results.append(value)
    return sorted(
        results,
        key=lambda row: (
            int(ipaddress.ip_address(row["IP"])),
            int(row["Port"]) if str(row["Port"]).isdigit() else 0,
        ),
    )
