"""Active HTTP vulnerability template scan with Nuclei (optional, opt-in).

Only in-scope HTTP(S) endpoints discovered by the inventory are scanned. The
run uses a conservative profile: HTTP templates only, redirects disabled,
Nuclei's OAST/interactsh disabled, raw request/response output omitted, and
intrusive/fuzzing/DoS/brute-force/headless/file/code tags excluded. Results are
validation leads, not proof of compromise.
"""

import argparse
import csv
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

try:
    from src import findings as exposure
except ImportError:  # executed directly as src/nuclei_scan.py
    import findings as exposure


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORTS = ROOT / "reports"

NUCLEI_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Severity",
    "Template_ID", "Template_Name", "Matcher_Name",
    "Matched_At", "Extracted_Results", "Tags",
    "Description", "Remediation", "Reference", "Timestamp", "Source",
]

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
SEVERITY_NAMES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "unknown": "Info",
}

# Template tags that can change state, cause load, brute-force, or reach out to
# third parties. They are excluded from every Nuclei run.
EXCLUDED_TAGS = (
    "dos", "fuzz", "fuzzing", "intrusive", "bruteforce", "brute-force",
    "headless", "file", "code", "oast", "ssrf", "default-login",
    "default-logins",
)

# Nuclei's tag profile used by default: CISA KEV-tagged HTTP templates. These
# actively check whether a known-exploited flaw responds on the endpoint; they
# are validation leads, not proof of compromise. Override with --nuclei-tags.
DEFAULT_TAGS = ("kev",)


class NucleiUnavailable(RuntimeError):
    """Raised when Nuclei or its templates are not installed."""


def normalize_severity(value):
    return SEVERITY_NAMES.get(str(value or "").strip().lower(), "Info")


def _networks(networks):
    result = []
    for network in networks or []:
        result.append(
            network if hasattr(network, "num_addresses")
            else ipaddress.ip_network(str(network), strict=False)
        )
    return result


def in_scope(ip, networks):
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(
        address.version == network.version and address in network
        for network in _networks(networks)
    )


def build_targets(rows, networks):
    """Return HTTP(S) target URLs for in-scope inventory endpoints only."""
    nets = _networks(networks)
    targets = {}
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not in_scope(ip, nets):
            continue
        try:
            port = int(str(row.get("Port") or "").strip())
        except ValueError:
            continue
        service = str(row.get("Service") or "").strip()
        cert_names = str(row.get("TLS_certificate_names_on_this_port") or "")
        if not (
            exposure.is_http_endpoint(port, service)
            or (cert_names and exposure.is_tls_endpoint(port, service, cert_names))
        ):
            continue
        tls = exposure.is_tls_endpoint(port, service, cert_names)
        scheme = "https" if tls else "http"
        url = f"{scheme}://{ip}:{port}"
        targets.setdefault(url, {
            "ip": ip,
            "port": port,
            "service": service or ("https" if tls else "http"),
            "url": url,
        })
    return sorted(
        targets.values(),
        key=lambda item: (
            ipaddress.ip_address(item["ip"]), item["port"], item["url"],
        ),
    )


def _split_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [part.strip() for part in str(value).split(",") if part.strip()]


def _template_root(explicit_root=None):
    if explicit_root:
        return Path(explicit_root).expanduser()
    env_root = os.getenv("NUCLEI_TEMPLATES_DIR", "").strip()
    if env_root:
        return Path(env_root).expanduser()
    candidates = (
        Path.home() / "nuclei-templates",
        Path.home() / ".local" / "nuclei-templates",
        Path("/usr/share/nuclei-templates"),
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return None


def resolve_template_paths(template_root=None, template_paths=None):
    """Resolve Nuclei template paths (or verify explicit paths)."""
    explicit = _split_list(template_paths)
    if explicit:
        missing = [path for path in explicit if not Path(path).expanduser().exists()]
        if missing:
            raise NucleiUnavailable(
                "Nuclei template path not found: " + ", ".join(missing)
            )
        return [str(Path(path).expanduser()) for path in explicit]

    root = _template_root(template_root)
    if root is None or not root.is_dir():
        raise NucleiUnavailable(
            "Nuclei templates directory was not found. Install the templates "
            "with 'nuclei -update-templates' or set NUCLEI_TEMPLATES_DIR."
        )
    return [str(root)]


def find_nuclei_binary(explicit=None):
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file():
            return str(path)
        found = shutil.which(str(explicit))
        if found:
            return found
        raise NucleiUnavailable(f"Nuclei executable not found: {explicit}")
    found = shutil.which("nuclei")
    if found:
        return found
    for candidate in (
        Path.home() / ".local" / "bin" / "nuclei",
        Path.home() / "go" / "bin" / "nuclei",
    ):
        if candidate.is_file():
            return str(candidate)
    raise NucleiUnavailable(
        "Nuclei executable was not found in PATH or ~/.local/bin. "
        "Install Nuclei to enable active template checks."
    )


def build_command(
    nuclei_bin, targets_file, output_file, template_paths,
    *, tags=DEFAULT_TAGS, rate_limit=50, concurrency=15,
    request_timeout=10,
):
    command = [
        str(nuclei_bin),
        "-jsonl",
        "-silent",
        "-nc",
        "-duc",
        "-ni",
        "-dr",
        "-or",
        "-ot",
        "-severity", "critical,high,medium,low,info",
        "-pt", "http",
        "-etags", ",".join(EXCLUDED_TAGS),
        "-rate-limit", str(int(rate_limit)),
        "-concurrency", str(int(concurrency)),
        "-bulk-size", str(min(int(concurrency), 25)),
        "-timeout", str(int(request_timeout)),
        "-retries", "1",
        "-l", str(targets_file),
        "-o", str(output_file),
    ]
    tag_list = [
        tag for tag in _split_list(tags)
        if tag.lower() not in ("all", "*", "any")
    ]
    if tag_list:
        command.extend(["-tags", ",".join(tag_list)])
    for path in template_paths:
        command.extend(["-t", str(path)])
    return command


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return ""


def _result_ip_port(result):
    ip = _valid_ip(result.get("ip"))
    port = str(result.get("port") or "").strip()
    if not port:
        host = str(result.get("host") or "").strip()
        if "://" not in host and host.count(":") == 1:
            host, _, maybe_port = host.partition(":")
            if maybe_port.isdigit():
                port = maybe_port
                if not ip:
                    ip = _valid_ip(host)
        if not port:
            matched_at = str(result.get("matched-at") or "").strip()
            if matched_at:
                parsed = urlsplit(matched_at)
                if not ip:
                    ip = _valid_ip(parsed.hostname or "")
                port = str(parsed.port or (443 if parsed.scheme == "https" else 80))
    if not ip:
        matched_at = str(result.get("matched-at") or "")
        if matched_at:
            parsed = urlsplit(matched_at)
            ip = _valid_ip(parsed.hostname or "")
    return ip, port


def _normalize_result(result, networks):
    ip, port = _result_ip_port(result)
    if not ip or not in_scope(ip, networks):
        return None
    if not str(port).isdigit():
        port = ""
    info = result.get("info") if isinstance(result.get("info"), dict) else {}
    matched_at = str(result.get("matched-at") or "")
    scheme = urlsplit(matched_at).scheme or "http"
    extracted = result.get("extracted-results")
    if isinstance(extracted, (list, tuple)):
        extracted = "; ".join(str(item) for item in extracted)
    references = info.get("reference")
    if isinstance(references, (list, tuple)):
        references = "; ".join(str(item) for item in references)
    tags = info.get("tags")
    if isinstance(tags, (list, tuple)):
        tags = ", ".join(str(item) for item in tags)
    return {
        "IP": ip,
        "Port": port,
        "Protocol": "tcp",
        "Service": scheme if scheme in ("http", "https") else "",
        "Severity": normalize_severity(info.get("severity")),
        "Template_ID": str(result.get("template-id") or ""),
        "Template_Name": str(info.get("name") or ""),
        "Matcher_Name": str(result.get("matcher-name") or ""),
        "Matched_At": matched_at,
        "Extracted_Results": str(extracted or ""),
        "Tags": str(tags or ""),
        "Description": str(info.get("description") or ""),
        "Remediation": str(info.get("remediation") or ""),
        "Reference": str(references or ""),
        "Timestamp": str(result.get("timestamp") or ""),
        "Source": "nuclei",
    }


def parse_results(text, networks):
    """Parse Nuclei JSONL output, keeping in-scope results only."""
    rows = []
    seen = set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        row = _normalize_result(payload, networks)
        if not row:
            continue
        key = (
            row["IP"], row["Port"], row["Template_ID"],
            row["Matched_At"], row["Matcher_Name"],
        )
        if key in seen:
            continue
        seen.add(key)
        rows.append(row)
    rows.sort(key=lambda row: (
        SEVERITY_ORDER.get(row["Severity"], 9),
        ipaddress.ip_address(row["IP"]),
        row["Port"],
        row["Template_ID"],
        row["Matched_At"],
    ))
    return rows


def run_nuclei(
    rows, networks, *, nuclei_bin=None, template_root=None,
    template_paths=None, tags=DEFAULT_TAGS, rate_limit=50,
    concurrency=15, request_timeout=10, timeout=1800,
):
    """Run Nuclei against in-scope HTTP(S) endpoints and return CSV rows."""
    targets = build_targets(rows, networks)
    if not targets:
        return []
    binary = find_nuclei_binary(nuclei_bin)
    paths = resolve_template_paths(template_root, template_paths)
    with tempfile.TemporaryDirectory(prefix="nuclei-") as temp_dir:
        temp_path = Path(temp_dir)
        targets_file = temp_path / "targets.txt"
        output_file = temp_path / "results.jsonl"
        targets_file.write_text(
            "\n".join(target["url"] for target in targets) + "\n",
            encoding="utf-8",
        )
        command = build_command(
            binary, targets_file, output_file, paths,
            tags=tags, rate_limit=rate_limit, concurrency=concurrency,
            request_timeout=request_timeout,
        )
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Nuclei timed out after {timeout} seconds"
            ) from exc
        output = ""
        if output_file.is_file():
            output = output_file.read_text(encoding="utf-8", errors="replace")
        if not output.strip():
            output = completed.stdout or ""
        results = parse_results(output, networks)
        if completed.returncode != 0 and not results:
            detail = (completed.stderr or "").strip().splitlines()
            tail = detail[-1] if detail else "no stderr output"
            raise RuntimeError(
                f"Nuclei exited with code {completed.returncode}: {tail}"
            )
        return results


def write_csv(path, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=NUCLEI_COLUMNS, extrasaction="ignore",
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({
                column: row.get(column, "") for column in NUCLEI_COLUMNS
            })
    return path


def parse_cidrs(text):
    return [
        ipaddress.ip_network(part.strip(), strict=False)
        for part in str(text or "").split(",") if part.strip()
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Run Nuclei active HTTP templates against in-scope endpoints of "
            "an existing scan tag and write nuclei_findings_<tag>.csv"
        )
    )
    parser.add_argument("--tag", required=True, help="Existing scan tag")
    parser.add_argument("--cidrs", required=True, help="Confirmed scope prefixes, comma-separated")
    parser.add_argument("--reports-dir", default=str(DEFAULT_REPORTS))
    parser.add_argument("--nuclei-bin", help="Path to the nuclei executable")
    parser.add_argument("--nuclei-templates", help="Path to nuclei-templates root")
    parser.add_argument(
        "--nuclei-tags", default="kev",
        help="Comma-separated Nuclei template tags (default: kev)",
    )
    parser.add_argument("--rate-limit", type=int, default=50)
    parser.add_argument("--concurrency", type=int, default=15)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--output", help="Output CSV path")
    args = parser.parse_args(argv)

    reports_dir = Path(args.reports_dir)
    scan_path = reports_dir / f"scan_report_{args.tag}.csv"
    if not scan_path.is_file():
        print(f"[!] Scan report not found: {scan_path}", file=sys.stderr)
        return 1
    with scan_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    networks = parse_cidrs(args.cidrs)
    print(f"[+] Nuclei targets: {len(build_targets(rows, networks))} in-scope HTTP(S) endpoint(s)")
    try:
        results = run_nuclei(
            rows, networks,
            nuclei_bin=args.nuclei_bin,
            template_root=args.nuclei_templates,
            tags=args.nuclei_tags,
            rate_limit=args.rate_limit,
            concurrency=args.concurrency,
            timeout=args.timeout,
        )
    except (NucleiUnavailable, RuntimeError, OSError) as exc:
        print(f"[!] Nuclei active scan failed: {exc}", file=sys.stderr)
        return 1
    output = Path(args.output) if args.output else (
        reports_dir / f"nuclei_findings_{args.tag}.csv"
    )
    write_csv(output, results)
    counts = Counter(row["Severity"] for row in results)
    print(
        f"[+] Nuclei results: {len(results)} row(s) "
        f"({', '.join(f'{sev}={counts.get(sev, 0)}' for sev in SEVERITY_ORDER) or 'none'})"
    )
    print(f"[+] Saved: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
