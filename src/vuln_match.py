"""Match in-scope inventory services to a vulnerability CSV.

The default source is the CISA Known Exploited Vulnerabilities (KEV) CSV,
which lists exploited CVEs with vendor/product names but no version ranges.
Any CSV with CVE and product columns (plus optional vendor, versions, etc.)
can be supplied instead via ``--vuln-csv``.

Matching is product-level unless the CSV provides affected-version
constraints. Product-level hits are candidates to verify against the vendor
advisory; they are not proof that the detected version is vulnerable.
"""

import csv
import ipaddress
import os
import re
import shutil
import urllib.request
from pathlib import Path

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/csv/"
    "known_exploited_vulnerabilities.csv"
)

MATCH_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version",
    "CVE", "Vendor", "CSV_Product", "Vulnerability_Name",
    "Severity", "CVSS", "Date_Added", "Ransomware_Use", "CWE",
    "Affected_Versions", "Version_Check", "Confidence", "Match_Basis",
    "Required_Action", "Description", "Reference", "Source",
]

COLUMN_ALIASES = {
    "cve": ("cveID", "cve", "cve_id", "id"),
    "vendor": ("vendorProject", "vendor", "vendor_project", "project"),
    "product": ("product", "component", "package", "software", "affected_product"),
    "name": ("vulnerabilityName", "vulnerability_name", "title", "name", "vulnerability"),
    "description": ("shortDescription", "description", "summary", "details"),
    "date_added": ("dateAdded", "date_added", "published", "published_date"),
    "due_date": ("dueDate", "due_date"),
    "ransomware": ("knownRansomwareCampaignUse", "ransomware", "ransomware_use"),
    "cwes": ("cwes", "cwe", "cwe_id"),
    "required_action": ("requiredAction", "required_action", "remediation", "solution"),
    "affected_versions": (
        "affected_versions", "affectedversions", "affected_version",
        "versions", "version_range",
    ),
    "cvss": ("cvss", "cvss_score", "cvssscore", "basescore", "base_score"),
    "severity": ("severity", "risk"),
    "reference": ("reference", "url", "link", "advisory", "references"),
}

# Words ignored when comparing product names token-by-token.
STOP_WORDS = {
    "the", "and", "for", "of", "in", "on", "with", "to", "a", "an",
    "server", "servers", "web", "http", "https", "httpd", "service",
    "services", "software", "system", "systems", "application",
    "applications", "platform", "suite", "project", "version", "client",
    "clients", "manager", "management", "controller", "gateway",
    "windows", "linux", "unix", "multiple", "vulnerability",
    "vulnerabilities", "based", "using", "via",
}

CONFIDENCE_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def normalize(text):
    lowered = str(text or "").lower()
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", lowered)).strip()


def _tokens(text):
    return {
        token for token in normalize(text).split()
        if len(token) >= 3 and token not in STOP_WORDS
    }


def _contains_phrase(haystack, needle):
    return bool(needle) and f" {needle} " in f" {haystack} "


def _norm_key(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _column_mapping(fieldnames):
    lookup = {}
    for field in fieldnames or []:
        lookup.setdefault(_norm_key(field), field)

    mapping = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            key = _norm_key(alias)
            if key in lookup:
                mapping[canonical] = lookup[key]
                break
    return mapping


def download_kev(destination, url=KEV_URL, timeout=60):
    """Download the CISA KEV CSV atomically, validating its header."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")

    request = urllib.request.Request(
        url, headers={"User-Agent": "asn-recon/1.0 (vulnerability CSV cache)"}
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, \
                partial.open("wb") as handle:
            shutil.copyfileobj(response, handle)

        with partial.open("r", encoding="utf-8-sig", newline="", errors="replace") as handle:
            fieldnames = next(csv.reader(handle), None)

        mapping = _column_mapping(fieldnames)

        if "cve" not in mapping or "product" not in mapping:
            raise RuntimeError("Downloaded CSV does not look like a vulnerability feed.")

        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)

    return destination


def resolve_vulnerability_csv(path=None, state_dir=None, refresh=False, url=KEV_URL, timeout=60):
    """Return a usable CSV path, downloading/caching CISA KEV when no path is given."""
    if path:
        candidate = Path(path).expanduser()

        if not candidate.is_file():
            raise RuntimeError(f"Vulnerability CSV not found: {candidate}")

        return candidate

    if state_dir is None:
        state_dir = Path(__file__).resolve().parent.parent / "state"

    cache = Path(state_dir) / "cisa_kev.csv"

    if cache.is_file() and not refresh:
        return cache

    try:
        download_kev(cache, url=url, timeout=timeout)
    except Exception as exc:
        if cache.is_file():
            return cache
        raise RuntimeError(
            f"Could not download CISA KEV CSV ({exc}); pass --vuln-csv PATH"
        ) from exc

    return cache


def load_vulnerability_records(path):
    """Load and normalize a vulnerability CSV into matchable records."""
    with Path(path).open("r", encoding="utf-8-sig", newline="", errors="replace") as handle:
        reader = csv.DictReader(handle)
        mapping = _column_mapping(reader.fieldnames)

        if "cve" not in mapping or "product" not in mapping:
            raise ValueError(
                "Vulnerability CSV must contain CVE and product columns "
                "(for example cveID/vendorProject/product)."
            )

        records = []

        for row in reader:
            value = lambda key: str(row.get(mapping.get(key), "") or "").strip()
            cve = value("cve")
            product = value("product")

            if not cve or not product:
                continue

            record = {
                "cve": cve,
                "vendor": value("vendor"),
                "product": product,
                "name": value("name"),
                "description": value("description"),
                "date_added": value("date_added"),
                "due_date": value("due_date"),
                "ransomware": value("ransomware"),
                "cwes": value("cwes"),
                "required_action": value("required_action"),
                "affected_versions": value("affected_versions"),
                "cvss": value("cvss"),
                "severity": value("severity"),
                "reference": value("reference"),
            }
            record["_norm_product"] = normalize(product)
            record["_norm_vendor"] = normalize(record["vendor"])
            record["_tokens_product"] = _tokens(product)
            record["_tokens_vendor"] = _tokens(record["vendor"])
            records.append(record)

    return records


def _match_score(product, record):
    """Return match info for an Nmap product against one CSV record, or None."""
    product_norm = normalize(product)
    csv_product_norm = record["_norm_product"]
    vendor_norm = record["_norm_vendor"]

    if not product_norm or not csv_product_norm:
        return None

    product_score = 0
    basis = ""

    generic_product = not record["_tokens_product"]

    if product_norm == csv_product_norm:
        product_score = 3
        basis = "exact product"
    elif csv_product_norm != vendor_norm:
        # A product name that is just the vendor name (for example product
        # "Apache" with vendor "Apache") is too generic for fuzzy matching.
        if generic_product:
            # Names like "Server" or "HTTP Server" only count together with a
            # matching vendor; otherwise "Server" would match any server.
            if _contains_phrase(product_norm, csv_product_norm):
                product_score = 1.0
                basis = f"generic product phrase '{record['product']}'"
        elif _contains_phrase(product_norm, csv_product_norm):
            product_score = 3
            basis = f"product phrase '{record['product']}'"
        elif len(product_norm) >= 5 and _contains_phrase(csv_product_norm, product_norm):
            product_score = 1.5
            basis = f"partial product '{product}'"
        else:
            shared = record["_tokens_product"] & _tokens(product)
            if shared:
                product_score = 1.5 if len(shared) >= 2 else 1.0
                basis = "product token(s) " + ", ".join(sorted(shared))

    vendor_score = 0

    if vendor_norm:
        if _contains_phrase(product_norm, vendor_norm) or (
            record["_tokens_vendor"]
            and record["_tokens_vendor"] <= set(product_norm.split())
        ):
            vendor_score = 1.5
            basis = (basis + "; " if basis else "") + f"vendor '{record['vendor']}'"

    if not (product_score >= 2 or (product_score >= 1 and vendor_score >= 1.5)):
        return None

    confidence = "High" if ((vendor_score and product_score >= 1) or product_score >= 3) else "Medium"
    return {
        "score": product_score + vendor_score,
        "confidence": confidence,
        "basis": basis,
    }


def _version_tuple(text):
    match = re.search(r"\d+(?:\.\d+)*", str(text or ""))

    if not match:
        return None

    return tuple(int(part) for part in match.group(0).split("."))


def _compare(left, right):
    length = max(len(left), len(right))
    left = left + (0,) * (length - len(left))
    right = right + (0,) * (length - len(right))

    if left < right:
        return -1
    if left > right:
        return 1
    return 0


def _constraint_matches(detected, constraint):
    """Evaluate one constraint. Returns True/False, or None if unparseable."""
    text = str(constraint).strip().lower()

    if not text:
        return None

    text = re.sub(r"^v", "", text)

    wildcard = re.fullmatch(r"(\d+(?:\.\d+)*)\.(?:x|\*)", text)
    if wildcard:
        prefix = tuple(int(part) for part in wildcard.group(1).split("."))
        return detected[:len(prefix)] == prefix

    ranged = re.fullmatch(r"(\d+(?:\.\d+)*)\s*-\s*v?(\d+(?:\.\d+)*)", text)
    if ranged:
        low = tuple(int(part) for part in ranged.group(1).split("."))
        high = tuple(int(part) for part in ranged.group(2).split("."))
        return _compare(low, detected) <= 0 and _compare(detected, high) <= 0

    operator = re.fullmatch(r"(<=|>=|==|=|<|>)\s*(\d+(?:\.\d+)*)", text)
    if operator:
        symbol, version = operator.groups()
        target = tuple(int(part) for part in version.split("."))
        comparison = _compare(detected, target)

        return {
            "<": comparison < 0,
            "<=": comparison <= 0,
            ">": comparison > 0,
            ">=": comparison >= 0,
            "=": comparison == 0,
            "==": comparison == 0,
        }[symbol]

    exact = re.fullmatch(r"(\d+(?:\.\d+)*)", text)
    if exact:
        prefix = tuple(int(part) for part in exact.group(1).split("."))
        return detected[:len(prefix)] == prefix

    return None


def version_matches(detected_version, spec):
    """Evaluate a version spec.

    Alternatives are separated by ``;`` or ``|`` (OR). Within one
    alternative, comma-separated constraints are ANDed. Supported forms:
    ``<=9.0.90``, ``>=1.2,<1.5``, ``1.0-1.4``, ``9.0.x``, ``9.0`` (prefix).
    Returns True, False, or None when the version/spec cannot be parsed.
    """
    detected = _version_tuple(detected_version)

    if detected is None:
        return None

    alternatives = [part.strip() for part in re.split(r"[;|]", str(spec or "")) if part.strip()]

    if not alternatives:
        return None

    saw_unknown = False

    for alternative in alternatives:
        constraints = [part.strip() for part in alternative.split(",") if part.strip()]
        verdicts = [_constraint_matches(detected, part) for part in constraints]

        if any(verdict is None for verdict in verdicts):
            saw_unknown = True
            continue

        if all(verdicts):
            return True

    return None if saw_unknown else False


def _downgrade(confidence):
    return {"High": "Medium", "Medium": "Low", "Low": "Low"}.get(confidence, "Low")


def _inside(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    return any(address.version == network.version and address in network for network in networks)


def _sort_ip(value):
    address = ipaddress.ip_address(value)
    return address.version, int(address)


def match_vulnerabilities(rows, networks, records, source=""):
    """Match in-scope inventory rows against loaded vulnerability records."""
    results = {}
    product_cache = {}

    for row in rows:
        ip = str(row.get("IP") or "")

        if not _inside(ip, networks):
            continue

        product = str(row.get("Product") or "").strip()

        if not product:
            continue

        cache_key = product.lower()

        if cache_key not in product_cache:
            matches = []
            for record in records:
                match = _match_score(product, record)
                if match:
                    matches.append((record, match))
            product_cache[cache_key] = matches

        version = str(row.get("Version") or "").strip()
        port = row.get("Port", "")

        for record, match in product_cache[cache_key]:
            spec = record.get("affected_versions", "")
            version_check = "not_in_csv"
            confidence = match["confidence"]

            if spec:
                if not version:
                    version_check = "unknown_version"
                    confidence = _downgrade(confidence)
                else:
                    verdict = version_matches(version, spec)

                    if verdict is False:
                        continue
                    if verdict is True:
                        version_check = "matched"
                    else:
                        version_check = "spec_unparsed"
                        confidence = _downgrade(confidence)

            key = (ip, str(port), record["cve"])

            if key in results:
                continue

            results[key] = {
                "IP": ip,
                "Port": port,
                "Protocol": row.get("Protocol", "tcp"),
                "Service": row.get("Service", ""),
                "Product": product,
                "Version": version,
                "CVE": record["cve"],
                "Vendor": record["vendor"],
                "CSV_Product": record["product"],
                "Vulnerability_Name": record["name"],
                "Severity": record["severity"],
                "CVSS": record["cvss"],
                "Date_Added": record["date_added"],
                "Ransomware_Use": record["ransomware"],
                "CWE": record["cwes"],
                "Affected_Versions": spec,
                "Version_Check": version_check,
                "Confidence": confidence,
                "Match_Basis": match["basis"],
                "Required_Action": record["required_action"],
                "Description": record["description"],
                "Reference": record["reference"],
                "Source": source,
            }

    return sorted(
        results.values(),
        key=lambda row: (
            _sort_ip(row["IP"]),
            str(row["Port"]),
            CONFIDENCE_ORDER.get(row["Confidence"], 9),
            row["CVE"],
        ),
    )
