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
import json
import os
import re
import shutil
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    from src import cve_rules
except ImportError:  # executed directly as src/vuln_match.py
    import cve_rules

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/csv/"
    "known_exploited_vulnerabilities.csv"
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

MATCH_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version",
    "CVE", "Vendor", "CSV_Product", "Vulnerability_Name",
    "Severity", "CVSS", "CVSS_Vector", "Severity_Source",
    "Date_Added", "Due_Date", "Published", "Ransomware_Use", "CWE",
    "Affected_Versions", "Version_Check", "Confidence", "Match_Basis",
    "Applicability", "Applicability_Reason", "Evidence_Level",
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
    "reference": ("reference", "url", "link", "advisory", "references", "notes"),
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
SEVERITY_ORDER = {
    "Critical": 0, "High": 1, "Medium": 2, "Low": 3, "None": 4, "Info": 5,
}
NVD_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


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


# Product families that are inferred from observed web technologies when the
# scanner product string does not match the KEV product directly. For example,
# IIS serving ASP.NET is reported as "Microsoft IIS httpd" (with ASP.NET
# headers) while the KEV entry lists ".NET Framework", and the IIS path
# equivalence KEV entry lists the generic product "Windows" but names IIS in
# its description.
IIS_DESCRIPTION_HINTS = ("internet information services", " iis ")


def _record_family(record):
    product_norm = record.get("_norm_product") or normalize(record.get("product"))
    if product_norm == "net framework" or product_norm.startswith("net framework "):
        return "dotnet_framework"
    if product_norm == "windows":
        text = " " + normalize(
            str(record.get("name") or "") + " " + str(record.get("description") or "")
        ) + " "
        if any(hint in text for hint in IIS_DESCRIPTION_HINTS):
            return "iis"
    return ""


def web_tech_hints(findings_rows):
    """Collect observed ASP.NET/IIS technologies from exposure findings."""
    hints = {}

    for row in findings_rows or []:
        ip = str(row.get("IP") or "").strip()
        port = str(row.get("Port") or "").strip()
        if not ip or not port:
            continue
        evidence = " ".join(
            str(row.get(field) or "")
            for field in ("Category", "Finding", "Evidence")
        ).lower()
        if "asp.net" in evidence or "x-aspnet" in evidence:
            hints.setdefault((ip, port), set()).add("asp.net")
        if "microsoft-iis" in evidence or "internet information services" in evidence:
            hints.setdefault((ip, port), set()).add("iis")

    return hints


def _row_tech_tokens(row, tech_hints=None):
    tokens = set()
    product_norm = normalize(row.get("Product"))
    if "asp net" in product_norm or "net framework" in product_norm or "net core" in product_norm:
        tokens.add("asp.net")
    if "iis" in product_norm.split() or "internet information services" in product_norm:
        tokens.add("iis")

    if tech_hints:
        key = (str(row.get("IP") or "").strip(), str(row.get("Port") or "").strip())
        tokens.update(tech_hints.get(key, ()))

    return tokens


def _tech_match_score(tech, record):
    """Match IIS/.NET KEV entries to endpoints where those technologies were observed."""
    family = _record_family(record)
    if not family or not tech:
        return None

    if family == "dotnet_framework":
        if "asp.net" in tech:
            return {
                "score": 2.2,
                "confidence": "Medium",
                "basis": "observed ASP.NET technology matched .NET Framework product family",
            }
        return None

    if family == "iis" and ("iis" in tech or "asp.net" in tech):
        explicit = "iis" in tech
        return {
            "score": 2.0,
            "confidence": "Medium" if explicit else "Low",
            "basis": (
                "observed IIS/ASP.NET technology matched IIS named in advisory description"
                + ("" if explicit else " (ASP.NET host)")
            ),
        }
    return None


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


def match_vulnerabilities(rows, networks, records, source="", tech_hints=None):
    """Match in-scope inventory rows against loaded vulnerability records.

    Product/version matching is supplemented by observed IIS/ASP.NET
    technology matching for KEV entries whose product column is generic
    (``Windows`` or ``.NET Framework``). Those matches are labelled as
    candidates in ``Match_Basis`` and ``Confidence``.
    """
    results = {}
    product_cache = {}
    tech_records = [record for record in records if _record_family(record)]
    observations = cve_rules.build_observations(rows, tech_hints)

    for row in rows:
        ip = str(row.get("IP") or "")

        if not _inside(ip, networks):
            continue

        product = str(row.get("Product") or "").strip()
        tech = _row_tech_tokens(row, tech_hints)
        observation = observations.get(ip)

        if not product and not tech:
            continue

        cache_key = product.lower()

        if cache_key not in product_cache:
            matches = []
            for record in records:
                match = _match_score(product, record)
                if match:
                    matches.append((record, match))
            product_cache[cache_key] = matches

        candidates = {}

        def add_candidate(record, match):
            previous = candidates.get(record["cve"])
            if previous is None:
                candidates[record["cve"]] = (record, match)
                return
            better = (
                match["confidence"] == "High" and previous[1]["confidence"] != "High"
            ) or (
                CONFIDENCE_ORDER.get(match["confidence"], 9)
                < CONFIDENCE_ORDER.get(previous[1]["confidence"], 9)
            ) or (
                CONFIDENCE_ORDER.get(match["confidence"], 9)
                == CONFIDENCE_ORDER.get(previous[1]["confidence"], 9)
                and match["score"] > previous[1]["score"]
            )
            if better:
                candidates[record["cve"]] = (record, match)

        for record, match in product_cache[cache_key]:
            add_candidate(record, match)

        if tech:
            for record in tech_records:
                match = _tech_match_score(tech, record)
                if match:
                    add_candidate(record, match)

        version = str(row.get("Version") or "").strip()
        port = row.get("Port", "")

        for cve in sorted(candidates):
            record, match = candidates[cve]
            spec = record.get("affected_versions", "")
            version_check = "not_in_csv"
            confidence = match["confidence"]
            severity = record["severity"]
            cvss = record["cvss"]
            severity_source = "CSV" if (severity or cvss) else ""

            if cvss and not severity:
                severity = severity_from_score(cvss)
            elif severity:
                severity = str(severity).strip().capitalize()
                if severity == "Moderate":
                    severity = "Medium"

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

            applicability, applicability_reason = cve_rules.evaluate(
                record["cve"], observation
            )
            evidence_level = cve_rules.evidence_level(record["cve"], observation)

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
                "Severity": severity,
                "CVSS": cvss,
                "CVSS_Vector": "",
                "Severity_Source": severity_source,
                "Date_Added": record["date_added"],
                "Due_Date": record["due_date"],
                "Published": "",
                "Ransomware_Use": record["ransomware"],
                "CWE": record["cwes"],
                "Affected_Versions": spec,
                "Version_Check": version_check,
                "Confidence": confidence,
                "Match_Basis": match["basis"],
                "Applicability": applicability,
                "Applicability_Reason": applicability_reason,
                "Evidence_Level": evidence_level,
                "Required_Action": record["required_action"],
                "Description": record["description"],
                "Reference": record["reference"] or (
                    f"https://nvd.nist.gov/vuln/detail/{record['cve']}"
                    if record["cve"].upper().startswith("CVE-") else ""
                ),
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


def reportable_matches(matches):
    """Matches that are not provably inapplicable (kept for the report)."""
    return [
        match for match in matches or []
        if cve_rules.is_reportable(match.get("Applicability", cve_rules.NEEDS_VALIDATION))
    ]


def excluded_matches(matches):
    """Matches excluded because the detected version or component rules them out."""
    return [
        match for match in matches or []
        if match.get("Applicability") == cve_rules.NOT_APPLICABLE
    ]


def severity_from_score(score):
    """Map a CVSS base score to a severity label."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""

    if value >= 9.0:
        return "Critical"
    if value >= 7.0:
        return "High"
    if value >= 4.0:
        return "Medium"
    if value > 0.0:
        return "Low"
    return "None"


def parse_nvd_cve(payload):
    """Extract CVSS base score/severity/vector from an NVD API 2.0 response."""
    vulnerabilities = payload.get("vulnerabilities") if isinstance(payload, dict) else None

    if not vulnerabilities:
        return None

    cve = vulnerabilities[0].get("cve") or {}
    metrics = cve.get("metrics") or {}

    for key in NVD_METRIC_KEYS:
        entries = metrics.get(key) or []

        if not entries:
            continue

        chosen = next(
            (entry for entry in entries if str(entry.get("type", "")).lower() == "primary"),
            entries[0],
        )
        data = chosen.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or chosen.get("baseSeverity") or severity_from_score(score)
        severity = str(severity or "").strip().capitalize()
        if severity == "Moderate":
            severity = "Medium"

        return {
            "cvss": score if score is not None else "",
            "cvss_vector": data.get("vectorString", ""),
            "severity": severity,
            "source": "NVD",
            "published": str(cve.get("published") or "")[:10],
            "status": str(cve.get("vulnStatus") or ""),
            "description": _english_text(cve.get("descriptions")),
            "cwe": _cwe_values(cve.get("weaknesses")),
            "references": _reference_urls(cve.get("references")),
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }

    return None


def _english_text(items):
    for entry in items or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("lang", "")).lower().startswith("en"):
            value = str(entry.get("value") or "").strip()
            if value:
                return value
    return ""


def _cwe_values(weaknesses):
    values = set()
    for weakness in weaknesses or []:
        if not isinstance(weakness, dict):
            continue
        for entry in weakness.get("description") or []:
            if not isinstance(entry, dict):
                continue
            value = str(entry.get("value") or "").strip()
            if value.upper().startswith("CWE-"):
                values.add(value)
    return "; ".join(sorted(values))


def _reference_urls(references, limit=5):
    urls = []
    for entry in references or []:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        if url and url not in urls:
            urls.append(url)
        if len(urls) >= limit:
            break
    return urls


def _load_nvd_cache(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_nvd_cache(path, cache):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".tmp")
    partial.write_text(json.dumps(cache, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(partial, path)


def fetch_nvd_cve(cve_id, timeout=25, api_key=None):
    """Fetch one CVE's CVSS metrics from the NVD API."""
    query = urllib.parse.urlencode({"cveId": cve_id})
    request = urllib.request.Request(
        f"{NVD_URL}?{query}",
        headers={"User-Agent": "asn-recon/1.0 (NVD severity cache)"},
    )

    if api_key:
        request.add_header("apiKey", api_key)

    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8", errors="replace"))

    return parse_nvd_cve(payload)


def enrich_matches_with_nvd(
    matches, cache_path=None, api_key=None, timeout=25,
    min_interval=None, max_fetch=500, sleep=time.sleep,
):
    """Fill missing Severity/CVSS columns from NVD (cached, rate-limited)."""
    if not matches:
        return matches

    cache = _load_nvd_cache(cache_path) if cache_path else {}
    needed = []

    for match in matches:
        if str(match.get("Severity") or "").strip() and str(match.get("CVSS") or "").strip():
            continue

        cve = match.get("CVE", "")
        cached = cache.get(cve)

        if cve and (cached is None or "description" not in cached) and cve not in needed:
            needed.append(cve)

    if needed:
        interval = min_interval if min_interval is not None else (0.7 if api_key else 6.2)
        fetched = 0

        for index, cve in enumerate(needed[:max_fetch]):
            if index and interval > 0:
                sleep(interval)

            try:
                metrics = fetch_nvd_cve(cve, timeout=timeout, api_key=api_key)
            except Exception:
                continue

            if metrics:
                cache[cve] = metrics
                fetched += 1

                if cache_path:
                    _save_nvd_cache(cache_path, cache)

        if cache_path and fetched:
            _save_nvd_cache(cache_path, cache)

    for match in matches:
        data = cache.get(match.get("CVE", ""))

        if not data:
            continue

        if not str(match.get("Severity") or "").strip():
            match["Severity"] = str(data.get("severity") or "").strip().capitalize()
            if match["Severity"]:
                match["Severity_Source"] = "NVD"

        if not str(match.get("CVSS") or "").strip() and data.get("cvss") not in ("", None):
            match["CVSS"] = data["cvss"]
            if not match.get("Severity_Source"):
                match["Severity_Source"] = "NVD"

        if not match.get("CVSS_Vector"):
            match["CVSS_Vector"] = data.get("cvss_vector", "")

        if not str(match.get("Description") or "").strip() and data.get("description"):
            match["Description"] = data["description"]

        if not str(match.get("CWE") or "").strip() and data.get("cwe"):
            match["CWE"] = data["cwe"]

        if not str(match.get("Published") or "").strip() and data.get("published"):
            match["Published"] = data["published"]

        if not str(match.get("Reference") or "").strip():
            references = data.get("references") or []
            if isinstance(references, list) and references:
                match["Reference"] = "; ".join(str(url) for url in references[:3])
            elif data.get("reference"):
                match["Reference"] = str(data["reference"])
            elif data.get("cve") or match.get("CVE"):
                match["Reference"] = (
                    "https://nvd.nist.gov/vuln/detail/" + str(match.get("CVE", ""))
                )

    return matches


def sort_matches(matches):
    """Sort matches by IP, port, severity (Critical first), confidence and CVE."""
    return sorted(
        matches,
        key=lambda row: (
            _sort_ip(row["IP"]),
            str(row.get("Port", "")),
            SEVERITY_ORDER.get(str(row.get("Severity") or "").strip().capitalize(), 9),
            CONFIDENCE_ORDER.get(row.get("Confidence"), 9),
            row.get("CVE", ""),
        ),
    )
