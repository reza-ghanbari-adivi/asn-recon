"""Version- and prerequisite-based applicability rules for matched KEV CVEs.

CISA KEV lists exploited CVEs with a product but no affected-version range, so
product/technology matching alone produces candidates such as the IIS 6.0-only
CVE-2017-7269 on modern IIS, or fixed Tomcat CVEs on a patched 9.0.91 build.
This module adds a small, auditable rule set so the pipeline can say something
stronger than "product matched":

* ``Applicable`` - the detected version is inside the published affected range
  and no extra prerequisite is required.
* ``Needs validation`` - the version is plausibly affected but a configuration
  prerequisite cannot be verified from outside (for example an enabled AJP
  connector or the installed .NET Framework patch level).
* ``Not applicable`` - the detected version is outside every affected range, or
  a required component (for example SQL Server Reporting Services) was not
  detected. These matches are excluded from the report and listed separately
  with the reason.

Unknown CVEs fall back to ``Needs validation`` rather than being dropped, so a
new KEV entry is never silently treated as safe.
"""

import re
from collections import defaultdict

APPLICABLE = "Applicable"
NEEDS_VALIDATION = "Needs validation"
NOT_APPLICABLE = "Not applicable"

STATUS_ORDER = {APPLICABLE: 0, NEEDS_VALIDATION: 1, NOT_APPLICABLE: 2}

# Families whose banner versions are meaningful for version comparisons.
_FAMILY_VERSION_PATTERNS = {
    "tomcat": (r"\btomcat\b",),
    "iis": (r"\biis\b", r"internet information services"),
    "dotnet": (r"\basp\.net\b", r"\bnet framework\b"),
    "sqlserver": (r"sql server", r"\bmssql\b", r"ms-sql"),
    "ssrs": (r"reporting services", r"reportserver"),
}


def _norm(text):
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9.]+", " ", str(text or "").lower())).strip()


def parse_version(text):
    """Return a comparable version tuple, or None when no digits are present."""
    numbers = [int(part) for part in re.findall(r"\d+", str(text or ""))][:6]
    if not numbers:
        return None
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def _in_range(version, low, high):
    if low is not None and version < low:
        return False
    if high is not None and version > high:
        return False
    return True


# For each CVE: detected family, inclusive affected ranges and the extra
# configuration prerequisite that a scan cannot verify from outside.
VERSION_RULES = {
    "CVE-2016-8735": {
        "family": "tomcat",
        "ranges": [
            ((0, 0, 0), (6, 0, 47)),
            ((7, 0, 0), (7, 0, 72)),
            ((8, 0, 0), (8, 0, 38)),
            ((8, 5, 0), (8, 5, 6)),
            ((9, 0, 0), (9, 0, 0, 11)),
        ],
        "feature": "a reachable JMX/RMI lifecycle listener (JmxRemoteLifecycleListener)",
    },
    "CVE-2020-1938": {
        "family": "tomcat",
        "ranges": [
            ((0, 0, 0), (6, 0, 53)),
            ((7, 0, 0), (7, 0, 99)),
            ((8, 5, 0), (8, 5, 50)),
            ((9, 0, 0), (9, 0, 0, 30)),
        ],
        "feature": "an enabled AJP connector reachable by the attacker",
    },
    "CVE-2025-24813": {
        "family": "tomcat",
        "ranges": [
            ((8, 5, 0), (8, 5, 100)),
            ((9, 0, 0), (9, 0, 98)),
            ((10, 1, 0), (10, 1, 34)),
            ((11, 0, 0), (11, 0, 2)),
        ],
        "feature": "a write-enabled Default Servlet and partial PUT support",
    },
    "CVE-2026-34486": {
        "family": "tomcat",
        "ranges": [
            ((9, 0, 116), (9, 0, 116)),
            ((10, 1, 53), (10, 1, 53)),
            ((11, 0, 20), (11, 0, 20)),
        ],
        "feature": "the default EncryptInterceptor configuration",
    },
    "CVE-2023-45648": {
        "family": "tomcat",
        "ranges": [
            ((8, 5, 0), (8, 5, 93)),
            ((9, 0, 0), (9, 0, 81)),
            ((10, 1, 0), (10, 1, 13)),
            ((11, 0, 0), (11, 0, 0, 11)),
        ],
        "feature": "",
    },
    "CVE-2017-12615": {
        "family": "tomcat",
        "ranges": [((7, 0, 0), (7, 0, 79))],
        "feature": "a Windows host with HTTP PUT enabled (Default servlet readonly=false)",
    },
    "CVE-2017-12617": {
        "family": "tomcat",
        "ranges": [
            ((7, 0, 0), (7, 0, 81)),
            ((8, 0, 0), (8, 0, 46)),
            ((8, 5, 0), (8, 5, 22)),
            ((9, 0, 0), (9, 0, 0)),
        ],
        "feature": "HTTP PUT enabled on the Default servlet",
    },
    "CVE-2017-7269": {
        "family": "iis",
        "ranges": [((6, 0, 0), (6, 0, 9999))],
        "feature": "WebDAV enabled on IIS 6.0 / Windows Server 2003 R2",
    },
}

# CVEs whose relevance depends on the installed patch level, which a banner
# does not expose (for example CLR 4.0.30319 says nothing about the patch).
PATCH_LEVEL_RULES = {
    "CVE-2026-105519": {
        "family": "iis",
        "feature": "an ASP.NET Forms-authenticated endpoint with configuration-based restrictions",
    },
    "CVE-2026-142748": {
        "family": "dotnet",
        "feature": "the ASP.NET dynamic compilation pipeline",
    },
    "CVE-2020-0646": {
        "family": "dotnet",
        "feature": "an application that parses untrusted XML/XAML",
    },
    "CVE-2020-1147": {
        "family": "dotnet",
        "feature": "an application (or SharePoint / Visual Studio) that parses untrusted XML",
    },
    "CVE-2017-8759": {
        "family": "dotnet",
        "feature": "an application that consumes SOAP/WSDL",
    },
    "CVE-2024-29059": {
        "family": "dotnet",
        "feature": "a reachable .NET Remoting / ObjRef endpoint",
    },
    "CVE-2019-1068": {
        "family": "sqlserver",
        "feature": "a reachable SQL Server engine",
    },
}

# CVEs that are only applicable when another detected component is present.
PREREQUISITE_RULES = {
    "CVE-2020-0618": {
        "family": "sqlserver",
        "requires": "ssrs",
        "reason": (
            "The KEV entry requires SQL Server Reporting Services, which was not "
            "detected; only the SQL Server engine port was seen."
        ),
    },
}


def families_for(product, tokens=()):
    """Detected product families for a banner, including evidence tokens."""
    text = _norm(product)
    families = set()
    if "tomcat" in text:
        families.add("tomcat")
    if re.search(r"\biis\b", text) or "internet information services" in text:
        families.add("iis")
    if "httpapi" in text:
        families.add("iis")
    if re.search(r"\basp\.net\b", text) or "net framework" in text:
        families.add("dotnet")
    if "sql server" in text or re.search(r"\bmssql\b", text) or "ms sql" in text:
        families.add("sqlserver")
    if re.search(r"reporting services\b", text) or "reportserver" in text:
        families.add("ssrs")
        families.add("sqlserver")
    for token in tokens or ():
        if token == "iis":
            families.add("iis")
        elif token in ("asp.net", "dotnet"):
            families.add("dotnet")
    return families


def version_families_for(product):
    """Families whose banner version can be trusted for range comparisons."""
    text = _norm(product)
    families = set()
    for family, patterns in _FAMILY_VERSION_PATTERNS.items():
        if any(re.search(pattern, text) for pattern in patterns):
            families.add(family)
    return families


def build_observations(rows, tech_hints=None):
    """Return per-IP observed families and best-known family versions."""
    observations = defaultdict(lambda: {
        "families": set(), "versions": {}, "version_text": {},
    })
    for row in rows or []:
        ip = str(row.get("IP") or "").strip()
        if not ip:
            continue
        product = str(row.get("Product") or "")
        tokens = (tech_hints or {}).get((ip, str(row.get("Port") or "").strip()), ())
        record = observations[ip]
        record["families"] |= families_for(product, tokens)
        version = parse_version(row.get("Version"))
        if version is None:
            continue
        for family in version_families_for(product):
            current = record["versions"].get(family)
            if current is None or version > current:
                record["versions"][family] = version
                record["version_text"][family] = str(row.get("Version") or "").strip()
    return observations


def evaluate(cve, observation):
    """Return ``(status, reason)`` for a matched CVE on one IP."""
    observation = observation or {"families": set(), "versions": {}, "version_text": {}}

    rule = VERSION_RULES.get(cve)
    if rule:
        family = rule["family"]
        version = observation["versions"].get(family)
        if version is None:
            return NEEDS_VALIDATION, (
                f"the {family} version was not exposed by the banner, so the "
                "affected range cannot be confirmed"
            )
        detected = observation["version_text"].get(family) or "unknown"
        if not any(_in_range(version, low, high) for low, high in rule["ranges"]):
            return NOT_APPLICABLE, (
                f"detected {family} {detected} is outside the affected version "
                "range for this KEV entry"
            )
        feature = rule.get("feature")
        if feature:
            return NEEDS_VALIDATION, (
                f"detected {family} {detected} is in the affected range; verify "
                f"that {feature} applies"
            )
        return APPLICABLE, (
            f"detected {family} {detected} falls in the affected version range"
        )

    rule = PREREQUISITE_RULES.get(cve)
    if rule:
        if rule["requires"] not in observation["families"]:
            return NOT_APPLICABLE, rule["reason"]
        return NEEDS_VALIDATION, (
            f"required component {rule['requires']} detected; confirm the exact "
            "build and patch level"
        )

    rule = PATCH_LEVEL_RULES.get(cve)
    if rule:
        feature = rule.get("feature")
        if feature:
            return NEEDS_VALIDATION, (
                "the banner does not expose the patch level; verify the installed "
                f"build and whether {feature} is present"
            )
        return NEEDS_VALIDATION, (
            "the banner does not expose the patch level; verify the installed build"
        )

    return NEEDS_VALIDATION, (
        "no local applicability rule; verify the exact version against the vendor "
        "advisory"
    )


EVIDENCE_VERSION = "version"
EVIDENCE_FAMILY = "family"


def evidence_level(cve, observation):
    """How strongly a match is tied to a detected version.

    ``version`` means an affected-version rule was evaluated against a version
    the banner exposed (for example Tomcat 9.0.91). ``family`` means only the
    product/technology family was observed and the affected version or patch
    level could not be read from the outside (for example ASP.NET/IIS hosts
    where the .NET Framework patch level is unknown). Family-level matches are
    advisory leads, not version-gated candidates.
    """
    rule = VERSION_RULES.get(str(cve or "").strip().upper())
    if rule and observation:
        versions = observation.get("versions") or {}
        if versions.get(rule["family"]) is not None:
            return EVIDENCE_VERSION
    return EVIDENCE_FAMILY


def row_evidence_level(row):
    """Evidence level for a match row, tolerating CSVs written before the column."""
    level = str((row or {}).get("Evidence_Level") or "").strip().lower()
    if level in (EVIDENCE_VERSION, EVIDENCE_FAMILY):
        return level
    cve = str((row or {}).get("CVE") or "").strip().upper()
    reason = str((row or {}).get("Applicability_Reason") or "").lower()
    if cve in VERSION_RULES and "affected range" in reason:
        return EVIDENCE_VERSION
    return EVIDENCE_FAMILY


def is_version_candidate(row):
    return row_evidence_level(row) == EVIDENCE_VERSION


def is_reportable(status):
    return status != NOT_APPLICABLE
