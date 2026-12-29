"""DNS-only subdomain-takeover screening for approved hostnames.

ScopeSentry's SubdomainSecurity module checks CNAME records against a list of
takeover-prone providers and then fetches the target over HTTP to confirm the
provider's "unclaimed" page. This module keeps the CNAME-first idea but stays
strictly inside the engagement's scope rules: only DNS queries are sent, and
no HTTP request is ever made to a third-party CNAME target that is outside the
confirmed ASN prefixes.

A hostname is reported when its CNAME chain ends at a name that does not
resolve to an address (NXDOMAIN or no A/AAAA answer). Such a record is a
*review lead* for possible subdomain takeover, not proof: the target service
must be validated by the asset owner. Provider labels come from a short,
curated heuristic list and are not exhaustive.
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver

TAKEOVER_COLUMNS = [
    "Hostname", "CNAME_Chain", "Final_Target", "Provider", "Signal",
    "Severity", "Confidence", "Evidence", "Recommendation",
]

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# Curated suffix -> provider label. This is a short heuristic for prioritising
# review, not a complete list of claimable SaaS platforms.
PROVIDER_SUFFIXES = (
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("herokudns.com", "Heroku"),
    ("herokussl.com", "Heroku"),
    ("azurewebsites.net", "Microsoft Azure"),
    ("cloudapp.azure.com", "Microsoft Azure"),
    ("trafficmanager.net", "Microsoft Azure"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("s3.amazonaws.com", "Amazon S3"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk"),
    ("wordpress.com", "WordPress.com"),
    ("netlify.app", "Netlify"),
    ("netlify.com", "Netlify"),
    ("vercel.app", "Vercel"),
    ("now.sh", "Vercel"),
    ("pages.dev", "Cloudflare Pages"),
    ("web.app", "Firebase Hosting"),
    ("firebaseapp.com", "Firebase Hosting"),
    ("appspot.com", "Google App Engine"),
    ("fastly.net", "Fastly"),
    ("zendesk.com", "Zendesk"),
    ("freshdesk.com", "Freshdesk"),
    ("readme.io", "Readme"),
    ("surge.sh", "Surge"),
    ("bitbucket.io", "Bitbucket"),
    ("gitbook.io", "GitBook"),
    ("pantheonsite.io", "Pantheon"),
    ("myshopify.com", "Shopify"),
    ("tumblr.com", "Tumblr"),
    ("statuspage.io", "Statuspage"),
    ("instatus.com", "Instatus"),
    ("ngrok.io", "ngrok"),
    ("ngrok-free.app", "ngrok"),
    ("fly.dev", "Fly.io"),
    ("onrender.com", "Render"),
)

_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$")


def normalize_name(value):
    return str(value or "").strip().strip('"').lower().rstrip(".")


def valid_hostname(value):
    name = normalize_name(value)
    return bool(name and len(name) <= 253 and "." in name and _HOST_RE.match(name))


def provider_for(target):
    """Return the takeover-prone provider label for a CNAME target, or ''."""
    target = normalize_name(target)
    for suffix, label in PROVIDER_SUFFIXES:
        if target == suffix or target.endswith("." + suffix):
            return label
    return ""


def make_dns_query(nameservers=(), system_fallback=True, timeout=2, lifetime=8):
    """Build a ``query(name, rdtype)`` callable that raises dnspython errors.

    NXDOMAIN and NoAnswer are propagated so the caller can tell a missing name
    from a resolver failure; other resolver errors are retried on the fallback
    resolver when one is available.
    """
    nameservers = [str(server) for server in (nameservers or []) if str(server).strip()]

    def query(name, record_type):
        candidates = []
        if nameservers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(nameservers)
            resolver.timeout = timeout
            resolver.lifetime = lifetime
            resolver.search = []
            candidates.append(resolver)
        if system_fallback:
            resolver = dns.resolver.Resolver()
            resolver.timeout = timeout
            resolver.lifetime = lifetime
            try:
                resolver.search = []
            except AttributeError:  # pragma: no cover - older dnspython
                pass
            candidates.append(resolver)
        last_error = None
        for resolver in candidates:
            try:
                answers = resolver.resolve(name, record_type, search=False)
                return [normalize_name(answer) for answer in answers if str(answer).strip()]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                raise
            except (dns.exception.DNSException, ValueError, OSError) as exc:
                last_error = exc
                continue
        if last_error is not None:
            raise last_error
        raise dns.resolver.NoAnswer()

    return query


def _default_query():
    return make_dns_query()


def cname_chain(hostname, query, max_hops=8):
    """Follow CNAME records and return ``(chain, final_target, status)``.

    ``status`` is one of: ``no_cname``, ``target_resolves``, ``target_nxdomain``,
    ``target_unresolved``, ``loop``, ``too_deep`` or ``dns_error``.
    """
    current = normalize_name(hostname)
    chain = [current]
    saw_cname = False
    for _ in range(max_hops):
        try:
            records = query(current, "CNAME")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records = []
        except (dns.exception.DNSException, ValueError, OSError):
            return chain, current, "dns_error"
        records = [normalize_name(record) for record in (records or []) if str(record).strip()]
        if not records:
            break
        saw_cname = True
        target = records[0]
        if target in chain:
            return chain, target, "loop"
        chain.append(target)
        current = target
    else:
        return chain, current, "too_deep"

    if not saw_cname:
        return chain, current, "no_cname"

    for record_type in ("A", "AAAA"):
        try:
            if query(current, record_type):
                return chain, current, "target_resolves"
        except dns.resolver.NXDOMAIN:
            return chain, current, "target_nxdomain"
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, ValueError, OSError):
            return chain, current, "dns_error"
    return chain, current, "target_unresolved"


def classify_hostname(hostname, query=None, max_hops=8):
    """Return ``(row_or_none, status, provider)`` for one hostname."""
    query = query or _default_query()
    chain, target, status = cname_chain(hostname, query, max_hops=max_hops)
    provider = provider_for(target) if status in ("target_nxdomain", "target_unresolved") else ""
    if status == "target_resolves" and len(chain) > 1:
        # The CNAME target resolves; a separate provider-side "unclaimed page"
        # check would require an out-of-scope HTTP request, so no finding is
        # raised here.
        return None, status, provider
    if status in ("no_cname", "target_resolves", "dns_error", "too_deep"):
        return None, status, provider

    chain_text = " -> ".join(chain)
    confidence = "Medium"
    if status == "loop":
        severity = "Low"
        provider = ""
        confidence = "High"
        evidence = (
            f"CNAME chain loops: {chain_text}. This is a DNS misconfiguration; "
            "no HTTP request was made."
        )
        recommendation = (
            "Correct the CNAME records so the chain terminates in valid A/AAAA "
            "records owned by the organization."
        )
    else:
        severity = "High" if provider else "Medium"
        confidence = "High" if provider else "Medium"
        reason = (
            "returned NXDOMAIN" if status == "target_nxdomain"
            else "has no A/AAAA address records"
        )
        provider_text = f" ({provider})" if provider else " (provider not in the curated list)"
        evidence = (
            f"CNAME chain {chain_text} ends at {target}, which {reason}{provider_text}. "
            "DNS-only indicator; no HTTP request was sent to the CNAME target."
        )
        if provider:
            recommendation = (
                f"Confirm with {provider} whether the referenced resource still exists and "
                "is owned by the organization; remove the dangling CNAME or reclaim the "
                "resource, and add the hostname to DNS change monitoring."
            )
        else:
            recommendation = (
                "Confirm whether the CNAME target is still owned and intended; remove the "
                "record if not, or restore the target service. Validate manually before "
                "treating this as a takeover."
            )
    row = {
        "Hostname": normalize_name(hostname),
        "CNAME_Chain": chain_text,
        "Final_Target": target,
        "Provider": provider or "—",
        "Signal": status,
        "Severity": severity,
        "Confidence": confidence,
        "Evidence": evidence,
        "Recommendation": recommendation,
    }
    return row, status, provider


def check_hostnames(hostnames, approved_domains=None, query=None, workers=12, max_hops=8):
    """Screen hostnames for dangling CNAME indicators using DNS only.

    Returns ``(rows, coverage)``. When ``approved_domains`` is given, only
    hostnames equal to or below one of those apexes are resolved.
    """
    approved = [normalize_name(domain) for domain in (approved_domains or []) if normalize_name(domain)]
    names = []
    for value in hostnames or []:
        name = normalize_name(value).lstrip("*.")
        if not valid_hostname(name) or name in names:
            continue
        if approved and not any(name == apex or name.endswith("." + apex) for apex in approved):
            continue
        names.append(name)
    names.sort()

    rows = []
    counter = Counter()
    if names:
        query = query or _default_query()
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(names)))) as pool:
            results = list(pool.map(
                lambda name: classify_hostname(name, query=query, max_hops=max_hops),
                names,
            ))
        for row, status, provider in results:
            counter[status] += 1
            if row:
                rows.append(row)

    rows.sort(key=lambda row: (SEVERITY_ORDER.get(row["Severity"], 9), row["Hostname"]))
    coverage = {
        "checked": len(names),
        "with_cname": counter.get("target_nxdomain", 0) + counter.get("target_unresolved", 0)
        + counter.get("target_resolves", 0) + counter.get("loop", 0),
        "dangling": counter.get("target_nxdomain", 0) + counter.get("target_unresolved", 0),
        "resolved_targets": counter.get("target_resolves", 0),
        "loops": counter.get("loop", 0),
        "dns_errors": counter.get("dns_error", 0) + counter.get("too_deep", 0),
        "findings": len(rows),
        "providers": dict(Counter(row["Provider"] for row in rows if row.get("Provider") not in ("", "—"))),
        "method": "DNS-only CNAME chain analysis; no HTTP requests to CNAME targets",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    return rows, coverage


def _write_csv(path, columns, rows):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in columns})


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DNS-only dangling-CNAME / subdomain-takeover screening"
    )
    parser.add_argument("--hostname", action="append", default=[], help="Hostname to check (repeatable)")
    parser.add_argument(
        "--hostnames-csv", action="append", default=[],
        help="CSV file with a Hostname column (for example subdomain_ip_map_<tag>.csv)",
    )
    parser.add_argument(
        "--approved-domain", action="append", default=[],
        help="Only check hostnames at or below this approved apex domain (repeatable)",
    )
    parser.add_argument("--resolvers", default="", help="Comma-separated DNS resolver IPs (default: system resolver)")
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--output", help="Output takeover CSV path")
    parser.add_argument("--coverage", help="Output coverage JSON path")
    args = parser.parse_args(argv)

    names = list(args.hostname)
    for csv_path in args.hostnames_csv:
        with Path(csv_path).open("r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                value = row.get("Hostname") or row.get("hostname") or ""
                if value:
                    names.append(value)

    resolvers = [part.strip() for part in args.resolvers.split(",") if part.strip()]
    query = make_dns_query(nameservers=resolvers, system_fallback=True)
    rows, coverage = check_hostnames(
        names, approved_domains=args.approved_domain, query=query, workers=args.workers
    )
    if args.output:
        _write_csv(args.output, TAKEOVER_COLUMNS, rows)
    if args.coverage:
        Path(args.coverage).parent.mkdir(parents=True, exist_ok=True)
        Path(args.coverage).write_text(json.dumps(coverage, indent=2), encoding="utf-8")
    print(
        f"[+] Takeover screening: {coverage['checked']} hostname(s), "
        f"{coverage['with_cname']} with CNAME, {coverage['dangling']} dangling, "
        f"{coverage['findings']} finding(s)"
    )
    for row in rows:
        print(f"    [{row['Severity']}] {row['Hostname']} -> {row['Final_Target']} ({row['Signal']})")
    return rows, coverage


if __name__ == "__main__":
    main()
