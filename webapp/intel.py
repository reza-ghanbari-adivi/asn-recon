"""Passive root-domain intelligence for the mapper.

Given a root domain (for example ``pna.co.ir``) this module:

1. resolves the root through the configured DNS resolvers;
2. asks RIPE Stat which ASN originates those addresses and which IPv4
   prefixes that ASN announces;
3. enumerates hostnames passively with Subfinder and certificate
   transparency (crt.sh); and
4. compares everything with the administrator-approved scope profiles.

Nothing here sends packets to a discovered IP address.  The result is a
preview that an administrator can turn into an authorized scope profile, or
that a user can use to start a normal mapping job when the scope already
covers the root domain.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import recon

RIPE_STAT_BASE = "https://stat.ripe.net/data"
CRT_SH_URL = "https://crt.sh/"
DEFAULT_TIMEOUT = 15
MAX_PREVIEW_RESOLVE = 300


class IntelError(RuntimeError):
    """Raised when passive root-domain intelligence cannot be collected."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _http_json(url: str, timeout: int = DEFAULT_TIMEOUT):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "asn-recon-mapper/1.0 (passive ASN and CT lookup)",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(4_000_000)
    except urllib.error.HTTPError as exc:
        raise IntelError(f"HTTP {exc.code} from {urllib.parse.urlsplit(url).hostname}") from exc
    except urllib.error.URLError as exc:
        raise IntelError(f"Network error contacting {urllib.parse.urlsplit(url).hostname}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise IntelError(f"Timed out contacting {urllib.parse.urlsplit(url).hostname}") from exc
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntelError(f"Invalid JSON from {urllib.parse.urlsplit(url).hostname}") from exc


def _prefix_sort_key(prefix: str):
    network = ipaddress.ip_network(prefix, strict=False)
    return (int(network.network_address), int(network.netmask))


def _collapse_v4_prefixes(values) -> list[str]:
    networks = []
    for raw in values or []:
        try:
            network = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            continue
        if network.version == 4:
            networks.append(network)
    if not networks:
        return []
    return [str(network) for network in ipaddress.collapse_addresses(networks)]


class RipeStatClient:
    """Small cached client for the public RIPE Stat data API."""

    def __init__(self, get_json=None, timeout: int = DEFAULT_TIMEOUT,
                 base_url: str = RIPE_STAT_BASE):
        self._get_json = get_json or _http_json
        self.timeout = int(timeout)
        self.base_url = str(base_url).rstrip("/")
        self._cache: dict[tuple[str, str], dict] = {}

    def _data(self, endpoint: str, resource: str) -> dict:
        key = (endpoint, str(resource))
        if key not in self._cache:
            url = (
                f"{self.base_url}/{endpoint}/data.json?resource="
                f"{urllib.parse.quote(str(resource), safe='')}"
            )
            payload = self._get_json(url, self.timeout)
            if not isinstance(payload, dict) or payload.get("status") != "ok":
                message = ""
                if isinstance(payload, dict):
                    messages = payload.get("messages") or []
                    if messages:
                        try:
                            message = str(messages[0][1])
                        except (IndexError, TypeError):
                            message = str(messages[0])
                raise IntelError(message or f"RIPE Stat {endpoint} lookup failed")
            data = payload.get("data")
            self._cache[key] = data if isinstance(data, dict) else {}
        return self._cache[key]

    def lookup_ips(self, ips) -> dict:
        """Return origin ASNs, announced IPv4 prefixes and lookup errors."""
        entries: dict[str, dict] = {}
        errors: dict[str, str] = {}
        for ip in sorted({str(value) for value in ips or [] if str(value).strip()},
                         key=recon.ip_sort_key):
            try:
                info = self._data("network-info", ip)
            except Exception as exc:
                errors[ip] = str(exc)[:200]
                continue
            for raw_asn in info.get("asns") or []:
                text = str(raw_asn).strip().upper()
                if not text:
                    continue
                asn = text if text.startswith("AS") else f"AS{text}"
                entry = entries.setdefault(asn, {
                    "asn": asn,
                    "holder": "",
                    "prefixes": set(),
                    "matched_ips": set(),
                })
                entry["matched_ips"].add(ip)
                prefix = str(info.get("prefix") or "").strip()
                if prefix:
                    entry["prefixes"].add(prefix)

        result = []
        for asn in sorted(entries, key=lambda value: int(value[2:]) if value[2:].isdigit() else value):
            entry = entries[asn]
            try:
                announced = self._data("announced-prefixes", asn)
                for item in announced.get("prefixes") or []:
                    prefix = str(item.get("prefix") or "").strip()
                    if prefix:
                        entry["prefixes"].add(prefix)
            except Exception as exc:
                errors[f"{asn}:prefixes"] = str(exc)[:200]
            try:
                overview = self._data("as-overview", asn)
                entry["holder"] = str(overview.get("holder") or "").strip()
            except Exception as exc:
                errors[f"{asn}:holder"] = str(exc)[:200]
            prefixes = _collapse_v4_prefixes(entry["prefixes"])
            prefixes.sort(key=_prefix_sort_key)
            result.append({
                "asn": asn,
                "holder": entry["holder"],
                "prefixes": prefixes,
                "matched_ips": sorted(entry["matched_ips"], key=recon.ip_sort_key),
                "address_count": sum(
                    ipaddress.ip_network(prefix, strict=False).num_addresses
                    for prefix in prefixes
                ),
            })
        return {"asns": result, "errors": errors}


def crt_sh_lookup(domain: str, timeout: int = 10, get_json=None) -> list[str]:
    """Return subdomains from certificate transparency via crt.sh (passive)."""
    fetcher = get_json or _http_json
    query = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    payload = fetcher(f"{CRT_SH_URL}?{query}", timeout)
    if not isinstance(payload, list):
        raise IntelError("crt.sh returned an unexpected response")
    names: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        for field in ("name_value", "common_name"):
            for raw_line in str(row.get(field) or "").splitlines():
                name = recon.clean_hostname(raw_line.strip())
                if name and recon.domain_within_domain(name, domain):
                    names.add(name)
    return sorted(names)


def _scope_entries(scopes):
    entries = []
    for scope in scopes or []:
        if not isinstance(scope, dict):
            continue
        domains, _ = recon.parse_domain_list(scope.get("domains") or scope.get("root_domains") or "")
        networks, _ = recon.parse_cidr_list(scope.get("networks") or scope.get("cidrs") or "")
        entries.append({
            "id": scope.get("id"),
            "name": str(scope.get("name") or ""),
            "domains": domains,
            "networks": networks,
        })
    return entries


def _scope_domain_authorized(name: str, scope: dict) -> bool:
    return any(recon.domain_within_domain(name, root) for root in scope["domains"])


def _scope_ips_authorized(ips, scope: dict) -> bool:
    return any(recon.ip_in_networks(ip, scope["networks"]) for ip in ips or [])


def _normalise_asn_result(result) -> tuple[list[dict], dict]:
    if isinstance(result, dict):
        return list(result.get("asns") or []), dict(result.get("errors") or {})
    return list(result or []), {}


def lookup_root_asns(root: str, *, dns_servers=None, dns_factory=None,
                     asn_lookup=None, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Resolve a root domain and its ASN/prefix metadata (passive)."""
    name = recon.clean_hostname(root)
    if not name:
        raise recon.MappingError("Enter a valid root domain such as example.com.")
    factory = dns_factory or recon.DnsClient
    try:
        client = factory(list(dns_servers)) if dns_servers else factory()
    except TypeError:
        client = factory()
    try:
        records = recon.forward_records(client, name)
    except Exception as exc:
        records = {"a": [], "cname": []}
        dns_error = str(exc)[:200]
    else:
        dns_error = ""
    root_ips = [str(ip) for ip in records.get("a") or [] if recon.clean_hostname(ip) or ip]
    root_ips = [ip for ip in root_ips if ip]
    errors: dict[str, str] = {}
    if dns_error:
        errors["dns"] = dns_error
    asns: list[dict] = []
    if root_ips:
        lookup = asn_lookup
        if lookup is None:
            lookup = RipeStatClient(timeout=timeout).lookup_ips
        try:
            raw_asns, asn_errors = _normalise_asn_result(lookup(root_ips))
        except Exception as exc:
            raw_asns, asn_errors = [], {"asn": str(exc)[:200]}
        errors.update(asn_errors)
        for row in raw_asns:
            prefixes = _collapse_v4_prefixes(row.get("prefixes") or [])
            prefixes.sort(key=_prefix_sort_key)
            raw_asn = str(row.get("asn") or "").strip().upper()
            asn = raw_asn if raw_asn.startswith("AS") else f"AS{raw_asn}" if raw_asn else ""
            matched_ips = [str(ip) for ip in row.get("matched_ips") or [] if str(ip).strip()]
            asns.append({
                "asn": asn,
                "holder": str(row.get("holder") or "").strip(),
                "prefixes": prefixes,
                "matched_ips": matched_ips,
                "address_count": sum(
                    ipaddress.ip_network(prefix, strict=False).num_addresses
                    for prefix in prefixes
                ),
            })
        asns.sort(key=lambda item: int(item["asn"][2:]) if item["asn"][2:].isdigit() else 10**9)
    else:
        errors.setdefault("dns", f"No IPv4 address was resolved for {name}.")
    return {
        "root": name,
        "root_ips": root_ips,
        "cname": list(records.get("cname") or []),
        "asns": asns,
        "errors": errors,
    }


SUBFINDER_PREVIEW_TIMEOUT = 25


def apply_scopes(result: dict, scopes=None) -> dict:
    """(Re)compute scope-dependent fields on a discovery result.

    Cached discovery results keep only the passive observations; this function
    re-evaluates every prefix/hostname against the current scope profiles so a
    cache hit can never report stale authorization after an admin edits scope.
    """
    scope_list = _scope_entries(scopes)
    asns = result.get("asns") or []
    for asn in asns:
        prefix_rows = []
        for prefix in asn.get("prefixes") or []:
            network = ipaddress.ip_network(prefix, strict=False)
            covering = [
                scope["name"] for scope in scope_list
                if any(network.version == allowed.version and network.subnet_of(allowed)
                       for allowed in scope["networks"])
            ]
            prefix_rows.append({
                "prefix": prefix,
                "addresses": network.num_addresses,
                "authorized": bool(covering),
                "scopes": covering,
            })
        asn["prefix_rows"] = prefix_rows
        asn["all_prefixes_authorized"] = bool(prefix_rows) and all(
            item["authorized"] for item in prefix_rows
        )
        asn["authorized_prefixes"] = sum(1 for item in prefix_rows if item["authorized"])

    hostnames = result.get("hostnames") or []
    for row in hostnames:
        ips = list(row.get("ips") or [])
        hits = []
        for scope in scope_list:
            domain_ok = _scope_domain_authorized(row.get("name") or "", scope)
            ip_ok = _scope_ips_authorized(ips, scope)
            if domain_ok or ip_ok:
                hits.append({
                    "id": scope["id"],
                    "name": scope["name"],
                    "domain_authorized": domain_ok,
                    "ip_authorized": ip_ok,
                })
        row["domain_authorized"] = any(hit["domain_authorized"] for hit in hits)
        row["ip_authorized"] = any(hit["ip_authorized"] for hit in hits)
        row["active_eligible"] = any(hit["ip_authorized"] for hit in hits)
        row["in_scope"] = bool(hits)
        row["scopes"] = hits

    root = str(result.get("root") or "")
    root_ips = list(result.get("root_ips") or [])
    root_scopes = [
        scope for scope in scope_list
        if _scope_domain_authorized(root, scope)
    ]
    root_scope_rows = [
        {
            "id": scope["id"],
            "name": scope["name"],
            "ip_authorized": _scope_ips_authorized(root_ips, scope),
        }
        for scope in root_scopes
    ]
    root_scope_ids = {scope["id"] for scope in root_scopes}

    counts = result.setdefault("counts", {})
    counts["asns"] = len(asns)
    counts["prefixes"] = sum(len(row.get("prefixes") or []) for row in asns)
    counts["authorized_prefixes"] = sum(
        int(row.get("authorized_prefixes") or 0) for row in asns
    )
    counts["prefix_addresses"] = sum(int(row.get("address_count") or 0) for row in asns)
    counts["hostnames"] = len(hostnames)
    counts["in_scope_hostnames"] = sum(1 for row in hostnames if row.get("in_scope"))
    counts["active_eligible_hostnames"] = sum(
        1 for row in hostnames if row.get("active_eligible")
    )
    result["root_authorized"] = bool(root_scope_rows)
    result["root_scopes"] = root_scope_rows
    result["scope_matches"] = [
        {"id": scope["id"], "name": scope["name"]}
        for scope in scope_list
        if any(hit["id"] == scope["id"] for row in hostnames for hit in row.get("scopes") or [])
        or scope["id"] in root_scope_ids
    ]
    return result


def discover_domain(root: str, *, scopes=None, dns_servers=None,
                    dns_factory=None, subfinder=None, transparency=None,
                    asn_lookup=None, max_resolve: int = MAX_PREVIEW_RESOLVE,
                    workers: int = 16, timeout: int = DEFAULT_TIMEOUT,
                    subfinder_timeout: int = SUBFINDER_PREVIEW_TIMEOUT) -> dict:
    """Collect passive ASN, prefix and subdomain intelligence for a root."""
    name = recon.clean_hostname(root)
    if not name:
        raise recon.MappingError("Enter a valid root domain such as example.com.")
    preview_timeout = max(1, int(subfinder_timeout or SUBFINDER_PREVIEW_TIMEOUT))
    if subfinder is None:
        def subfinder(domain):
            return recon.subfinder_lookup(domain, timeout=preview_timeout)
    transparency = transparency or crt_sh_lookup

    sources: dict[str, set[str]] = {name: {"root"}}
    www_name = "www." + name
    sources.setdefault(www_name, set()).add("common")
    errors: dict[str, str] = {}
    source_counts = {"root": 1, "common": 1, "subfinder": 0, "crt.sh": 0}

    # Subfinder and certificate transparency are independent third-party
    # lookups; run them together so a slow/blocked source cannot serialise the
    # wait behind the other one.
    def collect_source(label, lookup):
        try:
            return label, list(lookup(name) or []), ""
        except Exception as exc:
            return label, [], str(exc)[:250]

    with ThreadPoolExecutor(max_workers=2) as source_pool:
        futures = [
            source_pool.submit(collect_source, "subfinder", subfinder),
            source_pool.submit(collect_source, "crt.sh", transparency),
        ]
        collected = {}
        for future in futures:
            item = future.result()
            collected[item[0]] = item
    for label in ("subfinder", "crt.sh"):
        _, found, error = collected[label]
        if error:
            errors[label] = error
            continue
        added = 0
        for raw in found:
            candidate = recon.clean_hostname(raw)
            if not candidate or not recon.domain_within_domain(candidate, name):
                continue
            if candidate not in sources:
                added += 1
            sources.setdefault(candidate, set()).add(label)
        source_counts[label] = added

    factory = dns_factory or recon.DnsClient
    try:
        client = factory(list(dns_servers)) if dns_servers else factory()
    except TypeError:
        client = factory()

    all_names = list(sources)
    resolve_cap = max(1, int(max_resolve or MAX_PREVIEW_RESOLVE))
    to_resolve = all_names[:resolve_cap]
    skipped = max(0, len(all_names) - len(to_resolve))

    def one(candidate):
        try:
            return candidate, recon.forward_records(client, candidate)
        except Exception:
            return candidate, {"a": [], "cname": []}

    resolved: dict[str, dict] = {}
    if to_resolve:
        with ThreadPoolExecutor(max_workers=max(1, min(int(workers or 16), len(to_resolve)))) as pool:
            for candidate, records in pool.map(one, to_resolve):
                resolved[candidate] = {
                    "a": [str(ip) for ip in (records or {}).get("a") or []],
                    "cname": list((records or {}).get("cname") or []),
                }

    root_record = resolved.get(name) or {"a": [], "cname": []}
    root_ips = list(root_record["a"])
    if not root_ips and www_name in resolved:
        # Keep the root's own ASN lookup focused on the apex; when the apex has
        # no A record, try the www hostname as a useful fallback.
        root_ips = list(resolved[www_name]["a"])

    asns: list[dict] = []
    if root_ips:
        lookup = asn_lookup
        if lookup is None:
            lookup = RipeStatClient(timeout=timeout).lookup_ips
        try:
            raw_asns, asn_errors = _normalise_asn_result(lookup(root_ips))
        except Exception as exc:
            raw_asns, asn_errors = [], {"asn": str(exc)[:250]}
        errors.update(asn_errors)
        for row in raw_asns:
            prefixes = _collapse_v4_prefixes(row.get("prefixes") or [])
            prefixes.sort(key=_prefix_sort_key)
            raw_asn = str(row.get("asn") or "").strip().upper()
            asn = raw_asn if raw_asn.startswith("AS") else f"AS{raw_asn}" if raw_asn else ""
            matched_ips = [str(ip) for ip in row.get("matched_ips") or [] if str(ip).strip()]
            asns.append({
                "asn": asn,
                "holder": str(row.get("holder") or "").strip(),
                "prefixes": prefixes,
                "matched_ips": matched_ips,
                "address_count": sum(
                    ipaddress.ip_network(prefix, strict=False).num_addresses
                    for prefix in prefixes
                ),
            })
        asns.sort(key=lambda item: int(item["asn"][2:]) if item["asn"][2:].isdigit() else 10**9)
    else:
        errors.setdefault("dns", f"No IPv4 address was resolved for {name}.")

    hostnames = []
    resolved_hostnames = 0
    for candidate in sorted(sources):
        record = resolved.get(candidate)
        ips = list(record["a"]) if record else []
        cname = list(record["cname"]) if record else []
        if ips:
            resolved_hostnames += 1
        hostnames.append({
            "name": candidate,
            "sources": sorted(sources[candidate]),
            "ips": ips,
            "cname": cname,
            "resolved": bool(ips),
        })

    counts = {
        "asns": len(asns),
        "prefixes": sum(len(row["prefixes"]) for row in asns),
        "prefix_addresses": sum(row["address_count"] for row in asns),
        "hostnames": len(all_names),
        "resolved_hostnames": resolved_hostnames,
        "unresolved_hostnames": max(0, len(to_resolve) - resolved_hostnames),
        "skipped_hostnames": skipped,
    }

    result = {
        "generated_at": now_iso(),
        "root": name,
        "root_ips": root_ips,
        "root_cname": list(root_record.get("cname") or []),
        "asns": asns,
        "hostnames": hostnames,
        "counts": counts,
        "source_counts": source_counts,
        "resolve_cap": resolve_cap,
        "errors": errors,
    }
    return apply_scopes(result, scopes)


__all__ = [
    "CRT_SH_URL", "IntelError", "MAX_PREVIEW_RESOLVE", "RIPE_STAT_BASE",
    "RipeStatClient", "crt_sh_lookup", "discover_domain", "lookup_root_asns",
]
