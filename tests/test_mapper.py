"""Tests for the attack surface mapper: engine, DNS/scope rules, routes and UI."""

import copy
import json
import re
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from webapp import create_app
from webapp import db
from webapp import intel
from webapp import recon
from webapp import vulnscan

GOOD_PASSWORD = "StrongPass123!"

DNS_RECORDS = {
    "192.0.2.10": {"PTR": ["ptr.example.test", "www.example.test"]},
    "192.0.2.11": {"PTR": ["host11.example.test", "legacy.example.test"]},
    "example.test": {"A": ["192.0.2.10"]},
    "www.example.test": {"A": ["192.0.2.10"]},
    "ptr.example.test": {"A": ["192.0.2.10"]},
    "host11.example.test": {"A": ["192.0.2.11"]},
    "api.example.test": {"A": ["192.0.2.12"], "CNAME": ["edge.example.test"]},
    "external.example.test": {"A": ["203.0.113.7"]},
    "seed.example.test": {"A": ["192.0.2.13"]},
}

SCANNER_ROWS = [
    {
        "ip": "192.0.2.10", "port": 80, "protocol": "tcp", "service": "http",
        "product": "nginx", "version": "1.24.0",
    },
    {
        "ip": "192.0.2.10", "port": 443, "protocol": "tcp", "service": "http",
        "tunnel": "ssl", "product": "nginx", "version": "1.24.0",
        "tls_names": ["www.example.test", "*.example.test"],
    },
    {
        "ip": "192.0.2.11", "port": 3306, "protocol": "tcp", "service": "mysql",
        "product": "MySQL", "version": "8.0",
    },
    {
        "ip": "203.0.113.5", "port": 22, "protocol": "tcp", "service": "ssh",
    },
]


class FakeDns:
    def __init__(self, records):
        self.records = {}
        for name, types in (records or {}).items():
            self.records[str(name).rstrip(".").lower()] = types
        self.queries = 0

    def resolve(self, name, rdtype):
        self.queries += 1
        key = str(name).rstrip(".").lower()
        if rdtype == "PTR" and key.endswith(".in-addr.arpa"):
            parts = key[: -len(".in-addr.arpa")].split(".")
            if len(parts) == 4:
                key = ".".join(reversed(parts))
        return list(self.records.get(key, {}).get(rdtype, []))

    def stats(self):
        return {"queries": self.queries, "failures": 0}


def fake_subfinder_factory(calls):
    def subfinder(domain):
        calls.append(domain)
        if domain == "example.test":
            return [
                "api.example.test",
                "external.example.test",
                "evil.other.test",
                "www.example.test",
            ]
        return []

    return subfinder


class MapperTestCase(unittest.TestCase):
    """Shared Flask test harness with offline fake DNS, subfinder and scanner."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "reports").mkdir()
        self.dns_records = copy.deepcopy(DNS_RECORDS)
        self.scanner_rows = [dict(row) for row in SCANNER_ROWS]
        self.scanner_calls = []
        self.subfinder_calls = []
        self.ct_calls = []
        self.vuln_calls = []
        self.dns_factory_calls = []
        self.app = self.build_app()
        self.client = self.app.test_client()

    def tool_hooks(self):
        def dns_factory(servers):
            self.dns_factory_calls.append(list(servers))
            return FakeDns(self.dns_records)

        def scanner(targets, ports, rate, progress=None):
            self.scanner_calls.append({
                "targets": list(targets), "ports": ports, "rate": rate,
            })
            if progress is not None:
                progress(1.0)
            return [dict(row) for row in self.scanner_rows]

        def transparency(domain):
            self.ct_calls.append(domain)
            return []

        def vuln_runner(engine, services, networks, progress=None):
            self.vuln_calls.append({
                "engine": engine,
                "services": [(row["ip"], row["port"]) for row in services],
                "networks": [str(network) for network in networks],
            })
            if progress is not None:
                progress(1.0)
            if engine == "nuclei":
                return {
                    "engine": "nuclei",
                    "targets": 2,
                    "target_basis": "in-scope HTTP(S) endpoints",
                    "rows": [
                        {
                            "IP": "192.0.2.10", "Port": "443", "Service": "https",
                            "Template_ID": "CVE-2024-0001",
                            "Template_Name": "Example critical HTTP template",
                            "Severity": "critical", "Matched_At": "https://192.0.2.10:443/",
                            "Matcher_Name": "status", "Extracted_Results": "example",
                            "Tags": "cve,kev", "Description": "Example template description.",
                            "Reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                        },
                        {
                            "IP": "203.0.113.5", "Port": "443", "Service": "https",
                            "Template_ID": "CVE-2024-9999",
                            "Template_Name": "Out of scope template", "Severity": "critical",
                        },
                    ],
                }
            return {
                "engine": "nmap",
                "targets": 3,
                "target_basis": "in-scope open ports",
                "rows": [
                    {
                        "IP": "192.0.2.10", "Port": "443", "Service": "https",
                        "Script_ID": "http-vuln-cve2017-5638", "Severity": "high",
                        "Confidence": "high", "CVEs": "CVE-2017-5638",
                        "Product": "nginx", "Version": "1.24.0",
                        "Output": "VULNERABLE: example output",
                    },
                ],
            }

        return {
            "MAPPER_DNS_FACTORY": dns_factory,
            "MAPPER_SUBFINDER": fake_subfinder_factory(self.subfinder_calls),
            "MAPPER_ACTIVE_SCANNER": scanner,
            "MAPPER_CRT_SH": transparency,
            "MAPPER_VULN_RUNNER": vuln_runner,
        }

    def build_app(self, **overrides):
        config = {
            "DATABASE": str(self.root / "webapp.db"),
            "SECRET_KEY": "test-secret-key-do-not-use-in-production",
            "REPORTS_DIR": str(self.root / "reports"),
            "MAPPER_DIR": str(self.root / "mapper"),
            "ASN": "AS64500",
            "CIDRS": "192.0.2.0/24",
            "MAPPER_SYNC": True,
            "TESTING": False,
            "PROPAGATE_EXCEPTIONS": False,
        }
        config.update(self.tool_hooks())
        config.update(overrides)
        return create_app(config)

    # -- helpers ------------------------------------------------------------

    def assert_ok(self, response, *needles):
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for needle in needles:
            self.assertIn(needle, html)
        return html

    def csrf(self, path="/mapper/", client=None):
        client = client or self.client
        response = client.get(path)
        self.assertEqual(response.status_code, 200, f"GET {path} did not render")
        match = re.search(
            r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)
        )
        self.assertIsNotNone(match, f"no CSRF token found on {path}")
        return match.group(1)

    def register(self, username, client=None, email=None):
        client = client or self.client
        token = self.csrf("/register", client=client)
        response = client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "email": email or f"{username}@example.test",
                "password": GOOD_PASSWORD,
                "password_confirm": GOOD_PASSWORD,
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

    def login(self, username, client=None):
        client = client or self.client
        token = self.csrf("/login", client=client)
        return client.post(
            "/login",
            data={
                "csrf_token": token,
                "identifier": username,
                "password": GOOD_PASSWORD,
            },
            follow_redirects=False,
        )

    def login_admin(self, username="admin"):
        self.register(username)
        response = self.login(username)
        self.assertEqual(response.status_code, 302)

    def make_user_client(self, username):
        with self.app.app_context():
            db.set_setting("require_approval", "0")
        client = self.app.test_client()
        self.register(username, client=client)
        response = self.login(username, client=client)
        self.assertEqual(response.status_code, 302)
        return client

    def create_scope(self, name="Test Scope", domains="example.test",
                     cidrs="192.0.2.0/24", notes=""):
        with self.app.app_context():
            return db.create_scope(name, domains, cidrs, notes, "admin")

    def scope_id(self, name="AS64500 default scope", app=None):
        app = app or self.app
        with app.app_context():
            row = db.find_scope_by_name(name)
            self.assertIsNotNone(row, f"scope {name!r} missing")
            return int(row["id"])

    def get_job(self, job_id, app=None):
        app = app or self.app
        with app.app_context():
            row = db.get_job(job_id)
            return dict(row) if row is not None else None

    def jobs_count(self, app=None):
        app = app or self.app
        with app.app_context():
            return len(db.list_jobs(limit=500))

    def job_payload(self, scope_id, **overrides):
        payload = {
            "scope_id": str(scope_id),
            "domains": "example.test",
            "cidrs": "192.0.2.8/29",
            "seeds": "seed.example.test",
            "passive_subdomains": "1",
            "ports": "web",
            "rate": "150",
        }
        payload.update(overrides)
        return payload

    def post_job(self, payload, client=None, follow=False, token_path="/mapper/"):
        client = client or self.client
        token = self.csrf(token_path, client=client)
        data = {"csrf_token": token}
        data.update(payload)
        return client.post("/mapper/jobs", data=data, follow_redirects=follow)

    def post_retest(self, job_id, payload=None, client=None, follow=False):
        client = client or self.client
        token = self.csrf(f"/mapper/job/{job_id}", client=client)
        data = {"csrf_token": token}
        data.update(payload or {})
        return client.post(f"/mapper/job/{job_id}/retest", data=data, follow_redirects=follow)

    def audit_actions(self, app=None):
        app = app or self.app
        with app.app_context():
            return [dict(row)["action"] for row in db.list_audit(limit=500)]


class MapperWebTests(MapperTestCase):
    def test_index_requires_login_and_lists_seeded_scope_and_dns(self):
        response = self.client.get("/mapper/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

        self.login_admin()
        html = self.csrf_and_get("/mapper/")
        for needle in (
            "Attack surface mapper", "New mapping job", "AS64500 default scope",
            "192.0.2.0/24", "Iranian DNS resolvers", "Shecan", "178.22.122.100",
            "Begzar", "185.55.226.26", "TCI", "217.218.155.155",
            "No mapping jobs yet", "Authorized scopes", "/mapper/scopes",
        ):
            self.assertIn(needle, html)

        bob = self.make_user_client("bob")
        html = self.csrf_and_get("/mapper/", client=bob)
        self.assertIn("Surface mapper", html)
        self.assertIn("Authorized scope profiles", html)
        self.assertNotIn('href="/mapper/scopes"', html)
        self.assertNotIn("Authorized scopes</span>", html)

    def csrf_and_get(self, path, client=None):
        client = client or self.client
        response = client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_scope_admin_crud_validation_and_permissions(self):
        self.login_admin()
        html = self.csrf_and_get("/mapper/scopes")
        self.assertIn("Create scope profile", html)
        self.assertIn("AS64500 default scope", html)

        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            "/mapper/scopes",
            data={
                "csrf_token": token,
                "name": "Custom Scope",
                "root_domains": "Example.TEST, portal.example.test",
                "cidrs": "192.0.2.128/25\n198.51.100.0/30",
                "notes": "ticket CHG-1",
            },
            follow_redirects=True,
        )
        html = self.assert_ok(response, "Created scope profile Custom Scope")
        for needle in ("example.test", "portal.example.test", "192.0.2.128/25", "198.51.100.0/30"):
            self.assertIn(needle, html)
        with self.app.app_context():
            row = db.find_scope_by_name("Custom Scope")
            self.assertEqual(row["root_domains"], "example.test\nportal.example.test")
            self.assertEqual(row["cidrs"], "192.0.2.128/25\n198.51.100.0/30")
            custom_id = int(row["id"])
        self.assertIn("mapper.scope_created", self.audit_actions())

        # Duplicate name (case-insensitive)
        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            "/mapper/scopes",
            data={"csrf_token": token, "name": "custom scope", "root_domains": "example.test", "cidrs": ""},
            follow_redirects=True,
        )
        self.assertIn("already exists", response.get_data(as_text=True))
        self.assertEqual(len(self.list_scopes()), 2)

        # Invalid values and missing targets
        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            "/mapper/scopes",
            data={
                "csrf_token": token, "name": "",
                "root_domains": "bad_host", "cidrs": "192.0.2.0/33, 2001:db8::/32",
            },
            follow_redirects=True,
        )
        html = response.get_data(as_text=True)
        for needle in ("Scope name must be", "Invalid root domain", "Invalid IPv4 range"):
            self.assertIn(needle, html)
        self.assertEqual(len(self.list_scopes()), 2)

        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            "/mapper/scopes",
            data={"csrf_token": token, "name": "Empty", "root_domains": "", "cidrs": ""},
            follow_redirects=True,
        )
        self.assertIn("Add at least one authorized root domain or IP range", response.get_data(as_text=True))
        self.assertEqual(len(self.list_scopes()), 2)

        # Update
        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            f"/mapper/scopes/{custom_id}",
            data={
                "csrf_token": token, "name": "Renamed Scope",
                "root_domains": "example.org", "cidrs": "203.0.113.0/24", "notes": "updated",
            },
            follow_redirects=True,
        )
        html = self.assert_ok(response, "Saved scope profile Renamed Scope")
        self.assertIn("example.org", html)
        self.assertIn("203.0.113.0/24", html)
        self.assertIn("mapper.scope_updated", self.audit_actions())
        with self.app.app_context():
            row = db.get_scope(custom_id)
            self.assertEqual(row["name"], "Renamed Scope")
            self.assertEqual(row["notes"], "updated")

        # CSRF required
        self.assertEqual(self.client.post("/mapper/scopes", data={"name": "NoToken"}).status_code, 400)

        # Non-admin forbidden
        bob = self.make_user_client("bob")
        self.assertEqual(bob.get("/mapper/scopes").status_code, 403)
        self.assertEqual(
            bob.post(
                "/mapper/scopes",
                data={"csrf_token": self.csrf("/mapper/", client=bob), "name": "Bob Scope", "root_domains": "example.test"},
            ).status_code,
            403,
        )
        self.assertEqual(len(self.list_scopes()), 2)

        # Unknown scope ids
        token = self.csrf("/mapper/scopes")
        self.assertEqual(
            self.client.post("/mapper/scopes/9999", data={"csrf_token": token, "name": "X", "root_domains": "x.test"}).status_code,
            404,
        )
        self.assertEqual(
            self.client.post("/mapper/scopes/9999/delete", data={"csrf_token": token}).status_code,
            404,
        )

        # Delete
        token = self.csrf("/mapper/scopes")
        response = self.client.post(
            f"/mapper/scopes/{custom_id}/delete", data={"csrf_token": token}, follow_redirects=True,
        )
        self.assert_ok(response, "Deleted scope profile Renamed Scope")
        self.assertIn("mapper.scope_deleted", self.audit_actions())
        self.assertEqual(len(self.list_scopes()), 1)

    def list_scopes(self):
        with self.app.app_context():
            return [dict(row) for row in db.list_scopes()]

    def test_job_create_validation_rejects_scope_and_input_errors(self):
        self.login_admin()
        default_id = self.scope_id()
        scoped_id = self.create_scope(
            "Scoped", domains="example.test", cidrs="192.0.2.0/24",
        )

        # Default profile has no authorized root domains.
        response = self.post_job(self.job_payload(default_id, domains="example.test", cidrs=""), follow=True)
        self.assertIn("no authorized root domains", response.get_data(as_text=True))

        cases = [
            ({"domains": "evil.test", "cidrs": ""}, "authorized root domains"),
            ({"domains": "example.test", "cidrs": "203.0.113.0/24"}, "authorized ranges"),
            ({"domains": "example.test", "cidrs": "192.0.0.0/22"}, "authorized ranges"),
            ({"domains": "example.test", "cidrs": "", "seeds": "seed.other.test"}, "outside the targeted root domains"),
            ({"domains": "bad_host", "cidrs": ""}, "Invalid root domain"),
            ({"domains": "example.test", "cidrs": "192.0.2.8/29", "seeds": "bad_seed"}, "Invalid root domain"),
        ]
        for override, needle in cases:
            payload = self.job_payload(scoped_id)
            payload["active_scan"] = "0"
            payload["authorized"] = "0"
            payload.update(override)
            response = self.post_job(payload, follow=True)
            self.assertEqual(response.status_code, 200)
            self.assertIn(needle, response.get_data(as_text=True), f"payload={override}")

        # Active scan requires explicit authorization confirmation.
        response = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="0"), follow=True,
        )
        self.assertIn("Confirm you are authorized to actively scan", response.get_data(as_text=True))

        # Invalid ports and rate
        response = self.post_job(
            self.job_payload(scoped_id, ports="99999", rate="0"), follow=True,
        )
        html = response.get_data(as_text=True)
        self.assertIn("Port number out of range", html)
        self.assertIn("Rate must be between 1 and 1000", html)

        # Unknown scope id
        response = self.post_job(self.job_payload(9999), follow=True)
        self.assertIn("Choose an authorized scope profile first", response.get_data(as_text=True))

        self.assertEqual(self.jobs_count(), 0)
        self.assertEqual(self.scanner_calls, [])
        self.assertEqual(self.subfinder_calls, [])

        # CSRF required
        self.assertEqual(
            self.client.post("/mapper/jobs", data={"scope_id": str(scoped_id)}).status_code,
            400,
        )

    def test_dns_only_job_flow_tables_exports_and_delete(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        payload = self.job_payload(scoped_id)
        response = self.post_job(payload)
        self.assertEqual(response.status_code, 302)
        location = response.headers["Location"]
        self.assertRegex(location, r"^/mapper/job/\d+$")
        job_id = int(location.rsplit("/", 1)[1])

        job = self.get_job(job_id)
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["progress"], 100)
        self.assertEqual(job["passive_subdomains"], 1)
        self.assertEqual(job["active_scan"], 0)
        self.assertEqual(job["scope_name"], "Scoped")
        self.assertTrue(Path(job["result_file"]).is_file())
        self.assertEqual(self.scanner_calls, [])
        self.assertEqual(self.subfinder_calls, ["example.test"])
        self.assertEqual(self.dns_factory_calls[0][0], "178.22.122.100")
        self.assertIn("mapper.job_started", self.audit_actions())

        response = self.client.get(location)
        html = self.assert_ok(
            response, "Attack surface graph", "DNS-only mapping",
            "www.example.test", "legacy.example.test", "external.example.test",
            "203.0.113.7", "192.0.2.10", "http://api.example.test",
            "https://www.example.test", "DNS-derived", "data-mapper-graph",
            f'data-graph-url="/mapper/job/{job_id}/data.json"',
            "Hostnames", "IP addresses", "Open services", "URLs", "Run log",
            "No services mapped", "Hostnames CSV", "URLs CSV",
            f'/mapper/job/{job_id}/export/hostnames.csv',
            "static/mapper.js", 'data-chart="risk"', 'data-chart="products"',
        )
        self.assertNotIn("data-job-poll", html)
        self.assertNotIn("Observed</span>", html)

        status = self.client.get(f"/mapper/job/{job_id}/status.json")
        self.assertEqual(status.status_code, 200)
        payload_json = status.get_json()
        self.assertEqual(payload_json["status"], "done")
        self.assertEqual(payload_json["progress"], 100)
        self.assertEqual(payload_json["summary"]["counts"]["services"], 0)

        data_response = self.client.get(f"/mapper/job/{job_id}/data.json")
        self.assertEqual(data_response.status_code, 200)
        data = data_response.get_json()
        self.assertEqual(data["params"]["domains"], ["example.test"])
        self.assertEqual(data["params"]["cidrs"], ["192.0.2.8/29"])
        self.assertEqual(data["params"]["seeds"], ["seed.example.test"])
        self.assertFalse(data["params"]["active_scan"])
        self.assertTrue(data["params"]["passive_subdomains"])
        self.assertEqual(data["dns"]["servers"][0]["ip"], "178.22.122.100")
        self.assertEqual(data["dns"]["servers"][0]["label"], "Shecan")
        counts = data["counts"]
        self.assertEqual(counts["hostnames"], 8)
        self.assertEqual(counts["in_scope_hostnames"], 8)
        self.assertEqual(counts["external_hostnames"], 0)
        self.assertEqual(counts["ips"], 5)
        self.assertEqual(counts["in_scope_ips"], 4)
        self.assertEqual(counts["external_ips"], 1)
        self.assertEqual(counts["range_addresses"], 6)
        self.assertEqual(counts["services"], 0)
        self.assertEqual(counts["urls"], 16)
        self.assertEqual(counts["observed_urls"], 0)
        self.assertEqual(counts["dns_queries"], 23)
        self.assertEqual(counts["graph_nodes"], 14)
        self.assertEqual(counts["graph_edges"], 16)
        self.assertEqual(data["risk"], {"High": 0, "Medium": 0, "Low": 0, "Info": 0})
        self.assertFalse(data["active"]["requested"])
        self.assertFalse(data["active"]["ran"])
        self.assertEqual(len(data["hostnames"]), 8)
        self.assertEqual(len(data["ips"]), 5)
        self.assertEqual(data["services"], [])
        self.assertEqual(len(data["urls"]), 16)
        self.assertTrue(all(not row["observed"] for row in data["urls"]))
        legacy = next(row for row in data["hostnames"] if row["name"] == "legacy.example.test")
        self.assertEqual(legacy["ips"], ["192.0.2.11"])
        self.assertTrue(legacy["ptr"])
        external_ip = next(row for row in data["ips"] if row["ip"] == "203.0.113.7")
        self.assertFalse(external_ip["in_scope"])
        api = next(row for row in data["hostnames"] if row["name"] == "api.example.test")
        self.assertEqual(api["cname"], ["edge.example.test"])
        self.assertIn("http://api.example.test", api["urls"])

        graph = data["graph"]
        self.assertEqual(graph["node_counts"], {"domain": 1, "hostname": 8, "ip": 5, "service": 0})
        self.assertEqual(len(graph["nodes"]), 14)
        self.assertEqual(len(graph["edges"]), 16)
        edge_kinds = {}
        for edge in graph["edges"]:
            edge_kinds[edge["kind"]] = edge_kinds.get(edge["kind"], 0) + 1
        self.assertEqual(edge_kinds, {"contains": 8, "dns": 8})
        legacy_edge = next(
            edge for edge in graph["edges"]
            if edge["source"] == "hostname:legacy.example.test" and edge["target"] == "ip:192.0.2.11"
        )
        self.assertFalse(legacy_edge["confirmed"])
        self.assertEqual(legacy_edge["sources"], ["ptr"])
        host_edge = next(
            edge for edge in graph["edges"]
            if edge["source"] == "hostname:host11.example.test" and edge["target"] == "ip:192.0.2.11"
        )
        self.assertTrue(host_edge["confirmed"])
        ip_node = next(node for node in graph["nodes"] if node["id"] == "ip:203.0.113.7")
        self.assertFalse(ip_node["in_scope"])
        domain_node = next(node for node in graph["nodes"] if node["id"] == "domain:example.test")
        self.assertTrue(domain_node["authorized"])

        for kind, needle in (
            ("hostnames", "www.example.test"),
            ("ips", "203.0.113.7"),
            ("urls", "http://api.example.test"),
            ("services", "Risk_Reason"),
        ):
            export = self.client.get(f"/mapper/job/{job_id}/export/{kind}.csv")
            self.assertEqual(export.status_code, 200)
            self.assertTrue(export.mimetype.startswith("text/csv"))
            self.assertIn(f'mapper_job_{job_id}_{kind}.csv', export.headers["Content-Disposition"])
            text = export.get_data(as_text=True)
            self.assertIn(needle, text)
            if kind == "services":
                self.assertEqual(len(text.strip().splitlines()), 1)
            else:
                self.assertGreater(len(text.strip().splitlines()), 1)
        self.assertEqual(self.client.get(f"/mapper/job/{job_id}/export/bogus.csv").status_code, 404)

        index = self.csrf_and_get("/mapper/")
        for needle in (
            f"#{job_id}", "Scoped", "example.test, 192.0.2.8/29, seed.example.test",
            "DNS only", "Done", "8 hostname(s)", "5 IP(s)", "0 service(s)", "16 URL(s)",
        ):
            self.assertIn(needle, index)

        # Unknown job
        self.assertEqual(self.client.get("/mapper/job/9999").status_code, 404)
        self.assertEqual(self.client.get("/mapper/job/9999/status.json").status_code, 404)
        self.assertEqual(self.client.get("/mapper/job/9999/data.json").status_code, 404)
        self.assertEqual(self.client.get("/mapper/job/9999/export/urls.csv").status_code, 404)

        # Delete
        token = self.csrf("/mapper/")
        response = self.client.post(
            f"/mapper/job/{job_id}/delete", data={"csrf_token": token}, follow_redirects=True,
        )
        self.assert_ok(response, f"Deleted mapping job #{job_id}")
        self.assertIsNone(self.get_job(job_id))
        self.assertFalse(Path(job["result_file"]).exists())
        self.assertEqual(self.client.get(f"/mapper/job/{job_id}").status_code, 404)
        self.assertIn("mapper.job_deleted", self.audit_actions())
        self.assertEqual(self.client.get("/mapper/").status_code, 200)

    def test_active_scan_job_maps_services_urls_and_risk(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        response = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        self.assertEqual(response.status_code, 302)
        job_id = int(response.headers["Location"].rsplit("/", 1)[1])

        self.assertEqual(len(self.scanner_calls), 1)
        call = self.scanner_calls[0]
        self.assertEqual(call["ports"], "web")
        self.assertEqual(call["rate"], 150)
        self.assertEqual(
            call["targets"],
            [f"192.0.2.{n}" for n in range(9, 15)],
        )

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{job_id}"),
            "Active service discovery ran", "1 out-of-scope row(s) returned by the scanner were discarded",
            "MySQL", "nginx", "High-risk services", "Endpoint", "TLS certificate names",
            "Observed", "192.0.2.11",
        )
        self.assertNotIn("203.0.113.5", html)

        data = self.client.get(f"/mapper/job/{job_id}/data.json").get_json()
        counts = data["counts"]
        self.assertEqual(counts["hostnames"], 8)
        self.assertEqual(counts["ips"], 5)
        self.assertEqual(counts["services"], 3)
        self.assertEqual(counts["open_ips"], 2)
        self.assertEqual(counts["urls"], 16)
        self.assertEqual(counts["observed_urls"], 6)
        self.assertEqual(counts["graph_nodes"], 17)
        self.assertEqual(counts["graph_edges"], 19)
        self.assertEqual(data["risk"], {"High": 1, "Medium": 0, "Low": 2, "Info": 0})
        self.assertTrue(data["active"]["requested"])
        self.assertTrue(data["active"]["ran"])
        self.assertEqual(data["active"]["scanned_ips"], 6)
        self.assertEqual(data["active"]["endpoints"], 3)
        self.assertEqual(data["active"]["dropped"], 1)
        self.assertEqual(data["active"]["target_basis"], "target IP ranges")

        services = data["services"]
        self.assertEqual([(row["ip"], row["port"]) for row in services], [
            ("192.0.2.11", 3306), ("192.0.2.10", 80), ("192.0.2.10", 443),
        ])
        self.assertEqual(services[0]["risk"], "High")
        self.assertEqual(services[0]["risk_reason"], "Exposed MySQL port")
        self.assertEqual(services[0]["urls"], [])
        self.assertEqual(services[1]["risk"], "Low")
        self.assertEqual(services[2]["risk"], "Low")
        self.assertEqual(services[2]["tls_names"], ["example.test", "www.example.test"])
        expected_hosts = ["example.test", "ptr.example.test", "www.example.test"]
        self.assertEqual(services[1]["urls"], [f"http://{name}" for name in expected_hosts])
        self.assertEqual(services[2]["urls"], [f"https://{name}" for name in expected_hosts])
        self.assertFalse(any("203.0.113.5" in json.dumps(row) for row in services))

        observed = [row for row in data["urls"] if row["observed"]]
        self.assertEqual(len(observed), 6)
        self.assertTrue(all("observed" in row["sources"] for row in observed))
        self.assertIn("http://www.example.test", [row["url"] for row in observed])
        self.assertNotIn("http://host11.example.test", [row["url"] for row in observed])

        graph = data["graph"]
        nodes = {node["id"]: node for node in graph["nodes"]}
        self.assertEqual(len(nodes), 17)
        self.assertEqual(nodes["service:192.0.2.11:3306"]["risk"], "High")
        self.assertEqual(nodes["service:192.0.2.10:443"]["risk"], "Low")
        self.assertTrue(nodes["ip:192.0.2.10"]["in_scope"])
        self.assertFalse(nodes["ip:203.0.113.7"]["in_scope"])
        self.assertEqual(nodes["hostname:api.example.test"]["ips"], ["192.0.2.12"])
        self.assertIn("contains", {edge["kind"] for edge in graph["edges"]})
        self.assertIn("dns", {edge["kind"] for edge in graph["edges"]})
        exposes = [edge for edge in graph["edges"] if edge["kind"] == "exposes"]
        self.assertEqual(len(exposes), 3)
        self.assertTrue(all(edge["confirmed"] for edge in exposes))

    def test_whole_scope_job_and_passive_toggle(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.8/29")
        payload = self.job_payload(scoped_id, domains="", cidrs="", seeds="")
        payload.pop("passive_subdomains")
        response = self.post_job(payload)
        self.assertEqual(response.status_code, 302)
        job_id = int(response.headers["Location"].rsplit("/", 1)[1])
        job = self.get_job(job_id)
        self.assertEqual(job["domains"], "example.test")
        self.assertEqual(job["cidrs"], "192.0.2.8/29")
        self.assertEqual(job["seeds"], "")
        self.assertEqual(job["passive_subdomains"], 0)
        self.assertEqual(self.subfinder_calls, [])
        data = self.client.get(f"/mapper/job/{job_id}/data.json").get_json()
        self.assertEqual(data["params"]["domains"], ["example.test"])
        self.assertEqual(data["params"]["cidrs"], ["192.0.2.8/29"])
        self.assertFalse(data["params"]["passive_subdomains"])
        self.assertEqual(data["counts"]["range_addresses"], 6)
        names = {row["name"] for row in data["hostnames"]}
        self.assertIn("www.example.test", names)  # common www candidate is always tried
        self.assertNotIn("api.example.test", names)
        self.assertNotIn("external.example.test", names)
        self.assertEqual(self.scanner_calls, [])

        index = self.csrf_and_get("/mapper/")
        self.assertIn("example.test, 192.0.2.8/29", index)
        self.assertIn("example.test, 192.0.2.8/29", self.client.get(f"/mapper/job/{job_id}").get_data(as_text=True))

        # Same scope with passive enumeration enabled
        payload = self.job_payload(scoped_id, domains="", cidrs="", seeds="", passive_subdomains="1")
        response = self.post_job(payload)
        self.assertEqual(response.status_code, 302)
        job2 = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.subfinder_calls, ["example.test"])
        data2 = self.client.get(f"/mapper/job/{job2}/data.json").get_json()
        names2 = {row["name"] for row in data2["hostnames"]}
        self.assertIn("api.example.test", names2)
        self.assertIn("external.example.test", names2)
        self.assertNotIn("evil.other.test", names2)

    def test_job_limits_and_custom_dns_servers(self):
        root = self.root / "limits"
        root.mkdir()
        (root / "reports").mkdir()
        app = self.build_app(
            DATABASE=str(root / "webapp.db"),
            MAPPER_DIR=str(root / "mapper"),
            MAPPER_MAX_IPS=10,
            MAPPER_MAX_ACTIVE_IPS=5,
            DNS_SERVERS=["198.51.100.53", "198.51.100.54"],
        )
        client = app.test_client()
        self.register("admin", client=client)
        self.assertEqual(self.login("admin", client=client).status_code, 302)
        with app.app_context():
            scope_id = db.create_scope("Scoped", "example.test", "192.0.2.0/24", "", "admin")

        def post(payload):
            token = self.csrf("/mapper/", client=client)
            data = {"csrf_token": token}
            data.update(payload)
            return client.post("/mapper/jobs", data=data, follow_redirects=True)

        # Too many addresses for the DNS sweep limit
        response = post(self.job_payload(scope_id, cidrs="192.0.2.0/28"))
        self.assertIn("expand to 14 addresses, above the limit of 10", response.get_data(as_text=True))
        with app.app_context():
            self.assertEqual(len(db.list_jobs()), 0)

        # Too many addresses for active service discovery
        response = post(self.job_payload(scope_id, cidrs="192.0.2.8/29", active_scan="1", authorized="1"))
        self.assertIn("Active service discovery is limited to 5 addresses", response.get_data(as_text=True))
        with app.app_context():
            self.assertEqual(len(db.list_jobs()), 0)

        # Domain-only active scan resolves in-scope IPs (4) and skips the external IP.
        payload = self.job_payload(scope_id, cidrs="", seeds="seed.example.test", active_scan="1", authorized="1")
        response = post(payload)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Active service discovery ran", response.get_data(as_text=True))
        self.assertEqual(self.scanner_calls[-1]["targets"], [
            "192.0.2.10", "192.0.2.12", "192.0.2.13",
        ])
        self.assertNotIn("203.0.113.7", self.scanner_calls[-1]["targets"])
        self.assertEqual(self.dns_factory_calls[-1], ["198.51.100.53", "198.51.100.54"])
        with app.app_context():
            job = dict(db.list_jobs()[0])
        data = client.get(f"/mapper/job/{job['id']}/data.json").get_json()
        self.assertEqual(data["dns"]["servers"], [
            {"ip": "198.51.100.53", "label": "Custom DNS"},
            {"ip": "198.51.100.54", "label": "Custom DNS"},
        ])
        self.assertEqual(data["active"]["scanned_ips"], 3)
        self.assertEqual(data["active"]["target_basis"], "in-scope IPs resolved from DNS")

    def test_job_ownership_permissions(self):
        self.login_admin()
        admin_client = self.client
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        bob = self.make_user_client("bob")

        # Bob can start and inspect his own job.
        response = self.post_job(self.job_payload(scoped_id, seeds=""), client=bob, token_path="/mapper/")
        self.assertEqual(response.status_code, 302)
        bob_job_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.get_job(bob_job_id)["created_by"], "bob")
        self.assertEqual(bob.get(f"/mapper/job/{bob_job_id}").status_code, 200)
        self.assertEqual(bob.get(f"/mapper/job/{bob_job_id}/data.json").status_code, 200)

        # Admin starts another job, Bob cannot delete it.
        response = self.post_job(self.job_payload(scoped_id, seeds=""), client=admin_client)
        admin_job_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(
            bob.post(
                f"/mapper/job/{admin_job_id}/delete",
                data={"csrf_token": self.csrf("/mapper/", client=bob)},
            ).status_code,
            403,
        )
        self.assertIsNotNone(self.get_job(admin_job_id))

        # Bob deletes his own job.
        response = bob.post(
            f"/mapper/job/{bob_job_id}/delete",
            data={"csrf_token": self.csrf("/mapper/", client=bob)},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(f"Deleted mapping job #{bob_job_id}", response.get_data(as_text=True))
        self.assertIsNone(self.get_job(bob_job_id))

        # Admin can delete Bob's other job (create one more for Bob).
        response = self.post_job(self.job_payload(scoped_id, seeds=""), client=bob)
        bob_job2 = int(response.headers["Location"].rsplit("/", 1)[1])
        response = admin_client.post(
            f"/mapper/job/{bob_job2}/delete",
            data={"csrf_token": self.csrf("/mapper/", client=admin_client)},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.get_job(bob_job2))

    def test_job_failure_missing_result_running_delete_and_interrupted_jobs(self):
        self.login_admin()
        # A directly-created job whose ranges exceed the address limit fails in the worker.
        with self.app.app_context():
            job_id = db.create_job(
                scope_id=1, scope_name="Huge", scope_domains="", scope_cidrs="10.0.0.0/8",
                domains="", cidrs="10.0.0.0/8", seeds="", active_scan=0, passive_subdomains=0,
                ports="top100", rate=300, created_by="admin", created_by_id=1,
            )
        self.app.extensions["mapper_runner"].submit(job_id)
        failed = self.get_job(job_id)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["stage"], "Failed")
        self.assertEqual(failed["progress"], 100)
        self.assertIn("above the limit of 4096", failed["error"])
        self.assertEqual(failed["result_file"], "")

        html = self.csrf_and_get(f"/mapper/job/{job_id}")
        self.assertIn("Job failed", html)
        self.assertIn("above the limit of 4096", html)
        status = self.client.get(f"/mapper/job/{job_id}/status.json").get_json()
        self.assertEqual(status["status"], "failed")
        self.assertIn("above the limit", status["error"])
        self.assertEqual(self.client.get(f"/mapper/job/{job_id}/data.json").status_code, 409)
        self.assertEqual(self.client.get(f"/mapper/job/{job_id}/export/urls.csv").status_code, 409)

        # Missing result file for a job marked done.
        with self.app.app_context():
            missing_id = db.create_job(
                scope_id=1, scope_name="Missing", scope_domains="", scope_cidrs="",
                domains="example.test", cidrs="", seeds="", active_scan=0, passive_subdomains=0,
                ports="top100", rate=300, created_by="admin", created_by_id=1,
            )
            db.update_job(
                missing_id, status="done", stage="Done", progress=100,
                result_file=str(self.root / "does-not-exist.json"), summary_json="{}",
            )
        html = self.csrf_and_get(f"/mapper/job/{missing_id}")
        self.assertIn("Stored result unavailable", html)
        self.assertEqual(self.client.get(f"/mapper/job/{missing_id}/data.json").status_code, 404)
        self.assertEqual(self.client.get(f"/mapper/job/{missing_id}/export/urls.csv").status_code, 409)

        # Deleting a running/queued job is refused.
        with self.app.app_context():
            running_id = db.create_job(
                scope_id=1, scope_name="Running", scope_domains="", scope_cidrs="",
                domains="", cidrs="", seeds="", active_scan=0, passive_subdomains=0,
                ports="top100", rate=300, created_by="admin", created_by_id=1,
            )
            db.update_job(running_id, status="running", stage="Working", progress=10)
        token = self.csrf("/mapper/")
        response = self.client.post(
            f"/mapper/job/{running_id}/delete", data={"csrf_token": token},
        )
        self.assertEqual(response.status_code, 409)
        self.assertIn("still running", response.get_data(as_text=True))
        self.assertIsNotNone(self.get_job(running_id))

        # A server restart marks queued/running jobs failed.
        second_app = self.build_app()
        with second_app.app_context():
            restarted = dict(db.get_job(running_id))
            self.assertEqual(restarted["status"], "failed")
            self.assertIn("Interrupted by a server restart", restarted["error"])
            self.assertEqual(dict(db.get_job(missing_id))["status"], "done")

        # Failed jobs can be deleted by the owner/admin.
        token = self.csrf("/mapper/")
        response = self.client.post(
            f"/mapper/job/{job_id}/delete", data={"csrf_token": token}, follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.get_job(job_id))


    def test_assessment_findings_page_charts_csv_and_legacy_results(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        response = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        self.assertEqual(response.status_code, 302)
        job_id = int(response.headers["Location"].rsplit("/", 1)[1])

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{job_id}"),
            "Vulnerability assessment findings",
            "MySQL service exposed",
            "Exposed database",
            "Findings CSV",
            "Assessment methodology and limitations",
            'data-chart="categories"',
            'data-chart="findings"',
            'data-chart="ips"',
            'data-chart="tls"',
            "TLS certificate posture",
            "Service categories",
        )
        self.assertIn("1 review lead(s)", html)

        data = self.client.get(f"/mapper/job/{job_id}/data.json").get_json()
        self.assertEqual(data["counts"]["findings"], 1)
        self.assertEqual(data["counts"]["high_findings"], 1)
        assessment = data["assessment"]
        self.assertEqual(
            assessment["by_severity"],
            {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
        )
        self.assertEqual(assessment["findings"][0]["title"], "MySQL service exposed")
        self.assertEqual(assessment["findings"][0]["target"], "192.0.2.11:3306")
        self.assertTrue(assessment["coverage"]["active_scan_ran"])
        self.assertEqual(assessment["coverage"]["versioned_services"], 3)
        self.assertEqual(assessment["coverage"]["services_with_findings"], 1)
        mysql = [row for row in data["services"] if row["port"] == 3306][0]
        self.assertEqual(mysql["finding_count"], 1)
        self.assertEqual(mysql["finding_severity"], "High")
        self.assertEqual(mysql["category"], "Exposed database")
        ip_row = [row for row in data["ips"] if row["ip"] == "192.0.2.11"][0]
        self.assertEqual(ip_row["finding_count"], 1)
        graph = {node["id"]: node for node in data["graph"]["nodes"]}
        self.assertEqual(graph["service:192.0.2.11:3306"]["finding_count"], 1)
        self.assertEqual(graph["service:192.0.2.11:3306"]["category"], "Exposed database")
        # Existing graph shape is unchanged by assessment metadata.
        self.assertEqual(len(data["graph"]["nodes"]), 17)
        self.assertEqual(len(data["graph"]["edges"]), 19)

        export = self.client.get(f"/mapper/job/{job_id}/export/findings.csv")
        self.assertEqual(export.status_code, 200)
        text = export.get_data(as_text=True)
        self.assertIn(
            "Severity,Category,Finding,Target,IP,Port,Service,Confidence,Evidence,Impact,Remediation,References",
            text,
        )
        self.assertIn("MySQL service exposed", text)
        self.assertIn("192.0.2.11:3306", text)

        # A stored result from before the assessment existed must still render.
        row = self.get_job(job_id)
        result_path = Path(row["result_file"])
        legacy = json.loads(result_path.read_text(encoding="utf-8"))
        legacy.pop("assessment", None)
        for key in ("findings", "high_findings", "medium_findings", "low_findings", "info_findings"):
            legacy["counts"].pop(key, None)
        result_path.write_text(json.dumps(legacy), encoding="utf-8")
        legacy_html = self.assert_ok(
            self.client.get(f"/mapper/job/{job_id}"),
            "This stored result predates the vulnerability assessment",
            "Not assessed",
        )
        self.assertNotIn("Assessment methodology and limitations", legacy_html)

    def test_retest_requires_authorization_clones_and_compares(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        response = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        source_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.jobs_count(), 1)

        refused = self.post_retest(source_id, follow=True)
        self.assert_ok(refused, "Confirm you are authorized to actively scan")
        self.assertEqual(self.jobs_count(), 1)

        created = self.post_retest(source_id, {"authorized": "1"})
        self.assertEqual(created.status_code, 302)
        new_id = int(created.headers["Location"].rsplit("/", 1)[1])
        self.assertNotEqual(new_id, source_id)
        self.assertEqual(self.jobs_count(), 2)
        source = self.get_job(source_id)
        clone = self.get_job(new_id)
        for field in ("scope_id", "scope_name", "scope_domains", "scope_cidrs",
                      "domains", "cidrs", "seeds", "active_scan",
                      "passive_subdomains", "ports", "rate"):
            self.assertEqual(clone[field], source[field], field)
        self.assertEqual(clone["retest_of"], source_id)
        self.assertEqual(clone["status"], "done")
        self.assertEqual(clone["created_by"], "admin")
        self.assertIn("mapper.job_retested", self.audit_actions())

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{new_id}"),
            f"Retest of #{source_id}",
            f"Compare with #{source_id}",
            "Retest this job",
        )
        self.assertIn(f"/mapper/job/{new_id}/retest", html)

        compare_html = self.assert_ok(
            self.client.get(f"/mapper/job/{new_id}/compare"),
            "Retest comparison",
            f"#{source_id} → #{new_id}",
            "No differences detected",
            "Finding changes",
            'data-chart="compare-counts"',
            'data-chart="compare-severity"',
        )
        self.assertIn("No differences detected", compare_html)
        diff = self.client.get(f"/mapper/job/{new_id}/diff.json").get_json()
        self.assertFalse(diff["summary"]["has_changes"])
        self.assertEqual(diff["summary"]["persisted_findings"], 1)
        self.assertTrue(diff["context"]["same_scope"])
        self.assertTrue(diff["context"]["same_targets"])
        csv_response = self.client.get(f"/mapper/job/{new_id}/compare.csv")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn('attachment; filename="mapper_compare_', csv_response.headers["Content-Disposition"])
        self.assertTrue(csv_response.get_data(as_text=True).startswith("Entity,Change,Target,Detail"))

        # DNS-only retests do not require the active-scan authorization checkbox.
        dns_response = self.post_job(self.job_payload(scoped_id))
        dns_id = int(dns_response.headers["Location"].rsplit("/", 1)[1])
        dns_retest = self.post_retest(dns_id)
        self.assertEqual(dns_retest.status_code, 302)
        self.assertEqual(self.get_job(int(dns_retest.headers["Location"].rsplit("/", 1)[1]))["retest_of"], dns_id)
        self.assertEqual(self.get_job(dns_id)["active_scan"], 0)

    def test_retest_revalidates_scope_and_allows_other_users(self):
        self.login_admin()
        scoped_id = self.create_scope("Narrow", "example.test", "192.0.2.0/24")
        response = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        job_id = int(response.headers["Location"].rsplit("/", 1)[1])

        with self.app.app_context():
            db.update_scope(scoped_id, cidrs="192.0.2.16/29")
        narrowed = self.post_retest(job_id, {"authorized": "1"}, follow=True)
        self.assert_ok(narrowed, "outside this scope profile")
        self.assertEqual(self.jobs_count(), 1)

        with self.app.app_context():
            db.update_scope(scoped_id, cidrs="192.0.2.0/24")
        other = self.make_user_client("bob")
        token = self.csrf(f"/mapper/job/{job_id}", client=other)
        allowed = other.post(
            f"/mapper/job/{job_id}/retest",
            data={"csrf_token": token, "authorized": "1"},
        )
        self.assertEqual(allowed.status_code, 302)
        new_id = int(allowed.headers["Location"].rsplit("/", 1)[1])
        clone = self.get_job(new_id)
        self.assertEqual(clone["retest_of"], job_id)
        self.assertEqual(clone["created_by"], "bob")

        with self.app.app_context():
            db.delete_scope(scoped_id)
        missing = self.post_retest(new_id, {"authorized": "1"}, follow=True, client=other)
        self.assert_ok(missing, "scope profile no longer exists")
        self.assertEqual(self.jobs_count(), 2)

        # A queued job cannot be retested while it is still pending.
        with self.app.app_context():
            temp_scope = db.create_scope("Queued", "example.test", "192.0.2.0/24", "", "admin")
            queued_id = db.create_job(
                scope_id=temp_scope, scope_name="Queued",
                scope_domains="example.test", scope_cidrs="192.0.2.0/24",
                domains="example.test", cidrs="", seeds="",
                active_scan=0, passive_subdomains=1, ports="web", rate=150,
                created_by="admin", created_by_id=1,
            )
        queued = self.post_retest(queued_id)
        self.assertEqual(queued.status_code, 409)

    def test_compare_view_detects_added_removed_and_changed_items(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        first = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        first_id = int(first.headers["Location"].rsplit("/", 1)[1])

        # Second run: MySQL closes, Redis appears on .12, nginx on .10:80 is
        # replaced by a vulnerable Apache banner, and www moves to .12.
        self.scanner_rows = [
            {
                "ip": "192.0.2.10", "port": 80, "protocol": "tcp", "service": "http",
                "product": "Apache httpd", "version": "2.4.49",
            },
            {
                "ip": "192.0.2.10", "port": 443, "protocol": "tcp", "service": "http",
                "tunnel": "ssl", "product": "nginx", "version": "1.24.0",
                "tls_names": ["www.example.test", "*.example.test"],
            },
            {
                "ip": "192.0.2.12", "port": 6379, "protocol": "tcp", "service": "redis",
                "product": "Redis", "version": "7.0",
            },
            {"ip": "203.0.113.5", "port": 22, "protocol": "tcp", "service": "ssh"},
        ]
        self.dns_records["www.example.test"] = {"A": ["192.0.2.12"]}
        second = self.post_job(
            self.job_payload(scoped_id, active_scan="1", authorized="1"),
        )
        second_id = int(second.headers["Location"].rsplit("/", 1)[1])

        diff = self.client.get(f"/mapper/job/{second_id}/diff.json").get_json()
        self.assertEqual(diff["previous"]["id"], first_id)
        self.assertEqual(diff["current"]["id"], second_id)
        self.assertEqual(diff["summary"]["added_services"], 1)
        self.assertEqual(diff["summary"]["removed_services"], 1)
        self.assertGreaterEqual(diff["summary"]["changed_services"], 1)
        self.assertEqual(diff["summary"]["added_ips"], 0)
        self.assertGreaterEqual(diff["summary"]["changed_hostnames"], 1)
        self.assertGreaterEqual(diff["summary"]["new_findings"], 2)
        self.assertGreaterEqual(diff["summary"]["resolved_findings"], 1)
        added_ports = {(row["ip"], row["port"]) for row in diff["services"]["added"]}
        removed_ports = {(row["ip"], row["port"]) for row in diff["services"]["removed"]}
        self.assertEqual(added_ports, {("192.0.2.12", 6379)})
        self.assertEqual(removed_ports, {("192.0.2.11", 3306)})
        changed = {row["key"]: row for row in diff["services"]["changed"]}
        self.assertIn("192.0.2.10:80", changed)
        self.assertIn("Version: 1.24.0 → 2.4.49", changed["192.0.2.10:80"]["changes"])
        new_titles = {row["title"] for row in diff["findings"]["new"]}
        resolved_titles = {row["title"] for row in diff["findings"]["resolved"]}
        self.assertIn("Redis service exposed", new_titles)
        self.assertIn("Apache httpd 2.4.49/2.4.50 path traversal/RCE candidate", new_titles)
        self.assertIn("MySQL service exposed", resolved_titles)
        self.assertEqual(diff["findings"]["by_severity"]["delta"]["High"], 1)
        self.assertEqual(diff["risk"]["delta"]["High"], 0)
        self.assertEqual(diff["risk"]["current"]["High"], 1)
        self.assertGreater(diff["counts"]["delta"]["findings"], 0)

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{second_id}/compare"),
            "Comparison",
            "Newly exposed services",
            "Closed / removed services",
            "Changed services",
            "New findings",
            "Resolved findings",
            "MySQL service exposed",
            "Redis service exposed",
            "Apache httpd 2.4.49/2.4.50 path traversal/RCE candidate",
            "Version: 1.24.0 → 2.4.49",
        )
        self.assertNotIn("Configuration changed between these jobs", html)

        csv_response = self.client.get(f"/mapper/job/{second_id}/compare.csv?against={first_id}")
        self.assertEqual(csv_response.status_code, 200)
        csv_text = csv_response.get_data(as_text=True)
        self.assertIn("Service,added,192.0.2.12:6379", csv_text)
        self.assertIn("Service,removed,192.0.2.11:3306", csv_text)
        self.assertIn("Finding,new,192.0.2.12:6379 Redis service exposed", csv_text)
        self.assertIn("Finding,resolved,192.0.2.11:3306 MySQL service exposed", csv_text)

        # Job page links to the comparison and the dashboard shows the trend chart.
        self.assert_ok(
            self.client.get(f"/mapper/job/{second_id}"),
            f"Compare with #{first_id}",
        )
        self.assert_ok(self.client.get("/mapper/"), "Compare →", 'data-chart="trend"', "Recent completed job trend")

        # Explicit baseline, self-comparison and missing baseline errors.
        cross = self.client.get(f"/mapper/job/{first_id}/compare?against={second_id}")
        self.assertEqual(cross.status_code, 200)
        cross_html = cross.get_data(as_text=True)
        self.assertIn("New findings", cross_html)
        self.assertIn("MySQL service exposed", cross_html)
        self_not = self.client.get(f"/mapper/job/{second_id}/compare?against={second_id}", follow_redirects=True)
        self.assert_ok(self_not, "cannot be compared with itself")
        missing = self.client.get(f"/mapper/job/{second_id}/compare?against=9999", follow_redirects=True)
        self.assert_ok(missing, "was not found")
        bad_json = self.client.get(f"/mapper/job/{second_id}/diff.json?against=9999")
        self.assertEqual(bad_json.status_code, 404)
        self.assertIn("error", bad_json.get_json())
        missing_csv = self.client.get(f"/mapper/job/{second_id}/compare.csv?against=9999")
        self.assertEqual(missing_csv.status_code, 400)

    def test_compare_first_job_has_no_baseline_and_context_changes(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        first = self.post_job(self.job_payload(scoped_id))
        first_id = int(first.headers["Location"].rsplit("/", 1)[1])
        empty = self.assert_ok(
            self.client.get(f"/mapper/job/{first_id}/compare"),
            "No completed mapping job to compare against",
        )
        self.assertIn("Open job #", empty)
        self.assertEqual(self.client.get(f"/mapper/job/{first_id}/diff.json").status_code, 404)

        # Second job changes settings and narrows targets.
        second = self.post_job(self.job_payload(
            scoped_id, domains="www.example.test", cidrs="192.0.2.10-192.0.2.11", seeds="",
            passive_subdomains="0", active_scan="1", authorized="1",
        ))
        second_id = int(second.headers["Location"].rsplit("/", 1)[1])
        html = self.assert_ok(
            self.client.get(f"/mapper/job/{second_id}/compare"),
            "Configuration changed between these jobs",
            "Settings changed:",
            "Active service discovery False → True",
            "Targets changed",
            "Passive subdomain enumeration",
            "Root domains",
        )
        # The auto baseline prefers identical targets; none exist here, so the
        # nearest earlier completed job in the scope is used.
        self.assertIn(f"#{first_id} → #{second_id}", html)
        self.assertIn("Configuration and target changes", html)


    def test_root_discovery_page_passive_preview_and_permissions(self):
        self.dns_records["ct.example.test"] = {"A": ["192.0.2.14"]}
        asn_calls = []

        def asn_lookup(ips):
            asn_calls.append(list(ips))
            return {
                "asns": [{
                    "asn": "AS64500",
                    "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24", "198.51.100.0/24"],
                    "matched_ips": ["192.0.2.10"],
                }],
                "errors": {"asn": "partial RIPE Stat warning"},
            }

        ct_names = ["ct.example.test", "external.example.test", "*.wild.example.test", "bad.other.test"]

        def transparency(domain):
            self.ct_calls.append(domain)
            return list(ct_names) if domain == "example.test" else []

        self.app = self.build_app(MAPPER_ASN_LOOKUP=asn_lookup, MAPPER_CRT_SH=transparency)
        self.client = self.app.test_client()
        self.login_admin()
        self.create_scope("Scoped", "example.test", "192.0.2.0/24")
        user_client = self.make_user_client("watcher")

        preview = user_client.get("/mapper/discover?domain=example.test")
        html = self.assert_ok(
            preview,
            "Discovery is passive", "AS64500", "Example Holder",
            "192.0.2.0/24", "198.51.100.0/24", "api.example.test",
            "external.example.test", "ct.example.test", "wild.example.test",
            "Domain + IP authorized", "Domain authorized; IP out of scope",
            "Out of scope", "0 not authorized", "Authorization required",
            "partial RIPE Stat warning",
        )
        self.assertNotIn('id="discoverAuthForm"', html)
        self.assertIn("192.0.2.0/24", html)
        self.assertIn("1 of 2 prefixes authorized", html)
        for marker in (
            'id="discoverForm"', 'id="discoverSubmit"', 'id="discoverStatus"',
            'id="discoverResults"', '/static/mapper.js',
        ):
            self.assertIn(marker, html)

        # Passive preview only: no active scanner or vulnerability runner calls.
        self.assertEqual(self.scanner_calls, [])
        self.assertEqual(self.vuln_calls, [])
        self.assertEqual(asn_calls, [["192.0.2.10"]])
        self.assertEqual(self.subfinder_calls, ["example.test"])
        self.assertEqual(self.ct_calls, ["example.test"])
        self.assertEqual(self.jobs_count(), 0)

        admin_html = self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test"),
            'id="discoverAuthForm"', "Create a new scope profile",
            "Add to existing: Scoped", "Start a full assessment job after saving",
            "Save scope and run full assessment", "example.test assessment",
        )
        self.assertIn('name="authorized"', admin_html)

        invalid = self.client.get("/mapper/discover?domain=not%20a%20domain")
        self.assert_ok(invalid, "Discovery failed", "Enter a valid root domain")

        # Root discovery link and vulnerability-scan controls on the mapper page.
        self.assert_ok(
            self.client.get("/mapper/"),
            "Root discovery", "Discover from a root domain",
            'name="vuln_scan"', 'name="vuln_nuclei"', 'name="vuln_nmap"',
            'id="vulnScanFields"', "Vulnerability checks (opt-in)",
        )

    def test_root_discovery_cache_reuses_results_and_rechecks_scope(self):
        asn_calls = []

        def asn_lookup(ips):
            asn_calls.append(list(ips))
            return {
                "asns": [{
                    "asn": "AS64500",
                    "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24", "198.51.100.0/24"],
                    "matched_ips": ["192.0.2.10"],
                }],
                "errors": {},
            }

        self.app = self.build_app(MAPPER_ASN_LOOKUP=asn_lookup)
        self.client = self.app.test_client()
        self.login_admin()

        first = self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test"),
            "1 of 2 prefixes authorized", "Refresh passive discovery",
        )
        self.assertNotIn("Cached passive discovery", first)
        self.assertEqual(len(asn_calls), 1)
        self.assertEqual(len(self.dns_factory_calls), 1)
        self.assertEqual(len(self.subfinder_calls), 1)

        # A second lookup is served from cache without repeating passive sources.
        second = self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test"),
            "Cached passive discovery", "1 of 2 prefixes authorized",
            "Re-run passive discovery now",
        )
        self.assertNotIn("Cached passive discovery from .", second)
        self.assertEqual(len(asn_calls), 1)
        self.assertEqual(len(self.dns_factory_calls), 1)
        self.assertEqual(len(self.subfinder_calls), 1)

        # Scope authorization is recalculated on cache hits after an admin edit.
        self.create_scope("Second network", "other.test", "198.51.100.0/24")
        self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test"),
            "Cached passive discovery", "All prefixes authorized",
        )
        self.assertEqual(len(asn_calls), 1)

        # Explicit refresh bypasses the cache.
        refreshed = self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test&refresh=1"),
            "All prefixes authorized",
        )
        self.assertNotIn("Cached passive discovery", refreshed)
        self.assertEqual(len(asn_calls), 2)
        self.assertEqual(len(self.subfinder_calls), 2)

        # A stale cache entry triggers a fresh lookup.
        with self.app.app_context():
            db.get_db().execute(
                "UPDATE mapper_discoveries SET updated_at = ? WHERE root = ?",
                ("2000-01-01T00:00:00+00:00", "example.test"),
            )
            db.get_db().commit()
        self.assert_ok(
            self.client.get("/mapper/discover?domain=example.test"),
            "All prefixes authorized",
        )
        self.assertEqual(len(asn_calls), 3)
        self.assertEqual(len(self.subfinder_calls), 3)

    def test_root_discovery_cache_can_be_disabled(self):
        asn_calls = []

        def asn_lookup(ips):
            asn_calls.append(list(ips))
            return {
                "asns": [{
                    "asn": "AS64500", "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24"], "matched_ips": ["192.0.2.10"],
                }],
                "errors": {},
            }

        self.app = self.build_app(
            MAPPER_ASN_LOOKUP=asn_lookup, MAPPER_DISCOVERY_CACHE_TTL=0,
        )
        self.client = self.app.test_client()
        self.login_admin()
        for _ in range(2):
            self.assert_ok(
                self.client.get("/mapper/discover?domain=example.test"),
                "All prefixes authorized",
            )
        self.assertEqual(len(asn_calls), 2)
        self.assertEqual(len(self.subfinder_calls), 2)

    def test_subfinder_lookup_keeps_partial_output_after_timeout(self):
        timeout = subprocess.TimeoutExpired(
            cmd="subfinder", timeout=2,
            output="api.example.test\nbad.other.test\n",
        )
        with mock.patch("webapp.recon.shutil.which", return_value="/usr/bin/subfinder"), \
                mock.patch("webapp.recon.subprocess.run", side_effect=timeout):
            names = recon.subfinder_lookup("example.test", timeout=2)
        self.assertEqual(names, ["api.example.test"])

        bytes_timeout = subprocess.TimeoutExpired(
            cmd="subfinder", timeout=2, output=b"ct.example.test\n",
        )
        with mock.patch("webapp.recon.shutil.which", return_value="/usr/bin/subfinder"), \
                mock.patch("webapp.recon.subprocess.run", side_effect=bytes_timeout):
            names = recon.subfinder_lookup("example.test", timeout=2)
        self.assertEqual(names, ["ct.example.test"])

        empty_timeout = subprocess.TimeoutExpired(cmd="subfinder", timeout=2, output="")
        with mock.patch("webapp.recon.shutil.which", return_value="/usr/bin/subfinder"), \
                mock.patch("webapp.recon.subprocess.run", side_effect=empty_timeout):
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                recon.subfinder_lookup("example.test", timeout=2)

    def test_root_discovery_authorize_creates_scope_and_runs_full_assessment(self):
        asn_calls = []

        def asn_lookup(ips):
            asn_calls.append(list(ips))
            return {
                "asns": [{
                    "asn": "AS64500",
                    "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24", "198.51.100.0/24"],
                    "matched_ips": list(ips),
                }],
                "errors": {},
            }

        self.app = self.build_app(MAPPER_ASN_LOOKUP=asn_lookup)
        self.client = self.app.test_client()
        self.login_admin()

        token = self.csrf("/mapper/discover?domain=example.test")
        response = self.client.post(
            "/mapper/discover/authorize",
            data={
                "csrf_token": token, "root": "example.test",
                "scope_choice": "new", "new_name": "Example root assessment",
                "run": "1", "authorized": "1",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/mapper/job/", response.headers["Location"])
        job_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.jobs_count(), 1)
        self.assertEqual(asn_calls, [["192.0.2.10"], ["192.0.2.10"]])

        with self.app.app_context():
            scope_row = db.find_scope_by_name("Example root assessment")
            self.assertIsNotNone(scope_row)
            scope = dict(scope_row)
        self.assertEqual(scope["root_domains"], "example.test")
        self.assertEqual(
            set(scope["cidrs"].splitlines()),
            {"192.0.2.0/24", "198.51.100.0/24"},
        )
        self.assertIn("Created from root discovery for example.test", scope["notes"])

        job = self.get_job(job_id)
        self.assertEqual(job["scope_id"], scope["id"])
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["domains"], "example.test")
        self.assertEqual(job["cidrs"], "")
        self.assertEqual(job["active_scan"], 1)
        self.assertEqual(job["vuln_scan"], 1)
        self.assertEqual(job["vuln_engines"], "nuclei,nmap")
        self.assertEqual(job["ports"], "top1000")
        self.assertEqual(job["rate"], 300)

        self.assertEqual(len(self.scanner_calls), 1)
        self.assertEqual(
            sorted(self.scanner_calls[0]["targets"]),
            ["192.0.2.10", "192.0.2.12"],
        )
        self.assertEqual(self.scanner_calls[0]["ports"], "top1000")
        self.assertEqual(self.scanner_calls[0]["rate"], 300)
        self.assertEqual([call["engine"] for call in self.vuln_calls], ["nuclei", "nmap"])
        for call in self.vuln_calls:
            self.assertEqual(call["services"], [("192.0.2.10", 80), ("192.0.2.10", 443)])
            self.assertEqual(call["networks"], ["192.0.2.0/24", "198.51.100.0/24"])

        data = self.client.get(f"/mapper/job/{job_id}/data.json").get_json()
        self.assertTrue(data["active"]["ran"])
        self.assertEqual(data["active"]["target_basis"], "in-scope IPs resolved from DNS")
        self.assertTrue(data["vuln_scan"]["requested"])
        self.assertTrue(data["vuln_scan"]["ran"])
        self.assertEqual(data["vuln_scan"]["engines_requested"], ["nuclei", "nmap"])
        self.assertEqual(data["vuln_scan"]["engines_ran"], ["nuclei", "nmap"])
        self.assertEqual(data["vuln_scan"]["results"], {"nuclei": 1, "nmap": 1})
        self.assertEqual(data["vuln_scan"]["dropped"], 1)
        self.assertEqual(data["vuln_scan"]["errors"], {"nuclei": "", "nmap": ""})
        self.assertEqual(data["counts"]["critical_findings"], 1)
        self.assertGreaterEqual(data["counts"]["high_findings"], 1)
        self.assertEqual(data["assessment"]["by_severity"]["Critical"], 1)
        self.assertEqual(data["assessment"]["coverage"]["scanner_matches"], 2)
        self.assertEqual(data["assessment"]["coverage"]["nuclei_matches"], 1)
        self.assertEqual(data["assessment"]["coverage"]["nmap_nse_matches"], 1)
        categories = {row["category"] for row in data["assessment"]["findings"]}
        self.assertIn("Nuclei template", categories)
        self.assertIn("Nmap NSE check", categories)
        titles = {row["title"] for row in data["assessment"]["findings"]}
        self.assertIn("Example critical HTTP template (CVE-2024-0001)", titles)
        self.assertIn("Nmap NSE: http-vuln-cve2017-5638", titles)

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{job_id}"),
            "Vulnerability checks: nuclei, nmap", "Vulnerability checks ran",
            "Nuclei HTTP templates", "Nmap NSE", "critical",
            "Example critical HTTP template", "http-vuln-cve2017-5638",
            "Nmap NSE: http-vuln-cve2017-5638", "Vulnerability assessment findings",
            "discarded",
        )

        actions = self.audit_actions()
        self.assertIn("mapper.scope_from_discovery", actions)
        self.assertIn("mapper.root_assessment_started", actions)

        # Without the explicit authorization checkbox nothing is saved or queued.
        token = self.csrf("/mapper/discover?domain=example.test")
        refused = self.client.post(
            "/mapper/discover/authorize",
            data={
                "csrf_token": token, "root": "example.test",
                "scope_choice": "new", "new_name": "Should not exist", "run": "1",
            },
            follow_redirects=True,
        )
        self.assert_ok(refused, "Confirm you are authorized")
        self.assertEqual(self.jobs_count(), 1)
        with self.app.app_context():
            self.assertIsNone(db.find_scope_by_name("Should not exist"))

        # Non-admins cannot authorize scopes or start assessments.
        viewer = self.make_user_client("viewer")
        token = self.csrf("/mapper/discover?domain=example.test", client=viewer)
        denied = viewer.post(
            "/mapper/discover/authorize",
            data={
                "csrf_token": token, "root": "example.test",
                "scope_choice": "new", "new_name": "Viewer scope",
            },
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.jobs_count(), 1)

        # Authorizing into an existing profile merges root domains and prefixes.
        existing_id = self.create_scope("Existing", "other.test", "10.0.0.0/24")
        token = self.csrf("/mapper/discover?domain=example.test")
        merged = self.client.post(
            "/mapper/discover/authorize",
            data={
                "csrf_token": token, "root": "example.test",
                "scope_choice": str(existing_id), "new_name": "",
            },
        )
        self.assertEqual(merged.status_code, 302)
        self.assertTrue(merged.headers["Location"].endswith("/mapper/scopes"))
        with self.app.app_context():
            existing = dict(db.get_scope(existing_id))
        domains = set(existing["root_domains"].splitlines())
        self.assertEqual(domains, {"other.test", "example.test"})
        self.assertEqual(
            set(existing["cidrs"].splitlines()),
            {"10.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24"},
        )
        self.assertEqual(self.jobs_count(), 1)
        self.assertEqual(self.audit_actions().count("mapper.scope_from_discovery"), 2)

    def test_vuln_scan_job_validation_display_compare_and_retest(self):
        self.login_admin()
        scoped_id = self.create_scope("Scoped", "example.test", "192.0.2.0/24")

        no_engine = self.post_job(
            self.job_payload(
                scoped_id, vuln_scan="1", active_scan="1", authorized="1",
            ),
            follow=True,
        )
        self.assert_ok(no_engine, "Choose at least one vulnerability scanner")
        self.assertEqual(self.jobs_count(), 0)

        unauthorized = self.post_job(
            self.job_payload(scoped_id, vuln_scan="1", vuln_nuclei="1"),
            follow=True,
        )
        self.assert_ok(unauthorized, "Confirm you are authorized to actively scan")
        self.assertEqual(self.jobs_count(), 0)
        self.assertEqual(self.scanner_calls, [])
        self.assertEqual(self.vuln_calls, [])

        baseline = self.post_job(self.job_payload(scoped_id))
        baseline_id = int(baseline.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.get_job(baseline_id)["vuln_scan"], 0)

        response = self.post_job(self.job_payload(
            scoped_id, active_scan="0", vuln_scan="1",
            vuln_nuclei="1", vuln_nmap="1", authorized="1",
        ))
        self.assertEqual(response.status_code, 302)
        vuln_id = int(response.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.jobs_count(), 2)
        self.assertEqual(len(self.scanner_calls), 1)
        self.assertEqual([call["engine"] for call in self.vuln_calls], ["nuclei", "nmap"])

        job = self.get_job(vuln_id)
        self.assertEqual(job["active_scan"], 1)
        self.assertEqual(job["vuln_scan"], 1)
        self.assertEqual(job["vuln_engines"], "nuclei,nmap")

        html = self.assert_ok(
            self.client.get(f"/mapper/job/{vuln_id}"),
            "Active service discovery", "Vulnerability checks: nuclei, nmap",
            "Vulnerability checks ran", "Nmap NSE vulnerability scripts",
            "critical", "Example critical HTTP template",
            "http-vuln-cve2017-5638",
        )
        self.assertIn("discarded", html)

        data = self.client.get(f"/mapper/job/{vuln_id}/data.json").get_json()
        self.assertEqual(data["vuln_scan"]["results"], {"nuclei": 1, "nmap": 1})
        self.assertEqual(data["counts"]["critical_findings"], 1)
        summary = self.get_job(vuln_id)["summary_json"]
        summary = json.loads(summary)
        self.assertEqual(summary["counts"]["critical_findings"], 1)
        self.assertEqual(summary["vuln_scan"]["results"], {"nuclei": 1, "nmap": 1})

        dashboard = self.assert_ok(
            self.client.get("/mapper/"),
            "Vuln scan", "critical", "1 critical",
        )
        self.assertIn("Recent completed job trend", dashboard)

        compare_html = self.assert_ok(
            self.client.get(f"/mapper/job/{vuln_id}/compare"),
            f"#{baseline_id} → #{vuln_id}",
            "Configuration changed between these jobs",
            "Vulnerability checks False → True",
            "Vulnerability scanners",
            "New findings", "Example critical HTTP template",
            "http-vuln-cve2017-5638", "Critical",
        )
        self.assertIn("Finding changes", compare_html)
        diff = self.client.get(f"/mapper/job/{vuln_id}/diff.json").get_json()
        fields = {row["field"] for row in diff["context"]["settings_changes"]}
        self.assertIn("active_scan", fields)
        self.assertIn("vuln_scan", fields)
        self.assertIn("vuln_engines", fields)
        self.assertEqual(diff["findings"]["by_severity"]["delta"]["Critical"], 1)
        self.assertGreaterEqual(diff["summary"]["new_findings"], 2)
        new_titles = {row["title"] for row in diff["findings"]["new"]}
        self.assertIn("Example critical HTTP template (CVE-2024-0001)", new_titles)
        self.assertIn("Nmap NSE: http-vuln-cve2017-5638", new_titles)

        refused = self.post_retest(vuln_id, follow=True)
        self.assert_ok(refused, "Confirm you are authorized")
        self.assertEqual(self.jobs_count(), 2)

        retested = self.post_retest(vuln_id, {"authorized": "1"})
        self.assertEqual(retested.status_code, 302)
        retest_id = int(retested.headers["Location"].rsplit("/", 1)[1])
        self.assertEqual(self.jobs_count(), 3)
        clone = self.get_job(retest_id)
        self.assertEqual(clone["retest_of"], vuln_id)
        self.assertEqual(clone["active_scan"], 1)
        self.assertEqual(clone["vuln_scan"], 1)
        self.assertEqual(clone["vuln_engines"], "nuclei,nmap")
        self.assertEqual(len(self.vuln_calls), 4)
        self.assert_ok(
            self.client.get(f"/mapper/job/{retest_id}"),
            f"Retest of #{vuln_id}", "Vulnerability checks ran",
            "Example critical HTTP template",
        )


class IntelAndVulnScanTests(unittest.TestCase):
    def test_ripe_stat_lookup_collapses_prefixes_and_caches(self):
        calls = []

        def fake_get(url, timeout):
            calls.append(url)
            if "network-info" in url:
                return {"status": "ok", "data": {"asns": ["64500"], "prefix": "192.0.2.0/24"}}
            if "announced-prefixes" in url:
                return {"status": "ok", "data": {"prefixes": [
                    {"prefix": "192.0.2.0/24"},
                    {"prefix": "198.51.100.0/24"},
                    {"prefix": "198.51.100.0/24"},
                    {"prefix": "2001:db8::/32"},
                ]}}
            if "as-overview" in url:
                return {"status": "ok", "data": {"holder": "Example Holder"}}
            raise AssertionError(url)

        client = intel.RipeStatClient(get_json=fake_get)
        first = client.lookup_ips(["192.0.2.10"])
        second = client.lookup_ips(["192.0.2.10"])
        self.assertEqual(len(calls), 3)
        self.assertEqual(first, second)
        self.assertEqual(first["errors"], {})
        asn = first["asns"][0]
        self.assertEqual(asn["asn"], "AS64500")
        self.assertEqual(asn["holder"], "Example Holder")
        self.assertEqual(asn["prefixes"], ["192.0.2.0/24", "198.51.100.0/24"])
        self.assertEqual(asn["matched_ips"], ["192.0.2.10"])
        self.assertEqual(asn["address_count"], 512)

        def failing_get(url, timeout):
            if "network-info" in url:
                return {"status": "ok", "data": {"asns": ["64500"], "prefix": "192.0.2.0/24"}}
            return {"status": "error", "messages": [["E", "prefix lookup exploded"]]}

        partial = intel.RipeStatClient(get_json=failing_get).lookup_ips(["192.0.2.10"])
        self.assertEqual(partial["asns"][0]["prefixes"], ["192.0.2.0/24"])
        self.assertEqual(partial["errors"]["AS64500:prefixes"], "prefix lookup exploded")
        self.assertEqual(partial["errors"]["AS64500:holder"], "prefix lookup exploded")

    def test_lookup_root_asns_handles_apex_dns_and_errors(self):
        seen = []

        def asn_lookup(ips):
            seen.append(list(ips))
            return {
                "asns": [{
                    "asn": "64500", "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24", "192.0.2.0/24"],
                    "matched_ips": ["192.0.2.10"],
                }],
                "errors": {"note": "partial warning"},
            }

        dns = FakeDns({"example.test": {"A": ["192.0.2.10"], "CNAME": ["edge.example.test"]}})
        result = intel.lookup_root_asns(
            "Example.TEST.", dns_factory=lambda *args, **kwargs: dns,
            asn_lookup=asn_lookup,
        )
        self.assertEqual(result["root"], "example.test")
        self.assertEqual(result["root_ips"], ["192.0.2.10"])
        self.assertEqual(result["cname"], ["edge.example.test"])
        self.assertEqual(result["asns"][0]["asn"], "AS64500")
        self.assertEqual(result["asns"][0]["prefixes"], ["192.0.2.0/24"])
        self.assertEqual(result["errors"], {"note": "partial warning"})
        self.assertEqual(seen, [["192.0.2.10"]])

        empty = intel.lookup_root_asns(
            "example.test", dns_factory=lambda *args, **kwargs: FakeDns({}),
            asn_lookup=lambda ips: self.fail("asn lookup must not run without an A record"),
        )
        self.assertEqual(empty["asns"], [])
        self.assertIn("No IPv4 address was resolved", empty["errors"]["dns"])

        with self.assertRaises(recon.MappingError):
            intel.lookup_root_asns("bad domain")

    def test_discover_domain_collects_asn_prefixes_subdomains_and_scope_status(self):
        records = copy.deepcopy(DNS_RECORDS)
        records["ct.example.test"] = {"A": ["192.0.2.14"]}
        asn_inputs = []

        def subfinder(domain):
            return [
                "api.example.test", "external.example.test", "www.example.test",
                "bad.other.test",
            ]

        def transparency(domain):
            return ["ct.example.test", "external.example.test", "wild.example.test", "bad.other.test"]

        def asn_lookup(ips):
            asn_inputs.append(list(ips))
            return {
                "asns": [{
                    "asn": "64500", "holder": "Example Holder",
                    "prefixes": ["192.0.2.0/24", "203.0.113.0/24", "192.0.2.0/24"],
                    "matched_ips": ["192.0.2.10"],
                }],
                "errors": {"asn": "partial warning"},
            }

        scopes = [
            {"id": 1, "name": "Root scope", "root_domains": "example.test", "cidrs": "192.0.2.0/24"},
            {"id": 2, "name": "Other", "root_domains": "other.test", "cidrs": "198.51.100.0/24"},
        ]
        result = intel.discover_domain(
            "example.test", scopes=scopes,
            dns_factory=lambda *args, **kwargs: FakeDns(records),
            subfinder=subfinder, transparency=transparency, asn_lookup=asn_lookup,
        )
        self.assertEqual(asn_inputs, [["192.0.2.10"]])
        self.assertEqual(result["root_ips"], ["192.0.2.10"])
        self.assertTrue(result["root_authorized"])
        self.assertEqual(result["root_scopes"], [{"id": 1, "name": "Root scope", "ip_authorized": True}])
        self.assertEqual([scope["name"] for scope in result["scope_matches"]], ["Root scope"])
        self.assertEqual(result["errors"], {"asn": "partial warning"})

        asn = result["asns"][0]
        self.assertEqual(asn["asn"], "AS64500")
        self.assertEqual(asn["prefixes"], ["192.0.2.0/24", "203.0.113.0/24"])
        self.assertFalse(asn["all_prefixes_authorized"])
        self.assertEqual(asn["authorized_prefixes"], 1)
        self.assertEqual(asn["address_count"], 512)
        prefix_rows = {row["prefix"]: row for row in asn["prefix_rows"]}
        self.assertTrue(prefix_rows["192.0.2.0/24"]["authorized"])
        self.assertEqual(prefix_rows["192.0.2.0/24"]["scopes"], ["Root scope"])
        self.assertFalse(prefix_rows["203.0.113.0/24"]["authorized"])
        self.assertEqual(prefix_rows["203.0.113.0/24"]["scopes"], [])

        self.assertEqual(result["counts"], {
            "asns": 1,
            "prefixes": 2,
            "authorized_prefixes": 1,
            "prefix_addresses": 512,
            "hostnames": 6,
            "resolved_hostnames": 5,
            "unresolved_hostnames": 1,
            "skipped_hostnames": 0,
            "in_scope_hostnames": 6,
            "active_eligible_hostnames": 4,
        })
        self.assertEqual(result["source_counts"], {
            "root": 1, "common": 1, "subfinder": 2, "crt.sh": 2,
        })
        hostnames = {row["name"]: row for row in result["hostnames"]}
        self.assertEqual(set(hostnames), {
            "example.test", "www.example.test", "api.example.test",
            "external.example.test", "ct.example.test", "wild.example.test",
        })
        self.assertEqual(hostnames["api.example.test"]["sources"], ["subfinder"])
        self.assertEqual(hostnames["api.example.test"]["ips"], ["192.0.2.12"])
        self.assertTrue(hostnames["api.example.test"]["active_eligible"])
        self.assertEqual(hostnames["external.example.test"]["sources"], ["crt.sh", "subfinder"])
        self.assertTrue(hostnames["external.example.test"]["domain_authorized"])
        self.assertFalse(hostnames["external.example.test"]["ip_authorized"])
        self.assertTrue(hostnames["external.example.test"]["in_scope"])
        self.assertFalse(hostnames["external.example.test"]["active_eligible"])
        self.assertFalse(hostnames["wild.example.test"]["resolved"])
        self.assertEqual(hostnames["wild.example.test"]["ips"], [])

        # With only a CIDR-authorized profile the root domain is not authorized,
        # but hostnames resolving into the CIDR remain active-eligible.
        ip_only = intel.discover_domain(
            "example.test", scopes=[{"name": "Default", "cidrs": "192.0.2.0/24"}],
            dns_factory=lambda *args, **kwargs: FakeDns(records),
            subfinder=subfinder, transparency=transparency, asn_lookup=asn_lookup,
        )
        self.assertFalse(ip_only["root_authorized"])
        ip_hosts = {row["name"]: row for row in ip_only["hostnames"]}
        self.assertTrue(ip_hosts["api.example.test"]["ip_authorized"])
        self.assertTrue(ip_hosts["api.example.test"]["active_eligible"])
        self.assertFalse(ip_hosts["external.example.test"]["in_scope"])
        self.assertFalse(ip_hosts["wild.example.test"]["in_scope"])

    def test_vulnscan_engine_parsing_row_builders_and_empty_target_safety(self):
        self.assertEqual(
            vulnscan.parse_engines("Nuclei, nmap;bogus,NUCLEI"), ["nuclei", "nmap"],
        )
        self.assertEqual(vulnscan.parse_engines(["nmap", "", "nmap"]), ["nmap"])
        self.assertEqual(vulnscan.parse_engines(""), [])
        self.assertEqual(vulnscan.options_from_config({"MAPPER_NUCLEI_RATE_LIMIT": "17"})["nuclei_rate_limit"], 17)

        services = [
            {"ip": "192.0.2.10", "port": 443, "service": "http", "tunnel": "ssl",
             "tls_names": ["www.example.test"]},
            {"ip": "192.0.2.10", "port": 8443, "service": "", "tunnel": "ssl"},
            {"ip": "203.0.113.5", "port": 80, "service": "http"},
            {"ip": "192.0.2.11", "port": 3306, "service": "mysql"},
            {"ip": "192.0.2.12", "port": "bad", "service": "http"},
        ]
        networks = ["192.0.2.0/24"]
        nuclei_rows = vulnscan.nuclei_scan_rows(services, networks)
        self.assertEqual(
            [(row["IP"], row["Port"], row["Service"]) for row in nuclei_rows],
            [("192.0.2.10", "443", "http"), ("192.0.2.10", "8443", "https"), ("192.0.2.11", "3306", "mysql")],
        )
        self.assertEqual(nuclei_rows[0]["TLS_certificate_names_on_this_port"], "www.example.test")
        self.assertEqual(nuclei_rows[1]["TLS_certificate_names_on_this_port"], "present")
        self.assertEqual(
            vulnscan.nmap_scan_rows(services, networks),
            [{"IP": "192.0.2.10", "Port": "443"}, {"IP": "192.0.2.10", "Port": "8443"}, {"IP": "192.0.2.11", "Port": "3306"}],
        )
        self.assertFalse(vulnscan.in_scope("203.0.113.5", networks))
        self.assertFalse(vulnscan.in_scope("not-an-ip", networks))

        # Empty service lists never launch a scanner binary.
        for engine in ("nuclei", "nmap"):
            out = vulnscan.run_engine(engine, [], networks)
            self.assertEqual(out["engine"], engine)
            self.assertEqual(out["rows"], [])
            self.assertEqual(out["targets"], 0)
        with self.assertRaises(ValueError):
            vulnscan.run_engine("openvas", [], networks)

        progress = []
        with mock.patch.object(vulnscan.nuclei_scan, "run_nuclei", return_value=[{"IP": "192.0.2.10", "Port": "443"}]) as run_nuclei:
            out = vulnscan.run_engine(
                "nuclei", services[:1], networks, progress=progress.append,
                options={"nuclei_tags": "cve,kev", "nuclei_rate_limit": 12,
                         "nuclei_concurrency": 7, "nuclei_request_timeout": 5,
                         "nuclei_timeout": 600},
            )
        self.assertEqual(out["targets"], 1)
        self.assertEqual(out["rows"], [{"IP": "192.0.2.10", "Port": "443"}])
        self.assertEqual(progress, [0.05, 0.95])
        kwargs = run_nuclei.call_args.kwargs
        self.assertEqual(kwargs["tags"], "cve,kev")
        self.assertEqual(kwargs["rate_limit"], 12)
        self.assertEqual(kwargs["concurrency"], 7)
        self.assertEqual(kwargs["request_timeout"], 5)
        self.assertEqual(kwargs["timeout"], 600)
        sent_rows = run_nuclei.call_args.args[0]
        self.assertEqual(len(sent_rows), 1)
        self.assertEqual(sent_rows[0]["IP"], "192.0.2.10")

        with mock.patch.object(vulnscan.nmap_vuln, "run_scan") as run_scan, \
                mock.patch.object(vulnscan.nmap_vuln, "parse_results", return_value=[{"IP": "192.0.2.10", "Script_ID": "x"}]) as parse_results:
            out = vulnscan.run_engine(
                "nmap", [services[1]], networks,
                options={"nmap_scripts": "vuln and not dos", "nmap_script_timeout": "30s",
                         "nmap_host_timeout": "5m", "nmap_timeout": 900},
            )
        self.assertEqual(out["targets"], 1)
        self.assertEqual(out["rows"], [{"IP": "192.0.2.10", "Script_ID": "x"}])
        run_scan.assert_called_once()
        self.assertEqual(run_scan.call_args.kwargs["script_expr"], "vuln and not dos")
        self.assertEqual(run_scan.call_args.kwargs["script_timeout"], "30s")
        self.assertEqual(run_scan.call_args.kwargs["host_timeout"], "5m")
        self.assertEqual(run_scan.call_args.kwargs["timeout"], 900)
        parse_results.assert_called_once()

    def test_normalise_scanner_findings_and_assessment_merge_filtering(self):
        services = [{"ip": "192.0.2.10", "port": 443, "service": "https"}]
        scanner_results = {
            "nuclei": [
                {
                    "IP": "192.0.2.10", "Port": "443", "Service": "https",
                    "Template_ID": "CVE-2024-0001", "Template_Name": "Example template",
                    "Severity": "critical", "Matched_At": "https://192.0.2.10:443/",
                    "Matcher_Name": "status", "Extracted_Results": "ok",
                    "Tags": "cve,kev", "Description": "Example description",
                    "Reference": "https://example.test/ref1;https://example.test/ref2",
                },
                {"IP": "203.0.113.5", "Port": "443", "Template_ID": "bad-ip", "Severity": "high"},
                {"IP": "192.0.2.10", "Port": "8080", "Template_ID": "bad-port", "Severity": "high"},
                {"IP": "192.0.2.10", "Port": "443", "Severity": "high"},
            ],
            "nmap": [
                {
                    "IP": "192.0.2.10", "Port": "443", "Service": "https",
                    "Script_ID": "http-vuln-cve2017-5638", "Severity": "high",
                    "Confidence": "high", "CVEs": "CVE-2017-5638",
                    "Product": "nginx", "Version": "1.24.0", "Output": "VULNERABLE",
                },
                {"IP": "192.0.2.10", "Port": "443", "Script_ID": "empty-output", "Severity": "high"},
                {"IP": "192.0.2.10", "Port": "22", "Script_ID": "bad-port", "Severity": "high", "Output": "x"},
            ],
        }
        findings = recon.normalise_scanner_findings(scanner_results, services)
        self.assertEqual(len(findings), 2)
        by_category = {row["category"]: row for row in findings}
        nuclei = by_category["Nuclei template"]
        self.assertEqual(nuclei["severity"], "Critical")
        self.assertEqual(nuclei["title"], "Example template (CVE-2024-0001)")
        self.assertEqual(nuclei["target"], "192.0.2.10:443")
        self.assertEqual(nuclei["ip"], "192.0.2.10")
        self.assertEqual(nuclei["port"], 443)
        self.assertEqual(nuclei["references"], ["https://example.test/ref1", "https://example.test/ref2"])
        self.assertIn("Nuclei template CVE-2024-0001 matched https://192.0.2.10:443/", nuclei["evidence"])
        nmap = by_category["Nmap NSE check"]
        self.assertEqual(nmap["severity"], "High")
        self.assertEqual(nmap["title"], "Nmap NSE: http-vuln-cve2017-5638")
        self.assertEqual(nmap["target"], "192.0.2.10:443")
        self.assertIn("CVE-2017-5638", nmap["evidence"])
        self.assertIn("https://nmap.org/nsedoc/scripts/http-vuln-cve2017-5638.html", nmap["references"])

        assessment = recon.build_assessment(
            services, [], active_info={"ran": True}, scanner_results=scanner_results,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(assessment["by_severity"]["Critical"], 1)
        self.assertEqual(assessment["by_severity"]["High"], 1)
        self.assertEqual(assessment["coverage"]["scanner_matches"], 2)
        self.assertEqual(assessment["coverage"]["nuclei_matches"], 1)
        self.assertEqual(assessment["coverage"]["nmap_nse_matches"], 1)


class ReconParsingTests(unittest.TestCase):
    def test_clean_hostname_and_domain_parsing(self):
        self.assertEqual(recon.clean_hostname("HTTPS://Portal.Example.TEST:8443/path?q=1"), "portal.example.test")
        self.assertEqual(recon.clean_hostname("*.example.test"), "example.test")
        self.assertEqual(recon.clean_hostname("example.test."), "example.test")
        self.assertEqual(recon.clean_hostname("sub.example.test:8080"), "sub.example.test")
        for bad in ("", "nodot", "bad_host.example.test", "1.2.3.4", "-bad.example.test", "a" * 64 + ".test"):
            self.assertEqual(recon.clean_hostname(bad), "", bad)

        domains, errors = recon.parse_domain_list("Example.COM, sub.example.com; bad_host")
        self.assertEqual(domains, ["example.com", "sub.example.com"])
        self.assertEqual(len(errors), 1)
        self.assertIn("Invalid root domain", errors[0])
        self.assertTrue(recon.domain_in_roots("a.b.example.com", ["example.com"]))
        self.assertTrue(recon.domain_in_roots("example.com", ["example.com"]))
        self.assertFalse(recon.domain_in_roots("notexample.com", ["example.com"]))
        self.assertEqual(recon.apex_of("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(recon.apex_of("portal.example.test"), "example.test")

    def test_parse_cidr_list_ranges_collapse_and_errors(self):
        networks, errors = recon.parse_cidr_list(
            "198.51.100.0/30, 203.0.113.4-203.0.113.6\n192.0.2.7/32"
        )
        self.assertEqual(errors, [])
        self.assertEqual([str(n) for n in networks], [
            "192.0.2.7/32", "198.51.100.0/30", "203.0.113.4/31", "203.0.113.6/32",
        ])

        networks, errors = recon.parse_cidr_list(
            "192.0.2.0/33, 2001:db8::/32, 10.0.0.9-10.0.0.1, 10.0.0.9-10.0.0.300, nope"
        )
        self.assertEqual(networks, [])
        self.assertEqual(len(errors), 5)
        self.assertTrue(all("Invalid IPv4 range" in message for message in errors))

        networks, errors = recon.parse_cidr_list("192.0.2.5, 192.0.2.0/24, 192.0.2.0-192.0.2.10")
        self.assertEqual(errors, [])
        self.assertEqual([str(n) for n in networks], ["192.0.2.0/24"])

    def test_dns_server_ports_and_rate_validation(self):
        self.assertEqual(
            recon.parse_dns_servers("178.22.122.100, 185.51.200.2 178.22.122.100"),
            ["178.22.122.100", "185.51.200.2"],
        )
        with self.assertRaises(ValueError):
            recon.parse_dns_servers("")
        with self.assertRaises(ValueError):
            recon.parse_dns_servers("999.1.1.1")
        with self.assertRaises(ValueError):
            recon.parse_dns_servers("dns.example.test")
        rows = recon.dns_server_rows(["178.22.122.100", "198.51.100.53"])
        self.assertEqual(rows, [
            {"ip": "178.22.122.100", "label": "Shecan"},
            {"ip": "198.51.100.53", "label": "Custom DNS"},
        ])

        self.assertEqual(recon.parse_ports("top100"), (["-top-ports", "100"], "top100"))
        self.assertEqual(recon.parse_ports("TOP1000"), (["-top-ports", "1000"], "top1000"))
        self.assertEqual(recon.parse_ports("web")[0][0], "-p")
        self.assertEqual(recon.parse_ports("22,80,443,8000-8010"), (["-p", "22,80,443,8000-8010"], "22,80,443,8000-8010"))
        for bad in ("0", "65536", "443-80", "80-", "abc", "80,,443", "80--90"):
            with self.assertRaises(recon.MappingError, msg=bad):
                recon.parse_ports(bad)

        self.assertEqual(recon.validate_rate("1"), 1)
        self.assertEqual(recon.validate_rate(1000), 1000)
        for bad in ("0", "1001", "abc", "", "-5"):
            with self.assertRaises(recon.MappingError, msg=bad):
                recon.validate_rate(bad)

    def test_port_risk_and_web_scheme(self):
        self.assertEqual(recon.port_risk(3306)[0], "High")
        self.assertEqual(recon.port_risk(23, "telnet")[0], "High")
        self.assertEqual(recon.port_risk(9999, "redis")[0], "High")
        self.assertEqual(recon.port_risk(443, "http", "ssl")[0], "Low")
        self.assertEqual(recon.port_risk(8080, "http")[0], "Medium")
        self.assertEqual(recon.port_risk(22, "ssh")[0], "Medium")
        self.assertEqual(recon.port_risk(22, "ssh")[1], "Administration, mail or alternate web port 22")
        self.assertEqual(recon.port_risk(2222, "ssh")[1], "Exposed ssh service")
        self.assertEqual(recon.port_risk(9999, "custom")[0], "Info")
        self.assertEqual(recon.port_risk("bad")[0], "Info")

        self.assertEqual(recon.service_web_scheme(80, "http", ""), "http")
        self.assertEqual(recon.service_web_scheme(443, "http", "ssl"), "https")
        self.assertEqual(recon.service_web_scheme(8443, "http", ""), "https")
        self.assertEqual(recon.service_web_scheme(8080, "http", ""), "http")
        self.assertEqual(recon.service_web_scheme(9000, "http", ""), "http")
        self.assertEqual(recon.service_web_scheme(3306, "mysql", ""), "")
        self.assertEqual(recon.service_web_scheme(9999, "", "ssl"), "https")

    def test_network_expansion_and_limits(self):
        self.assertEqual(recon.count_addresses(["192.0.2.0/30"]), 2)
        self.assertEqual(recon.count_addresses(["192.0.2.0/31"]), 2)
        self.assertEqual(recon.count_addresses(["192.0.2.5/32"]), 1)
        self.assertEqual(recon.expand_networks(["192.0.2.0/30"]), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(recon.expand_networks(["192.0.2.0/31"]), ["192.0.2.0", "192.0.2.1"])
        self.assertEqual(recon.expand_networks(["192.0.2.5/32"]), ["192.0.2.5"])
        with self.assertRaises(recon.MappingError) as ctx:
            recon.expand_networks(["10.0.0.0/24"], limit=10)
        self.assertIn("above the limit of 10", str(ctx.exception))

    def test_resolve_targets_enforces_scope_and_whole_scope_mode(self):
        scope_domains = ["example.test"]
        scope_networks = [recon.parse_cidr_list("192.0.2.0/24")[0][0]]

        resolved, errors = recon.resolve_targets(scope_domains, scope_networks, "", "", "")
        self.assertEqual(errors, [])
        self.assertTrue(resolved["whole_scope"])
        self.assertEqual(resolved["domains"], ["example.test"])
        self.assertEqual([str(n) for n in resolved["networks"]], ["192.0.2.0/24"])

        resolved, errors = recon.resolve_targets(
            scope_domains, scope_networks,
            "portal.example.test", "192.0.2.128/25", "api.portal.example.test",
        )
        self.assertEqual(errors, [])
        self.assertFalse(resolved["whole_scope"])
        self.assertEqual(resolved["domains"], ["portal.example.test"])
        self.assertEqual([str(n) for n in resolved["networks"]], ["192.0.2.128/25"])
        self.assertEqual(resolved["seeds"], ["api.portal.example.test"])

        for domains, cidrs, seeds, needle in (
            ("evil.test", "", "", "outside this scope profile's authorized root domains"),
            ("example.test", "203.0.113.0/24", "", "outside this scope profile's authorized ranges"),
            ("example.test", "192.0.0.0/22", "", "outside this scope profile's authorized ranges"),
            ("example.test", "", "seed.other.test", "outside the targeted root domains"),
            ("bad_host", "", "", "Invalid root domain"),
            ("example.test", "bad", "", "Invalid IPv4 range"),
        ):
            resolved, errors = recon.resolve_targets(scope_domains, scope_networks, domains, cidrs, seeds)
            self.assertIsNone(resolved, (domains, cidrs, seeds))
            self.assertTrue(any(needle in message for message in errors), errors)

        # Seeds must stay inside the targeted domains when domains are narrowed.
        resolved, errors = recon.resolve_targets(
            scope_domains, scope_networks, "portal.example.test", "", "api.example.test",
        )
        self.assertIsNone(resolved)
        self.assertTrue(any("outside the targeted root domains" in message for message in errors))

        # A profile with no domains/ranges cannot run a whole-scope job.
        resolved, errors = recon.resolve_targets([], [], "", "", "")
        self.assertIsNone(resolved)
        self.assertIn("no root domains or IP ranges", errors[0])

        # A domain request against a profile without authorized roots is rejected.
        resolved, errors = recon.resolve_targets([], scope_networks, "example.test", "", "")
        self.assertIsNone(resolved)
        self.assertTrue(any("no authorized root domains" in message for message in errors))

        # Seed-only request is allowed inside the scope roots.
        resolved, errors = recon.resolve_targets(scope_domains, scope_networks, "", "", "www.example.test")
        self.assertEqual(errors, [])
        self.assertEqual(resolved["seeds"], ["www.example.test"])
        self.assertEqual(resolved["domains"], [])

    def test_parse_nmap_xml_extracts_services_tls_and_keeps_unidentified_ports(self):
        root = ET.Element("nmaprun")
        host = ET.SubElement(root, "host")
        ET.SubElement(host, "address", {"addr": "192.0.2.10", "addrtype": "ipv4"})
        ports = ET.SubElement(host, "ports")

        port80 = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": "80"})
        ET.SubElement(port80, "state", {"state": "open"})
        ET.SubElement(port80, "service", {"name": "http", "product": "nginx", "version": "1.24.0"})

        port443 = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": "443"})
        ET.SubElement(port443, "state", {"state": "open"})
        ET.SubElement(port443, "service", {"name": "http", "product": "nginx", "version": "1.24.0", "tunnel": "ssl"})
        ET.SubElement(
            port443, "script",
            {"id": "ssl-cert", "output": "Subject Alternative Name: DNS:www.example.test, DNS:*.example.test"},
        )

        port22 = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": "22"})
        ET.SubElement(port22, "state", {"state": "closed"})
        ET.SubElement(port22, "service", {"name": "ssh"})

        other = ET.SubElement(root, "host")
        ET.SubElement(other, "address", {"addr": "203.0.113.9", "addrtype": "ipv4"})
        other_ports = ET.SubElement(other, "ports")
        other_port = ET.SubElement(other_ports, "port", {"protocol": "tcp", "portid": "80"})
        ET.SubElement(other_port, "state", {"state": "open"})
        ET.SubElement(other_port, "service", {"name": "http"})

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nmap.xml"
            ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
            rows = recon.parse_nmap_xml(path, [("192.0.2.10", 80), ("192.0.2.10", 443), ("192.0.2.11", 3306)])

        self.assertEqual([(row["ip"], row["port"]) for row in rows], [
            ("192.0.2.11", 3306), ("192.0.2.10", 80), ("192.0.2.10", 443),
        ])
        fallback, http_row, tls_row = rows
        self.assertEqual(fallback["risk"], "High")
        self.assertIn("Naabu", fallback["risk_reason"])
        self.assertIn("could not identify", fallback["risk_reason"])
        self.assertEqual(tls_row["risk"], "Low")
        self.assertEqual(tls_row["service"], "http")
        self.assertEqual(tls_row["tunnel"], "ssl")
        self.assertEqual(tls_row["tls_names"], ["example.test", "www.example.test"])
        self.assertEqual(http_row["product"], "nginx")
        self.assertEqual(http_row["risk"], "Low")

    def test_scan_services_active_requires_installed_tools(self):
        with mock.patch("webapp.recon.shutil.which", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                recon.scan_services_active(["192.0.2.1"], ports="web", rate=10)
        self.assertIn("not installed", str(ctx.exception))


class ReconJobTests(unittest.TestCase):
    def setUp(self):
        self.scanner_calls = []
        self.subfinder_calls = []
        self.records = copy.deepcopy(DNS_RECORDS)

    def run_job(self, **overrides):
        created = []

        def dns_factory(servers):
            created.append(list(servers))
            return FakeDns(self.records)

        def scanner(targets, ports, rate, progress=None):
            self.scanner_calls.append({"targets": list(targets), "ports": ports, "rate": rate})
            if progress is not None:
                progress(1.0)
            return [dict(row) for row in SCANNER_ROWS]

        params = {
            "scope_domains": ["example.test"],
            "scope_networks": ["192.0.2.0/24"],
            "domains": ["example.test"],
            "networks": ["192.0.2.8/29"],
            "seeds": ["seed.example.test"],
            "active_scan": False,
            "passive_subdomains": True,
            "ports": "web",
            "rate": 150,
            "dns_servers": ["178.22.122.100"],
        }
        transparency = overrides.pop("transparency", None)
        vuln_runner = overrides.pop("vuln_runner", None)
        params.update(overrides)
        result = recon.run_mapping_job(
            params,
            dns_factory=dns_factory,
            subfinder=fake_subfinder_factory(self.subfinder_calls),
            active_scanner=scanner,
            transparency=transparency,
            vuln_runner=vuln_runner,
        )
        return result, created

    def test_dns_only_job_builds_urls_graph_and_log(self):
        result, created = self.run_job()
        self.assertEqual(created, [["178.22.122.100"]])
        self.assertEqual(self.scanner_calls, [])
        self.assertEqual(self.subfinder_calls, ["example.test"])
        self.assertEqual(result["engine"], "asn-recon-mapper-v1")
        self.assertEqual(result["counts"]["services"], 0)
        self.assertEqual(result["counts"]["urls"], 16)
        self.assertEqual(result["counts"]["observed_urls"], 0)
        self.assertEqual(result["counts"]["dns_queries"], 23)
        self.assertEqual(result["params"]["domains"], ["example.test"])
        self.assertEqual(result["params"]["cidrs"], ["192.0.2.8/29"])
        self.assertFalse(result["active"]["requested"])
        self.assertFalse(result["active"]["ran"])
        self.assertEqual(result["risk"], {"High": 0, "Medium": 0, "Low": 0, "Info": 0})
        self.assertEqual(result["graph"]["node_counts"], {"domain": 1, "hostname": 8, "ip": 5, "service": 0})
        self.assertEqual(len(result["graph"]["edges"]), 16)
        self.assertTrue(result["log"])
        self.assertTrue(any("Reverse DNS" in entry["message"] or "Reverse-resolving" in entry["message"] for entry in result["log"]))
        self.assertTrue(any("Passive enumeration" in entry["message"] for entry in result["log"]))

    def test_active_job_filters_out_of_scope_rows_and_derives_observed_urls(self):
        result, _ = self.run_job(active_scan=True)
        self.assertEqual(len(self.scanner_calls), 1)
        self.assertEqual(self.scanner_calls[0]["targets"], [f"192.0.2.{n}" for n in range(9, 15)])
        self.assertTrue(result["active"]["ran"])
        self.assertEqual(result["active"]["scanned_ips"], 6)
        self.assertEqual(result["active"]["dropped"], 1)
        self.assertEqual(result["counts"]["services"], 3)
        self.assertEqual(result["counts"]["observed_urls"], 6)
        self.assertEqual(result["counts"]["urls"], 16)
        self.assertEqual(result["counts"]["graph_nodes"], 17)
        self.assertEqual(result["counts"]["graph_edges"], 19)
        self.assertEqual(result["risk"], {"High": 1, "Medium": 0, "Low": 2, "Info": 0})
        self.assertTrue(any("outside the authorized scope" in entry["message"] for entry in result["log"]))
        self.assertEqual(
            {row["ip"] for row in result["services"]},
            {"192.0.2.10", "192.0.2.11"},
        )
        observed = [row for row in result["urls"] if row["observed"]]
        self.assertEqual(len(observed), 6)
        self.assertTrue(all("observed" in row["sources"] for row in observed))

    def test_active_job_without_ip_ranges_only_scans_in_scope_resolved_ips(self):
        result, _ = self.run_job(networks=[], active_scan=True)
        self.assertEqual(
            self.scanner_calls[0]["targets"],
            ["192.0.2.10", "192.0.2.12", "192.0.2.13"],
        )
        self.assertEqual(result["active"]["target_basis"], "in-scope IPs resolved from DNS")
        self.assertNotIn("203.0.113.7", self.scanner_calls[0]["targets"])

    def test_vuln_scan_implies_active_filters_rows_and_isolates_engine_errors(self):
        calls = []

        def vuln_runner(engine, services, networks, progress=None):
            calls.append({
                "engine": engine,
                "services": [(row["ip"], row["port"]) for row in services],
                "networks": [str(n) for n in networks],
            })
            if engine == "nuclei":
                if progress is not None:
                    progress(0.5)
                return {
                    "engine": "nuclei", "targets": 1,
                    "target_basis": "in-scope HTTP(S) endpoints",
                    "rows": [
                        {
                            "IP": "192.0.2.10", "Port": "443",
                            "Template_ID": "CVE-2024-0001",
                            "Template_Name": "Example critical template",
                            "Severity": "critical",
                            "Matched_At": "https://192.0.2.10:443/",
                            "Tags": "cve,kev",
                            "Reference": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                        },
                        # Not an observed service endpoint -> must be discarded.
                        {"IP": "192.0.2.10", "Port": "8080", "Template_ID": "x", "Severity": "high"},
                        # Out of scope -> must be discarded.
                        {"IP": "203.0.113.5", "Port": "443", "Template_ID": "y", "Severity": "high"},
                    ],
                }
            raise RuntimeError("nmap NSE runner unavailable")

        result, _ = self.run_job(vuln_scan=True, vuln_engines=["nuclei", "nmap"], vuln_runner=vuln_runner)
        self.assertEqual([call["engine"] for call in calls], ["nuclei", "nmap"])
        self.assertEqual(
            calls[0]["services"],
            [("192.0.2.11", 3306), ("192.0.2.10", 80), ("192.0.2.10", 443)],
        )
        self.assertEqual(calls[0]["networks"], ["192.0.2.0/24"])
        self.assertTrue(result["active"]["requested"])
        self.assertTrue(result["active"]["ran"])
        self.assertEqual(result["params"]["vuln_scan"], True)
        self.assertEqual(result["params"]["vuln_engines"], ["nuclei", "nmap"])
        vuln = result["vuln_scan"]
        self.assertTrue(vuln["requested"])
        self.assertTrue(vuln["ran"])
        self.assertEqual(vuln["engines_ran"], ["nuclei"])
        self.assertEqual(vuln["results"], {"nuclei": 1, "nmap": 0})
        self.assertEqual(vuln["dropped"], 2)
        self.assertEqual(vuln["errors"]["nmap"], "nmap NSE runner unavailable")
        self.assertEqual(vuln["errors"]["nuclei"], "")
        self.assertEqual(result["counts"]["critical_findings"], 1)
        self.assertEqual(result["assessment"]["by_severity"]["Critical"], 1)
        self.assertEqual(result["assessment"]["coverage"]["nuclei_matches"], 1)
        self.assertEqual(result["assessment"]["coverage"]["nmap_nse_matches"], 0)
        scanner_finding = [
            row for row in result["assessment"]["findings"]
            if row["category"] == "Nuclei template"
        ][0]
        self.assertEqual(scanner_finding["severity"], "Critical")
        self.assertEqual(scanner_finding["target"], "192.0.2.10:443")
        self.assertIn("Nuclei template CVE-2024-0001", scanner_finding["evidence"])
        self.assertEqual(scanner_finding["references"], ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"])
        self.assertTrue(any("nmap NSE runner unavailable" in entry["message"] for entry in result["log"]))

        # Passive certificate transparency feeds candidate hostnames when supplied.
        ct_calls = []

        def transparency(domain):
            ct_calls.append(domain)
            return ["ct.example.test", "evil.other.test"]

        self.records["ct.example.test"] = {"A": ["192.0.2.14"]}
        ct_result, _ = self.run_job(transparency=transparency)
        self.assertEqual(ct_calls, ["example.test"])
        row = [item for item in ct_result["hostnames"] if item["name"] == "ct.example.test"][0]
        self.assertIn("crt.sh", row["sources"])
        self.assertEqual(row["ips"], ["192.0.2.14"])
        self.assertNotIn("evil.other.test", [item["name"] for item in ct_result["hostnames"]])

    def test_vuln_scan_skipped_when_active_discovery_cannot_run(self):
        params = {
            "scope_domains": ["example.test"],
            "scope_networks": ["192.0.2.0/24"],
            "domains": ["example.test"],
            "networks": ["192.0.2.8/29"],
            "seeds": [],
            "vuln_scan": True,
            "vuln_engines": ["nuclei"],
            "passive_subdomains": False,
            "ports": "web",
            "rate": 150,
        }
        called = []

        def broken(targets, ports, rate, progress=None):
            raise RuntimeError("naabu failed")

        def vuln_runner(*args, **kwargs):
            called.append(args)
            return []

        result = recon.run_mapping_job(
            params,
            dns_factory=lambda servers: FakeDns(self.records),
            subfinder=lambda domain: [],
            active_scanner=broken,
            vuln_runner=vuln_runner,
        )
        self.assertEqual(called, [])
        self.assertTrue(result["vuln_scan"]["requested"])
        self.assertFalse(result["vuln_scan"]["ran"])
        self.assertEqual(result["vuln_scan"]["results"], {"nuclei": 0, "nmap": 0})
        self.assertIn("naabu failed", result["vuln_scan"]["error"])

    def test_active_job_records_scanner_failure_without_failing_the_job(self):
        def broken(targets, ports, rate, progress=None):
            raise RuntimeError("naabu is not installed")

        params = {
            "scope_domains": ["example.test"],
            "scope_networks": ["192.0.2.0/24"],
            "domains": ["example.test"],
            "networks": ["192.0.2.8/29"],
            "seeds": ["seed.example.test"],
            "active_scan": True,
            "passive_subdomains": True,
            "ports": "web",
            "rate": 150,
            "dns_servers": ["178.22.122.100"],
        }
        result = recon.run_mapping_job(
            params,
            dns_factory=lambda servers: FakeDns(self.records),
            subfinder=fake_subfinder_factory(self.subfinder_calls),
            active_scanner=broken,
        )
        self.assertTrue(result["active"]["requested"])
        self.assertFalse(result["active"]["ran"])
        self.assertIn("naabu is not installed", result["active"]["error"])
        self.assertEqual(result["counts"]["services"], 0)
        self.assertEqual(result["counts"]["observed_urls"], 0)
        self.assertTrue(any("Active service discovery failed" in entry["message"] for entry in result["log"]))

    def test_passive_disabled_skips_subfinder(self):
        result, _ = self.run_job(passive_subdomains=False)
        self.assertEqual(self.subfinder_calls, [])
        names = {row["name"] for row in result["hostnames"]}
        self.assertNotIn("api.example.test", names)
        self.assertNotIn("external.example.test", names)
        self.assertEqual(result["counts"]["ips"], 3)

    def test_progress_and_log_callbacks(self):
        progress_events = []
        log_events = []

        def progress(pct, stage=None):
            progress_events.append((pct, stage))

        def log(message):
            log_events.append(message)

        params = {
            "scope_domains": ["example.test"],
            "scope_networks": ["192.0.2.0/24"],
            "domains": ["example.test"],
            "networks": ["192.0.2.8/29"],
            "seeds": [],
            "active_scan": False,
            "passive_subdomains": False,
            "ports": "web",
            "rate": 150,
            "dns_servers": ["178.22.122.100"],
        }
        result = recon.run_mapping_job(
            params,
            dns_factory=lambda servers: FakeDns(self.records),
            subfinder=lambda domain: [],
            active_scanner=lambda *args, **kwargs: [],
            progress=progress,
            log=log,
        )
        self.assertGreaterEqual(progress_events[0][0], 0)
        self.assertEqual(progress_events[-1], (100, "Done"))
        self.assertTrue(all(0 <= pct <= 100 for pct, _ in progress_events))
        self.assertEqual([entry["message"] for entry in result["log"]], log_events)
        self.assertTrue(log_events)

    def test_assessment_rules_cover_services_tls_http_version_and_unidentified(self):
        def service(ip, port, **fields):
            base = {
                "ip": ip, "port": port, "service": "", "product": "", "version": "",
                "tunnel": "", "risk": "Low", "tls_names": [], "tls_subject": "",
                "tls_issuer": "", "tls_not_after": "", "tls_self_signed": False,
                "http_title": "",
            }
            base.update(fields)
            return base

        services = [
            service("192.0.2.10", 21, service="ftp", product="vsftpd", version="2.3.4", risk="High"),
            service(
                "192.0.2.10", 443, service="http", product="nginx", version="1.24.0",
                tunnel="ssl", tls_names=["www.example.test"], tls_subject="example.test",
                tls_issuer="example.test", tls_not_after="2025-12-20T00:00:00+00:00",
                tls_self_signed=True, http_title="phpinfo()",
            ),
            service(
                "192.0.2.11", 8080, service="http", product="Apache httpd", version="2.4.49",
                http_title="Index of /",
            ),
            service("192.0.2.12", 9999),
            service("192.0.2.13", 3306, service="mysql", product="MySQL", version="8.0", risk="High"),
            service(
                "192.0.2.14", 8443, service="http", product="nginx", version="1.24.0",
                tunnel="ssl", tls_names=["*.example.test"], tls_subject="other.test",
                tls_issuer="Example CA", tls_not_after="2026-01-11T00:00:00+00:00",
            ),
        ]
        hostnames = [
            {"name": "www.example.test", "ips": ["192.0.2.10"]},
            {"name": "unrelated.test", "ips": ["192.0.2.14"]},
        ]
        assessment = recon.build_assessment(
            services, hostnames, active_info={"ran": True},
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(assessment["total"], 11)
        self.assertEqual(
            assessment["by_severity"],
            {"Critical": 0, "High": 6, "Medium": 4, "Low": 0, "Info": 1},
        )
        titles = {finding["title"] for finding in assessment["findings"]}
        for expected in (
            "FTP service exposed", "vsftpd 2.3.4 backdoor candidate",
            "Expired TLS certificate", "Self-signed TLS certificate",
            "phpinfo() page exposed", "Directory listing exposed",
            "Apache httpd 2.4.49/2.4.50 path traversal/RCE candidate",
            "Unidentified open port", "MySQL service exposed",
            "TLS certificate expires soon", "Certificate names do not match linked hostnames",
        ):
            self.assertIn(expected, titles)
        self.assertEqual(assessment["findings"][0]["severity"], "High")
        self.assertEqual(assessment["by_category"]["TLS certificate"], 4)
        self.assertEqual(assessment["by_category"]["Version review"], 2)
        self.assertEqual(assessment["coverage"]["services_assessed"], 6)
        self.assertEqual(assessment["coverage"]["versioned_services"], 5)
        self.assertEqual(assessment["coverage"]["tls_services"], 2)
        self.assertEqual(assessment["coverage"]["certificates_with_validity"], 2)
        self.assertEqual(assessment["coverage"]["http_titles_observed"], 2)
        self.assertEqual(assessment["coverage"]["services_with_findings"], 5)
        self.assertEqual(len(assessment["findings"]), len({f["id"] for f in assessment["findings"]}))
        self.assertTrue(assessment["methodology"])
        expired = [f for f in assessment["findings"] if f["title"] == "Expired TLS certificate"][0]
        self.assertIn("2025-12-20", expired["evidence"])
        self.assertIn("12 day(s) ago", expired["evidence"])
        mysql_finding = [f for f in assessment["findings"] if f["title"] == "MySQL service exposed"][0]
        self.assertIn("not tested", mysql_finding["evidence"].lower())

        # Classification and tokens back the assessment categories.
        self.assertEqual(recon.service_tokens(3306, "mysql"), ["mysql"])
        self.assertEqual(recon.service_tokens(443, "http"), [])
        self.assertEqual(recon.service_tokens(8000, "couchdb"), ["couchdb"])
        self.assertEqual(recon.classify_service(3306, "mysql"), "Exposed database")
        self.assertEqual(recon.classify_service(80, "http"), "Web")
        self.assertEqual(recon.classify_service(9999, ""), "Other")

        # DNS-only jobs have no service evidence to assess.
        empty = recon.build_assessment(
            [], [{"name": "www.example.test", "ips": ["192.0.2.10"]}],
            active_info={"ran": False},
        )
        self.assertEqual(empty["total"], 0)
        self.assertEqual(empty["findings"], [])
        self.assertFalse(empty["coverage"]["active_scan_ran"])

    def test_parse_ssl_cert_details_and_http_title(self):
        root = ET.Element("nmaprun")
        host = ET.SubElement(root, "host")
        ET.SubElement(host, "address", {"addr": "192.0.2.10", "addrtype": "ipv4"})
        ports = ET.SubElement(host, "ports")
        port = ET.SubElement(ports, "port", {"protocol": "tcp", "portid": "443"})
        ET.SubElement(port, "state", {"state": "open"})
        ET.SubElement(port, "service", {"name": "http", "tunnel": "ssl", "product": "nginx"})
        script = ET.SubElement(port, "script", {
            "id": "ssl-cert",
            "output": (
                "Subject: commonName=example.test\n"
                "Issuer: commonName=example.test\n"
                "Not valid before: 2025-01-01T00:00:00\n"
                "Not valid after: 2026-01-15T00:00:00\n"
                "Subject Alternative Name: DNS:www.example.test"
            ),
        })
        subject = ET.SubElement(script, "table", {"key": "subject"})
        ET.SubElement(subject, "elem", {"key": "commonName"}).text = "example.test"
        issuer = ET.SubElement(script, "table", {"key": "issuer"})
        ET.SubElement(issuer, "elem", {"key": "commonName"}).text = "example.test"
        validity = ET.SubElement(script, "table", {"key": "validity"})
        ET.SubElement(validity, "elem", {"key": "notBefore"}).text = "2025-01-01T00:00:00"
        ET.SubElement(validity, "elem", {"key": "notAfter"}).text = "2026-01-15T00:00:00"
        ET.SubElement(port, "script", {"id": "http-title", "output": "Welcome to nginx!\nMore text"})

        details = recon.parse_ssl_cert_details(port)
        self.assertEqual(details["subject"], "example.test")
        self.assertEqual(details["issuer"], "example.test")
        self.assertTrue(details["self_signed"])
        self.assertEqual(details["not_before"], "2025-01-01T00:00:00+00:00")
        self.assertEqual(details["not_after"], "2026-01-15T00:00:00+00:00")
        self.assertEqual(details["names"], ["www.example.test", "example.test"])
        self.assertEqual(recon.parse_http_title(port), "Welcome to nginx!")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nmap.xml"
            ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
            rows = recon.parse_nmap_xml(path, [("192.0.2.10", 443)])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertTrue(row["tls_self_signed"])
        self.assertEqual(row["tls_not_after"], "2026-01-15T00:00:00+00:00")
        self.assertEqual(row["http_title"], "Welcome to nginx!")
        self.assertEqual(row["category"], "Web")

        # A placeholder title script without a page title returns an empty string.
        empty_title = ET.Element("port")
        ET.SubElement(empty_title, "script", {"id": "http-title", "output": "Site doesn't have a title"})
        self.assertEqual(recon.parse_http_title(empty_title), "")

    def test_compare_results_entities_findings_context_and_csv(self):
        def base_result():
            return {
                "params": {
                    "domains": ["example.test"], "cidrs": ["192.0.2.0/24"], "seeds": [],
                    "active_scan": True, "passive_subdomains": True,
                    "ports": "web", "rate": 150,
                },
                "counts": {
                    "hostnames": 2, "in_scope_hostnames": 2, "external_hostnames": 0,
                    "ips": 1, "in_scope_ips": 1, "external_ips": 0,
                    "services": 1, "urls": 1, "observed_urls": 1,
                    "findings": 2, "high_findings": 1, "medium_findings": 1,
                    "low_findings": 0, "info_findings": 0,
                },
                "risk": {"High": 1, "Medium": 0, "Low": 0, "Info": 0},
                "hostnames": [
                    {"name": "www.example.test", "domain": "example.test", "in_scope": True,
                     "sources": ["seed"], "ptr": False, "ips": ["192.0.2.10"], "cname": [],
                     "urls": ["https://www.example.test"], "url_count": 1},
                    {"name": "old.example.test", "domain": "example.test", "in_scope": True,
                     "sources": ["subfinder"], "ptr": False, "ips": ["192.0.2.10"], "cname": [],
                     "urls": [], "url_count": 0},
                ],
                "ips": [
                    {"ip": "192.0.2.10", "in_scope": True, "in_range": True, "ptr_names": [],
                     "hostnames": ["www.example.test", "old.example.test"], "ports": [443],
                     "service_count": 1, "risk": "High", "urls": ["https://www.example.test"],
                     "finding_count": 2, "finding_severity": "High"},
                ],
                "services": [
                    {"ip": "192.0.2.10", "port": 443, "protocol": "tcp", "service": "http",
                     "product": "nginx", "version": "1.24.0", "extra": "", "tunnel": "ssl",
                     "category": "Web", "http_title": "", "risk": "High",
                     "risk_reason": "Exposed TLS port", "tls_names": ["www.example.test"],
                     "tls_not_after": "2026-06-01T00:00:00+00:00", "tls_self_signed": False,
                     "urls": ["https://www.example.test"], "finding_count": 2,
                     "finding_severity": "High"},
                ],
                "urls": [
                    {"url": "https://www.example.test", "scheme": "https", "host": "www.example.test",
                     "port": None, "observed": True, "ips": ["192.0.2.10"],
                     "sources": ["open_port", "dns"]},
                ],
                "assessment": {
                    "by_severity": {"High": 1, "Medium": 1, "Low": 0, "Info": 0},
                    "findings": [
                        {"id": "tls-expired:192.0.2.10:443", "severity": "High",
                         "category": "TLS certificate", "title": "Expired TLS certificate",
                         "target": "192.0.2.10:443", "ip": "192.0.2.10", "port": 443,
                         "service": "http", "confidence": "TLS", "evidence": "expired in 2025",
                         "impact": "trust errors", "remediation": "renew", "references": []},
                        {"id": "web-default:192.0.2.10:443", "severity": "Medium",
                         "category": "Default page", "title": "Default page exposed",
                         "target": "192.0.2.10:443", "ip": "192.0.2.10", "port": 443,
                         "service": "http", "confidence": "HTTP title", "evidence": "nginx default",
                         "impact": "placeholder", "remediation": "replace", "references": []},
                    ],
                },
            }

        previous = base_result()
        current = copy.deepcopy(previous)
        current["params"] = dict(current["params"], active_scan=False, domains=["portal.example.test"])
        current["counts"].update({
            "hostnames": 2, "ips": 2, "services": 2, "urls": 2, "findings": 2,
            "high_findings": 0, "medium_findings": 1, "low_findings": 1,
            "high_risk_services": 0,
        })
        current["risk"] = {"High": 0, "Medium": 1, "Low": 1, "Info": 0}
        # Hostnames: www changed IP, old removed, new added.
        current["hostnames"] = [
            dict(previous["hostnames"][0], ips=["192.0.2.11"], urls=["https://www.example.test"]),
            {"name": "new.example.test", "domain": "portal.example.test", "in_scope": True,
             "sources": ["subfinder"], "ptr": False, "ips": ["192.0.2.11"], "cname": [],
             "urls": [], "url_count": 0},
        ]
        current["ips"] = [
            {"ip": "192.0.2.10", "in_scope": True, "in_range": True, "ptr_names": [],
             "hostnames": ["www.example.test"], "ports": [], "service_count": 0,
             "risk": "", "urls": [], "finding_count": 0, "finding_severity": ""},
            {"ip": "192.0.2.11", "in_scope": True, "in_range": True, "ptr_names": [],
             "hostnames": ["www.example.test", "new.example.test"], "ports": [8443],
             "service_count": 1, "risk": "Medium", "urls": ["https://www.example.test"],
             "finding_count": 1, "finding_severity": "Medium"},
        ]
        current["services"] = [
            {"ip": "192.0.2.11", "port": 8443, "protocol": "tcp", "service": "http",
             "product": "nginx", "version": "1.26.0", "extra": "", "tunnel": "ssl",
             "category": "Web", "http_title": "Index of /", "risk": "Medium",
             "risk_reason": "Exposed web admin port", "tls_names": ["www.example.test"],
             "tls_not_after": "2026-06-01T00:00:00+00:00", "tls_self_signed": True,
             "urls": ["https://www.example.test"], "finding_count": 1,
             "finding_severity": "Medium"},
            {"ip": "192.0.2.10", "port": 443, "protocol": "tcp", "service": "http",
             "product": "nginx", "version": "1.24.0", "extra": "", "tunnel": "ssl",
             "category": "Web", "http_title": "", "risk": "Low",
             "risk_reason": "Exposed TLS port", "tls_names": ["www.example.test"],
             "tls_not_after": "2026-06-01T00:00:00+00:00", "tls_self_signed": False,
             "urls": [], "finding_count": 0, "finding_severity": ""},
        ]
        current["urls"] = [
            {"url": "https://www.example.test", "scheme": "https", "host": "www.example.test",
             "port": None, "observed": False, "ips": ["192.0.2.11"], "sources": ["dns"]},
            {"url": "http://new.example.test", "scheme": "http", "host": "new.example.test",
             "port": None, "observed": False, "ips": ["192.0.2.11"], "sources": ["dns"]},
        ]
        current["assessment"] = {
            "by_severity": {"High": 0, "Medium": 1, "Low": 1, "Info": 0},
            "findings": [
                # First finding persists with changed evidence and lower severity.
                {"id": "tls-expired:192.0.2.10:443", "severity": "Medium",
                 "category": "TLS certificate", "title": "Expired TLS certificate",
                 "target": "192.0.2.10:443", "ip": "192.0.2.10", "port": 443,
                 "service": "http", "confidence": "TLS", "evidence": "renewed soon?",
                 "impact": "trust errors", "remediation": "renew", "references": []},
                {"id": "dir-listing:192.0.2.11:8443", "severity": "Low",
                 "category": "Directory listing", "title": "Directory listing exposed",
                 "target": "192.0.2.11:8443", "ip": "192.0.2.11", "port": 8443,
                 "service": "http", "confidence": "HTTP title", "evidence": "Index of /",
                 "impact": "file exposure", "remediation": "disable listing", "references": []},
            ],
        }

        diff = recon.compare_results(
            previous, current,
            previous_meta={"id": 1, "scope_id": 7, "scope_name": "Scope A",
                           "created_at": "2026-01-01T00:00:00+00:00"},
            current_meta={"id": 2, "scope_id": 7, "scope_name": "Scope A",
                          "created_at": "2026-01-02T00:00:00+00:00"},
        )
        summary = diff["summary"]
        self.assertEqual(summary["added_hostnames"], 1)
        self.assertEqual(summary["removed_hostnames"], 1)
        self.assertEqual(summary["changed_hostnames"], 1)
        self.assertEqual(summary["added_ips"], 1)
        self.assertEqual(summary["changed_ips"], 1)
        self.assertEqual(summary["added_services"], 1)
        self.assertEqual(summary["removed_services"], 0)
        self.assertEqual(summary["changed_services"], 1)
        self.assertEqual(summary["added_urls"], 1)
        self.assertEqual(summary["changed_urls"], 1)
        self.assertEqual(summary["new_findings"], 1)
        self.assertEqual(summary["resolved_findings"], 1)
        self.assertEqual(summary["changed_findings"], 1)
        self.assertEqual(summary["persisted_findings"], 1)
        self.assertTrue(summary["has_changes"])

        self.assertTrue(diff["context"]["same_scope"])
        self.assertFalse(diff["context"]["same_targets"])
        self.assertEqual([c["label"] for c in diff["context"]["target_changes"]], ["Root domains"])
        self.assertEqual(diff["context"]["target_changes"][0]["added"], ["portal.example.test"])
        settings = {c["field"]: c for c in diff["context"]["settings_changes"]}
        self.assertEqual(settings["active_scan"]["previous"], True)
        self.assertEqual(settings["active_scan"]["current"], False)

        self.assertEqual(diff["counts"]["delta"]["services"], 1)
        self.assertEqual(diff["counts"]["delta"]["findings"], 0)
        self.assertEqual(diff["risk"]["delta"]["High"], -1)
        self.assertEqual(diff["risk"]["current"]["Medium"], 1)
        self.assertEqual(diff["findings"]["by_severity"]["delta"]["High"], -1)
        self.assertEqual(diff["findings"]["by_severity"]["delta"]["Low"], 1)
        changed_service = diff["services"]["changed"][0]
        self.assertEqual(changed_service["key"], "192.0.2.10:443")
        self.assertIn("Risk: High → Low", changed_service["changes"])
        self.assertEqual(changed_service["risk_direction"], "down")
        changed_finding = diff["findings"]["changed"][0]
        self.assertEqual(changed_finding["severity_direction"], "down")
        self.assertIn("Severity: High → Medium", changed_finding["changes"])
        self.assertEqual([row["ip"] for row in diff["ips"]["changed"]], ["192.0.2.10"])
        self.assertEqual(diff["urls"]["removed"], [])
        self.assertEqual(
            diff["urls"]["changed"][0]["changes"],
            [
                "Observation: observed open port → DNS-derived",
                "IPs added: 192.0.2.11",
                "IPs removed: 192.0.2.10",
            ],
        )

        filename, text = recon.export_diff_csv(diff)
        self.assertEqual(filename, "mapper_diff.csv")
        lines = text.strip().splitlines()
        self.assertEqual(lines[0], "Entity,Change,Target,Detail")
        self.assertIn("Hostname,added,new.example.test,192.0.2.11", lines)
        self.assertIn("Hostname,removed,old.example.test,192.0.2.10", lines)
        self.assertTrue(any(line.startswith("Service,added,192.0.2.11:8443,") for line in lines))
        self.assertTrue(any(line.startswith("Service,changed,192.0.2.10:443,") for line in lines))
        self.assertTrue(any(line.startswith("Finding,new,192.0.2.11:8443 Directory listing exposed,") for line in lines))
        self.assertTrue(any(line.startswith("Finding,resolved,192.0.2.10:443 Default page exposed,") for line in lines))

        # Comparing identical results is a no-op diff (caller guards self-comparison).
        same = recon.compare_results(previous, copy.deepcopy(previous))
        self.assertFalse(same["summary"]["has_changes"])
        self.assertTrue(same["context"]["same_scope"])
        self.assertTrue(same["context"]["same_targets"])
        self.assertEqual(same["summary"]["persisted_findings"], 2)

    def test_export_csv_columns_and_unknown_kind(self):
        result, _ = self.run_job(active_scan=True)
        headers = {
            "hostnames": "Hostname,Domain,In_Scope,Sources,PTR,IPs,CNAME,URLs",
            "ips": "IP,In_Scope,In_Target_Ranges,PTR_Names,Hostnames,Open_Ports,Service_Count,Risk,URLs",
            "services": "IP,Port,Protocol,Service,Product,Version,Risk,Risk_Reason,TLS_Names,URLs",
            "urls": "URL,Scheme,Host,Port,Observed,IPs,Sources",
        }
        for kind, header in headers.items():
            filename, text = recon.export_csv(result, kind)
            self.assertEqual(filename, f"mapper_{kind}.csv")
            lines = text.strip().splitlines()
            self.assertEqual(lines[0], header)
            self.assertGreater(len(lines), 1, kind)
        with self.assertRaises(ValueError):
            recon.export_csv(result, "bogus")


if __name__ == "__main__":
    unittest.main()
