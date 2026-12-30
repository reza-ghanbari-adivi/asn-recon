"""Tests for the attack surface mapper: engine, DNS/scope rules, routes and UI."""

import copy
import json
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

from webapp import create_app
from webapp import db
from webapp import recon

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

        return {
            "MAPPER_DNS_FACTORY": dns_factory,
            "MAPPER_SUBFINDER": fake_subfinder_factory(self.subfinder_calls),
            "MAPPER_ACTIVE_SCANNER": scanner,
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
        params.update(overrides)
        result = recon.run_mapping_job(
            params,
            dns_factory=dns_factory,
            subfinder=fake_subfinder_factory(self.subfinder_calls),
            active_scanner=scanner,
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
