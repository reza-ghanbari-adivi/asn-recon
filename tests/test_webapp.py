"""Tests for the local web dashboard (accounts, admin, data views and scope checks)."""

import csv
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from werkzeug.security import check_password_hash

from webapp import create_app
from webapp import data as data_mod
from webapp import db
from webapp.auth import _safe_next, password_problem

try:  # unittest discover -s tests puts tests/ on sys.path
    from test_report import (
        NETWORKS,
        SCAN_COLUMNS,
        TAG,
        build_fixture,
        write_csv,
    )
except ImportError:  # pragma: no cover - allows python -m unittest tests.test_webapp
    from tests.test_report import (
        NETWORKS,
        SCAN_COLUMNS,
        TAG,
        build_fixture,
        write_csv,
    )

NVD_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "CPE",
    "CVE", "Severity", "CVSS", "CVSS_Vector", "CWE", "Published",
    "VulnStatus", "KEV", "EPSS", "EPSS_Percentile", "EPSS_Date",
    "Version_Matched", "Version_Range_Check", "Coverage_Note",
    "Description", "Reference", "Evidence_Level", "Source",
]
FINGERPRINT_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Scheme", "Status", "Title",
    "Content_Type", "Body_Length", "Body_SHA256", "Server", "Powered_By",
    "Captured_At",
]
TAKEOVER_COLUMNS = [
    "Hostname", "CNAME_Chain", "Final_Target", "Provider", "Signal",
    "Severity", "Confidence", "Evidence", "Recommendation",
]

NVD_ROWS = [
    {
        "IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
        "Product": "Apache Tomcat", "Version": "9.0.91",
        "CPE": "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*",
        "CVE": "CVE-2016-8735", "Severity": "Critical", "CVSS": "9.8",
        "CVSS_Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE": "CWE-502", "Published": "2016-11-10T15:59:00.000",
        "VulnStatus": "Modified", "KEV": "Yes", "EPSS": "0.91234",
        "EPSS_Percentile": "0.965", "EPSS_Date": "2026-12-20",
        "Version_Matched": "9.0.91", "Version_Range_Check": "in_range",
        "Coverage_Note": "Version-level CPE match",
        "Description": "Apache Tomcat JMX remote code execution.",
        "Reference": "https://example.test/tomcat",
        "Evidence_Level": "version", "Source": "NVD",
    },
    {
        "IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
        "Product": "Microsoft IIS httpd", "Version": "10.0",
        "CPE": "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*",
        "CVE": "CVE-2026-111111", "Severity": "High", "CVSS": "7.5",
        "CVSS_Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "CWE": "CWE-79", "Published": "2026-01-01T00:00:00.000",
        "VulnStatus": "Analyzed", "KEV": "No", "EPSS": "0.12",
        "EPSS_Percentile": "0.45", "EPSS_Date": "2026-12-20",
        "Version_Matched": "10.0", "Version_Range_Check": "in_range",
        "Coverage_Note": "Version-level CPE match",
        "Description": "Synthetic IIS issue used by the webapp tests.",
        "Reference": "https://example.test/iis",
        "Evidence_Level": "version", "Source": "NVD",
    },
    {
        "IP": "192.0.2.12", "Port": "443", "Protocol": "tcp", "Service": "https",
        "Product": "Microsoft IIS httpd", "Version": "10.0",
        "CPE": "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*",
        "CVE": "CVE-2026-222222", "Severity": "Medium", "CVSS": "5.3",
        "CVSS_Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CWE": "CWE-200", "Published": "2026-02-01T00:00:00.000",
        "VulnStatus": "Analyzed", "KEV": "No", "EPSS": "0.03",
        "EPSS_Percentile": "0.2", "EPSS_Date": "2026-12-20",
        "Version_Matched": "", "Version_Range_Check": "unknown",
        "Coverage_Note": "Product-level fallback; version not matched",
        "Description": "Synthetic product-level issue used by the tests.",
        "Reference": "https://example.test/product",
        "Evidence_Level": "product", "Source": "NVD",
    },
]

GOOD_PASSWORD = "StrongPass123!"
ADMIN_EMAIL = "admin@example.test"


def write_json(path, payload):
    Path(path).write_text(json.dumps(payload), encoding="utf-8")


class WebTestCase(unittest.TestCase):
    """Base test case with a fixture dataset (including NVD rows) and temp DB."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        build_fixture(self.reports)
        write_csv(self.reports / f"nvd_matches_{TAG}.csv", NVD_COLUMNS, NVD_ROWS)
        data_mod.clear_cache()
        self.addCleanup(data_mod.clear_cache)
        self.app = create_app({
            "DATABASE": str(self.root / "webapp.db"),
            "SECRET_KEY": "test-secret-key-do-not-use-in-production",
            "REPORTS_DIR": str(self.reports),
            "ASN": "AS64500",
            "CIDRS": "192.0.2.0/24",
            "TESTING": False,
            "PROPAGATE_EXCEPTIONS": False,
        })
        self.client = self.app.test_client()

    # -- helpers ------------------------------------------------------------

    def csrf(self, path="/login", client=None):
        client = client or self.client
        response = client.get(path)
        self.assertEqual(response.status_code, 200, f"GET {path} did not render")
        match = re.search(
            r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True)
        )
        self.assertIsNotNone(match, f"no CSRF token found on {path}")
        return match.group(1)

    def register(self, username, email=None, password=GOOD_PASSWORD, confirm=None,
                 client=None, follow=True, token=None):
        client = client or self.client
        if token is None:
            token = self.csrf("/register", client=client)
        email = email if email is not None else f"{username}@example.test"
        return client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "email": email,
                "password": password,
                "password_confirm": password if confirm is None else confirm,
            },
            follow_redirects=follow,
        )

    def login(self, identifier, password=GOOD_PASSWORD, client=None, follow=False,
              next_url=None, token=None):
        client = client or self.client
        if token is None:
            token = self.csrf("/login", client=client)
        data = {"csrf_token": token, "identifier": identifier, "password": password}
        if next_url is not None:
            data["next"] = next_url
        return client.post("/login", data=data, follow_redirects=follow)

    def register_admin(self, username="admin", email=ADMIN_EMAIL):
        response = self.register(username, email=email)
        self.assertEqual(response.status_code, 200)
        row = self.user(username)
        self.assertEqual(row["role"], "admin")
        self.assertEqual(row["status"], "active")
        return row

    def login_admin(self, username="admin", password=GOOD_PASSWORD):
        if self.user(username) is None:
            self.register_admin(username=username)
        response = self.login(username, password=password)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")
        return self.user(username)

    def user(self, identifier):
        with self.app.app_context():
            row = db.find_user(identifier)
            return dict(row) if row is not None else None

    def setting(self, key):
        with self.app.app_context():
            return db.get_setting(key)

    def set_setting(self, key, value):
        with self.app.app_context():
            db.set_setting(key, value)

    def audit_actions(self):
        with self.app.app_context():
            return [dict(row) for row in db.list_audit(limit=1000)]

    def post_admin(self, path, data=None, client=None, follow=True, token_path=None):
        client = client or self.client
        token = self.csrf(token_path or "/admin/users", client=client)
        payload = {"csrf_token": token}
        payload.update(data or {})
        return client.post(path, data=payload, follow_redirects=follow)

    def assert_ok(self, response, *needles):
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for needle in needles:
            self.assertIn(needle, html)
        return html


class RegistrationTests(WebTestCase):
    def test_first_user_becomes_active_administrator(self):
        response = self.register("admin", email=ADMIN_EMAIL)
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Administrator account created", html)
        row = self.user("admin")
        self.assertIsNotNone(row)
        self.assertEqual(row["role"], "admin")
        self.assertEqual(row["status"], "active")
        self.assertNotEqual(row["password_hash"], GOOD_PASSWORD)
        self.assertNotIn(GOOD_PASSWORD, row["password_hash"])
        self.assertTrue(
            row["password_hash"].startswith(("scrypt:", "pbkdf2:")),
            "password should be stored as a Werkzeug hash",
        )
        self.assertTrue(check_password_hash(row["password_hash"], GOOD_PASSWORD))
        actions = [event["action"] for event in self.audit_actions()]
        self.assertIn("user.registered", actions)
        # Registration does not sign the user in.
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_second_user_is_pending_until_admin_approves(self):
        self.login_admin()
        admin_token = self.csrf("/admin/users")
        self.client.post("/logout", data={"csrf_token": admin_token})

        bob = self.app.test_client()
        response = self.register("bob", email="bob@example.test", client=bob)
        self.assertEqual(response.status_code, 200)
        self.assertIn("must approve", response.get_data(as_text=True))
        row = self.user("bob")
        self.assertEqual(row["role"], "user")
        self.assertEqual(row["status"], "pending")

        denied = self.login("bob", client=bob)
        self.assertEqual(denied.status_code, 403)
        self.assertIn("awaiting administrator approval", denied.get_data(as_text=True))
        self.assertEqual(bob.get("/").status_code, 302)

        # The pending account cannot be used to sign in until approved.
        self.login_admin()
        approved = self.post_admin(f"/admin/users/{row['id']}/approve")
        self.assertEqual(approved.status_code, 200)
        self.assertIn("Approved bob", approved.get_data(as_text=True))
        self.assertEqual(self.user("bob")["status"], "active")

        ok = self.login("bob", client=bob)
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/")
        self.assertIn("user.approved", [e["action"] for e in self.audit_actions()])

    def test_registration_without_approval_requirement_is_active_immediately(self):
        self.login_admin()
        self.post_admin(
            "/admin/settings",
            {"site_name": "ASN Recon", "allow_registration": "1"},
            token_path="/admin/settings",
        )
        self.assertEqual(self.setting("require_approval"), "0")
        admin_token = self.csrf("/admin/users")
        self.client.post("/logout", data={"csrf_token": admin_token})

        bob = self.app.test_client()
        response = self.register("bob", email="bob@example.test", client=bob)
        self.assertEqual(response.status_code, 200)
        row = self.user("bob")
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["role"], "user")
        ok = self.login("bob", client=bob)
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/")

    def test_registration_validation_rejects_bad_input(self):
        self.register_admin()
        cases = [
            ({"username": "ab", "email": "ab@example.test"}, "Username must be"),
            ({"username": "bad name", "email": "bad@example.test"}, "Username must be"),
            ({"username": "carol", "email": "not-an-email"}, "Enter a valid email address"),
            ({"username": "carol", "email": "carol@example.test", "password": "short1"},
             "at least 10 characters"),
            ({"username": "carol", "email": "carol@example.test", "password": "abcdefghijkl"},
             "at least one letter and one number"),
            ({"username": "carol", "email": "carol@example.test",
              "password": GOOD_PASSWORD, "confirm": "DifferentPass123"},
             "do not match"),
            ({"username": "ADMIN", "email": "other@example.test"}, "already registered"),
            ({"username": "carol", "email": ADMIN_EMAIL.upper()}, "already registered"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                token = self.csrf("/register")
                payload = {
                    "csrf_token": token,
                    "username": data["username"],
                    "email": data["email"],
                    "password": data.get("password", GOOD_PASSWORD),
                    "password_confirm": data.get("confirm", data.get("password", GOOD_PASSWORD)),
                }
                response = self.client.post("/register", data=payload)
                self.assertEqual(response.status_code, 200)
                self.assertIn(message, response.get_data(as_text=True))
        self.assertIsNone(self.user("carol"))
        self.assertEqual(self.user("admin")["role"], "admin")
        with self.app.app_context():
            self.assertEqual(db.count_users(), 1)

    def test_password_policy_helper(self):
        self.assertIn("at least 10", password_problem("abc1"))
        self.assertIn("at least one letter and one number", password_problem("abcdefghijkl"))
        self.assertIn("at least one letter and one number", password_problem("123456789012"))
        self.assertIn("spaces", password_problem(" GoodPass123 "))
        self.assertIn("do not match", password_problem("GoodPass123", "GoodPass124"))
        self.assertIsNone(password_problem("GoodPass123", "GoodPass123"))

    def test_closed_registration_blocks_get_and_post(self):
        self.login_admin()
        response = self.post_admin(
            "/admin/settings",
            {"site_name": "ASN Recon"},  # both checkboxes unchecked
            token_path="/admin/settings",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.setting("allow_registration"), "0")
        admin_token = self.csrf("/admin/users")
        self.client.post("/logout", data={"csrf_token": admin_token})

        anon = self.app.test_client()
        page = anon.get("/register", follow_redirects=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn("currently closed", page.get_data(as_text=True))

        token = self.csrf("/login", client=anon)
        posted = anon.post(
            "/register",
            data={
                "csrf_token": token, "username": "dave", "email": "dave@example.test",
                "password": GOOD_PASSWORD, "password_confirm": GOOD_PASSWORD,
            },
            follow_redirects=True,
        )
        self.assertEqual(posted.status_code, 200)
        self.assertIn("currently closed", posted.get_data(as_text=True))
        self.assertIsNone(self.user("dave"))
        with self.app.app_context():
            self.assertEqual(db.count_users(), 1)

    def test_register_page_shows_first_user_notice(self):
        html = self.assert_ok(self.client.get("/register"), "Create your account")
        self.assertIn("administrator", html)
        self.register_admin()
        html = self.assert_ok(self.client.get("/register"), "Create your account")
        self.assertNotIn("No accounts exist yet", html)


class LoginTests(WebTestCase):
    def test_login_required_redirects_and_preserves_next(self):
        response = self.client.get("/assets?q=nginx")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login?next=", response.headers["Location"])
        self.assertIn("/assets", response.headers["Location"])

        self.register_admin()
        token = self.csrf("/login")
        posted = self.client.post(
            "/login",
            data={
                "csrf_token": token, "identifier": "admin", "password": GOOD_PASSWORD,
                "next": "/assets?q=nginx",
            },
        )
        self.assertEqual(posted.status_code, 302)
        self.assertEqual(posted.headers["Location"], "/assets?q=nginx")

    def test_login_works_with_email_and_username(self):
        self.register_admin()
        self.login_admin()

        other = self.app.test_client()
        response = self.login(ADMIN_EMAIL.upper(), client=other)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")

    def test_safe_next_rejects_offsite_targets(self):
        self.register_admin()
        for target in (
            "https://evil.example/", "//evil.example/path", "/\\evil.example",
            "javascript:alert(1)", "/logout", "/login", "/register",
        ):
            with self.subTest(target=target):
                self.assertIsNone(_safe_next(target))
        self.assertEqual(_safe_next("/assets?q=1"), "/assets?q=1")

        token = self.csrf("/login")
        response = self.client.post(
            "/login",
            data={
                "csrf_token": token, "identifier": "admin",
                "password": GOOD_PASSWORD, "next": "https://evil.example/",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")

    def test_invalid_login_and_lockout_after_five_failures(self):
        self.register_admin()
        anon = self.app.test_client()
        for attempt in range(1, 5):
            response = self.login("admin", password="WrongPass123!", client=anon)
            self.assertEqual(response.status_code, 401)
            self.assertIn("Invalid username or password", response.get_data(as_text=True))
            self.assertEqual(self.user("admin")["failed_attempts"], attempt)

        fifth = self.login("admin", password="WrongPass123!", client=anon)
        self.assertEqual(fifth.status_code, 401)
        self.assertIn("locked for 5 minutes", fifth.get_data(as_text=True))
        row = self.user("admin")
        self.assertIsNotNone(row["locked_until"])
        self.assertEqual(row["failed_attempts"], 0)

        locked = self.login("admin", password=GOOD_PASSWORD, client=anon)
        self.assertEqual(locked.status_code, 429)
        self.assertIn("Too many failed attempts", locked.get_data(as_text=True))

        actions = [e["action"] for e in self.audit_actions()]
        self.assertIn("login.failed", actions)
        self.assertIn("login.locked", actions)

        # Once the lock expires the correct password works again.
        expired = (db.utcnow().replace(year=2000)).isoformat(timespec="seconds")
        with self.app.app_context():
            db.update_user(row["id"], locked_until=expired)
        ok = self.login("admin", client=anon)
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok.headers["Location"], "/")
        row = self.user("admin")
        self.assertEqual(row["failed_attempts"], 0)
        self.assertIsNone(row["locked_until"])
        self.assertIsNotNone(row["last_login"])

    def test_unknown_user_login_is_rejected_without_account_enumeration(self):
        self.register_admin()
        anon = self.app.test_client()
        response = self.login("nobody", client=anon)
        self.assertEqual(response.status_code, 401)
        self.assertIn("Invalid username or password", response.get_data(as_text=True))
        failed = [e for e in self.audit_actions() if e["action"] == "login.failed"]
        self.assertTrue(failed)
        self.assertIn("unknown identifier", failed[0]["detail"])

    def test_disabled_account_cannot_sign_in_and_existing_session_is_ended(self):
        self.login_admin()
        bob = self.app.test_client()
        bob_token = self.csrf("/register", client=bob)
        self.register("bob", email="bob@example.test", client=bob, token=bob_token)
        bob_row = self.user("bob")
        self.post_admin(f"/admin/users/{bob_row['id']}/approve")
        self.assertEqual(self.login("bob", client=bob).status_code, 302)
        self.assertEqual(bob.get("/").status_code, 200)

        admin_token = self.csrf("/admin/users")
        self.client.post("/logout", data={"csrf_token": admin_token})
        self.login_admin()
        disabled = self.post_admin(
            f"/admin/users/{bob_row['id']}/disable", token_path="/admin/users"
        )
        self.assertEqual(disabled.status_code, 200)
        self.assertIn("Disabled bob", disabled.get_data(as_text=True))
        self.assertEqual(self.user("bob")["status"], "disabled")

        # The already signed-in session is invalidated on the next request.
        redirected = bob.get("/")
        self.assertEqual(redirected.status_code, 302)
        self.assertIn("/login", redirected.headers["Location"])
        page = bob.get("/", follow_redirects=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn("session has ended", page.get_data(as_text=True))

        denied = self.login("bob", client=bob)
        self.assertEqual(denied.status_code, 403)
        self.assertIn("This account has been disabled", denied.get_data(as_text=True))

        enabled = self.post_admin(f"/admin/users/{bob_row['id']}/enable")
        self.assertEqual(enabled.status_code, 200)
        self.assertIn("Enabled bob", enabled.get_data(as_text=True))
        self.assertEqual(self.login("bob", client=bob).status_code, 302)
        actions = [e["action"] for e in self.audit_actions()]
        self.assertIn("user.disabled", actions)
        self.assertIn("user.enabled", actions)
        self.assertIn("login.disabled", actions)

    def test_pending_account_cannot_login_even_with_correct_password(self):
        self.register_admin()
        bob = self.app.test_client()
        self.register("bob", email="bob@example.test", client=bob)
        response = self.login("bob", client=bob)
        self.assertEqual(response.status_code, 403)
        self.assertIn("awaiting administrator approval", response.get_data(as_text=True))
        self.assertIsNone(self.user("bob")["last_login"])
        self.assertIn("login.pending", [e["action"] for e in self.audit_actions()])

    def test_logout_requires_post_and_rotates_session(self):
        self.register_admin()
        before_login_token = self.csrf("/login")
        self.assertEqual(self.login("admin").status_code, 302)
        self.assertEqual(self.client.get("/logout").status_code, 405)
        # Token from before login is no longer valid after the session rotated.
        stale = self.client.post("/logout", data={"csrf_token": before_login_token})
        self.assertEqual(stale.status_code, 400)
        self.assertEqual(self.client.get("/").status_code, 200)

        fresh = self.csrf("/")
        out = self.client.post("/logout", data={"csrf_token": fresh})
        self.assertEqual(out.status_code, 302)
        self.assertIn("/login", out.headers["Location"])
        self.assertEqual(self.client.get("/").status_code, 302)
        self.assertIn("logout", [e["action"] for e in self.audit_actions()])

    def test_csrf_is_required_for_all_post_routes(self):
        self.register_admin()
        anon = self.app.test_client()
        missing = anon.post("/login", data={"identifier": "admin", "password": GOOD_PASSWORD})
        self.assertEqual(missing.status_code, 400)
        self.assertIn("Invalid or missing security token", missing.get_data(as_text=True))
        bad = anon.post(
            "/login",
            data={"csrf_token": "wrong", "identifier": "admin", "password": GOOD_PASSWORD},
        )
        self.assertEqual(bad.status_code, 400)
        self.register("carol", email="carol@example.test", client=anon)
        self.assertEqual(self.csrf("/login"), self.csrf("/login"))

    def test_security_headers_and_cookie_flags(self):
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(page.headers["X-Frame-Options"], "DENY")
        self.assertEqual(page.headers["Referrer-Policy"], "same-origin")
        self.assertIn("camera=()", page.headers["Permissions-Policy"])
        csp = page.headers["Content-Security-Policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(page.headers["Cache-Control"], "no-store")

        self.register_admin()
        token = self.csrf("/login")
        response = self.client.post(
            "/login",
            data={"csrf_token": token, "identifier": "admin", "password": GOOD_PASSWORD},
        )
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("asnrecon_session=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_static_files_are_public(self):
        css = self.client.get("/static/style.css")
        self.assertEqual(css.status_code, 200)
        self.assertIn("text/css", css.headers["Content-Type"])
        js = self.client.get("/static/app.js")
        self.assertEqual(js.status_code, 200)
        self.assertIn("javascript", js.headers["Content-Type"])
        self.assertIn("use strict", js.get_data(as_text=True))


class AccountTests(WebTestCase):
    def test_change_password_flow(self):
        self.login_admin()
        token = self.csrf("/account")

        wrong = self.client.post(
            "/account",
            data={
                "csrf_token": token, "current_password": "WrongPass123!",
                "new_password": "NewStrongPass456", "confirm_password": "NewStrongPass456",
            },
        )
        self.assertEqual(wrong.status_code, 200)
        self.assertIn("current password is incorrect", wrong.get_data(as_text=True))

        weak = self.client.post(
            "/account",
            data={
                "csrf_token": token, "current_password": GOOD_PASSWORD,
                "new_password": "short1", "confirm_password": "short1",
            },
        )
        self.assertIn("at least 10 characters", weak.get_data(as_text=True))

        mismatch = self.client.post(
            "/account",
            data={
                "csrf_token": token, "current_password": GOOD_PASSWORD,
                "new_password": "NewStrongPass456", "confirm_password": "NewStrongPass457",
            },
        )
        self.assertIn("do not match", mismatch.get_data(as_text=True))

        same = self.client.post(
            "/account",
            data={
                "csrf_token": token, "current_password": GOOD_PASSWORD,
                "new_password": GOOD_PASSWORD, "confirm_password": GOOD_PASSWORD,
            },
        )
        self.assertIn("must be different", same.get_data(as_text=True))

        changed = self.client.post(
            "/account",
            data={
                "csrf_token": token, "current_password": GOOD_PASSWORD,
                "new_password": "NewStrongPass456", "confirm_password": "NewStrongPass456",
            },
            follow_redirects=True,
        )
        self.assertEqual(changed.status_code, 200)
        self.assertIn("password has been changed", changed.get_data(as_text=True))
        with self.app.app_context():
            self.assertTrue(
                check_password_hash(self.user("admin")["password_hash"], "NewStrongPass456")
            )
        self.assertIn("password.changed", [e["action"] for e in self.audit_actions()])

        # The current session stays signed in; the old password no longer works.
        self.assertEqual(self.client.get("/").status_code, 200)
        token = self.csrf("/")
        self.client.post("/logout", data={"csrf_token": token})
        old = self.login("admin", password=GOOD_PASSWORD)
        self.assertEqual(old.status_code, 401)
        new = self.login("admin", password="NewStrongPass456")
        self.assertEqual(new.status_code, 302)
        self.assertEqual(new.headers["Location"], "/")

    def test_account_page_requires_login(self):
        response = self.client.get("/account")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])


class AdminTests(WebTestCase):
    def test_non_admin_users_cannot_access_admin_pages_or_actions(self):
        admin = self.login_admin()
        bob = self.app.test_client()
        bob_token = self.csrf("/register", client=bob)
        self.register("bob", email="bob@example.test", client=bob, token=bob_token)
        bob_row = self.user("bob")
        self.post_admin(f"/admin/users/{bob_row['id']}/approve")

        self.assertEqual(self.login("bob", client=bob).status_code, 302)
        for path in ("/admin/users", "/admin/settings", "/admin/audit"):
            with self.subTest(path=path):
                response = bob.get(path)
                self.assertEqual(response.status_code, 403)
                self.assertIn("Administrator access is required", response.get_data(as_text=True))
        html = self.assert_ok(bob.get("/"))
        self.assertNotIn("/admin/users", html)

        token = self.csrf("/", client=bob)
        blocked = bob.post(
            f"/admin/users/{self.user('admin')['id']}/disable",
            data={"csrf_token": token}, follow_redirects=True,
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertIn("Administrator access is required", blocked.get_data(as_text=True))
        self.assertEqual(self.user("admin")["status"], "active")
        self.assertEqual(self.user("admin")["role"], "admin")

    def test_admin_cannot_disable_delete_or_demote_self(self):
        admin = self.login_admin()
        uid = admin["id"]

        disabled = self.post_admin(f"/admin/users/{uid}/disable")
        self.assertIn("cannot disable your own account", disabled.get_data(as_text=True))
        deleted = self.post_admin(f"/admin/users/{uid}/delete")
        self.assertIn("cannot delete your own account", deleted.get_data(as_text=True))
        demoted = self.post_admin(f"/admin/users/{uid}/role", {"role": "user"})
        self.assertIn("cannot remove your own administrator role", demoted.get_data(as_text=True))
        bad_role = self.post_admin(f"/admin/users/{uid}/role", {"role": "root"})
        self.assertIn("Unknown role", bad_role.get_data(as_text=True))

        row = self.user("admin")
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["role"], "admin")
        actions = [e["action"] for e in self.audit_actions()]
        self.assertNotIn("user.disabled", actions)
        self.assertNotIn("user.deleted", actions)
        self.assertNotIn("user.role_changed", actions)

    def test_admin_can_approve_disable_enable_and_delete_users(self):
        self.login_admin()
        carol = self.app.test_client()
        self.register("carol", email="carol@example.test", client=carol)
        carol_row = self.user("carol")

        page = self.post_admin(f"/admin/users/{carol_row['id']}/approve")
        self.assertIn("Approved carol", page.get_data(as_text=True))
        page = self.post_admin(f"/admin/users/{carol_row['id']}/approve")
        self.assertIn("not waiting for approval", page.get_data(as_text=True))

        page = self.post_admin(f"/admin/users/{carol_row['id']}/disable")
        self.assertIn("Disabled carol", page.get_data(as_text=True))
        page = self.post_admin(f"/admin/users/{carol_row['id']}/disable")
        self.assertIn("already disabled", page.get_data(as_text=True))
        page = self.post_admin(f"/admin/users/{carol_row['id']}/enable")
        self.assertIn("Enabled carol", page.get_data(as_text=True))
        page = self.post_admin(f"/admin/users/{carol_row['id']}/enable")
        self.assertIn("already active", page.get_data(as_text=True))

        gone = self.post_admin(f"/admin/users/{carol_row['id']}/delete")
        self.assertIn("Deleted carol", gone.get_data(as_text=True))
        self.assertIsNone(self.user("carol"))
        actions = [e["action"] for e in self.audit_actions()]
        self.assertIn("user.approved", actions)
        self.assertIn("user.disabled", actions)
        self.assertIn("user.enabled", actions)
        self.assertIn("user.deleted", actions)

    def test_admin_can_promote_and_demote_users(self):
        admin = self.login_admin()
        dave = self.app.test_client()
        self.register("dave", email="dave@example.test", client=dave)
        dave_row = self.user("dave")
        self.post_admin(f"/admin/users/{dave_row['id']}/approve")
        self.assertEqual(self.login("dave", client=dave).status_code, 302)
        self.assertEqual(dave.get("/admin/users").status_code, 403)

        promoted = self.post_admin(f"/admin/users/{dave_row['id']}/role", {"role": "admin"})
        self.assertIn("is now an administrator", promoted.get_data(as_text=True))
        self.assertEqual(self.user("dave")["role"], "admin")
        self.assertEqual(dave.get("/admin/users").status_code, 200)

        # The new administrator can open admin pages but still cannot act on itself.
        token = self.csrf("/admin/users", client=dave)
        self_protect = dave.post(
            f"/admin/users/{dave_row['id']}/disable",
            data={"csrf_token": token}, follow_redirects=True,
        )
        self.assertIn("cannot disable your own account", self_protect.get_data(as_text=True))

        demoted = self.post_admin(f"/admin/users/{dave_row['id']}/role", {"role": "user"})
        self.assertIn("is now a user", demoted.get_data(as_text=True))
        self.assertEqual(self.user("dave")["role"], "user")
        self.assertEqual(dave.get("/admin/users").status_code, 403)
        self.assertEqual(self.user("admin")["id"], admin["id"])
        self.assertIn("user.role_changed", [e["action"] for e in self.audit_actions()])

    def test_admin_user_actions_on_missing_user_return_404(self):
        self.login_admin()
        token = self.csrf("/admin/users")
        for path in (
            "/admin/users/9999/approve", "/admin/users/9999/disable",
            "/admin/users/9999/enable", "/admin/users/9999/delete",
        ):
            with self.subTest(path=path):
                response = self.client.post(path, data={"csrf_token": token})
                self.assertEqual(response.status_code, 404)
                self.assertIn("User not found", response.get_data(as_text=True))

    def test_settings_update_and_validation(self):
        self.login_admin()
        token = self.csrf("/admin/settings")
        saved = self.client.post(
            "/admin/settings",
            data={
                "csrf_token": token, "site_name": "ACME Watch",
                "allow_registration": "1", "require_approval": "1",
            },
            follow_redirects=True,
        )
        self.assertEqual(saved.status_code, 200)
        html = saved.get_data(as_text=True)
        self.assertIn("Settings saved", html)
        self.assertIn("ACME Watch", html)
        self.assertEqual(self.setting("site_name"), "ACME Watch")
        self.assertEqual(self.setting("allow_registration"), "1")
        self.assertEqual(self.setting("require_approval"), "1")
        self.assertIn("<title>Settings · ACME Watch</title>", html)
        self.assertIn("settings.updated", [e["action"] for e in self.audit_actions()])

        invalid = self.client.post(
            "/admin/settings",
            data={"csrf_token": token, "site_name": ""},
            follow_redirects=True,
        )
        self.assertEqual(invalid.status_code, 200)
        self.assertIn("between 1 and 60 characters", invalid.get_data(as_text=True))
        self.assertEqual(self.setting("site_name"), "ACME Watch")
        too_long = self.client.post(
            "/admin/settings",
            data={"csrf_token": token, "site_name": "x" * 61},
            follow_redirects=True,
        )
        self.assertIn("between 1 and 60 characters", too_long.get_data(as_text=True))
        self.assertEqual(self.setting("site_name"), "ACME Watch")

        # Pending count and page both reflect the saved settings.
        page = self.assert_ok(self.client.get("/admin/settings"), "Access &amp; registration")
        self.assertIn("webapp.db", page)

    def test_audit_log_lists_and_searches_events(self):
        self.login_admin()
        bob = self.app.test_client()
        self.register("bob", email="bob@example.test", client=bob)
        page = self.assert_ok(self.client.get("/admin/audit"), "Audit log", "user.registered", "login.success")
        self.assertIn("bob", page)
        self.assertIn("admin", page)

        filtered = self.assert_ok(self.client.get("/admin/audit?q=user.registered"), "user.registered")
        self.assertNotIn("login.success", filtered)
        none = self.client.get("/admin/audit?q=definitely-no-such-event")
        self.assertEqual(none.status_code, 200)
        self.assertIn("No audit events", none.get_data(as_text=True))

    def test_admin_pages_require_login(self):
        for path in ("/admin/users", "/admin/settings", "/admin/audit"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])


class DataViewTests(WebTestCase):
    def setUp(self):
        super().setUp()
        self.login_admin()

    def test_pages_require_login(self):
        anon = self.app.test_client()
        for path in (
            "/", "/assets", "/asset/192.0.2.10", "/ports", "/findings", "/cves",
            "/cve/CVE-2016-8735", "/takeover", "/fingerprints", "/drift",
            "/report.pdf", "/account", "/admin/users", "/admin/settings", "/admin/audit",
        ):
            with self.subTest(path=path):
                response = anon.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])

    def test_dashboard_shows_risk_and_counts(self):
        html = self.assert_ok(
            self.client.get("/"),
            "Security overview", "AS64500", "192.0.2.0/24", TAG,
            "Driven by confirmed KEV exposure", "High",
            "CVE-2016-8735", "CVE-2026-105519",
            "Version-confirmed KEV", "Advisories to validate",
            "2 / 3", "1 endpoint(s) (33%)",
            "No PDF report has been generated yet.",
            "No drift file was found for this dataset.",
        )
        self.assertIn("Tomcat manager interface reachable", html)
        self.assertIn("Tomcat remote code execution (JMX) (CVE-2016-8735)", html)

    def test_dashboard_shows_pdf_download_when_report_exists(self):
        monthly = self.reports / "monthly"
        monthly.mkdir()
        pdf = monthly / "AS64500_Attack_Surface_Report_2026-01.pdf"
        pdf.write_bytes(b"%PDF-1.4 fake test pdf")
        html = self.assert_ok(self.client.get("/"), "PDF report", pdf.name)
        self.assertIn(f"/report.pdf?tag={TAG}", html)

        download = self.client.get("/report.pdf")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.mimetype, "application/pdf")
        self.assertIn("attachment", download.headers["Content-Disposition"])
        self.assertIn(pdf.name, download.headers["Content-Disposition"])
        self.assertEqual(download.data, pdf.read_bytes())

    def test_missing_pdf_returns_404(self):
        response = self.client.get("/report.pdf")
        self.assertEqual(response.status_code, 404)
        self.assertIn("No PDF report has been generated yet", response.get_data(as_text=True))

    def test_hosts_page_and_filters(self):
        html = self.assert_ok(self.client.get("/assets"), "192.0.2.10", "192.0.2.11", "192.0.2.12", "www.example.test")
        self.assertIn("Apache Tomcat", html)

        only_tomcat = self.assert_ok(self.client.get("/assets?q=tomcat"), "192.0.2.11", "Apache Tomcat")
        self.assertNotIn("192.0.2.10", only_tomcat)
        self.assertNotIn("192.0.2.12", only_tomcat)

        high_only = self.assert_ok(self.client.get("/assets?sev=High"), "192.0.2.10")
        self.assertNotIn("192.0.2.11", high_only)
        self.assertNotIn("192.0.2.12", high_only)

        critical = self.assert_ok(self.client.get("/assets?sev=Critical"), "192.0.2.11")
        self.assertNotIn("192.0.2.10", critical)

        named = self.assert_ok(self.client.get("/assets?named=1"), "192.0.2.10", "www.example.test")
        self.assertNotIn("192.0.2.11", named)
        self.assertNotIn("192.0.2.12", named)

        empty = self.assert_ok(self.client.get("/assets?q=no-such-host-zzz"), "No hosts match these filters")
        self.assertNotIn("192.0.2.10", empty)

    def test_asset_detail_pages(self):
        html = self.assert_ok(
            self.client.get("/asset/192.0.2.11"),
            "Host 192.0.2.11", "Apache Tomcat", "9.0.91",
            "Tomcat manager interface reachable",
            "CVE-2016-8735", 'href="/cve/CVE-2016-8735?tag=' + TAG + '"',
            "Version-matched CVEs", "0.912", "KEV",
        )
        self.assertNotIn("CVE-2017-7269", html)

        tenth = self.assert_ok(
            self.client.get("/asset/192.0.2.10"),
            "www.example.test", "CVE-2026-111111", "CVE-2026-105519",
            "KEV advisories requiring validation", "not counted",
        )
        self.assertIn("0.912", html)  # EPSS shown for the critical KEV CVE
        self.assertNotIn("CVE-2026-222222", tenth)

        twelfth = self.assert_ok(
            self.client.get("/asset/192.0.2.12"),
            "CVE-2026-222222", "Product-level review CVEs", "not counted",
            "No version-matched CVEs",
        )
        self.assertNotIn("CVE-2016-8735", twelfth)

        missing = self.client.get("/asset/192.0.2.99")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Host not found", missing.get_data(as_text=True))
        self.assertEqual(self.client.get("/asset/not-an-ip").status_code, 404)

    def test_ports_page_and_filters(self):
        self.assert_ok(self.client.get("/ports"), "192.0.2.10", "192.0.2.11", "192.0.2.12", "443", "80")

        https_only = self.assert_ok(
            self.client.get("/ports?service=https"),
            "192.0.2.12", "Microsoft IIS httpd", "1 endpoint(s) matching filters",
        )
        self.assertNotIn("192.0.2.10", https_only)
        self.assertNotIn("192.0.2.11", https_only)

        tomcat = self.assert_ok(self.client.get("/ports?q=tomcat"), "192.0.2.11", "Apache Tomcat")
        self.assertNotIn("192.0.2.10", tomcat)
        self.assertNotIn("192.0.2.12", tomcat)

        critical = self.assert_ok(self.client.get("/ports?sev=Critical"), "192.0.2.11", "192.0.2.12")
        self.assertNotIn("192.0.2.10", critical)

        empty = self.assert_ok(self.client.get("/ports?q=zzzz-no-match"), "No endpoints match these filters")
        self.assertNotIn("192.0.2.10", empty)

    def test_findings_page_groups_and_raw_rows(self):
        html = self.assert_ok(
            self.client.get("/findings"),
            "Grouped issues", "Raw observed findings",
            "Tomcat remote code execution (JMX) (CVE-2016-8735)",
            "Server reveals software details", "Tomcat manager interface reachable",
            "Server banner discloses software",
            "3 of 3 issue(s) match", "2 of 2 finding row(s) match",
        )

        grouped = self.assert_ok(self.client.get("/findings?iq=manager"), "Tomcat manager interface reachable")
        self.assertNotIn("Server reveals software details", grouped)
        self.assertIn("Raw observed findings", grouped)

        grouped_sev = self.assert_ok(
            self.client.get("/findings?isev=Critical"),
            "Tomcat remote code execution (JMX)", "1 of 3 issue(s) match",
        )
        self.assertNotIn("Server reveals software details", grouped_sev)

        raw = self.assert_ok(self.client.get("/findings?fq=banner"), "1 of 2 finding row(s) match", "Server banner discloses software")
        raw_cat = self.assert_ok(self.client.get("/findings?fcat=Exposed service"), "1 of 2 finding row(s) match", "Tomcat manager interface reachable")
        raw_sev = self.assert_ok(self.client.get("/findings?fsev=High"), "2 of 2 finding row(s) match")
        for html_part in (raw, raw_cat, raw_sev):
            self.assertIn("Server reveals software details", html_part)

        self.assert_ok(self.client.get("/findings?iq=zzz"), "No grouped issues match these filters")
        self.assert_ok(self.client.get("/findings?fq=zzz"), "No raw findings match these filters")

    def test_cves_page_tabs_kev_and_filters(self):
        html = self.assert_ok(
            self.client.get("/cves"),
            "Version-matched CVE", "Version-confirmed CISA KEV",
            "CVE-2016-8735", "CVE-2026-111111", "CVE-2026-105519",
            "KEV advisory watchlist", "Not counted is not safe",
            "2 matching row(s)", "1 of 3 endpoints (33%)",
        )
        self.assertNotIn("CVE-2026-222222", html)
        self.assertIn("Apache Tomcat", html)

        kev = self.assert_ok(self.client.get("/cves?kev=1"), "CVE-2016-8735", "1 matching row(s)")
        self.assertNotIn("CVE-2026-111111", kev)

        epss = self.assert_ok(self.client.get("/cves?epss=1"), "CVE-2016-8735", "1 matching row(s)")
        self.assertNotIn("CVE-2026-111111", epss)

        high = self.assert_ok(self.client.get("/cves?sev=High"), "CVE-2026-111111", "1 matching row(s)")

        low = self.assert_ok(self.client.get("/cves?sev=Low"), "0 matching row(s)", "No CVEs match these filters")

        search = self.assert_ok(self.client.get("/cves?q=apache"), "CVE-2016-8735", "1 matching row(s)")

        product = self.assert_ok(
            self.client.get("/cves?view=product"), "CVE-2026-222222",
            "Product-level review", "1 matching row(s)",
        )
        self.assertNotIn("CVE-2026-111111", product)

        fallback = self.assert_ok(self.client.get("/cves?view=bogus"), "CVE-2026-111111")
        self.assertNotIn("CVE-2026-222222", fallback)

    def test_cve_detail_pages(self):
        confirmed = self.assert_ok(
            self.client.get("/cve/CVE-2016-8735"),
            "CVE-2016-8735", "CISA KEV confirmed", "Version-matched",
            "Apache Tomcat Remote Code Execution Vulnerability",
            "Affected endpoints — version-matched", "192.0.2.11",
            'href="/asset/192.0.2.11?tag=' + TAG + '"',
            "0.912", "CWE-502", "https://example.test/tomcat",
            "Remediation guidance",
        )
        self.assertNotIn("not part of the confirmed counts", confirmed)

        lower = self.assert_ok(self.client.get("/cve/cve-2016-8735"), "CVE-2016-8735")
        self.assertIn("CISA KEV confirmed", lower)

        product = self.assert_ok(
            self.client.get("/cve/CVE-2026-222222"),
            "CVE-2026-222222", "Product-level review",
            "Endpoints for manual review — product-level fallback",
            "not part of the confirmed counts", "192.0.2.12",
        )
        self.assertNotIn("Affected endpoints — version-matched", product)

        advisory = self.assert_ok(
            self.client.get("/cve/CVE-2026-105519"),
            "CVE-2026-105519", "KEV advisory · needs validation",
            "Advisory validation", "Needs validation", "Microsoft IIS httpd",
            "not part of the confirmed counts",
        )
        self.assertNotIn("Affected endpoints — version-matched", advisory)

        for path in ("/cve/CVE-9999-000000", "/cve/not-a-cve", "/cve/CVE-2016-8735x"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 404)
                self.assertIn("CVE not found", response.get_data(as_text=True))

    def test_takeover_page_before_and_after_screening(self):
        initial = self.assert_ok(self.client.get("/takeover"), "takeover", "did not run")
        self.assertIn("No takeover signals recorded", initial)

        write_csv(
            self.reports / f"takeover_{TAG}.csv", TAKEOVER_COLUMNS,
            [{
                "Hostname": "old.example.test", "CNAME_Chain": "old.example.test -> target.github.io",
                "Final_Target": "target.github.io", "Provider": "GitHub Pages",
                "Signal": "Dangling CNAME", "Severity": "High", "Confidence": "High",
                "Evidence": "CNAME points to an unclaimed GitHub Pages site",
                "Recommendation": "Remove the stale CNAME or claim the target.",
            }],
        )
        write_json(
            self.reports / f"takeover_coverage_{TAG}.json",
            {"checked": 2, "with_cname": 1, "dangling": 1, "resolved_targets": 0,
             "loops": 0, "dns_errors": 0, "providers": {"GitHub Pages": 1},
             "method": "DNS-only CNAME chain analysis", "generated_at": "2026-01-15T12:00:00+00:00"},
        )
        data_mod.clear_cache()
        html = self.assert_ok(
            self.client.get("/takeover"),
            "old.example.test", "Dangling CNAME", "GitHub Pages", "High",
            "unclaimed GitHub Pages site", "Remove the stale CNAME",
            "checked", ">2<", "Hostnames checked",
        )
        self.assertNotIn("No takeover signals recorded", html)

    def test_fingerprints_page_before_and_after_capture(self):
        initial = self.assert_ok(self.client.get("/fingerprints"), "did not run", "No page fingerprints match these filters")
        self.assertNotIn("Tomcat Manager", initial)

        write_csv(
            self.reports / f"web_fingerprints_{TAG}.csv", FINGERPRINT_COLUMNS,
            [
                {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
                 "Scheme": "http", "Status": "200", "Title": "Tomcat Manager",
                 "Content_Type": "text/html", "Body_Length": "512",
                 "Body_SHA256": "a" * 64, "Server": "Apache-Coyote/1.1",
                 "Powered_By": "", "Captured_At": "2026-01-15T12:00:00+00:00"},
                {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
                 "Scheme": "https", "Status": "302", "Title": "IIS Windows Server",
                 "Content_Type": "text/html", "Body_Length": "0",
                 "Body_SHA256": "b" * 64, "Server": "Microsoft-IIS/10.0",
                 "Powered_By": "ASP.NET", "Captured_At": "2026-01-15T12:00:00+00:00"},
            ],
        )
        data_mod.clear_cache()
        html = self.assert_ok(
            self.client.get("/fingerprints"), "Tomcat Manager", "IIS Windows Server",
            "Apache-Coyote/1.1", "Microsoft-IIS/10.0", "X-Powered-By: ASP.NET",
            "2 of 2 captured response(s)",
        )
        self.assertNotIn("did not run", html)

        https = self.assert_ok(self.client.get("/fingerprints?scheme=https"), "IIS Windows Server", "1 of 2 captured response(s)")
        self.assertNotIn("Tomcat Manager", https)
        search = self.assert_ok(self.client.get("/fingerprints?q=tomcat"), "Tomcat Manager")
        self.assertNotIn("IIS Windows Server", search)
        self.assert_ok(self.client.get("/fingerprints?q=zzzz"), "No page fingerprints match these filters")

    def test_drift_page_unavailable_and_available(self):
        initial = self.assert_ok(self.client.get("/drift"), "No comparison is available for this dataset")
        self.assertIn("No previous snapshot", initial)

        drift = {
            "available": True, "previous_tag": "AS64500_20250101_000000",
            "current_tag": TAG, "captured_at": "2026-01-15T12:00:00+00:00",
            "coverage": {
                "previous": {"nvd": False, "nmap": False, "inventory": False, "nuclei": False,
                             "dns": True, "fingerprints": False, "takeover": False},
                "current": {"nvd": True, "nmap": False, "inventory": False, "nuclei": False,
                            "dns": True, "fingerprints": False, "takeover": False},
                "added": ["nvd"], "removed": [],
            },
            "endpoints_added": ["192.0.2.99:443"], "endpoints_removed": [],
            "service_changes": [
                {"endpoint": "192.0.2.10:443", "ip": "192.0.2.10", "port": "443",
                 "field": "Version", "previous": "9.0", "current": "10.0"},
            ],
            "findings_added": [
                {"key": "k1", "endpoint": "192.0.2.10:443", "ip": "192.0.2.10", "port": "443",
                 "finding": "New TLS issue", "raw_finding": "[High] New TLS issue",
                 "severity": "High", "category": "TLS", "evidence": "expired certificate"},
            ],
            "findings_resolved": [
                {"endpoint": "192.0.2.11:80", "ip": "192.0.2.11", "port": "80",
                 "finding": "Old finding", "severity": "Low", "category": "Info",
                 "evidence": "previously observed"},
            ],
            "findings_relabeled": [
                {"endpoint": "192.0.2.10:443", "finding": "Server reveals software details",
                 "previous": "Server banner", "current": "Server reveals software details"},
            ],
            "cve_comparison": {"available": False, "reason": "previous snapshot has no NVD data",
                               "added": [], "removed": []},
            "web_comparison": {"available": False, "reason": "previous snapshot has no page fingerprints",
                               "changes": [], "endpoints_changed": 0},
            "takeover": {"available": False, "findings": [], "added": [], "resolved": []},
            "counts": {
                "endpoints_added": 1, "endpoints_removed": 0, "service_changes": 1,
                "findings_added": 1, "findings_resolved": 1, "findings_relabeled": 1,
                "cves_added": 0, "cves_removed": 0, "web_changes": 0,
                "web_endpoints_changed": 0, "takeover_findings": 0,
            },
        }
        write_json(self.reports / f"drift_{TAG}.json", drift)
        data_mod.clear_cache()
        html = self.assert_ok(
            self.client.get("/drift"),
            "AS64500_20250101_000000", TAG,
            "192.0.2.99:443", "New TLS issue", "Old finding",
            "Server banner", "Server reveals software details",
            "previous snapshot has no NVD data",
            "previous snapshot has no page fingerprints",
            "Not compared", "New in current snapshot:", "nvd",
            "Show relabelled findings",
        )
        self.assertNotIn("No comparison is available", html)

        drift["cve_comparison"] = {"available": True, "reason": "", "added": ["CVE-2026-999999"], "removed": []}
        drift["web_comparison"] = {
            "available": True, "reason": "", "endpoints_changed": 1,
            "changes": [{"endpoint": "192.0.2.10:443", "field": "Title",
                         "previous": "Old Title", "current": "New Title"}],
        }
        drift["takeover"] = {"available": True, "findings": ["dangling.example.test"],
                             "added": ["dangling.example.test"], "resolved": []}
        write_json(self.reports / f"drift_{TAG}.json", drift)
        data_mod.clear_cache()
        html = self.assert_ok(
            self.client.get("/drift"),
            "CVE-2026-999999", "Old Title", "New Title",
            "dangling.example.test", "Takeover screening comparison",
        )
        self.assertNotIn("Not compared", html)

    def test_tag_selection_and_unknown_tags(self):
        old_tag = TAG
        new_tag = "AS64500_20260116_090000"
        write_csv(self.reports / f"scan_report_{new_tag}.csv", SCAN_COLUMNS, [
            {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
             "Product": "Microsoft IIS httpd", "Version": "10.0"},
        ])
        data_mod.clear_cache()
        html = self.assert_ok(self.client.get("/"), new_tag)
        self.assertIn(f'<option value="{new_tag}" selected>', html)
        self.assertIn(f'value="{old_tag}"', html)  # still offered in the selector

        selected = self.assert_ok(self.client.get(f"/?tag={old_tag}"), old_tag, "CVE-2016-8735")
        self.assertIn(f'value="{old_tag}" selected', selected)
        self.assertIn(f"Dataset {old_tag}", selected)
        # Page links keep the selected tag.
        self.assertIn(f'href="/assets?tag={old_tag}"', selected)

        missing = self.client.get("/?tag=AS64500_20990101_000000")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Dataset tag not found", missing.get_data(as_text=True))
        other_asn = self.client.get(f"/?tag=AS99999_20260115_120000")
        self.assertEqual(other_asn.status_code, 404)

    def test_error_pages(self):
        missing = self.client.get("/definitely-not-a-page")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Page not found", missing.get_data(as_text=True))
        method = self.client.get("/logout")
        self.assertEqual(method.status_code, 405)
        self.assertIn("Method not allowed", method.get_data(as_text=True))


class DatasetErrorTests(unittest.TestCase):
    def _app(self, reports, root):
        app = create_app({
            "DATABASE": str(root / "webapp.db"),
            "SECRET_KEY": "test-secret-key",
            "REPORTS_DIR": str(reports),
            "ASN": "AS64500",
            "CIDRS": "192.0.2.0/24",
            "TESTING": False,
            "PROPAGATE_EXCEPTIONS": False,
        })
        return app

    def _sign_in_admin(self, app):
        client = app.test_client()
        page = client.get("/register").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        client.post("/register", data={
            "csrf_token": token, "username": "admin", "email": "admin@example.test",
            "password": GOOD_PASSWORD, "password_confirm": GOOD_PASSWORD,
        })
        page = client.get("/login").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = client.post("/login", data={
            "csrf_token": token, "identifier": "admin", "password": GOOD_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)
        return client

    def test_empty_reports_directory_shows_dataset_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "reports"
            reports.mkdir()
            data_mod.clear_cache()
            app = self._app(reports, root)
            client = self._sign_in_admin(app)
            response = client.get("/")
            self.assertEqual(response.status_code, 500)
            html = response.get_data(as_text=True)
            self.assertIn("Dataset unavailable", html)
            self.assertIn("No scan datasets were found", html)
            self.assertIn("AS64500", html)

    def test_out_of_scope_dataset_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "reports"
            reports.mkdir()
            tag = "AS64500_20260116_000000"
            write_csv(reports / f"scan_report_{tag}.csv", SCAN_COLUMNS, [
                {"IP": "203.0.113.5", "Port": "443", "Protocol": "tcp", "Service": "https",
                 "Product": "nginx", "Version": "1.25.0"},
            ])
            data_mod.clear_cache()
            app = self._app(reports, root)
            client = self._sign_in_admin(app)
            response = client.get("/")
            self.assertEqual(response.status_code, 500)
            html = response.get_data(as_text=True)
            self.assertIn("Dataset unavailable", html)
            self.assertIn("failed the scope check", html)
            self.assertIn("Out-of-scope IP 203.0.113.5", html)

    def test_in_scope_dataset_with_valid_data_renders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "reports"
            reports.mkdir()
            build_fixture(reports)
            data_mod.clear_cache()
            app = self._app(reports, root)
            client = self._sign_in_admin(app)
            html = client.get("/").get_data(as_text=True)
            self.assertIn("Security overview", html)
            self.assertIn("192.0.2.0/24", html)


class DataHelperTests(unittest.TestCase):
    def test_discover_tags_filters_prefix_dedupes_and_sorts_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            for name in (
                f"scan_report_AS64500_20260115_120000.csv",
                f"nvd_matches_AS64500_20260115_120000.json",
                f"scan_report_AS64500_20260116_090000.csv",
                f"scan_report_AS64501_20260117_000000.csv",
                "notes.txt",
                f"scan_report_AS64500_20260118_000000.csv.bak",
            ):
                (reports / name).write_text("x", encoding="utf-8")
            (reports / "scan_report_AS64500_20260119_000000.csv").mkdir()
            self.assertEqual(
                data_mod.discover_tags(reports, "AS64500"),
                ["AS64500_20260116_090000", "AS64500_20260115_120000"],
            )
            self.assertEqual(data_mod.discover_tags(reports / "missing", "AS64500"), [])
            self.assertEqual(data_mod.discover_tags(reports, "AS64000"), [])

    def test_parse_networks(self):
        networks = data_mod.parse_networks("192.0.2.0/24, 198.51.100.0/24")
        self.assertEqual([str(n) for n in networks], ["192.0.2.0/24", "198.51.100.0/24"])
        self.assertEqual(
            [str(n) for n in data_mod.parse_networks(["203.0.113.7/32"])],
            ["203.0.113.7/32"],
        )
        with self.assertRaises(data_mod.DatasetError):
            data_mod.parse_networks("not-a-prefix")

    def test_paginate(self):
        items = list(range(60))
        chunk, meta = data_mod.paginate(items, 2, per_page=25)
        self.assertEqual(chunk, list(range(25, 50)))
        self.assertEqual(meta, {"page": 2, "pages": 3, "total": 60, "per_page": 25,
                                "start": 26, "end": 50})
        chunk, meta = data_mod.paginate(items, 99, per_page=25)
        self.assertEqual(chunk, list(range(50, 60)))
        self.assertEqual(meta["page"], 3)
        chunk, meta = data_mod.paginate([], 5, per_page=25)
        self.assertEqual(chunk, [])
        self.assertEqual(meta, {"page": 1, "pages": 1, "total": 0, "per_page": 25,
                                "start": 0, "end": 0})
        chunk, meta = data_mod.paginate(items, "bad", per_page=10)
        self.assertEqual(meta["page"], 1)
        self.assertEqual(len(chunk), 10)

    def test_severity_helpers_and_normalisation(self):
        rows = data_mod.severity_breakdown({"Critical": 1, "High": 2, "Low": 1})
        self.assertEqual([r["name"] for r in rows], ["Critical", "High", "Medium", "Low", "Info"])
        self.assertEqual(rows[0]["pct"], 25)
        self.assertEqual(rows[1]["pct"], 50)
        self.assertEqual(rows[2]["count"], 0)
        ordered = data_mod.severity_rows([
            {"severity": "Low"}, {"severity": "Critical"}, {"severity": "High"},
            {"severity": "Unknown"}, {"severity": "Medium"},
        ])
        self.assertEqual([r["severity"] for r in ordered],
                         ["Critical", "High", "Medium", "Low", "Unknown"])
        self.assertEqual(data_mod.norm_sev("informational"), "Info")
        self.assertEqual(data_mod.norm_sev(" High "), "High")
        self.assertEqual(data_mod.norm_sev("bogus"), "Unknown")
        self.assertEqual(data_mod.norm_cve(" cve-2026-12345 "), "CVE-2026-12345")
        self.assertTrue(data_mod.is_cve_id("CVE-2016-8735"))
        self.assertFalse(data_mod.is_cve_id("CVE-2016-123"))
        self.assertFalse(data_mod.is_cve_id("not-a-cve"))
        self.assertEqual(data_mod.asn_from_tag(TAG), "AS64500")

    def test_extract_references(self):
        text = ("See https://example.test/a and https://example.test/b; "
                "(https://example.test/a) https://example.test/c, https://example.test/d")
        self.assertEqual(
            data_mod.extract_references(text, limit=3),
            ["https://example.test/a", "https://example.test/b", "https://example.test/c"],
        )
        self.assertEqual(data_mod.extract_references("no links here"), [])

    def test_numeric_ip_key_orders_addresses(self):
        values = ["192.0.2.100", "192.0.2.9", "10.0.0.1", "bogus"]
        self.assertEqual(
            sorted(values, key=data_mod.numeric_ip_key),
            ["10.0.0.1", "192.0.2.9", "192.0.2.100", "bogus"],
        )


if __name__ == "__main__":
    unittest.main()
