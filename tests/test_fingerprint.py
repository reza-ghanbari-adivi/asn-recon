"""Tests for page-monitoring fingerprints and their findings integration."""

import hashlib
import ipaddress
import unittest
from unittest.mock import patch

from src import findings, fingerprint


RESPONSE = {
    "status": 200,
    "headers": {
        "Content-Type": "text/html; charset=utf-8",
        "Server": "nginx/1.27.0",
        "X-Powered-By": "PHP/8.2",
    },
    "body": "<html><head><title>  Login &amp; Portal\n</title></head><body>ok</body></html>",
}


class FingerprintUnitTests(unittest.TestCase):
    def test_extract_title_normalises_entities_and_whitespace(self):
        self.assertEqual(fingerprint.extract_title(RESPONSE["body"]), "Login & Portal")
        self.assertEqual(
            fingerprint.extract_title("<TITLE>Hello <b>World</b></TITLE>"), "Hello World"
        )
        self.assertEqual(fingerprint.extract_title("<html>no title</html>"), "")
        self.assertEqual(fingerprint.extract_title(""), "")
        self.assertEqual(fingerprint.extract_title(None), "")

    def test_extract_title_is_capped(self):
        body = "<title>" + ("A" * 500) + "</title>"
        self.assertEqual(len(fingerprint.extract_title(body)), 160)

    def test_fingerprint_response_contract(self):
        row = fingerprint.fingerprint_response(
            "192.0.2.10", 443, "tcp", "https", True, RESPONSE,
            captured_at="2026-01-01T00:00:00+00:00",
        )
        self.assertEqual(list(row.keys()), fingerprint.FINGERPRINT_COLUMNS)
        self.assertEqual(row["IP"], "192.0.2.10")
        self.assertEqual(row["Port"], "443")
        self.assertEqual(row["Scheme"], "https")
        self.assertEqual(row["Status"], "200")
        self.assertEqual(row["Title"], "Login & Portal")
        self.assertEqual(row["Server"], "nginx/1.27.0")
        self.assertEqual(row["Powered_By"], "PHP/8.2")
        self.assertEqual(row["Captured_At"], "2026-01-01T00:00:00+00:00")
        body_bytes = RESPONSE["body"].encode("utf-8")
        self.assertEqual(row["Body_Length"], str(len(body_bytes)))
        self.assertEqual(row["Body_SHA256"], hashlib.sha256(body_bytes).hexdigest())

    def test_fingerprint_response_handles_missing_response(self):
        self.assertIsNone(fingerprint.fingerprint_response("192.0.2.10", 80, response=None))

    def test_fingerprint_response_is_stable_for_identical_bodies(self):
        first = fingerprint.fingerprint_response("192.0.2.10", 80, "tcp", "http", False, RESPONSE)
        second = fingerprint.fingerprint_response("192.0.2.10", 80, "tcp", "http", False, dict(RESPONSE))
        self.assertEqual(first["Body_SHA256"], second["Body_SHA256"])
        changed = dict(RESPONSE, body=RESPONSE["body"] + "changed")
        third = fingerprint.fingerprint_response("192.0.2.10", 80, "tcp", "http", False, changed)
        self.assertNotEqual(first["Body_SHA256"], third["Body_SHA256"])


class CollectFingerprintTests(unittest.TestCase):
    @patch.object(findings, "probe_web_surface", return_value=[])
    @patch.object(findings, "fetch_http", return_value=RESPONSE)
    @patch.object(findings, "fetch_certificate", return_value=None)
    def test_collect_findings_appends_one_fingerprint_per_http_endpoint(
        self, cert_mock, http_mock, surface_mock
    ):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": 80, "Protocol": "tcp", "Service": "http",
             "PTR_names_for_IP": "app.example"},
            {"IP": "192.0.2.10", "Port": 80, "Protocol": "tcp", "Service": "http",
             "PTR_names_for_IP": "app.example"},
            {"IP": "198.51.100.5", "Port": 80, "Protocol": "tcp", "Service": "http"},
        ]
        collected = []
        findings.collect_findings(rows, networks, fingerprints=collected)
        self.assertEqual(len(collected), 1)
        self.assertEqual(collected[0]["IP"], "192.0.2.10")
        self.assertEqual(collected[0]["Port"], "80")
        self.assertEqual(collected[0]["Scheme"], "http")
        self.assertEqual(collected[0]["Title"], "Login & Portal")
        http_mock.assert_called_once()

    @patch.object(findings, "probe_web_surface", return_value=[])
    @patch.object(findings, "fetch_http", return_value=None)
    @patch.object(findings, "fetch_certificate", return_value=None)
    def test_collect_findings_without_response_adds_no_fingerprint(
        self, cert_mock, http_mock, surface_mock
    ):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": 80, "Protocol": "tcp", "Service": "http"}]
        collected = []
        findings.collect_findings(rows, networks, fingerprints=collected)
        self.assertEqual(collected, [])

    @patch.object(findings, "fetch_http", return_value=RESPONSE)
    def test_collect_web_fingerprints_is_in_scope_and_deduplicated(self, http_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": 443, "Protocol": "tcp", "Service": "https",
             "PTR_names_for_IP": "app.example",
             "TLS_certificate_names_on_this_port": "app.example"},
            {"IP": "192.0.2.10", "Port": 443, "Protocol": "tcp", "Service": "https"},
            {"IP": "192.0.2.11", "Port": 22, "Protocol": "tcp", "Service": "ssh"},
            {"IP": "198.51.100.5", "Port": 80, "Protocol": "tcp", "Service": "http"},
        ]
        result = findings.collect_web_fingerprints(rows, networks)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Scheme"], "https")
        self.assertEqual(result[0]["IP"], "192.0.2.10")
        http_mock.assert_called_once_with(
            "192.0.2.10", 443, True, "app.example", timeout=6
        )


if __name__ == "__main__":
    unittest.main()
