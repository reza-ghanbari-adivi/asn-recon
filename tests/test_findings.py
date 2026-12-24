import ipaddress
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src import findings


CLEAN_HTTPS_HEADERS = {
    "Content-Type": "text/html",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
}


class RiskyServiceTests(unittest.TestCase):
    def test_high_risk_port(self):
        result = findings.risky_service_findings({"Port": "6379", "Service": "redis"})
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Severity"], "High")

    def test_service_name_on_nonstandard_port(self):
        result = findings.risky_service_findings({"Port": "12345", "Service": "telnet"})
        self.assertEqual(result[0]["Finding"], "Telnet service exposed")

    def test_web_service_not_flagged(self):
        self.assertEqual(
            findings.risky_service_findings({"Port": "80", "Service": "http"}),
            [],
        )

    def test_nonstandard_risk_port_without_service(self):
        result = findings.risky_service_findings({"Port": "3389", "Service": ""})
        self.assertEqual(result[0]["Finding"], "RDP service exposed")


class HttpAnalysisTests(unittest.TestCase):
    def test_clean_https_response_has_no_findings(self):
        self.assertEqual(
            findings.analyze_http(200, CLEAN_HTTPS_HEADERS, "<html>ok</html>", True),
            [],
        )

    def test_missing_headers_and_hsts(self):
        result = findings.analyze_http(
            200, {"Content-Type": "text/html"}, "<html>ok</html>", True
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Finding"], "Missing HTTP security headers")
        self.assertIn("Strict-Transport-Security", result[0]["Evidence"])

    def test_hsts_not_required_for_plain_http(self):
        result = findings.analyze_http(
            200, {"Content-Type": "text/html"}, "<html>ok</html>", False
        )
        self.assertNotIn("Strict-Transport-Security", result[0]["Evidence"])

    def test_json_response_skips_header_check(self):
        result = findings.analyze_http(
            200, {"Content-Type": "application/json"}, '{"ok": true}', True
        )
        self.assertEqual(result, [])

    def test_directory_listing_is_medium(self):
        result = findings.analyze_http(
            200, {"Content-Type": "text/html"},
            "<html><title>Index of /</title></html>", False,
        )
        directory = [
            entry for entry in result if entry["Finding"] == "Directory listing enabled"
        ]
        self.assertEqual(directory[0]["Severity"], "Medium")

    def test_phpinfo_is_high(self):
        result = findings.analyze_http(
            200, dict(CLEAN_HTTPS_HEADERS),
            "<html><title>phpinfo()</title></html>", True,
        )
        self.assertEqual(result[0]["Finding"], "phpinfo() page exposed")
        self.assertEqual(result[0]["Severity"], "High")

    def test_banner_with_version_is_low(self):
        headers = dict(CLEAN_HTTPS_HEADERS, Server="nginx/1.18.0")
        result = findings.analyze_http(200, headers, "<html>ok</html>", True)
        self.assertEqual(result[0]["Finding"], "Server banner discloses software")
        self.assertEqual(result[0]["Severity"], "Low")

    def test_banner_without_version_is_info(self):
        headers = dict(CLEAN_HTTPS_HEADERS, Server="cloudflare")
        result = findings.analyze_http(200, headers, "<html>ok</html>", True)
        self.assertEqual(result[0]["Severity"], "Info")


class CertificateTests(unittest.TestCase):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def certificate(self, **overrides):
        base = {
            "subject": "CN=app.example",
            "issuer": "CN=Example CA",
            "not_after": self.now + timedelta(days=365),
            "names": ["app.example"],
            "self_signed": False,
        }
        base.update(overrides)
        return base

    def test_valid_certificate(self):
        self.assertEqual(
            findings.analyze_certificate(
                self.certificate(), ["app.example"], now=self.now
            ),
            [],
        )

    def test_expired_certificate_is_high(self):
        result = findings.analyze_certificate(
            self.certificate(not_after=self.now - timedelta(days=2)),
            ["app.example"], now=self.now,
        )
        self.assertEqual(result[0]["Finding"], "Expired TLS certificate")
        self.assertEqual(result[0]["Severity"], "High")

    def test_expiring_soon_is_medium(self):
        result = findings.analyze_certificate(
            self.certificate(not_after=self.now + timedelta(days=10)),
            ["app.example"], now=self.now,
        )
        self.assertEqual(result[0]["Finding"], "TLS certificate expires soon")
        self.assertEqual(result[0]["Severity"], "Medium")

    def test_self_signed_is_medium(self):
        result = findings.analyze_certificate(
            self.certificate(self_signed=True), ["app.example"], now=self.now
        )
        self.assertEqual(result[0]["Finding"], "Self-signed TLS certificate")

    def test_hostname_mismatch(self):
        result = findings.analyze_certificate(
            self.certificate(names=["other.example"]),
            ["app.example"], now=self.now,
        )
        self.assertEqual(
            result[0]["Finding"], "Certificate does not match PTR hostname"
        )

    def test_wildcard_certificate_matches(self):
        self.assertTrue(findings.hostname_matches("*.example.com", "www.example.com"))
        self.assertFalse(findings.hostname_matches("*.example.com", "a.b.example.com"))
        self.assertTrue(findings.hostname_matches("APP.example.", "app.example"))

    def test_wildcard_certificate_no_mismatch(self):
        result = findings.analyze_certificate(
            self.certificate(names=["*.example.com"]),
            ["www.example.com"], now=self.now,
        )
        self.assertEqual(result, [])


class CollectFindingsTests(unittest.TestCase):
    @patch.object(findings, "fetch_http", return_value={"status": 200, "headers": {}, "body": ""})
    @patch.object(findings, "fetch_certificate", return_value=None)
    def test_out_of_scope_endpoint_never_probed(self, cert_mock, http_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{
            "IP": "198.51.100.5", "Port": 80, "Protocol": "tcp",
            "Service": "http", "PTR_names_for_IP": "outside.example",
        }]
        self.assertEqual(findings.collect_findings(rows, networks), [])
        http_mock.assert_not_called()
        cert_mock.assert_not_called()

    @patch.object(
        findings, "fetch_http",
        return_value={"status": 200, "headers": {"Content-Type": "text/html"},
                      "body": "<html>ok</html>"},
    )
    def test_in_scope_http_endpoint_is_probed(self, http_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{
            "IP": "192.0.2.10", "Port": 80, "Protocol": "tcp",
            "Service": "http", "PTR_names_for_IP": "app.example",
            "TLS_certificate_names_on_this_port": "",
        }]
        result = findings.collect_findings(rows, networks)
        self.assertTrue(any(
            entry["Finding"] == "Missing HTTP security headers" for entry in result
        ))
        http_mock.assert_called_once()

    @patch.object(findings, "probe_service", return_value=[])
    def test_risky_services_are_reported_in_scope_only(self, probe_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": 6379, "Protocol": "tcp", "Service": "redis"},
            {"IP": "198.51.100.5", "Port": 6379, "Protocol": "tcp", "Service": "redis"},
        ]
        result = findings.collect_findings(rows, networks)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["IP"], "192.0.2.10")
        self.assertEqual(result[0]["Finding"], "Redis service exposed")
        probe_mock.assert_called_once_with("192.0.2.10", 6379, ["redis"])

    @patch.object(findings, "probe_service", return_value=[findings.item(
        "High", "Anonymous access", "Redis allows unauthenticated access",
        "evidence", "fix it",
    )])
    def test_service_probe_findings_are_wrapped_and_in_scope_only(self, probe_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": 6379, "Protocol": "tcp", "Service": "redis"},
            {"IP": "198.51.100.5", "Port": 6379, "Protocol": "tcp", "Service": "redis"},
        ]
        result = findings.collect_findings(rows, networks)
        probe_mock.assert_called_once()
        anonymous = [entry for entry in result if entry["Category"] == "Anonymous access"]
        self.assertEqual(len(anonymous), 1)
        self.assertEqual(anonymous[0]["IP"], "192.0.2.10")
        self.assertEqual(anonymous[0]["Port"], 6379)
        self.assertEqual(anonymous[0]["Severity"], "High")

    def test_service_probes_can_be_disabled(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": 6379, "Protocol": "tcp", "Service": "redis"}]
        with patch.object(findings, "probe_service") as probe_mock:
            result = findings.collect_findings(rows, networks, service_probes=False)
        probe_mock.assert_not_called()
        self.assertEqual(len(result), 1)


class ServiceProbeTests(unittest.TestCase):
    @patch.object(findings, "_tcp_probe",
                  return_value="$88\r\n# Server\r\nredis_version:7.2.4\r\n")
    def test_redis_unauthenticated(self, _):
        result = findings.probe_service("192.0.2.10", 6379, ["redis"])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Finding"], "Redis allows unauthenticated access")
        self.assertEqual(result[0]["Severity"], "High")
        self.assertIn("Redis 7.2.4", result[0]["Evidence"])

    @patch.object(findings, "_tcp_probe", return_value="-NOAUTH Authentication required.\r\n")
    def test_redis_auth_required_is_not_a_finding(self, _):
        self.assertEqual(findings.probe_service("192.0.2.10", 6379, ["redis"]), [])

    @patch.object(findings, "_tcp_probe", return_value="VERSION 1.6.9\r\n")
    def test_memcached_version_is_unauthenticated(self, _):
        result = findings.probe_service("192.0.2.10", 11211, ["memcached"])
        self.assertEqual(result[0]["Finding"], "Memcached allows unauthenticated access")
        self.assertIn("1.6.9", result[0]["Evidence"])

    @patch.object(findings, "_http_json_probe",
                  return_value=(200, {"Version": "24.0.7", "ApiVersion": "1.43"}, ""))
    def test_docker_api_unauthenticated(self, _):
        result = findings.probe_service("192.0.2.10", 2375, ["docker"])
        self.assertEqual(result[0]["Finding"], "Docker Engine API accessible without authentication")
        self.assertIn("Docker 24.0.7", result[0]["Evidence"])

    @patch.object(findings, "_http_json_probe", return_value=(403, {"message": "forbidden"}, ""))
    def test_docker_api_denied_is_not_a_finding(self, _):
        self.assertEqual(findings.probe_service("192.0.2.10", 2375, ["docker"]), [])

    @patch.object(
        findings, "_http_json_probe",
        return_value=(200, {"cluster_name": "prod", "version": {"number": "8.11.0"}}, ""),
    )
    def test_elasticsearch_unauthenticated(self, _):
        result = findings.probe_service("192.0.2.10", 9200, ["elasticsearch"])
        self.assertEqual(
            result[0]["Finding"], "Elasticsearch HTTP API accessible without authentication"
        )
        self.assertIn("version=8.11.0", result[0]["Evidence"])

    @patch.object(
        findings, "_http_json_probe",
        return_value=(200, {"couchdb": "Welcome", "version": "3.3.2"}, ""),
    )
    def test_couchdb_unauthenticated(self, _):
        result = findings.probe_service("192.0.2.10", 5984, ["couchdb"])
        self.assertEqual(
            result[0]["Finding"], "CouchDB HTTP API accessible without authentication"
        )

    @patch.object(
        findings, "_http_json_probe",
        return_value=(200, {"items": [{"metadata": {"name": "a"}}, {"metadata": {"name": "b"}}]}, ""),
    )
    def test_kubelet_anonymous_pods(self, http_mock):
        result = findings.probe_service("192.0.2.10", 10250, ["kubelet"])
        self.assertEqual(result[0]["Finding"], "Kubelet API allows anonymous pod listing")
        self.assertIn("2 pod(s)", result[0]["Evidence"])
        self.assertTrue(http_mock.call_args.kwargs["tls"])

    @patch.object(findings, "_http_json_probe")
    def test_etcd_unauthenticated_tries_plain_then_tls(self, http_mock):
        http_mock.side_effect = [
            (None, None, ""),
            (200, {"etcdserver": "3.5.12", "etcdcluster": "3.5.0"}, ""),
        ]
        result = findings.probe_service("192.0.2.10", 2379, ["etcd"])
        self.assertEqual(result[0]["Finding"], "etcd API accessible without authentication")
        self.assertEqual(http_mock.call_count, 2)
        self.assertTrue(http_mock.call_args.kwargs["tls"])

    @patch.object(
        findings, "_http_json_probe",
        return_value=(200, {"major": "1", "gitVersion": "v1.30.0"}, ""),
    )
    def test_kubernetes_version_anonymous(self, _):
        result = findings.probe_service("192.0.2.10", 6443, ["kubernetes"])
        self.assertEqual(
            result[0]["Finding"], "Kubernetes API version endpoint accessible anonymously"
        )
        self.assertEqual(result[0]["Severity"], "Medium")

    def test_non_json_docker_response_is_not_a_finding(self):
        with patch.object(
            findings, "_http_json_probe", return_value=(200, None, "<html>hi</html>")
        ):
            self.assertEqual(findings.probe_service("192.0.2.10", 2375, ["docker"]), [])

    def test_unknown_token_is_ignored(self):
        self.assertEqual(findings.probe_service("192.0.2.10", 1234, ["unknown"]), [])


if __name__ == "__main__":
    unittest.main()
