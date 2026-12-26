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
        self.assertEqual(
            result[0]["Finding"], "Server banner discloses software and version"
        )
        self.assertEqual(result[0]["Severity"], "Low")

    def test_banner_without_version_is_info(self):
        headers = dict(CLEAN_HTTPS_HEADERS, Server="cloudflare")
        result = findings.analyze_http(200, headers, "<html>ok</html>", True)
        self.assertEqual(
            result[0]["Finding"], "Server banner discloses software name"
        )
        self.assertEqual(result[0]["Severity"], "Info")

    def test_placeholder_banners_are_not_findings(self):
        headers = dict(CLEAN_HTTPS_HEADERS, Server="no thanks")
        headers["X-Powered-By"] = "XXXXXXXX"
        self.assertEqual(
            findings.analyze_http(200, headers, "<html>ok</html>", True), []
        )

    def test_real_banner_kept_when_other_values_are_placeholders(self):
        headers = dict(CLEAN_HTTPS_HEADERS, Server="Microsoft-IIS/10.0")
        headers["X-Powered-By"] = "XXXXXXXX"
        result = findings.analyze_http(200, headers, "<html>ok</html>", True)
        self.assertEqual(len(result), 1)
        self.assertNotIn("XXXXXXXX", result[0]["Evidence"])


class WebSurfaceTests(unittest.TestCase):
    def test_git_head_exposed_is_high(self):
        entry = findings.analyze_path_response(
            "/.git/HEAD", 200, {}, "ref: refs/heads/main\n"
        )
        self.assertEqual(entry["Finding"], "Git repository metadata exposed")
        self.assertEqual(entry["Severity"], "High")

    def test_git_head_html_ignored(self):
        self.assertIsNone(findings.analyze_path_response(
            "/.git/HEAD", 200, {"Content-Type": "text/html"}, "<html>login</html>"
        ))

    def test_env_file_exposed_redacts_values(self):
        body = "DB_PASSWORD=supersecret\nAPP_ENV=prod\nDEBUG=true\n"
        entry = findings.analyze_path_response("/.env", 200, {}, body)
        self.assertEqual(entry["Finding"], "Environment file (.env) exposed")
        self.assertEqual(entry["Severity"], "High")
        self.assertIn("DB_PASSWORD", entry["Evidence"])
        self.assertNotIn("supersecret", entry["Evidence"])

    def test_plain_text_env_without_sensitive_keys_ignored(self):
        self.assertIsNone(findings.analyze_path_response(
            "/.env", 200, {}, "APP_ENV=prod\nDEBUG=true\n"
        ))

    def test_actuator_env_exposed(self):
        entry = findings.analyze_path_response(
            "/actuator/env", 200, {"Content-Type": "application/json"},
            '{"activeProfiles":[],"propertySources":[]}',
        )
        self.assertEqual(entry["Finding"], "Spring Boot Actuator env endpoint exposed")

    def test_tomcat_manager_401_is_reachable(self):
        entry = findings.analyze_path_response(
            "/manager/html", 401,
            {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'},
            "<html>401</html>",
        )
        self.assertEqual(entry["Finding"], "Tomcat manager interface reachable")
        self.assertEqual(entry["Severity"], "Medium")
        self.assertIn("no credentials were attempted", entry["Evidence"])

    def test_tomcat_manager_404_ignored(self):
        self.assertIsNone(findings.analyze_path_response(
            "/manager/html", 404, {}, "<html>not found</html>"
        ))

    def test_swagger_api_docs_is_low(self):
        entry = findings.analyze_path_response(
            "/v2/api-docs", 200, {"Content-Type": "application/json"},
            '{"swagger":"2.0","paths":{}}',
        )
        self.assertEqual(entry["Finding"], "API documentation exposed")
        self.assertEqual(entry["Severity"], "Low")

    def test_write_capable_methods_are_reported_as_low(self):
        entry = findings.analyze_http_methods(
            200, {"Allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"}
        )
        self.assertEqual(entry["Finding"], "Write-capable HTTP methods advertised")
        self.assertEqual(entry["Severity"], "Low")
        self.assertIsNone(findings.analyze_http_methods(
            200, {"Allow": "GET, HEAD, POST, OPTIONS"}
        ))
        self.assertIsNone(findings.analyze_http_methods(200, {}))

    def test_advertised_trace_is_not_reported_without_echo(self):
        self.assertIsNone(findings.analyze_trace_response(501, {}, "not implemented"))
        self.assertIsNone(findings.analyze_trace_response(200, {}, "hello"))

    def test_echoed_trace_is_medium(self):
        entry = findings.analyze_trace_response(
            200, {}, "TRACE / HTTP/1.1\r\nHost: example\r\n"
        )
        self.assertEqual(entry["Finding"], "HTTP TRACE method enabled")
        self.assertEqual(entry["Severity"], "Medium")

    @patch.object(findings, "_http_request")
    def test_probe_web_surface_checks_paths_and_options(self, request_mock):
        def response(ip, port, tls, method, path, sni=None, timeout=5, limit=16384):
            if method == "GET" and path == "/.git/HEAD":
                return {"status": 200, "headers": {}, "body": "ref: refs/heads/main\n"}
            if method == "GET" and path == "/.env":
                return {"status": 200, "headers": {}, "body": "DB_PASSWORD=x\n"}
            if method == "OPTIONS":
                return {"status": 200, "headers": {"Allow": "GET, PUT"}, "body": ""}
            return {"status": 404, "headers": {}, "body": "not found"}

        request_mock.side_effect = response
        results = findings.probe_web_surface("192.0.2.10", 80, False, "app.example")
        names = {entry["Finding"] for entry in results}
        self.assertEqual(names, {
            "Git repository metadata exposed",
            "Environment file (.env) exposed",
            "Write-capable HTTP methods advertised",
        })
        self.assertEqual(request_mock.call_count, len(findings.PATH_PROBES) + 1)

    @patch.object(findings, "_http_request")
    def test_probe_web_surface_confirms_advertised_trace(self, request_mock):
        def response(ip, port, tls, method, path, sni=None, timeout=5, limit=16384):
            if method == "OPTIONS":
                return {
                    "status": 200,
                    "headers": {"Allow": "GET, POST, OPTIONS, TRACE"},
                    "body": "",
                }
            if method == "TRACE":
                return {
                    "status": 200,
                    "headers": {},
                    "body": "TRACE / HTTP/1.1\r\nHost: app.example\r\n",
                }
            return {"status": 404, "headers": {}, "body": "not found"}

        request_mock.side_effect = response
        results = findings.probe_web_surface("192.0.2.10", 443, True, "app.example")
        names = {entry["Finding"] for entry in results}
        self.assertEqual(names, {"HTTP TRACE method enabled"})
        self.assertEqual(request_mock.call_count, len(findings.PATH_PROBES) + 2)


class VncTests(unittest.TestCase):
    def test_vnc_none_security_is_high(self):
        result = findings.analyze_vnc_security(
            {"version": "3.8", "types": [1, 2], "reason": ""}
        )
        self.assertEqual(result[0]["Finding"], "VNC allows unauthenticated access")
        self.assertEqual(result[0]["Severity"], "High")

    def test_vnc_authentication_type_is_info(self):
        result = findings.analyze_vnc_security(
            {"version": "3.8", "types": [2], "reason": ""}
        )
        self.assertEqual(result[0]["Finding"], "VNC requires authentication")
        self.assertEqual(result[0]["Severity"], "Info")
        self.assertIn("VNC Authentication", result[0]["Evidence"])

    @patch.object(findings, "_vnc_security_info",
                  return_value={"version": "3.8", "types": [1], "reason": ""})
    def test_vnc_probe_via_probe_service(self, _):
        result = findings.probe_service("192.0.2.10", 5900, ["vnc"])
        self.assertEqual(result[0]["Finding"], "VNC allows unauthenticated access")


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
    @patch.object(findings, "probe_web_surface", return_value=[])
    @patch.object(findings, "fetch_http", return_value={"status": 200, "headers": {}, "body": ""})
    @patch.object(findings, "fetch_certificate", return_value=None)
    def test_out_of_scope_endpoint_never_probed(self, cert_mock, http_mock, surface_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{
            "IP": "198.51.100.5", "Port": 80, "Protocol": "tcp",
            "Service": "http", "PTR_names_for_IP": "outside.example",
        }]
        self.assertEqual(findings.collect_findings(rows, networks), [])
        http_mock.assert_not_called()
        cert_mock.assert_not_called()
        surface_mock.assert_not_called()

    @patch.object(findings, "probe_web_surface", return_value=[])
    @patch.object(
        findings, "fetch_http",
        return_value={"status": 200, "headers": {"Content-Type": "text/html"},
                      "body": "<html>ok</html>"},
    )
    def test_in_scope_http_endpoint_is_probed(self, http_mock, surface_mock):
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
        surface_mock.assert_called_once_with("192.0.2.10", 80, False, "app.example")

    @patch.object(findings, "probe_web_surface", return_value=[])
    @patch.object(
        findings, "fetch_http",
        return_value={"status": 200, "headers": {"Content-Type": "text/html"},
                      "body": "<html>ok</html>"},
    )
    def test_web_surface_probes_can_be_disabled(self, http_mock, surface_mock):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{
            "IP": "192.0.2.10", "Port": 80, "Protocol": "tcp",
            "Service": "http", "PTR_names_for_IP": "app.example",
        }]
        findings.collect_findings(rows, networks, web_probes=False)
        http_mock.assert_called_once()
        surface_mock.assert_not_called()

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
        return_value=(
            401,
            {
                "error": {
                    "type": "security_exception",
                    "reason": "unable to authenticate user [] for REST request [/]",
                    "header": {
                        "WWW-Authenticate": 'Basic realm="security" charset="UTF-8"'
                    },
                },
                "status": 401,
            },
            '{"error": {"type": "security_exception"}}',
        ),
    )
    def test_elasticsearch_authentication_is_reported_as_info(self, _):
        result = findings.probe_service("192.0.2.10", 9200, ["elasticsearch"])
        self.assertEqual(
            result[0]["Finding"], "Elasticsearch API requires authentication"
        )
        self.assertEqual(result[0]["Severity"], "Info")
        self.assertIn("401", result[0]["Evidence"])

    @patch.object(
        findings, "_http_json_probe",
        side_effect=[(None, None, ""), (403, {"message": "forbidden"}, "forbidden")],
    )
    def test_elasticsearch_https_fallback_is_used(self, probe_mock):
        result = findings.probe_service("192.0.2.10", 9200, ["elasticsearch"])
        self.assertEqual(probe_mock.call_count, 2)
        self.assertEqual(result, [])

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


    def test_ssh_service_token_has_no_exposure_finding(self):
        row = {"Port": "22", "Service": "ssh"}
        self.assertEqual(findings.service_tokens(row), ["ssh"])
        self.assertEqual(findings.risky_service_findings(row), [])


class ProtocolAuditTests(unittest.TestCase):
    def test_ssh_legacy_algorithms_are_flagged(self):
        info = {
            "banner": "SSH-2.0-OpenSSH_7.4",
            "kex": ["curve25519-sha256", "diffie-hellman-group1-sha1"],
            "host_keys": ["rsa-sha2-512", "ssh-rsa"],
            "ciphers": ["aes256-ctr", "3des-cbc"],
            "macs": ["hmac-sha2-256", "hmac-md5"],
        }
        result = findings.analyze_ssh_algorithms(info)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Finding"], "SSH offers legacy algorithms")
        self.assertEqual(result[0]["Severity"], "Medium")
        for needle in ("diffie-hellman-group1-sha1", "ssh-rsa", "3des-cbc", "hmac-md5"):
            self.assertIn(needle, result[0]["Evidence"])

    def test_ssh_modern_algorithms_are_clean(self):
        info = {
            "banner": "SSH-2.0-OpenSSH_9.8",
            "kex": ["curve25519-sha256"],
            "host_keys": ["ssh-ed25519", "rsa-sha2-512"],
            "ciphers": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
            "macs": ["hmac-sha2-256-etm@openssh.com"],
        }
        self.assertEqual(findings.analyze_ssh_algorithms(info), [])

    @patch.object(findings, "_ssh_kex_info")
    def test_ssh_probe_via_probe_service(self, kex_mock):
        kex_mock.return_value = {
            "banner": "SSH-2.0-test",
            "kex": ["diffie-hellman-group14-sha1"],
            "host_keys": ["rsa-sha2-256"],
            "ciphers": ["aes128-ctr"],
            "macs": ["hmac-sha2-256"],
        }
        result = findings.probe_service("192.0.2.10", 22, ["ssh"])
        self.assertEqual(result[0]["Finding"], "SSH offers legacy algorithms")

    def test_smb_signing_not_required_is_medium(self):
        result = findings.analyze_smb_signing({
            "dialect": "3.0.2", "signing_enabled": True, "signing_required": False,
        })
        self.assertEqual(result[0]["Finding"], "SMB signing not required")
        self.assertEqual(result[0]["Severity"], "Medium")
        self.assertIn("SMB 3.0.2", result[0]["Evidence"])

    def test_smb_signing_disabled_is_high(self):
        result = findings.analyze_smb_signing({
            "dialect": "2.1", "signing_enabled": False, "signing_required": False,
        })
        self.assertEqual(result[0]["Finding"], "SMB signing disabled")
        self.assertEqual(result[0]["Severity"], "High")

    def test_smb_signing_required_is_clean(self):
        self.assertEqual(findings.analyze_smb_signing({
            "dialect": "3.1.1", "signing_enabled": True, "signing_required": True,
        }), [])

    @patch.object(findings, "_smb2_negotiate_info",
                  return_value={"dialect": "3.0.2", "signing_enabled": True,
                                "signing_required": False})
    def test_smb_probe_only_on_port_445(self, smb_mock):
        result = findings.probe_service("192.0.2.10", 445, ["smb"])
        self.assertEqual(result[0]["Finding"], "SMB signing not required")
        self.assertEqual(findings.probe_service("192.0.2.10", 139, ["smb"]), [])
        smb_mock.assert_called_once()

    def test_smb2_negotiate_packet_header(self):
        packet = findings._smb2_negotiate_packet()
        self.assertEqual(packet[4:8], b"\xfeSMB")
        self.assertEqual(int.from_bytes(packet[:4], "big"), len(packet) - 4)
        self.assertEqual(int.from_bytes(packet[8:10], "little"), 64)


if __name__ == "__main__":
    unittest.main()
