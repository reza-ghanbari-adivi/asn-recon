"""Tests for the NVD CPE/version CVE matcher."""

import ipaddress
import tempfile
import unittest
from pathlib import Path

from src import nvd_match


class VersionTests(unittest.TestCase):
    def test_normalize_version_strips_leading_zeros(self):
        self.assertEqual(nvd_match.normalize_version("5.7.00"), "5.7.0")
        self.assertEqual(nvd_match.normalize_version("9.0.91"), "9.0.91")
        self.assertEqual(nvd_match.normalize_version("v1.27.0"), "1.27.0")
        self.assertEqual(nvd_match.normalize_version("1.16.1 "), "1.16.1")
        self.assertEqual(nvd_match.normalize_version(""), "")

    def test_product_cpe_mapping(self):
        self.assertEqual(
            nvd_match.product_cpe("Apache Tomcat", "9.0.91"),
            ("apache", "tomcat", "9.0.91"),
        )
        self.assertEqual(
            nvd_match.product_cpe("Microsoft IIS httpd", "10.0"),
            ("microsoft", "internet_information_services", "10.0"),
        )
        self.assertEqual(
            nvd_match.product_cpe("nginx", "1.27.0"), ("f5", "nginx", "1.27.0")
        )
        self.assertIn(
            ("nginx", "nginx", "1.27.0"),
            nvd_match.product_cpes("nginx", "1.27.0"),
        )
        self.assertIsNone(nvd_match.product_cpe("Some Unknown Daemon", "1.0"))
        self.assertIsNone(nvd_match.product_cpe("Apache Tomcat", ""))
        self.assertEqual(
            nvd_match.build_cpe("apache", "tomcat", "9.0.91"),
            "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*",
        )

    def test_collect_targets_is_in_scope_and_deduped(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "80", "Product": "Apache Tomcat",
             "Version": "9.0.91"},
            {"IP": "192.0.2.11", "Port": "80", "Product": "Apache Tomcat",
             "Version": "9.0.91"},
            {"IP": "198.51.100.9", "Port": "80", "Product": "Apache Tomcat",
             "Version": "9.0.91"},
            {"IP": "192.0.2.10", "Port": "22", "Product": "OpenSSH",
             "Version": "7.5"},
        ]
        targets = nvd_match.collect_targets(rows, networks)
        self.assertEqual(len(targets), 2)
        self.assertEqual(
            {target["cpe"] for target in targets},
            {
                "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*",
                "cpe:2.3:a:openbsd:openssh:7.5:*:*:*:*:*:*:*",
            },
        )


def _payload(cve_id="CVE-2024-0001", severity="HIGH", score=8.1, status="Analyzed"):
    return {
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "vulnStatus": status,
                "published": "2024-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Example description."}],
                "metrics": {
                    "cvssMetricV31": [{
                        "type": "Primary",
                        "cvssData": {
                            "baseScore": score,
                            "baseSeverity": severity,
                            "vectorString": "CVSS:3.1/AV:N/AC:L",
                        },
                    }],
                },
                "weaknesses": [{
                    "description": [{"lang": "en", "value": "CWE-79"}],
                }],
                "references": [{"url": "https://example.test/advisory"}],
            },
        }],
    }


class ParseTests(unittest.TestCase):
    def test_parse_cve_flattens_metrics(self):
        entry = nvd_match.parse_cve(_payload()["vulnerabilities"][0])
        self.assertEqual(entry["CVE"], "CVE-2024-0001")
        self.assertEqual(entry["Severity"], "High")
        self.assertEqual(entry["CVSS"], "8.1")
        self.assertEqual(entry["CWE"], "CWE-79")
        self.assertIn("example.test", entry["Reference"])

    def test_load_kev_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kev.csv"
            path.write_text(
                "cveID,vendorProject\nCVE-2024-0001,Example\n", encoding="utf-8"
            )
            self.assertEqual(nvd_match.load_kev_ids(path), {"CVE-2024-0001"})


class MatchTests(unittest.TestCase):
    def test_match_versions_flags_kev_and_dedupes(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "80", "Protocol": "tcp",
             "Service": "http", "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
             "Service": "https", "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "198.51.100.9", "Port": "80", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
        ]
        original = nvd_match.fetch_cpe
        nvd_match.fetch_cpe = lambda *args, **kwargs: _payload()  # noqa: ARG005
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original)

        results = nvd_match.match_versions(
            rows, networks, kev_ids={"CVE-2024-0001"},
            cache_path=None,
        )
        self.assertEqual(len(results), 2)
        self.assertTrue(all(row["KEV"] == "Yes" for row in results))
        self.assertEqual({row["Port"] for row in results}, {"80", "443"})
        self.assertTrue(all(row["Evidence_Level"] == "version" for row in results))

    def test_summarize(self):
        rows = [
            {"CVE": "CVE-2024-0001", "Severity": "High", "IP": "192.0.2.10"},
            {"CVE": "CVE-2024-0001", "Severity": "High", "IP": "192.0.2.11"},
            {"CVE": "CVE-2024-0002", "Severity": "Medium", "IP": "192.0.2.10"},
        ]
        unique, by_severity, by_ip = nvd_match.summarize(rows)
        self.assertEqual(len(unique), 2)
        self.assertEqual(by_severity["High"], 2)
        self.assertEqual(by_ip["192.0.2.10"], {"CVE-2024-0001", "CVE-2024-0002"})


if __name__ == "__main__":
    unittest.main()
