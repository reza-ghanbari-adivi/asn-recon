"""Tests for the NVD CPE/version CVE matcher."""

import ipaddress
import tempfile
import unittest
import urllib.parse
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
        self.assertEqual(
            nvd_match.product_cpe("Microsoft Exchange Server", "2003"),
            ("microsoft", "exchange_server", "2003"),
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


def _payload(cve_id="CVE-2024-0001", severity="HIGH", score=8.1, status="Analyzed",
             configurations=None):
    cve = {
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
    }
    if configurations is not None:
        cve["configurations"] = configurations
    return {"vulnerabilities": [{"cve": cve}]}


def _config(*matches):
    return [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]


class ParseTests(unittest.TestCase):
    def test_parse_cve_flattens_metrics(self):
        entry = nvd_match.parse_cve(_payload()["vulnerabilities"][0])
        self.assertEqual(entry["CVE"], "CVE-2024-0001")
        self.assertEqual(entry["Severity"], "High")
        self.assertEqual(entry["CVSS"], "8.1")
        self.assertEqual(entry["CWE"], "CWE-79")
        self.assertIn("example.test", entry["Reference"])

    def test_parse_cve_reads_cvss_v40(self):
        vulnerability = _payload(severity="CRITICAL", score=9.8)["vulnerabilities"][0]
        vulnerability["cve"]["metrics"] = {
            "cvssMetricV40": [{
                "type": "Primary",
                "cvssData": {
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N",
                },
            }],
        }
        entry = nvd_match.parse_cve(vulnerability)
        self.assertEqual(entry["Severity"], "Critical")
        self.assertEqual(entry["CVSS"], "9.8")
        self.assertIn("CVSS:4.0", entry["CVSS_Vector"])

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

    def test_product_level_fallback_marks_rows_unverified(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "Microsoft IIS httpd",
                 "Version": "10.0"}]
        original_cpe = nvd_match.fetch_cpe
        original_product = nvd_match.fetch_product
        nvd_match.fetch_cpe = lambda *args, **kwargs: {"vulnerabilities": []}
        nvd_match.fetch_product = lambda *args, **kwargs: _payload()
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original_cpe)
        self.addCleanup(setattr, nvd_match, "fetch_product", original_product)

        results = nvd_match.match_versions(rows, networks, cache_path=None)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["Version_Matched"], "no")
        self.assertEqual(results[0]["Evidence_Level"], "product")
        self.assertIn("product-level fallback", results[0]["Coverage_Note"])

    def test_product_level_fallback_can_be_disabled(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "Microsoft IIS httpd",
                 "Version": "10.0"}]
        original_cpe = nvd_match.fetch_cpe
        original_product = nvd_match.fetch_product

        def fail(*args, **kwargs):  # noqa: ARG001
            raise AssertionError("product-level query should be skipped")

        nvd_match.fetch_cpe = lambda *args, **kwargs: {"vulnerabilities": []}
        nvd_match.fetch_product = fail
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original_cpe)
        self.addCleanup(setattr, nvd_match, "fetch_product", original_product)

        results = nvd_match.match_versions(
            rows, networks, cache_path=None, include_product_level=False
        )
        self.assertEqual(results, [])

    def test_exact_match_does_not_query_product_fallback(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "80", "Protocol": "tcp",
                 "Service": "http", "Product": "Apache Tomcat", "Version": "9.0.91"}]
        original_cpe = nvd_match.fetch_cpe
        original_product = nvd_match.fetch_product

        def fail(*args, **kwargs):  # noqa: ARG001
            raise AssertionError("fallback should not run when version matches")

        nvd_match.fetch_cpe = lambda *args, **kwargs: _payload()
        nvd_match.fetch_product = fail
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original_cpe)
        self.addCleanup(setattr, nvd_match, "fetch_product", original_product)

        results = nvd_match.match_versions(rows, networks, cache_path=None)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["Version_Matched"], "yes")

    def test_product_queries_are_cached_and_paginated(self):
        calls = []

        def fake_get(url, api_key=None, timeout=30):  # noqa: ARG001
            calls.append(url)
            start = int(urllib.parse.parse_qs(
                urllib.parse.urlparse(url).query
            ).get("startIndex", ["0"])[0])
            cve = "CVE-2024-0001" if start == 0 else "CVE-2024-0002"
            return {
                "totalResults": 2, "resultsPerPage": 1,
                "vulnerabilities": _payload(cve)["vulnerabilities"],
            }

        original_get = nvd_match._api_get
        nvd_match._api_get = fake_get
        self.addCleanup(setattr, nvd_match, "_api_get", original_get)
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "cache.json"
            first = nvd_match.fetch_product(
                "cpe:2.3:a:example:widget", api_key="k", cache_path=cache_path,
                sleep=lambda _: None,
            )
            self.assertEqual(len(first["vulnerabilities"]), 2)
            self.assertIn("virtualMatchString=", calls[0].replace("%3A", ":"))
            self.assertEqual(len(calls), 2)
            again = nvd_match.fetch_product(
                "cpe:2.3:a:example:widget", api_key="k", cache_path=cache_path,
                sleep=lambda _: None,
            )
            self.assertEqual(len(again["vulnerabilities"]), 2)
            self.assertEqual(len(calls), 2)  # second call served from cache

    def test_coverage_targets_classifies_gaps(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "192.0.2.11", "Product": "nginx", "Version": ""},
            {"IP": "192.0.2.12", "Product": "Mystery Daemon", "Version": "1.0"},
            {"IP": "192.0.2.13", "Product": "Microsoft HTTPAPI httpd", "Version": "2.0"},
            {"IP": "192.0.2.14", "Product": "", "Version": ""},
            {"IP": "198.51.100.9", "Product": "Apache Tomcat", "Version": "9.0.91"},
        ]
        matches = [
            {"IP": "192.0.2.10", "Product": "Apache Tomcat", "Version": "9.0.91",
             "CVE": "CVE-2024-0001", "Evidence_Level": "version"},
            {"IP": "198.51.100.9", "Product": "Apache Tomcat", "Version": "9.0.91",
             "CVE": "CVE-2024-9999", "Evidence_Level": "version"},
        ]
        coverage = {item["product"]: item for item in nvd_match.coverage_targets(
            rows, networks, matches=matches
        )}
        self.assertEqual(coverage["Apache Tomcat"]["status"], "queried_by_version")
        # Out-of-scope rows are not counted.
        self.assertEqual(coverage["Apache Tomcat"]["endpoints"], 1)
        self.assertEqual(coverage["Apache Tomcat"]["version_cve_count"], 1)
        self.assertEqual(coverage["nginx"]["status"], "version_not_exposed")
        self.assertTrue(coverage["nginx"]["cpe_known"])
        self.assertEqual(coverage["Mystery Daemon"]["status"], "no_cpe_mapping")
        self.assertEqual(coverage["Microsoft HTTPAPI httpd"]["status"], "no_cpe_mapping")
        self.assertIn("Windows OS CPE", coverage["Microsoft HTTPAPI httpd"]["note"])
        self.assertEqual(coverage[""]["status"], "product_not_detected")


class RangeCheckTests(unittest.TestCase):
    def test_compare_versions(self):
        self.assertLess(nvd_match.compare_versions("1.27.0", "1.27.4"), 0)
        self.assertGreater(nvd_match.compare_versions("10.0", "8.5"), 0)
        self.assertEqual(nvd_match.compare_versions("1.27", "1.27.0"), 0)
        self.assertEqual(nvd_match.compare_versions("v1.2", "1.2"), 0)
        self.assertIsNone(nvd_match.compare_versions("", "1.0"))
        self.assertIsNone(nvd_match.compare_versions("-", "1.0"))

    def test_evaluate_version_range(self):
        bounded = [{
            "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "versionStartIncluding": "1.1.3",
            "versionEndIncluding": "1.22.0",
        }]
        self.assertEqual(
            nvd_match.evaluate_version_range(
                bounded, "f5", "nginx", "1.16.1"
            ),
            "in_range",
        )
        self.assertEqual(
            nvd_match.evaluate_version_range(
                bounded, "f5", "nginx", "1.31.8"
            ),
            "out_of_range",
        )
        unversioned = [{
            "criteria": "cpe:2.3:a:microsoft:asp.net:-:*:*:*:*:*:*:*",
            "vulnerable": True,
        }]
        self.assertEqual(
            nvd_match.evaluate_version_range(
                unversioned, "microsoft", "asp.net", "4.0.30319"
            ),
            "unknown",
        )
        platform_only = [{
            "criteria": "cpe:2.3:a:microsoft:internet_information_services:-:*:*:*:*:*:*:*",
            "vulnerable": False,
        }]
        self.assertEqual(
            nvd_match.evaluate_version_range(
                platform_only, "microsoft", "internet_information_services", "10.0"
            ),
            "not_applicable",
        )
        exact = [{
            "criteria": "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*",
            "vulnerable": True,
        }]
        self.assertEqual(
            nvd_match.evaluate_version_range(exact, "apache", "tomcat", "9.0.91"),
            "in_range",
        )
        self.assertEqual(
            nvd_match.evaluate_version_range(exact, "apache", "tomcat", "9.0.90"),
            "out_of_range",
        )

    def test_product_level_fallback_marks_range_check(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "Microsoft IIS httpd",
                 "Version": "10.0"}]
        configurations = _config({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:microsoft:internet_information_services:6.0:*:*:*:*:*:*:*",
        })
        original_cpe = nvd_match.fetch_cpe
        original_product = nvd_match.fetch_product
        nvd_match.fetch_cpe = lambda *args, **kwargs: {"vulnerabilities": []}
        nvd_match.fetch_product = lambda *args, **kwargs: _payload(
            configurations=configurations
        )
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original_cpe)
        self.addCleanup(setattr, nvd_match, "fetch_product", original_product)

        results = nvd_match.match_versions(rows, networks, cache_path=None)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["Version_Range_Check"], "out_of_range")
        self.assertIn("exclude the detected version", results[0]["Coverage_Note"])

    def test_product_level_fallback_marks_in_range(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "nginx", "Version": "1.16.1"}]
        configurations = _config({
            "vulnerable": True,
            "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.1.3",
            "versionEndIncluding": "1.22.0",
        })
        original_cpe = nvd_match.fetch_cpe
        original_product = nvd_match.fetch_product
        nvd_match.fetch_cpe = lambda *args, **kwargs: {"vulnerabilities": []}
        nvd_match.fetch_product = lambda *args, **kwargs: _payload(
            configurations=configurations
        )
        self.addCleanup(setattr, nvd_match, "fetch_cpe", original_cpe)
        self.addCleanup(setattr, nvd_match, "fetch_product", original_product)

        results = nvd_match.match_versions(rows, networks, cache_path=None)
        statuses = {row["Version_Range_Check"] for row in results}
        self.assertIn("in_range", statuses)
        self.assertTrue(all(row["Evidence_Level"] == "product" for row in results))

    def test_coverage_counts_range_buckets(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Product": "Microsoft IIS httpd",
                 "Version": "10.0"}]
        matches = [
            {"IP": "192.0.2.10", "Product": "Microsoft IIS httpd",
             "Version": "10.0", "CVE": "CVE-2024-0001",
             "Evidence_Level": "product", "Version_Range_Check": "out_of_range"},
            {"IP": "192.0.2.10", "Product": "Microsoft IIS httpd",
             "Version": "10.0", "CVE": "CVE-2024-0002",
             "Evidence_Level": "product", "Version_Range_Check": "unknown"},
        ]
        item = nvd_match.coverage_targets(rows, networks, matches=matches)[0]
        self.assertEqual(item["product_cve_count"], 2)
        self.assertEqual(item["product_review_count"], 1)
        self.assertEqual(item["product_ruled_out_count"], 1)
        self.assertIn("1 in range/undetermined", item["note"])
        self.assertIn("1 out of range", item["note"])


if __name__ == "__main__":
    unittest.main()
