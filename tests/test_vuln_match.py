import csv
import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import vuln_match


KEV_HEADER = [
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
    "shortDescription", "requiredAction", "dueDate",
    "knownRansomwareCampaignUse", "forensicTriage", "notes", "cwes",
]

KEV_ROWS = [
    ["CVE-2025-24813", "Apache", "Tomcat", "Apache Tomcat RCE", "2025-03-25",
     "Tomcat partial PUT RCE", "Apply updates", "2025-04-15", "Known", "", "", "CWE-502"],
    ["CVE-2021-40438", "Apache", "Apache", "Apache HTTP Server SSRF", "2021-09-21",
     "mod_proxy SSRF", "Apply updates", "2021-10-07", "Unknown", "", "", "CWE-918"],
    ["CVE-2017-7269", "Microsoft", "Internet Information Services (IIS)", "IIS WebDAV RCE",
     "2017-03-27", "IIS WebDAV buffer overflow", "Apply updates", "2017-04-17",
     "Unknown", "", "", "CWE-119"],
    ["CVE-2019-18935", "Progress", "Telerik UI for ASP.NET AJAX", "Telerik RCE",
     "2019-12-10", "Telerik deserialization", "Apply updates", "2019-12-31",
     "Unknown", "", "", "CWE-502"],
]


def write_csv(path, header, rows):
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)


class VersionMatchTests(unittest.TestCase):
    def test_operators_ranges_and_wildcards(self):
        self.assertFalse(vuln_match.version_matches("9.0.91", "<=9.0.90"))
        self.assertTrue(vuln_match.version_matches("9.0.91", ">=9.0.0,<9.0.92"))
        self.assertTrue(vuln_match.version_matches("9.0.91", "9.0.x"))
        self.assertTrue(vuln_match.version_matches("9.0.91", "9.0"))
        self.assertFalse(vuln_match.version_matches("9.0.91", "9.0.0-9.0.90"))
        self.assertTrue(vuln_match.version_matches("9.0.90", "9.0.0-9.0.90"))
        self.assertTrue(vuln_match.version_matches("9.0.91", "9.1.x; 9.0.x"))
        self.assertTrue(vuln_match.version_matches("2.4.50", "<=2.4.49; 2.4.50"))
        self.assertFalse(vuln_match.version_matches("2.4.51", "<=2.4.49; 2.4.50"))

    def test_unknown_version_or_spec_returns_none(self):
        self.assertIsNone(vuln_match.version_matches("", "<=9.0.90"))
        self.assertIsNone(vuln_match.version_matches("9.0.91", "affected builds only"))
        self.assertIsNone(vuln_match.version_matches("9.0.91", ""))


class LoadAndResolveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.kev = self.dir / "kev.csv"
        write_csv(self.kev, KEV_HEADER, KEV_ROWS)

    def test_load_kev_schema(self):
        records = vuln_match.load_vulnerability_records(self.kev)
        self.assertEqual(len(records), 4)
        self.assertEqual(records[0]["cve"], "CVE-2025-24813")
        self.assertEqual(records[0]["vendor"], "Apache")
        self.assertEqual(records[0]["product"], "Tomcat")

    def test_missing_columns_raise(self):
        bad = self.dir / "bad.csv"
        write_csv(bad, ["foo", "bar"], [["1", "2"]])
        with self.assertRaises(ValueError):
            vuln_match.load_vulnerability_records(bad)

    def test_explicit_path_and_missing_path(self):
        self.assertEqual(
            vuln_match.resolve_vulnerability_csv(self.kev, state_dir=self.dir),
            self.kev,
        )
        with self.assertRaises(RuntimeError):
            vuln_match.resolve_vulnerability_csv(self.dir / "missing.csv")

    def test_uses_cached_csv_without_download(self):
        cache = self.dir / "cisa_kev.csv"
        write_csv(cache, KEV_HEADER, KEV_ROWS)
        with patch.object(vuln_match, "download_kev") as download:
            path = vuln_match.resolve_vulnerability_csv(state_dir=self.dir)
        self.assertEqual(path, cache)
        download.assert_not_called()

    def test_download_failure_falls_back_to_cache_or_raises(self):
        cache = self.dir / "cisa_kev.csv"
        write_csv(cache, KEV_HEADER, KEV_ROWS)
        with patch.object(vuln_match, "download_kev", side_effect=RuntimeError("offline")):
            path = vuln_match.resolve_vulnerability_csv(state_dir=self.dir, refresh=True)
        self.assertEqual(path, cache)

        cache.unlink()
        with patch.object(vuln_match, "download_kev", side_effect=RuntimeError("offline")):
            with self.assertRaises(RuntimeError):
                vuln_match.resolve_vulnerability_csv(state_dir=self.dir)


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.kev = self.dir / "kev.csv"
        write_csv(self.kev, KEV_HEADER, KEV_ROWS)
        self.records = vuln_match.load_vulnerability_records(self.kev)
        self.networks = [ipaddress.ip_network("192.0.2.0/24")]

    def test_only_in_scope_products_match(self):
        rows = [
            {"IP": "192.0.2.10", "Port": 8080, "Protocol": "tcp", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "192.0.2.11", "Port": 80, "Protocol": "tcp", "Service": "http",
             "Product": "Microsoft HTTPAPI httpd", "Version": "2.0"},
            {"IP": "192.0.2.12", "Port": 80, "Protocol": "tcp", "Service": "http",
             "Product": "Microsoft IIS httpd", "Version": "10.0"},
            {"IP": "192.0.2.13", "Port": 80, "Protocol": "tcp", "Service": "http",
             "Product": "ASP.NET", "Version": ""},
            {"IP": "198.51.100.5", "Port": 8080, "Protocol": "tcp", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
        ]
        results = vuln_match.match_vulnerabilities(
            rows, self.networks, self.records, source="kev.csv"
        )
        by_ip = {}
        for entry in results:
            by_ip.setdefault(entry["IP"], []).append(entry)

        self.assertNotIn("198.51.100.5", by_ip)
        self.assertEqual([e["CVE"] for e in by_ip["192.0.2.10"]], ["CVE-2025-24813"])
        self.assertEqual(by_ip["192.0.2.10"][0]["Confidence"], "High")
        self.assertEqual([e["CVE"] for e in by_ip["192.0.2.12"]], ["CVE-2017-7269"])
        self.assertNotIn("192.0.2.11", by_ip)
        self.assertNotIn("192.0.2.13", by_ip)

    def test_generic_server_products_require_matching_vendor(self):
        records = [
            {
                "cve": "CVE-2026-72529", "vendor": "TrueConf", "product": "Server",
                "name": "", "description": "", "date_added": "", "due_date": "",
                "ransomware": "", "cwes": "", "required_action": "",
                "affected_versions": "", "cvss": "", "severity": "", "reference": "",
                "_norm_product": "server", "_norm_vendor": "trueconf",
                "_tokens_product": set(), "_tokens_vendor": {"trueconf"},
            },
            {
                "cve": "CVE-2019-1068", "vendor": "Microsoft", "product": "SQL Server",
                "name": "", "description": "", "date_added": "", "due_date": "",
                "ransomware": "", "cwes": "", "required_action": "",
                "affected_versions": "", "cvss": "", "severity": "", "reference": "",
                "_norm_product": "sql server", "_norm_vendor": "microsoft",
                "_tokens_product": {"sql"}, "_tokens_vendor": {"microsoft"},
            },
            {
                "cve": "CVE-2024-38474", "vendor": "Apache", "product": "HTTP Server",
                "name": "", "description": "", "date_added": "", "due_date": "",
                "ransomware": "", "cwes": "", "required_action": "",
                "affected_versions": "", "cvss": "", "severity": "", "reference": "",
                "_norm_product": "http server", "_norm_vendor": "apache",
                "_tokens_product": set(), "_tokens_vendor": {"apache"},
            },
        ]
        rows = [
            {"IP": "192.0.2.30", "Port": 1433, "Service": "ms-sql-s",
             "Product": "Microsoft SQL Server", "Version": ""},
            {"IP": "192.0.2.31", "Port": 80, "Service": "http",
             "Product": "Apache HTTP Server", "Version": ""},
        ]
        results = vuln_match.match_vulnerabilities(rows, self.networks, records)
        by_ip = {}
        for entry in results:
            by_ip.setdefault(entry["IP"], []).append(entry["CVE"])
        self.assertEqual(by_ip.get("192.0.2.30"), ["CVE-2019-1068"])
        self.assertEqual(by_ip.get("192.0.2.31"), ["CVE-2024-38474"])

    def test_generic_csv_version_constraints(self):
        generic = self.dir / "generic.csv"
        write_csv(
            generic,
            ["cve", "vendor", "product", "affected_versions", "cvss"],
            [
                ["CVE-9000-0001", "Apache", "Tomcat", "<=9.0.80", "9.8"],
                ["CVE-9000-0002", "Apache", "Tomcat", "9.0.x", "7.5"],
            ],
        )
        records = vuln_match.load_vulnerability_records(generic)
        rows = [
            {"IP": "192.0.2.20", "Port": 8080, "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "192.0.2.21", "Port": 8080, "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.70"},
            {"IP": "192.0.2.22", "Port": 8080, "Service": "http",
             "Product": "Apache Tomcat", "Version": ""},
            {"IP": "192.0.2.23", "Port": 8080, "Service": "http",
             "Product": "Apache Tomcat", "Version": "8.5.0"},
        ]
        results = vuln_match.match_vulnerabilities(rows, self.networks, records)
        by_ip = {}
        for entry in results:
            by_ip.setdefault(entry["IP"], []).append(entry)

        self.assertEqual([e["CVE"] for e in by_ip["192.0.2.20"]], ["CVE-9000-0002"])
        self.assertEqual(by_ip["192.0.2.20"][0]["Version_Check"], "matched")
        self.assertEqual(
            sorted(e["CVE"] for e in by_ip["192.0.2.21"]),
            ["CVE-9000-0001", "CVE-9000-0002"],
        )
        self.assertEqual(
            sorted(e["CVE"] for e in by_ip["192.0.2.22"]),
            ["CVE-9000-0001", "CVE-9000-0002"],
        )
        self.assertEqual(by_ip["192.0.2.22"][0]["Version_Check"], "unknown_version")
        self.assertEqual(by_ip["192.0.2.22"][0]["Confidence"], "Medium")
        self.assertEqual([e["CVE"] for e in by_ip["192.0.2.23"]], ["CVE-9000-0001"])


if __name__ == "__main__":
    unittest.main()
