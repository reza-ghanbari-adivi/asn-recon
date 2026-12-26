import csv
import ipaddress
import json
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


def blank_match(cve, port=80):
    return {
        "IP": "192.0.2.10", "Port": port, "CVE": cve,
        "Severity": "", "CVSS": "", "CVSS_Vector": "", "Severity_Source": "",
    }


class SeverityEnrichmentTests(unittest.TestCase):
    def test_severity_from_score(self):
        self.assertEqual(vuln_match.severity_from_score("9.8"), "Critical")
        self.assertEqual(vuln_match.severity_from_score(7.0), "High")
        self.assertEqual(vuln_match.severity_from_score(4.0), "Medium")
        self.assertEqual(vuln_match.severity_from_score("0.1"), "Low")
        self.assertEqual(vuln_match.severity_from_score(""), "")

    def test_parse_nvd_cve_prefers_primary_v31(self):
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2025-24813",
            "published": "2025-03-10T15:15:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "es", "value": "texto"},
                {"lang": "en", "value": "Apache Tomcat remote code execution via partial PUT."},
            ],
            "weaknesses": [{"description": [
                {"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "NVD-CWE-noinfo"},
            ]}],
            "references": [{"url": "https://tomcat.apache.org/security.html"},
                           {"url": "https://nvd.nist.gov/vuln/detail/CVE-2025-24813"}],
            "metrics": {
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 8.0, "baseSeverity": "HIGH"}},
                {"type": "Primary", "cvssData": {
                    "baseScore": 9.8, "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }},
            ]
        }}}]}
        metrics = vuln_match.parse_nvd_cve(payload)
        self.assertEqual(metrics["cvss"], 9.8)
        self.assertEqual(metrics["severity"], "Critical")
        self.assertEqual(metrics["source"], "NVD")
        self.assertIn("CVSS:3.1", metrics["cvss_vector"])
        self.assertEqual(metrics["published"], "2025-03-10")
        self.assertEqual(metrics["cwe"], "CWE-502")
        self.assertIn("partial PUT", metrics["description"])
        self.assertEqual(len(metrics["references"]), 2)
        self.assertEqual(metrics["status"], "Analyzed")

    def test_parse_nvd_cve_without_metrics(self):
        self.assertIsNone(vuln_match.parse_nvd_cve({}))
        self.assertIsNone(vuln_match.parse_nvd_cve({"vulnerabilities": [{"cve": {}}]}))

    def test_enrich_uses_cache_fetches_missing_and_saves(self):
        with tempfile.TemporaryDirectory() as directory:
            cache_path = Path(directory) / "nvd.json"
            cache_path.write_text(
                json.dumps({"CVE-1": {
                    "cvss": 9.8, "cvss_vector": "CVSS:3.1/X",
                    "severity": "Critical", "source": "NVD",
                    "description": "cached description",
                }}),
                encoding="utf-8",
            )
            matches = [blank_match("CVE-1"), blank_match("CVE-1", 443), blank_match("CVE-2")]
            fetched = []

            def fake_fetch(cve, timeout=25, api_key=None):
                fetched.append((cve, api_key))
                return {
                    "cvss": 7.5, "cvss_vector": "CVSS:3.1/Y",
                    "severity": "High", "source": "NVD",
                }

            with patch.object(vuln_match, "fetch_nvd_cve", side_effect=fake_fetch):
                result = vuln_match.enrich_matches_with_nvd(
                    matches, cache_path=cache_path, api_key="KEY",
                    min_interval=0, sleep=lambda seconds: None,
                )

            self.assertEqual(fetched, [("CVE-2", "KEY")])
            self.assertEqual([m["Severity"] for m in result], ["Critical", "Critical", "High"])
            self.assertEqual([m["CVSS"] for m in result], [9.8, 9.8, 7.5])
            self.assertEqual(result[0]["Severity_Source"], "NVD")
            self.assertEqual(result[2]["CVSS_Vector"], "CVSS:3.1/Y")
            saved = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertIn("CVE-2", saved)

    def test_enrich_skips_fetch_when_csv_has_cvss_and_severity(self):
        matches = [blank_match("CVE-1")]
        matches[0].update({"Severity": "High", "CVSS": "8.1", "Severity_Source": "CSV"})
        with patch.object(vuln_match, "fetch_nvd_cve") as fetch:
            result = vuln_match.enrich_matches_with_nvd(matches)
        fetch.assert_not_called()
        self.assertEqual(result[0]["Severity_Source"], "CSV")

    def test_fetch_failure_keeps_existing_values(self):
        matches = [blank_match("CVE-1")]
        with patch.object(vuln_match, "fetch_nvd_cve", side_effect=OSError("offline")):
            result = vuln_match.enrich_matches_with_nvd(matches, min_interval=0)
        self.assertEqual(result[0]["Severity"], "")
        self.assertEqual(result[0]["CVE"], "CVE-1")

    def test_enrich_fills_details_from_nvd(self):
        with tempfile.TemporaryDirectory() as directory:
            cache_path = Path(directory) / "nvd.json"
            matches = [blank_match("CVE-2025-24813")]
            matches[0].update({"Description": "", "CWE": "", "Reference": "", "Published": ""})
            payload = {"cvss": 9.8, "cvss_vector": "CVSS:3.1/X", "severity": "Critical",
                       "description": "Tomcat RCE", "cwe": "CWE-502",
                       "references": ["https://tomcat.apache.org/security.html"],
                       "published": "2025-03-10", "source": "NVD"}
            with patch.object(vuln_match, "fetch_nvd_cve", return_value=payload):
                result = vuln_match.enrich_matches_with_nvd(
                    matches, cache_path=cache_path, min_interval=0,
                )
            row = result[0]
            self.assertEqual(row["Description"], "Tomcat RCE")
            self.assertEqual(row["CWE"], "CWE-502")
            self.assertEqual(row["Reference"], "https://tomcat.apache.org/security.html")
            self.assertEqual(row["Published"], "2025-03-10")
            self.assertEqual(row["Severity"], "Critical")

    def test_reference_falls_back_to_nvd_detail_page(self):
        matches = [blank_match("CVE-2025-24813")]
        matches[0].update({"Description": "", "CWE": "", "Reference": "", "Published": ""})
        with patch.object(vuln_match, "fetch_nvd_cve", return_value={
            "cvss": 9.8, "severity": "Critical", "references": [],
        }):
            result = vuln_match.enrich_matches_with_nvd(matches, min_interval=0)
        self.assertEqual(
            result[0]["Reference"], "https://nvd.nist.gov/vuln/detail/CVE-2025-24813"
        )

    def test_kev_notes_become_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            kev = Path(directory) / "kev.csv"
            write_csv(kev, KEV_HEADER, [[
                "CVE-2025-24813", "Apache", "Tomcat", "Apache Tomcat RCE", "2025-03-25",
                "Tomcat partial PUT RCE", "Apply updates", "2025-04-15", "Known", "",
                "https://nvd.nist.gov/vuln/detail/CVE-2025-24813", "CWE-502",
            ]])
            records = vuln_match.load_vulnerability_records(kev)
            rows = [{"IP": "192.0.2.10", "Port": 8080, "Service": "http",
                     "Product": "Apache Tomcat", "Version": "9.0.91"}]
            results = vuln_match.match_vulnerabilities(
                rows, [ipaddress.ip_network("192.0.2.0/24")], records
            )
        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["Reference"], "https://nvd.nist.gov/vuln/detail/CVE-2025-24813"
        )
        self.assertEqual(results[0]["Due_Date"], "2025-04-15")
        self.assertEqual(results[0]["Ransomware_Use"], "Known")

    def test_sort_matches_by_severity(self):
        matches = [
            {"IP": "192.0.2.10", "Port": 80, "CVE": "CVE-1", "Severity": "High", "Confidence": "High"},
            {"IP": "192.0.2.10", "Port": 443, "CVE": "CVE-2", "Severity": "Critical", "Confidence": "High"},
            {"IP": "192.0.2.11", "Port": 80, "CVE": "CVE-3", "Severity": "", "Confidence": "High"},
        ]
        ordered = vuln_match.sort_matches(matches)
        self.assertEqual([(e["CVE"], e["Severity"]) for e in ordered], [
            ("CVE-2", "Critical"), ("CVE-1", "High"), ("CVE-3", ""),
        ])


    def test_tech_hints_are_extracted_from_findings(self):
        findings = [
            {"IP": "192.0.2.10", "Port": "443", "Category": "Information disclosure",
             "Finding": "Server banner discloses software",
             "Evidence": "server: Microsoft-IIS/10.0; x-powered-by: ASP.NET; x-aspnet-version: 4.0.30319"},
            {"IP": "192.0.2.10", "Port": "80", "Category": "HTTP configuration",
             "Finding": "Missing HTTP security headers", "Evidence": "Missing: CSP"},
        ]
        self.assertEqual(
            vuln_match.web_tech_hints(findings),
            {("192.0.2.10", "443"): {"iis", "asp.net"}},
        )


class IisDotNetMatchingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.kev = self.dir / "kev.csv"
        write_csv(self.kev, KEV_HEADER, [
            ["CVE-2026-142748", "Microsoft", ".NET Framework",
             "Microsoft .NET Framework Code Injection Vulnerability", "2026-12-09",
             "ASP.NET dynamic compilation pipeline code injection.", "Apply updates",
             "2026-12-30", "Known", "", "", "CWE-94"],
            ["CVE-2026-105519", "Microsoft", "Windows",
             "Microsoft Windows Improper Resolution of Path Equivalence Vulnerability",
             "2026-12-10",
             "Microsoft Windows Internet Information Services (IIS) path equivalence; "
             "requires ASP.NET Forms authentication.", "Apply updates", "2026-12-31",
             "Unknown", "", "", "CWE-41"],
            ["CVE-2024-29059", "Microsoft", ".NET Framework",
             "Microsoft .NET Framework Information Disclosure Vulnerability", "2025-02-04",
             ".NET Framework ObjRef URI information disclosure.", "Apply updates",
             "2025-02-25", "Unknown", "", "", "CWE-209"],
            ["CVE-2017-7269", "Microsoft", "Internet Information Services (IIS)",
             "IIS WebDAV RCE", "2017-03-27", "IIS 6.0 WebDAV buffer overflow.",
             "Apply updates", "2017-04-17", "Unknown", "", "", "CWE-119"],
            ["CVE-2019-18935", "Progress", "Telerik UI for ASP.NET AJAX",
             "Telerik RCE", "2019-12-10", "Telerik deserialization.", "Apply updates",
             "2019-12-31", "Unknown", "", "", "CWE-502"],
        ])
        self.records = vuln_match.load_vulnerability_records(self.kev)
        self.networks = [ipaddress.ip_network("192.0.2.0/24")]

    def test_iis_with_aspnet_headers_matches_dotnet_and_iis_kev_entries(self):
        rows = [{"IP": "192.0.2.10", "Port": 443, "Service": "http",
                 "Product": "Microsoft IIS httpd", "Version": "10.0"}]
        hints = {("192.0.2.10", "443"): {"iis", "asp.net"}}
        results = vuln_match.match_vulnerabilities(
            rows, self.networks, self.records, tech_hints=hints
        )
        by_cve = {entry["CVE"]: entry for entry in results}
        self.assertEqual(
            sorted(by_cve),
            ["CVE-2017-7269", "CVE-2024-29059", "CVE-2026-105519", "CVE-2026-142748"],
        )
        self.assertNotIn("CVE-2019-18935", by_cve)
        self.assertEqual(by_cve["CVE-2026-142748"]["Confidence"], "Medium")
        self.assertIn("ASP.NET", by_cve["CVE-2026-142748"]["Match_Basis"])
        self.assertEqual(by_cve["CVE-2026-105519"]["Confidence"], "Medium")
        self.assertIn("advisory description", by_cve["CVE-2026-105519"]["Match_Basis"])

    def test_aspnet_product_matches_dotnet_family_and_generic_iis(self):
        rows = [{"IP": "192.0.2.11", "Port": 443, "Service": "http",
                 "Product": "ASP.NET", "Version": "4.0.30319"}]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        by_cve = {entry["CVE"]: entry for entry in results}
        self.assertIn("CVE-2026-142748", by_cve)
        self.assertIn("CVE-2024-29059", by_cve)
        self.assertEqual(by_cve["CVE-2026-105519"]["Confidence"], "Low")
        self.assertNotIn("CVE-2019-18935", by_cve)

    def test_iis_without_aspnet_does_not_get_dotnet_family_matches(self):
        rows = [{"IP": "192.0.2.12", "Port": 443, "Service": "http",
                 "Product": "Microsoft IIS httpd", "Version": "8.5"}]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        cves = sorted(entry["CVE"] for entry in results)
        self.assertEqual(cves, ["CVE-2017-7269", "CVE-2026-105519"])

    def test_out_of_scope_never_matches_via_tech_hints(self):
        rows = [
            {"IP": "198.51.100.9", "Port": 443, "Service": "http",
             "Product": "Microsoft IIS httpd", "Version": "10.0"},
            {"IP": "192.0.2.13", "Port": 443, "Service": "http",
             "Product": "nginx", "Version": "1.24.0"},
        ]
        hints = {("198.51.100.9", "443"): {"iis", "asp.net"}}
        results = vuln_match.match_vulnerabilities(
            rows, self.networks, self.records, tech_hints=hints
        )
        self.assertEqual(results, [])


class ApplicabilityGatingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.kev = self.dir / "kev.csv"
        write_csv(self.kev, KEV_HEADER, [
            ["CVE-2016-8735", "Apache", "Tomcat",
             "Apache Tomcat Remote Code Execution Vulnerability", "2021-11-03",
             "Tomcat JMX RCE before 9.0.0.M12", "Apply updates", "2021-11-24",
             "Unknown", "", "", "CWE-502"],
            ["CVE-2025-24813", "Apache", "Tomcat", "Apache Tomcat RCE",
             "2025-03-25", "Tomcat partial PUT RCE", "Apply updates", "2025-04-15",
             "Known", "", "", "CWE-502"],
            ["CVE-2017-7269", "Microsoft", "Internet Information Services (IIS)",
             "IIS WebDAV RCE", "2017-03-27", "IIS 6.0 WebDAV buffer overflow",
             "Apply updates", "2017-04-17", "Unknown", "", "", "CWE-119"],
        ])
        self.records = vuln_match.load_vulnerability_records(self.kev)
        self.networks = [ipaddress.ip_network("192.0.2.0/24")]

    def test_fixed_tomcat_cve_is_excluded_and_kept_for_audit(self):
        rows = [{"IP": "192.0.2.10", "Port": 80, "Service": "http",
                 "Product": "Apache Tomcat", "Version": "9.0.91"}]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        by_cve = {entry["CVE"]: entry for entry in results}
        self.assertEqual(by_cve["CVE-2016-8735"]["Applicability"], "Not applicable")
        self.assertIn(
            "outside the affected version range",
            by_cve["CVE-2016-8735"]["Applicability_Reason"],
        )
        self.assertEqual(by_cve["CVE-2025-24813"]["Applicability"], "Needs validation")
        reportable = vuln_match.reportable_matches(results)
        self.assertEqual([entry["CVE"] for entry in reportable], ["CVE-2025-24813"])
        self.assertEqual(
            [entry["CVE"] for entry in vuln_match.excluded_matches(results)],
            ["CVE-2016-8735"],
        )

    def test_version_is_inherited_from_another_endpoint_of_same_host(self):
        rows = [
            {"IP": "192.0.2.10", "Port": 80, "Service": "http",
             "Product": "Apache Tomcat", "Version": ""},
            {"IP": "192.0.2.10", "Port": 443, "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
        ]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        fixed = [entry for entry in results if entry["CVE"] == "CVE-2016-8735"]
        self.assertEqual(len(fixed), 2)
        for entry in fixed:
            self.assertEqual(entry["Applicability"], "Not applicable")

    def test_version_gated_match_records_evidence_level(self):
        rows = [{"IP": "192.0.2.10", "Port": 80, "Service": "http",
                 "Product": "Apache Tomcat", "Version": "9.0.91"}]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        entry = next(item for item in results if item["CVE"] == "CVE-2025-24813")
        self.assertEqual(entry["Evidence_Level"], "version")
        self.assertIn("Evidence_Level", vuln_match.MATCH_COLUMNS)

    def test_iis_6_only_cve_is_excluded_on_modern_iis(self):
        rows = [{"IP": "192.0.2.20", "Port": 443, "Service": "https",
                 "Product": "Microsoft IIS httpd", "Version": "10.0"}]
        results = vuln_match.match_vulnerabilities(rows, self.networks, self.records)
        entry = next(item for item in results if item["CVE"] == "CVE-2017-7269")
        self.assertEqual(entry["Applicability"], "Not applicable")
        self.assertEqual(vuln_match.reportable_matches(results), [])


if __name__ == "__main__":
    unittest.main()
