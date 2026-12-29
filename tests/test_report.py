"""Tests for the consolidated PDF attack-surface report."""

import csv
import ipaddress
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import fingerprint
from src import nuclei_scan
from src import nmap_vuln
from src import notify
from src import nvd_match
from src import report
from src import takeover
from src import cve_inventory

try:
    import reportlab  # noqa: F401
    HAS_REPORTLAB = True
except ImportError:  # pragma: no cover - dependency may be absent in some environments
    HAS_REPORTLAB = False


TAG = "AS64500_20260115_120000"
NETWORKS = [ipaddress.ip_network("192.0.2.0/24")]

SCAN_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "Extra",
    "Domain", "PTR_names_for_IP", "TLS_certificate_names_on_this_port",
]
FINDING_COLUMNS = ["IP", "Port", "Category", "Finding", "Severity", "Evidence"]
MATCH_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "CVE", "Vendor",
    "CSV_Product", "Vulnerability_Name", "Severity", "CVSS", "CVSS_Vector",
    "Severity_Source", "Date_Added", "Due_Date", "Published", "Ransomware_Use",
    "CWE", "Affected_Versions", "Version_Check", "Confidence", "Match_Basis",
    "Applicability", "Applicability_Reason", "Evidence_Level",
    "Required_Action", "Description", "Reference", "Source",
]
PORT_COLUMNS = [
    "IP", "Port", "Protocol", "Service", "Product", "Version", "Domain", "PTR",
    "TLS_certificate_names", "Severity", "Finding_count", "Findings",
    "CVE_count", "CVE_Highest_severity", "Max_CVSS", "CVEs",
    "Vulnerability_Names",
]
VULN_COLUMNS = [
    "CVE", "Severity", "CVSS", "CVSS_Vector", "CWE", "Vulnerability_Name",
    "Description", "Required_Action", "Affected_Versions", "Ransomware_Use",
    "Date_Added", "Due_Date", "Published", "Reference", "Affected_IP_count",
    "Affected_endpoint_count", "Affected_endpoints", "Vendors", "Products",
    "KEV_Products", "Confidence", "Match_Basis", "Version_Check",
    "Applicability", "Applicability_Reason", "Evidence_Level", "Source",
]
MAP_COLUMNS = ["Hostname", "IP", "Record_type", "In_ASN_scope", "Source"]
DNS_COLUMNS = ["IP", "PTR_names", "Forward_confirmed_PTR"]


def write_csv(path, columns, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def build_fixture(directory):
    scan_rows = [
        {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
         "Product": "Microsoft IIS httpd", "Version": "10.0"},
        {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
         "Product": "Apache Tomcat", "Version": "9.0.91"},
        {"IP": "192.0.2.12", "Port": "443", "Protocol": "tcp", "Service": "https",
         "Product": "Microsoft IIS httpd", "Version": "10.0"},
    ]
    finding_rows = [
        {"IP": "192.0.2.10", "Port": "443", "Category": "Information disclosure",
         "Finding": "Server banner discloses software", "Severity": "High",
         "Evidence": "server: Microsoft-IIS/10.0; x-powered-by: ASP.NET; "
                     "x-aspnet-version: 4.0.30319"},
        {"IP": "192.0.2.11", "Port": "80", "Category": "Exposed service",
         "Finding": "Tomcat manager interface reachable", "Severity": "High",
         "Evidence": "/manager/html returned 401"},
    ]
    match_rows = [
        {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
         "Product": "Microsoft IIS httpd", "Version": "10.0",
         "CVE": "CVE-2026-105519", "Vendor": "Microsoft", "CSV_Product": "Windows",
         "Vulnerability_Name": "Microsoft Windows Path Equivalence Vulnerability",
         "Severity": "High", "CVSS": "8.1", "Date_Added": "2026-12-10",
         "Ransomware_Use": "Unknown", "Confidence": "Medium",
         "Match_Basis": "observed IIS/ASP.NET technology matched IIS named in advisory description",
         "Applicability": "Needs validation",
         "Applicability_Reason": "the banner does not expose the patch level; verify the installed build and whether an ASP.NET Forms-authenticated endpoint with configuration-based restrictions is present",
         "Evidence_Level": "family",
         "Products": "Microsoft IIS httpd"},
        {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
         "Product": "Apache Tomcat", "Version": "9.0.91",
         "CVE": "CVE-2016-8735", "Vendor": "Apache", "CSV_Product": "Apache Tomcat",
         "Vulnerability_Name": "Apache Tomcat Remote Code Execution Vulnerability",
         "Severity": "Critical", "CVSS": "9.8", "Date_Added": "2023-05-12",
         "Ransomware_Use": "Unknown", "Confidence": "High",
         "Match_Basis": "product phrase 'Tomcat'; vendor 'Apache'",
         "Applicability": "Needs validation",
         "Applicability_Reason": "detected tomcat 9.0.91 is in the affected range; verify that a write-enabled Default Servlet and partial PUT support applies",
         "Evidence_Level": "version",
         "Products": "Apache Tomcat"},
        {"IP": "192.0.2.12", "Port": "443", "Protocol": "tcp", "Service": "https",
         "Product": "Microsoft IIS httpd", "Version": "10.0",
         "CVE": "CVE-2017-7269", "Vendor": "Microsoft",
         "CSV_Product": "Internet Information Services (IIS)",
         "Vulnerability_Name": "Microsoft Windows Server Buffer Overflow Vulnerability",
         "Severity": "Critical", "CVSS": "9.8", "Date_Added": "2021-11-03",
         "Ransomware_Use": "Unknown", "Confidence": "High",
         "Match_Basis": "product token(s) iis; vendor 'Microsoft'",
         "Applicability": "Not applicable",
         "Applicability_Reason": "detected iis 10.0 is outside the affected version range for this KEV entry",
         "Evidence_Level": "version",
         "Products": "Microsoft IIS httpd"},
    ]
    port_rows = [
        {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "http",
         "Product": "Microsoft IIS httpd", "Version": "10.0", "Severity": "High",
         "Finding_count": "1", "Findings": "[High] Server banner discloses software",
         "CVE_count": "1", "CVE_Highest_severity": "High", "Max_CVSS": "8.1",
         "CVEs": "CVE-2026-105519 (High 8.1)",
         "Vulnerability_Names": "Microsoft Windows Path Equivalence Vulnerability"},
        {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
         "Product": "Apache Tomcat", "Version": "9.0.91", "Severity": "Critical",
         "Finding_count": "1", "Findings": "[High] Tomcat manager interface reachable",
         "CVE_count": "1", "CVE_Highest_severity": "Critical", "Max_CVSS": "9.8",
         "CVEs": "CVE-2016-8735 (Critical 9.8)",
         "Vulnerability_Names": "Apache Tomcat Remote Code Execution Vulnerability"},
        {"IP": "192.0.2.12", "Port": "443", "Protocol": "tcp", "Service": "https",
         "Product": "Microsoft IIS httpd", "Version": "10.0", "Severity": "Critical",
         "Finding_count": "0", "Findings": "",
         "CVE_count": "1", "CVE_Highest_severity": "Critical", "Max_CVSS": "9.8",
         "CVEs": "CVE-2017-7269 (Critical 9.8)",
         "Vulnerability_Names": "Microsoft Windows Server Buffer Overflow Vulnerability"},
    ]
    vuln_rows = [
        {"CVE": "CVE-2026-105519", "Severity": "High", "CVSS": "8.1",
         "Vulnerability_Name": "Microsoft Windows Path Equivalence Vulnerability",
         "Affected_IP_count": "1", "Affected_endpoint_count": "1",
         "Products": "Microsoft IIS httpd", "KEV_Products": "Windows",
         "Confidence": "Medium",
         "Match_Basis": "observed IIS/ASP.NET technology matched IIS named in advisory description",
         "Applicability": "Needs validation",
         "Applicability_Reason": "the banner does not expose the patch level; verify the installed build",
         "Evidence_Level": "family",
         "Date_Added": "2026-12-10", "Ransomware_Use": "Unknown",
         "Description": "Microsoft Windows IIS path equivalence."},
        {"CVE": "CVE-2016-8735", "Severity": "Critical", "CVSS": "9.8",
         "Vulnerability_Name": "Apache Tomcat Remote Code Execution Vulnerability",
         "Affected_IP_count": "1", "Affected_endpoint_count": "1",
         "Products": "Apache Tomcat", "KEV_Products": "Apache Tomcat",
         "Confidence": "High",
         "Match_Basis": "product phrase 'Tomcat'; vendor 'Apache'",
         "Applicability": "Needs validation",
         "Applicability_Reason": "detected tomcat 9.0.91 is in the affected range",
         "Evidence_Level": "version",
         "Date_Added": "2023-05-12", "Ransomware_Use": "Unknown",
         "Description": "Apache Tomcat JMX RCE."},
        {"CVE": "CVE-2017-7269", "Severity": "Critical", "CVSS": "9.8",
         "Vulnerability_Name": "Microsoft Windows Server Buffer Overflow Vulnerability",
         "Affected_IP_count": "1", "Affected_endpoint_count": "1",
         "Products": "Microsoft IIS httpd",
         "KEV_Products": "Internet Information Services (IIS)",
         "Confidence": "High",
         "Match_Basis": "product token(s) iis; vendor 'Microsoft'",
         "Applicability": "Not applicable",
         "Applicability_Reason": "detected iis 10.0 is outside the affected version range for this KEV entry",
         "Evidence_Level": "version",
         "Date_Added": "2021-11-03", "Ransomware_Use": "Unknown",
         "Description": "IIS 6.0 WebDAV buffer overflow."},
    ]
    map_rows = [
        {"Hostname": "www.example.test", "IP": "192.0.2.10", "Record_type": "A",
         "In_ASN_scope": "yes", "Source": "PTR"},
        {"Hostname": "cdn.other.test", "IP": "198.51.100.7", "Record_type": "A",
         "In_ASN_scope": "no", "Source": "subfinder"},
    ]

    dns_rows = [
        {"IP": "192.0.2.10", "PTR_names": "www.example.test",
         "Forward_confirmed_PTR": "www.example.test"},
    ]

    directory = Path(directory)
    write_csv(directory / f"scan_report_{TAG}.csv", SCAN_COLUMNS, scan_rows)
    write_csv(directory / f"findings_{TAG}.csv", FINDING_COLUMNS, finding_rows)
    write_csv(directory / f"vuln_matches_{TAG}.csv", MATCH_COLUMNS, match_rows)
    write_csv(directory / f"port_report_{TAG}.csv", PORT_COLUMNS, port_rows)
    write_csv(directory / f"vulnerabilities_{TAG}.csv", VULN_COLUMNS, vuln_rows)
    write_csv(directory / f"subdomain_ip_map_{TAG}.csv", MAP_COLUMNS, map_rows)
    write_csv(directory / f"dns_enrichment_{TAG}.csv", DNS_COLUMNS, dns_rows)


class ReportPathTests(unittest.TestCase):
    def test_default_report_path_uses_tag_month(self):
        path = report.default_report_path(Path("reports"), TAG, "AS64500")
        self.assertEqual(path.parent.name, "monthly")
        self.assertEqual(path.name, "AS64500_Attack_Surface_Report_2026-01.pdf")


class ScopeValidationTests(unittest.TestCase):
    def test_out_of_scope_row_is_rejected(self):
        data = {"scan": [{"IP": "198.51.100.9", "Port": "443"}]}
        with self.assertRaises(ValueError):
            report.validate_scope(data, NETWORKS)

    def test_in_scope_rows_pass(self):
        data = {
            "scan": [{"IP": "192.0.2.10", "Port": "443"}],
            "findings": [{"IP": "192.0.2.11", "Port": "80"}],
            "matches": [{"IP": "192.0.2.10", "Port": "443"}],
            "ports": [{"IP": "192.0.2.11", "Port": "80"}],
        }
        report.validate_scope(data, NETWORKS)


class ClassificationTests(unittest.TestCase):
    def test_rce_group_maps_families(self):
        cases = {
            ("Windows", "Microsoft IIS httpd"): "iis",
            (".NET Framework", "ASP.NET"): "dotnet",
            ("Internet Information Services (IIS)", "Microsoft IIS httpd"): "iis",
            ("Apache Tomcat", "Apache Tomcat"): "tomcat",
            ("Microsoft SQL Server", "Microsoft SQL Server"): "sqlserver",
            ("nginx", "nginx"): None,
        }
        for (csv_product, product), expected in cases.items():
            self.assertEqual(
                report._rce_group({"CSV_Product": csv_product, "Product": product}),
                expected,
            )

    def test_cve_verification_prefers_known_notes_and_flags_technology_matches(self):
        note = report._cve_verification({"CVE": "CVE-2017-7269"})
        self.assertIn("IIS 6.0", note)
        tech = report._cve_verification({
            "CVE": "CVE-9999-0001", "Confidence": "Medium",
            "Match_Basis": "observed IIS/ASP.NET technology matched .NET Framework product family",
        })
        self.assertIn("observed IIS/ASP.NET technology", tech)
        low = report._cve_verification({
            "CVE": "CVE-9999-0002", "Confidence": "Low", "Match_Basis": "",
        })
        self.assertIn("Low-confidence", low)


@unittest.skipUnless(HAS_REPORTLAB, "reportlab is not installed")
class ReportBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.reports = Path(self.tmp.name)
        build_fixture(self.reports)

    def test_build_facts_aggregates_fixture(self):
        data = report.load_report_data(self.reports, TAG)
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["host_count"], 3)
        self.assertEqual(facts["endpoint_count"], 3)
        self.assertEqual(facts["findings_total"], 2)
        self.assertEqual(facts["unique_cves"], 1)
        self.assertEqual(facts["advisory_cves"], 1)
        self.assertEqual(facts["excluded_cves"], 1)
        self.assertEqual(facts["raw_match_rows"], 3)
        self.assertEqual(facts["match_rows"], 2)
        self.assertEqual(facts["candidate_match_rows"], 1)
        self.assertEqual(facts["advisory_match_rows"], 1)
        self.assertEqual(facts["excluded_match_rows"], 1)
        self.assertEqual(facts["cve_by_sev"]["Critical"], 1)
        self.assertEqual(facts["cve_by_sev"].get("High", 0), 0)
        self.assertEqual(facts["advisory_by_sev"]["High"], 1)
        self.assertEqual(len(facts["exposed_findings"]), 1)
        self.assertEqual(
            sorted(facts["hosts"]), ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
        )
        self.assertEqual(
            [row["CVE"] for row in facts["excluded_cve_rows"]], ["CVE-2017-7269"]
        )
        self.assertEqual(facts["issues_total"], 3)
        self.assertEqual(facts["high_issue_count"], 3)
        self.assertEqual(facts["observed_by_sev"]["High"], 2)
        self.assertEqual(facts["software_by_sev"]["Critical"], 1)
        self.assertEqual(facts["software_by_sev"].get("High", 0), 0)
        self.assertIn("Tomcat", report._matched_stack_names(facts))
        # Product-family matches are kept as advisories and not counted.
        self.assertEqual(
            facts["hosts"]["192.0.2.10"]["advisories"],
            {"CVE-2026-105519": "High"},
        )
        self.assertFalse(facts["nuclei_ran"])
        self.assertEqual(facts["nuclei_total"], 0)
        # IP -> DNS name mapping combines PTR and in-scope forward names.
        self.assertEqual(len(facts["ip_names"]), 1)
        self.assertEqual(facts["ip_names"][0]["ip"], "192.0.2.10")
        self.assertEqual(facts["ip_names"][0]["names"], ["www.example.test"])
        self.assertEqual(facts["ip_names"][0]["ports"], ["443"])
        self.assertEqual(facts["named_open_hosts"], ["192.0.2.10"])
        self.assertEqual(facts["unnamed_open_hosts"], ["192.0.2.11", "192.0.2.12"])
        self.assertEqual(facts["hosts"]["192.0.2.10"]["names"], ["www.example.test"])
        self.assertEqual(facts["hosts"]["192.0.2.11"]["names"], [])
        # Per-server CVE details retain applicability for the host table.
        detail = facts["hosts"]["192.0.2.11"]["cve_details"]["CVE-2016-8735"]
        self.assertEqual(detail["severity"], "Critical")
        self.assertEqual(detail["applicability"], "Needs validation")
        self.assertEqual(detail["ports"], {"80"})

    def test_nuclei_active_hits_flow_into_facts_and_report(self):
        write_csv(
            self.reports / f"nuclei_findings_{TAG}.csv",
            nuclei_scan.NUCLEI_COLUMNS,
            [{
                "IP": "192.0.2.11", "Port": "80", "Protocol": "tcp",
                "Service": "http", "Severity": "High",
                "Template_ID": "CVE-2026-0001",
                "Template_Name": "Apache Tomcat example check",
                "Matcher_Name": "body",
                "Matched_At": "http://192.0.2.11:80/manager/html",
                "Extracted_Results": "Tomcat",
                "Tags": "kev,cve",
                "Description": "Example active template match.",
                "Remediation": "Apply the vendor update.",
                "Reference": "https://example.test/advisory",
                "Timestamp": "2026-12-26T00:00:00Z", "Source": "nuclei",
            }],
        )
        (self.reports / f"nuclei_coverage_{TAG}.json").write_text(
            json.dumps({
                "targets": 2,
                "template_count": 384,
                "excluded_tags": list(nuclei_scan.EXCLUDED_TAGS),
                "cves": {
                    "CVE-2026-105519": {
                        "status": "no_template", "templates": [],
                    },
                    "CVE-2016-8735": {
                        "status": "excluded",
                        "templates": [{
                            "template_id": "CVE-2016-8735",
                            "excluded_by": ["intrusive"],
                        }],
                    },
                },
            }),
            encoding="utf-8",
        )
        data = report.load_report_data(self.reports, TAG)
        self.assertTrue(data["nuclei_ran"])
        self.assertEqual(data["nuclei_coverage"]["targets"], 2)
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["nuclei_total"], 1)
        rows, counts, targets, templates = report._nuclei_coverage_info(facts)
        self.assertEqual(targets, 2)
        self.assertEqual(templates, 384)
        self.assertEqual(counts["eligible"], 0)
        self.assertEqual(counts["excluded"], 1)
        self.assertEqual(counts["no_template"], 0)
        self.assertEqual(rows[0]["cve"], "CVE-2016-8735")
        self.assertEqual(rows[0]["excluded_tags"], ["intrusive"])
        self.assertEqual(facts["nuclei_by_sev"]["High"], 1)
        self.assertEqual(facts["active_by_sev"]["High"], 1)
        self.assertEqual(facts["issues_total"], 4)
        active = [item for item in facts["issues"] if item["kind"] == "Active check"]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["title"], "Apache Tomcat example check")
        self.assertEqual(active[0]["endpoints"], ["192.0.2.11:80"])
        self.assertEqual(
            active[0]["action"], "Apply the vendor update."
        )
        self.assertEqual(
            facts["hosts"]["192.0.2.11"]["nuclei"][0]["Template_ID"],
            "CVE-2026-0001",
        )
        output = self.reports / "report-nuclei.pdf"
        path = report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue(path.is_file())
        self.assertGreater(path.stat().st_size, 2000)

    def test_nvd_and_nmap_flow_into_facts_and_report(self):
        write_csv(
            self.reports / f"nvd_matches_{TAG}.csv",
            nvd_match.NVD_MATCH_COLUMNS,
            [
                {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp",
                 "Service": "http", "Product": "Apache Tomcat",
                 "Version": "9.0.91", "CPE": "cpe:2.3:a:apache:tomcat:9.0.91",
                 "CVE": "CVE-2025-24813", "Severity": "Critical", "CVSS": "9.8",
                 "CVSS_Vector": "CVSS:3.1/AV:N", "CWE": "CWE-22",
                 "Published": "2025-03-10", "VulnStatus": "Analyzed", "KEV": "Yes",
                 "Description": "Tomcat partial PUT.", "Reference": "https://example.test",
                 "Evidence_Level": "version", "Source": "NVD"},
                {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp",
                 "Service": "http", "Product": "Apache Tomcat",
                 "Version": "9.0.91", "CPE": "cpe:2.3:a:apache:tomcat:9.0.91",
                 "CVE": "CVE-2024-0001", "Severity": "Medium", "CVSS": "5.3",
                 "CVSS_Vector": "CVSS:3.1/AV:N", "CWE": "CWE-79",
                 "Published": "2024-01-01", "VulnStatus": "Analyzed", "KEV": "",
                 "Description": "Example.", "Reference": "https://example.test",
                 "Evidence_Level": "version", "Source": "NVD"},
            ],
        )
        write_csv(
            self.reports / f"nmap_vuln_{TAG}.csv",
            nmap_vuln.NMAP_VULN_COLUMNS,
            [{
                "IP": "192.0.2.11", "Port": "80", "Protocol": "tcp",
                "Service": "http", "Product": "Apache Tomcat",
                "Version": "9.0.91", "Script_ID": "vulners",
                "Severity": "Medium", "CVEs": "CVE-2025-24813",
                "Output": "cpe:/a:apache:tomcat:9.0.91 ...",
                "Source": "nmap-nse",
            }],
        )
        data = report.load_report_data(self.reports, TAG)
        self.assertTrue(data["nvd_ran"])
        self.assertTrue(data["nmap_ran"])
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["nvd_total"], 2)
        self.assertEqual(facts["nvd_unique_count"], 2)
        self.assertEqual(len(facts["nvd_kev"]), 1)
        self.assertEqual(facts["nvd_by_sev"]["Critical"], 1)
        self.assertEqual(facts["nmap_total"], 1)
        self.assertIn("192.0.2.11", facts["nvd_by_host"])
        output = self.reports / "report-nvd.pdf"
        path = report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue(path.is_file())
        self.assertGreater(path.stat().st_size, 2000)

    def test_product_level_fallback_coverage_and_inventory_render(self):
        write_csv(
            self.reports / f"nvd_matches_{TAG}.csv",
            nvd_match.NVD_MATCH_COLUMNS,
            [
                {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp",
                 "Service": "http", "Product": "Apache Tomcat",
                 "Version": "9.0.91", "CPE": "cpe:2.3:a:apache:tomcat:9.0.91",
                 "CVE": "CVE-2025-24813", "Severity": "Critical", "CVSS": "9.8",
                 "KEV": "Yes", "Version_Matched": "yes",
                 "Coverage_Note": "version-specific", "Description": "Tomcat.",
                 "Evidence_Level": "version", "Source": "NVD"},
                {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "Microsoft IIS httpd",
                 "Version": "10.0", "CPE":
                 "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*",
                 "CVE": "CVE-2024-9999", "Severity": "High", "CVSS": "7.5",
                 "KEV": "", "Version_Matched": "no",
                 "Coverage_Note": "product-level fallback",
                 "Description": "IIS product-level example.",
                 "Evidence_Level": "product", "Source": "NVD"},
            ],
        )
        write_csv(
            self.reports / f"cve_inventory_{TAG}.csv",
            cve_inventory.INVENTORY_COLUMNS,
            [
                {"IP": "192.0.2.11", "Port": "80", "CVE": "CVE-2025-24813",
                 "Severity": "Critical", "CVSS": "9.8", "KEV": "Yes",
                 "Sources": "NVD version; KEV version-gated",
                 "Evidence_Level": "version", "Title": "Tomcat",
                 "Reference": "https://example.test"},
                {"IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-9999",
                 "Severity": "High", "CVSS": "7.5", "KEV": "",
                 "Sources": "NVD product-level", "Evidence_Level": "product",
                 "Title": "IIS product-level example",
                 "Reference": "https://example.test"},
            ],
        )
        data = report.load_report_data(self.reports, TAG)
        self.assertTrue(data["inventory_ran"])
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["nvd_total"], 2)
        self.assertEqual(facts["nvd_unique_count"], 2)
        self.assertEqual(facts["nvd_version_unique_count"], 1)
        self.assertEqual(facts["nvd_product_unique_count"], 1)
        self.assertEqual(facts["nvd_by_sev"]["Critical"], 1)
        self.assertEqual(facts["nvd_product_by_sev"]["High"], 1)
        self.assertEqual(facts["inventory_unique_count"], 2)
        self.assertEqual(facts["inventory_by_host"]["192.0.2.10"], {"CVE-2024-9999"})
        coverage = {
            (item["product"], item["version"]): item
            for item in facts["coverage_rows"]
        }
        iis = coverage[("Microsoft IIS httpd", "10.0")]
        self.assertEqual(iis["status"], "queried_by_version")
        self.assertEqual(iis["version_cve_count"], 0)
        self.assertEqual(iis["product_cve_count"], 1)
        self.assertEqual(iis["product_review_count"], 1)
        self.assertEqual(iis["product_ruled_out_count"], 0)
        self.assertEqual(iis["endpoints"], 2)
        output = self.reports / "report-fallback.pdf"
        path = report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue(path.is_file())
        self.assertGreater(path.stat().st_size, 2000)

    def test_epss_and_range_check_render(self):
        write_csv(
            self.reports / f"nvd_matches_{TAG}.csv",
            nvd_match.NVD_MATCH_COLUMNS,
            [
                {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "Microsoft IIS httpd",
                 "Version": "10.0", "CVE": "CVE-2024-9999",
                 "Severity": "High", "CVSS": "7.5",
                 "Version_Matched": "no", "Version_Range_Check": "out_of_range",
                 "Coverage_Note": "product-level fallback",
                 "Evidence_Level": "product", "Source": "NVD"},
                {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                 "Service": "https", "Product": "nginx", "Version": "1.16.1",
                 "CVE": "CVE-2024-8888", "Severity": "Critical", "CVSS": "9.8",
                 "Version_Matched": "no", "Version_Range_Check": "in_range",
                 "Coverage_Note": "product-level fallback",
                 "Evidence_Level": "product", "Source": "NVD"},
            ],
        )
        write_csv(
            self.reports / f"cve_inventory_{TAG}.csv",
            cve_inventory.INVENTORY_COLUMNS,
            [
                {"IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-9999",
                 "Severity": "High", "CVSS": "7.5",
                 "EPSS": "0.20000", "EPSS_Percentile": "0.70000",
                 "EPSS_Date": "2026-12-27", "Range_Check": "out_of_range",
                 "Sources": "NVD product-level",
                 "Evidence_Level": "product"},
                {"IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-8888",
                 "Severity": "Critical", "CVSS": "9.8",
                 "EPSS": "0.90000", "EPSS_Percentile": "0.99000",
                 "EPSS_Date": "2026-12-27", "Range_Check": "in_range",
                 "Sources": "NVD product-level",
                 "Evidence_Level": "product"},
            ],
        )
        data = report.load_report_data(self.reports, TAG)
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["nvd_product_review_unique_count"], 1)
        self.assertEqual(facts["nvd_product_ruled_out_unique_count"], 1)
        self.assertEqual(facts["nvd_product_review_by_sev"]["Critical"], 1)
        self.assertEqual(facts["nvd_product_review_by_host"]["192.0.2.10"],
                         {"CVE-2024-8888"})
        self.assertEqual(facts["nvd_product_ruled_out_by_host"]["192.0.2.10"],
                         {"CVE-2024-9999"})
        self.assertEqual(facts["epss_scored_count"], 2)
        self.assertEqual(facts["epss_high_count"], 1)
        self.assertEqual(facts["epss_date"], "2026-12-27")
        output = self.reports / "report-epss.pdf"
        path = report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue(path.is_file())
        self.assertGreater(path.stat().st_size, 2000)

    def test_inventory_unique_merges_sources_and_strongest_evidence(self):
        write_csv(
            self.reports / f"cve_inventory_{TAG}.csv",
            cve_inventory.INVENTORY_COLUMNS,
            [
                {"IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-0001",
                 "Severity": "High", "CVSS": "7.5", "KEV": "",
                 "Sources": "NVD product-level", "Evidence_Level": "product",
                 "Range_Check": "out_of_range", "Title": "NVD row"},
                {"IP": "192.0.2.11", "Port": "443", "CVE": "CVE-2024-0001",
                 "Severity": "Critical", "CVSS": "9.8", "KEV": "Yes",
                 "Sources": "KEV product-family; NVD version",
                 "Evidence_Level": "version", "Title": "KEV row"},
            ],
        )
        data = report.load_report_data(self.reports, TAG)
        facts = report.build_facts(data, NETWORKS)
        merged = facts["inventory_unique"]["CVE-2024-0001"]
        self.assertEqual(merged["Severity"], "Critical")
        self.assertEqual(merged["CVSS"], "9.8")
        self.assertEqual(merged["KEV"], "Yes")
        self.assertEqual(merged["Evidence_Level"], "version")
        self.assertEqual(merged["Range_Check"], "")
        self.assertEqual(
            merged["Sources"], "KEV product-family; NVD product-level; NVD version"
        )

    def test_build_report_rejects_out_of_scope_nuclei_row(self):
        write_csv(
            self.reports / f"nuclei_findings_{TAG}.csv",
            nuclei_scan.NUCLEI_COLUMNS,
            [{
                "IP": "198.51.100.9", "Port": "80", "Severity": "High",
                "Template_ID": "CVE-2026-0001",
            }],
        )
        with self.assertRaises(ValueError):
            report.build_report(
                self.reports, TAG, "AS64500", NETWORKS,
                self.reports / "bad-nuclei.pdf",
            )

    def test_build_report_writes_pdf(self):
        output = self.reports / "report.pdf"
        path = report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue(path.is_file())
        self.assertEqual(path, output)
        self.assertGreater(path.stat().st_size, 2000)
        self.assertEqual(path.read_bytes()[:5], b"%PDF-")

    def test_assessment_pdf_has_sections_toc_and_scope(self):
        try:
            import pymupdf
        except ImportError:  # pragma: no cover - optional test dependency
            self.skipTest("PyMuPDF is not installed")
        output = self.reports / "assessment.pdf"
        report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        doc = pymupdf.open(str(output))
        self.addCleanup(doc.close)
        self.assertGreaterEqual(doc.page_count, 10)
        pages = [page.get_text() for page in doc]
        full = "\n".join(pages)
        for heading in (
            "Document Control",
            "Contents",
            "1. Executive Summary",
            "2. Scope and Methodology",
            "3. Risk Summary and Prioritisation",
            "4. Detailed Findings",
            "5. Coverage, Validation and Data Quality",
            "Appendix A. Asset Inventory",
            "Appendix B. CISA KEV Entries Excluded as Not Applicable",
            "Appendix C. Version-Matching Coverage Ledger",
            "Appendix D. Reference Data, Definitions and Reproduction",
        ):
            self.assertIn(heading, full)
        self.assertIn("CONFIDENTIAL", pages[0])
        self.assertIn("External Attack Surface &", pages[0])
        # Out-of-scope DNS answers and addresses must never appear as assessed assets.
        self.assertNotIn("198.51.100.", full)
        # Excluded KEV entries and product-family watchlist advisories stay disclosed.
        self.assertIn("CVE-2017-7269", full)
        self.assertIn("CVE-2026-105519", full)
        self.assertIn("not counted", full.lower())
        # The contents page carries resolved page numbers that match the real headings.
        toc_text = re.sub(r"\s+", " ", pages[2])
        self.assertNotIn("Contents will be generated", toc_text)
        for heading in (
            "1. Executive Summary",
            "4. Detailed Findings",
            "5. Coverage, Validation and Data Quality",
            "Appendix D. Reference Data, Definitions and Reproduction",
        ):
            match = re.search(re.escape(heading) + r" (\d+) ", toc_text)
            self.assertIsNotNone(match, heading)
            page_number = int(match.group(1))
            self.assertGreaterEqual(page_number, 2)
            self.assertLessEqual(page_number, doc.page_count)
            self.assertIn(heading, re.sub(r"\s+", " ", pages[page_number - 1]))

    def _write_takeover_and_fingerprints(self, body_hash="a" * 64):
        write_csv(
            self.reports / f"takeover_{TAG}.csv",
            takeover.TAKEOVER_COLUMNS,
            [{
                "Hostname": "www.example.test",
                "CNAME_Chain": "www.example.test -> old-site.github.io",
                "Final_Target": "old-site.github.io",
                "Provider": "GitHub Pages",
                "Signal": "target_nxdomain",
                "Severity": "High",
                "Confidence": "High",
                "Evidence": "DNS-only indicator; no HTTP request was sent to the CNAME target.",
                "Recommendation": "Remove the dangling CNAME or reclaim the resource.",
            }],
        )
        (self.reports / f"takeover_coverage_{TAG}.json").write_text(json.dumps({
            "checked": 4, "with_cname": 2, "dangling": 1, "resolved_targets": 1,
            "loops": 0, "dns_errors": 1, "findings": 1,
            "providers": {"GitHub Pages": 1},
        }), encoding="utf-8")
        write_csv(
            self.reports / f"web_fingerprints_{TAG}.csv",
            fingerprint.FINGERPRINT_COLUMNS,
            [{
                "IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                "Service": "https", "Scheme": "https", "Status": "200",
                "Title": "Home", "Content_Type": "text/html", "Body_Length": "11",
                "Body_SHA256": body_hash, "Server": "Microsoft-IIS/10.0",
                "Powered_By": "ASP.NET", "Captured_At": "2026-01-15T12:00:00+00:00",
            }],
        )

    @staticmethod
    def _nvd_row(ip, port, cve, severity="Critical", cvss="9.8", kev=""):
        return {
            "IP": ip, "Port": port, "Protocol": "tcp", "Service": "http",
            "Product": "Apache Tomcat", "Version": "9.0.91",
            "CPE": "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*",
            "CVE": cve, "Severity": severity, "CVSS": cvss,
            "CVSS_Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CWE": "CWE-22", "Published": "2025-03-10", "VulnStatus": "Analyzed",
            "KEV": kev, "Description": f"Description of {cve}.",
            "Reference": "https://example.test/advisory",
            "Evidence_Level": "version", "Source": "NVD",
        }

    def test_takeover_fingerprint_and_baseline_drift_render(self):
        self._write_takeover_and_fingerprints()
        data = report.load_report_data(self.reports, TAG)
        self.assertTrue(data["takeover_ran"])
        self.assertTrue(data["fingerprints_ran"])
        facts = report.build_facts(data, NETWORKS)
        self.assertEqual(facts["takeover_total"], 1)
        self.assertEqual(facts["takeover_by_sev"].get("High"), 1)
        self.assertEqual(facts["fingerprint_total"], 1)
        output = self.reports / "assessment-new.pdf"
        report.build_report(self.reports, TAG, "AS64500", NETWORKS, output)
        self.assertTrue((self.reports / f"snapshot_{TAG}.json").is_file())
        self.assertTrue((self.reports / f"drift_{TAG}.json").is_file())
        try:
            import pymupdf
        except ImportError:  # pragma: no cover - optional test dependency
            self.skipTest("PyMuPDF is not installed")
        doc = pymupdf.open(str(output))
        self.addCleanup(doc.close)
        pages = [page.get_text() for page in doc]
        full = "\n".join(pages)
        self.assertIn("3.6 Subdomain Takeover Signals", full)
        self.assertIn("www.example.test", full)
        self.assertIn("GitHub Pages", full)
        self.assertIn("DNS-only indicator; no HTTP request was sent", full)
        self.assertIn("5.7 Change Since the Previous Snapshot", full)
        self.assertIn("this scan is the baseline snapshot", full)
        self.assertIn(f"takeover_{TAG}.csv", full)
        self.assertIn(f"web_fingerprints_{TAG}.csv", full)
        self.assertIn("1 endpoint fingerprint(s) captured", full)
        toc_text = re.sub(r"\s+", " ", pages[2])
        for heading in (
            "3.6 Subdomain Takeover Signals",
            "5.7 Change Since the Previous Snapshot",
        ):
            match = re.search(re.escape(heading) + r".*? (\d+) ", toc_text)
            self.assertIsNotNone(match, heading)
            page_number = int(match.group(1))
            self.assertIn(heading, re.sub(r"\s+", " ", pages[page_number - 1]))

    def test_drift_against_previous_tag_is_rendered(self):
        prev = "AS64500_20260101_120000"
        write_csv(self.reports / f"scan_report_{prev}.csv", SCAN_COLUMNS, [
            {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "https",
             "Product": "Microsoft IIS httpd", "Version": "10.0"},
            {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
        ])
        write_csv(self.reports / f"findings_{prev}.csv", FINDING_COLUMNS, [
            {"IP": "192.0.2.10", "Port": "443", "Category": "Information disclosure",
             "Finding": "Server banner discloses software and version", "Severity": "High",
             "Evidence": "server: Microsoft-IIS/10.0"},
            {"IP": "192.0.2.12", "Port": "443", "Category": "Configuration",
             "Finding": "Old finding", "Severity": "Low", "Evidence": "old"},
        ])
        write_csv(self.reports / f"nvd_matches_{prev}.csv", nvd_match.NVD_MATCH_COLUMNS, [
            self._nvd_row("192.0.2.11", "80", "CVE-2016-8735"),
        ])
        write_csv(
            self.reports / f"nvd_matches_{TAG}.csv",
            nvd_match.NVD_MATCH_COLUMNS,
            [
                self._nvd_row("192.0.2.11", "80", "CVE-2016-8735"),
                self._nvd_row("192.0.2.11", "80", "CVE-2025-24813", kev="Yes"),
            ],
        )
        write_csv(
            self.reports / f"web_fingerprints_{prev}.csv",
            fingerprint.FINGERPRINT_COLUMNS,
            [{
                "IP": "192.0.2.10", "Port": "443", "Protocol": "tcp",
                "Service": "https", "Scheme": "https", "Status": "200",
                "Title": "Home", "Content_Type": "text/html", "Body_Length": "11",
                "Body_SHA256": "a" * 64, "Server": "Microsoft-IIS/10.0",
                "Powered_By": "ASP.NET", "Captured_At": "2026-01-01T12:00:00+00:00",
            }],
        )
        self._write_takeover_and_fingerprints(body_hash="b" * 64)
        output = self.reports / "assessment-drift.pdf"
        report.build_report(
            self.reports, TAG, "AS64500", NETWORKS, output, previous_tag=prev,
        )
        drift = json.loads((self.reports / f"drift_{TAG}.json").read_text(encoding="utf-8"))
        self.assertTrue(drift["available"])
        self.assertEqual(drift["previous_tag"], prev)
        self.assertEqual(drift["counts"]["findings_added"], 1)
        self.assertEqual(drift["counts"]["findings_resolved"], 1)
        self.assertEqual(drift["counts"]["findings_relabeled"], 1)
        self.assertEqual(drift["counts"]["endpoints_added"], 1)
        self.assertEqual(drift["counts"]["cves_added"], 1)
        self.assertEqual(drift["counts"]["web_changes"], 1)
        self.assertEqual(drift["counts"]["takeover_findings"], 1)
        try:
            import pymupdf
        except ImportError:  # pragma: no cover - optional test dependency
            self.skipTest("PyMuPDF is not installed")
        doc = pymupdf.open(str(output))
        self.addCleanup(doc.close)
        full = "\n".join(page.get_text() for page in doc)
        self.assertIn(prev, full)
        self.assertIn("New observed findings.", full)
        self.assertIn("Tomcat manager interface reachable", full)
        self.assertIn("CVE-2025-24813", full)
        self.assertIn("Page content", full)
        self.assertIn("Relabelled findings (1 row, not counted as new or resolved)", full)
        self.assertIn("New version-matched CVEs since the previous snapshot.", full)

    def test_no_drift_option_skips_snapshot_files(self):
        output = self.reports / "assessment-nodrift.pdf"
        report.build_report(
            self.reports, TAG, "AS64500", NETWORKS, output, drift_enabled=False,
        )
        self.assertTrue(output.is_file())
        self.assertFalse((self.reports / f"snapshot_{TAG}.json").exists())
        self.assertFalse((self.reports / f"drift_{TAG}.json").exists())

    @patch.object(notify, "send_webhook", return_value={"ok": True, "status": 200, "error": ""})
    def test_notify_webhook_sends_summary_after_report(self, send_mock):
        output = self.reports / "assessment-notify.pdf"
        path = report.build_report(
            self.reports, TAG, "AS64500", NETWORKS, output,
            drift_enabled=False, notify_url="http://127.0.0.1:9/hook",
        )
        self.assertTrue(path.is_file())
        self.assertEqual(send_mock.call_count, 1)
        args, kwargs = send_mock.call_args
        self.assertEqual(args[0], "http://127.0.0.1:9/hook")
        payload = args[1]
        self.assertEqual(payload["event"], "assessment.completed")
        self.assertEqual(payload["tag"], TAG)
        self.assertEqual(payload["summary"]["grouped_issues"], 3)
        self.assertEqual(payload["report"], {"file": "assessment-notify.pdf"})
        self.assertFalse(payload["changes"]["available"])

    @patch.object(notify, "send_webhook", return_value={"ok": False, "status": 500, "error": "HTTP 500"})
    def test_webhook_failure_does_not_break_report(self, send_mock):
        output = self.reports / "assessment-notify-fail.pdf"
        with patch("sys.stderr"):
            path = report.build_report(
                self.reports, TAG, "AS64500", NETWORKS, output,
                drift_enabled=False, notify_url="http://127.0.0.1:9/hook",
            )
        self.assertTrue(path.is_file())
        self.assertEqual(send_mock.call_count, 1)

    def test_build_report_rejects_out_of_scope_data(self):
        write_csv(
            self.reports / f"scan_report_{TAG}.csv",
            SCAN_COLUMNS,
            [{"IP": "198.51.100.9", "Port": "443"}],
        )
        with self.assertRaises(ValueError):
            report.build_report(
                self.reports, TAG, "AS64500", NETWORKS,
                self.reports / "bad.pdf",
            )


if __name__ == "__main__":
    unittest.main()
