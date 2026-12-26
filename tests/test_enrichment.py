import ipaddress
import unittest
from unittest.mock import patch

from src import asn_recon as scanner


class CymruParseTests(unittest.TestCase):
    def test_parse_origin_single(self):
        origin = scanner.parse_origin_txt(
            "49796 | 185.167.72.0/24 | IR | ripencc | 2012-09-12"
        )
        self.assertEqual(origin["asn"], "AS49796")
        self.assertEqual(origin["prefix"], "185.167.72.0/24")
        self.assertEqual(origin["country"], "IR")

    def test_parse_origin_rejects_ambiguous_or_unknown(self):
        self.assertIsNone(scanner.parse_origin_txt(
            "49796 12345 | 185.167.72.0/24 | IR | ripencc"
        ))
        self.assertIsNone(scanner.parse_origin_txt("NA | 185.167.72.0/24 | IR | ripencc"))
        self.assertIsNone(scanner.parse_origin_txt("garbage"))

    def test_parse_as_name(self):
        self.assertEqual(
            scanner.parse_as_name_txt("49796 | IR | ripencc | 2012-09-12 | SHAPARAK, IR"),
            "SHAPARAK, IR",
        )
        self.assertEqual(scanner.parse_as_name_txt("bad"), "")


class DnsEnrichmentTests(unittest.TestCase):
    @patch.object(scanner, "team_cymru_as_name", return_value="EXAMPLE-AS, IR")
    @patch.object(scanner, "team_cymru_origin", return_value={
        "asn": "AS64500", "prefix": "192.0.2.0/24",
        "country": "IR", "registry": "ripencc",
    })
    @patch.object(
        scanner, "forward_ips",
        side_effect=lambda name: ["192.0.2.10"] if name == "app.example" else ["198.51.100.9"],
    )
    def test_forward_confirmed_ptr_and_origin(self, *_):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "443",
             "PTR_names_for_IP": "app.example; stale.example"},
            {"IP": "192.0.2.10", "Port": "80",
             "PTR_names_for_IP": "app.example; stale.example"},
            {"IP": "198.51.100.9", "Port": "22",
             "PTR_names_for_IP": "other.example"},
        ]
        records, info = scanner.build_dns_enrichment(rows, networks)

        self.assertEqual([row["IP"] for row in records], ["192.0.2.10"])
        row = records[0]
        self.assertEqual(row["Observed_ports"], "80; 443")
        self.assertEqual(row["Source"], "open_port")
        self.assertEqual(row["PTR_names"], "app.example; stale.example")
        self.assertEqual(row["Forward_confirmed_PTR"], "app.example")
        self.assertEqual(row["Origin_ASN"], "AS64500")
        self.assertEqual(row["Origin_AS_name"], "EXAMPLE-AS, IR")
        self.assertEqual(info["192.0.2.10"]["confirmed"], ["app.example"])

    @patch.object(scanner, "team_cymru_as_name", return_value="")
    @patch.object(scanner, "team_cymru_origin", return_value=None)
    @patch.object(scanner, "forward_ips", return_value=[])
    def test_rows_without_ptr_still_get_origin_row(self, *_):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.20", "Port": "8080", "PTR_names_for_IP": ""}]
        records, _ = scanner.build_dns_enrichment(rows, networks)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["PTR_names"], "")
        self.assertEqual(records[0]["Origin_ASN"], "")


class IpSummaryTests(unittest.TestCase):
    def test_build_ip_summary_combines_sources_in_scope_only(self):
        networks = [ipaddress.ip_network("192.0.2.0/29")]
        rows = [
            {"IP": "192.0.2.1", "Port": "80", "Protocol": "tcp",
             "Service": "http", "Product": "nginx", "Version": "1.18.0"},
            {"IP": "192.0.2.1", "Port": "443", "Protocol": "tcp",
             "Service": "https", "Product": "nginx", "Version": "1.18.0"},
            {"IP": "198.51.100.7", "Port": "80", "Protocol": "tcp",
             "Service": "http", "Product": "nginx", "Version": "1.18.0"},
        ]
        dns_records = [
            {"IP": "192.0.2.1", "PTR_names": "a.example",
             "Forward_confirmed_PTR": "a.example", "Origin_ASN": "AS64500",
             "Origin_AS_name": "EXAMPLE-AS", "Origin_Prefix": "192.0.2.0/24",
             "Origin_Country": "IR"},
            {"IP": "192.0.2.2", "PTR_names": "b.example",
             "Forward_confirmed_PTR": "", "Origin_ASN": "",
             "Origin_AS_name": "", "Origin_Prefix": "", "Origin_Country": ""},
        ]
        findings = [
            {"IP": "192.0.2.1", "Severity": "Low"},
            {"IP": "192.0.2.1", "Severity": "High"},
            {"IP": "198.51.100.7", "Severity": "High"},
        ]
        matches = [
            {"IP": "192.0.2.1", "CVE": "CVE-2025-24813", "Severity": "Critical",
             "CVSS": "9.8", "Evidence_Level": "version"},
            {"IP": "192.0.2.1", "CVE": "CVE-2025-24813", "Severity": "Critical",
             "CVSS": "9.8", "Evidence_Level": "version"},
            {"IP": "192.0.2.1", "CVE": "CVE-2024-0001", "Severity": "Medium",
             "CVSS": "5.3", "Evidence_Level": "version"},
            {"IP": "192.0.2.3", "CVE": "CVE-2020-0000", "Severity": "", "CVSS": "",
             "Evidence_Level": "version"},
            {"IP": "198.51.100.7", "CVE": "CVE-1999-0001", "Severity": "High",
             "CVSS": "7.5", "Evidence_Level": "version"},
        ]
        summary = scanner.build_ip_summary(
            rows, networks, dns_records, findings, matches
        )
        by_ip = {row["IP"]: row for row in summary}

        self.assertEqual(len(summary), 6)
        self.assertNotIn("198.51.100.7", by_ip)
        self.assertEqual(sorted(by_ip), [
            "192.0.2.1", "192.0.2.2", "192.0.2.3",
            "192.0.2.4", "192.0.2.5", "192.0.2.6",
        ])

        row = by_ip["192.0.2.1"]
        self.assertEqual(row["Observed"], "open_ports")
        self.assertEqual(row["PTR"], "a.example")
        self.assertEqual(row["Forward_confirmed_PTR"], "a.example")
        self.assertEqual(row["Origin_ASN"], "AS64500")
        self.assertEqual(row["Origin_AS_name"], "EXAMPLE-AS")
        self.assertEqual(row["Open_ports"], "80; 443")
        self.assertEqual(row["Service_count"], 2)
        self.assertIn("443/tcp https nginx 1.18.0", row["Services"])
        self.assertEqual(row["Technologies"], "nginx 1.18.0")
        self.assertEqual(row["Finding_count"], 2)
        self.assertEqual(row["Findings_High"], 1)
        self.assertEqual(row["Findings_Low"], 1)
        self.assertEqual(row["Highest_finding_severity"], "High")
        self.assertEqual(row["CVE_count"], 2)
        self.assertEqual(row["CVE_Critical"], 1)
        self.assertEqual(row["CVE_Medium"], 1)
        self.assertEqual(row["CVE_Unknown"], 0)
        self.assertEqual(row["Highest_CVE_severity"], "Critical")
        self.assertEqual(row["Max_CVSS"], "9.8")
        self.assertEqual(
            row["CVEs"], "CVE-2025-24813 (Critical 9.8); CVE-2024-0001 (Medium 5.3)"
        )
        self.assertIn("CVE-2025-24813 [Critical 9.8]", row["CVE_Details"])
        self.assertEqual(row["Highest_severity"], "Critical")

        self.assertEqual(by_ip["192.0.2.2"]["Observed"], "dns_only")
        self.assertEqual(by_ip["192.0.2.2"]["PTR"], "b.example")
        self.assertEqual(by_ip["192.0.2.4"]["Observed"], "no_open_ports_observed")
        self.assertEqual(by_ip["192.0.2.4"]["Highest_severity"], "")

        unknown = by_ip["192.0.2.3"]
        self.assertEqual(unknown["CVE_count"], 1)
        self.assertEqual(unknown["CVE_Unknown"], 1)
        self.assertEqual(unknown["Highest_CVE_severity"], "Unknown")
        self.assertEqual(unknown["CVEs"], "CVE-2020-0000 (Unknown)")
        self.assertEqual(unknown["Highest_severity"], "Unknown")

    def test_include_empty_false_omits_untouched(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "80", "Protocol": "tcp",
                 "Service": "http", "Product": "", "Version": ""}]
        summary = scanner.build_ip_summary(rows, networks, include_empty=False)
        self.assertEqual([row["IP"] for row in summary], ["192.0.2.10"])

    def test_include_empty_skips_large_v6_networks(self):
        networks = [ipaddress.ip_network("2001:db8::/48")]
        summary = scanner.build_ip_summary([], networks, include_empty=True)
        self.assertEqual(summary, [])

    def test_highest_severity(self):
        self.assertEqual(scanner.highest_severity(["Low", "Info"]), "Low")
        self.assertEqual(scanner.highest_severity(["Moderate", "High"]), "High")
        self.assertEqual(scanner.highest_severity([]), "")
        self.assertEqual(scanner.highest_severity(["Unknown"]), "")


class PortSelectionTests(unittest.TestCase):
    def test_port_selection_variants(self):
        self.assertEqual(scanner.parse_port_selection(None), ["-top-ports", "1000"])
        self.assertEqual(scanner.parse_port_selection("top1000"), ["-top-ports", "1000"])
        self.assertEqual(scanner.parse_port_selection("top100"), ["-top-ports", "100"])
        self.assertEqual(scanner.parse_port_selection("all"), ["-p", "1-65535"])
        self.assertEqual(scanner.parse_port_selection("-"), ["-p", "1-65535"])
        self.assertEqual(
            scanner.parse_port_selection("22,80,443,8000-8010"),
            ["-p", "22,80,443,8000-8010"],
        )

    def test_port_selection_rejects_bad_values(self):
        for bad in ("abc", "0-10", "80-70", "70000", "80;rm"):
            with self.assertRaises(RuntimeError):
                scanner.parse_port_selection(bad)


class PortAndVulnReportTests(unittest.TestCase):
    def test_build_port_report_with_severity_findings_and_cves(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "80", "Protocol": "tcp", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91", "Domain": "app.example",
             "PTR_names_for_IP": "app.example", "TLS_certificate_names_on_this_port": ""},
            {"IP": "192.0.2.10", "Port": "443", "Protocol": "tcp", "Service": "https",
             "Product": "Apache Tomcat", "Version": "9.0.91", "Domain": "app.example",
             "PTR_names_for_IP": "app.example",
             "TLS_certificate_names_on_this_port": "app.example"},
            {"IP": "198.51.100.5", "Port": "80", "Protocol": "tcp", "Service": "http",
             "Product": "Apache Tomcat", "Version": "9.0.91"},
        ]
        findings = [
            {"IP": "192.0.2.10", "Port": 80, "Severity": "Low",
             "Finding": "Missing HTTP security headers"},
            {"IP": "192.0.2.10", "Port": 443, "Severity": "Medium",
             "Finding": "TLS certificate expires soon"},
            {"IP": "198.51.100.5", "Port": 80, "Severity": "High",
             "Finding": "Outside scope"},
        ]
        matches = [
            {"IP": "192.0.2.10", "Port": 80, "CVE": "CVE-2025-24813",
             "Severity": "Critical", "CVSS": "9.8", "Evidence_Level": "version",
             "Vulnerability_Name": "Apache Tomcat RCE", "Product": "Apache Tomcat"},
            {"IP": "192.0.2.10", "Port": 443, "CVE": "CVE-2023-45648",
             "Severity": "Medium", "CVSS": "5.3", "Evidence_Level": "version",
             "Vulnerability_Name": "Tomcat request smuggling", "Product": "Apache Tomcat"},
            {"IP": "198.51.100.5", "Port": 80, "CVE": "CVE-1999-0001",
             "Severity": "High", "CVSS": "7.5", "Evidence_Level": "version"},
        ]
        report = scanner.build_port_report(rows, networks, findings, matches)
        self.assertEqual(
            [(r["IP"], r["Port"]) for r in report],
            [("192.0.2.10", "80"), ("192.0.2.10", "443")],
        )

        first = report[0]
        self.assertEqual(first["Severity"], "Critical")
        self.assertEqual(first["Finding_count"], 1)
        self.assertEqual(first["Findings"], "[Low] Missing HTTP security headers")
        self.assertEqual(first["CVE_count"], 1)
        self.assertEqual(first["CVE_Highest_severity"], "Critical")
        self.assertEqual(first["Max_CVSS"], "9.8")
        self.assertEqual(first["CVEs"], "CVE-2025-24813 (Critical 9.8)")
        self.assertEqual(first["Vulnerability_Names"], "Apache Tomcat RCE")

        second = report[1]
        self.assertEqual(second["Severity"], "Medium")
        self.assertEqual(second["CVEs"], "CVE-2023-45648 (Medium 5.3)")
        self.assertEqual(second["PTR"], "app.example")
        self.assertEqual(second["TLS_certificate_names"], "app.example")

    def test_build_port_report_port_without_findings(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [{"IP": "192.0.2.10", "Port": "22", "Protocol": "tcp", "Service": "ssh"}]
        report = scanner.build_port_report(rows, networks)
        self.assertEqual(report[0]["Severity"], "")
        self.assertEqual(report[0]["Findings"], "")
        self.assertEqual(report[0]["CVEs"], "")

    def test_build_vulnerability_report_groups_unique_cves(self):
        matches = [
            {"IP": "192.0.2.10", "Port": 80, "CVE": "CVE-2025-24813",
             "Severity": "Critical", "CVSS": "9.8", "CVSS_Vector": "CVSS:3.1/AV:N",
             "CWE": "CWE-502", "Vulnerability_Name": "Apache Tomcat RCE",
             "Description": "desc", "Required_Action": "Apply updates",
             "Affected_Versions": "<=9.0.98", "Ransomware_Use": "Known",
             "Date_Added": "2025-03-25", "Due_Date": "2025-04-15",
             "Published": "2025-03-10",
             "Reference": "https://nvd.nist.gov/vuln/detail/CVE-2025-24813",
             "Vendor": "Apache", "Product": "Apache Tomcat", "CSV_Product": "Tomcat",
             "Confidence": "High", "Match_Basis": "product phrase 'Tomcat'",
             "Version_Check": "matched", "Source": "cisa_kev.csv"},
            {"IP": "192.0.2.11", "Port": 8080, "CVE": "CVE-2025-24813",
             "Severity": "Critical", "CVSS": "9.8", "Vendor": "Apache",
             "Product": "Apache Tomcat", "CSV_Product": "Tomcat",
             "Confidence": "High", "Match_Basis": "product phrase 'Tomcat'",
             "Version_Check": "matched", "Source": "cisa_kev.csv"},
            {"IP": "192.0.2.10", "Port": 443, "CVE": "CVE-2023-45648",
             "Severity": "Medium", "CVSS": "5.3",
             "Vulnerability_Name": "Tomcat request smuggling", "Vendor": "Apache",
             "Product": "Apache Tomcat", "Confidence": "High",
             "Source": "cisa_kev.csv"},
        ]
        report = scanner.build_vulnerability_report(matches)
        self.assertEqual(
            [r["CVE"] for r in report], ["CVE-2025-24813", "CVE-2023-45648"]
        )

        first = report[0]
        self.assertEqual(first["Severity"], "Critical")
        self.assertEqual(first["CVSS"], "9.8")
        self.assertEqual(first["CVSS_Vector"], "CVSS:3.1/AV:N")
        self.assertEqual(first["Affected_IP_count"], 2)
        self.assertEqual(first["Affected_endpoint_count"], 2)
        self.assertEqual(
            first["Affected_endpoints"], "192.0.2.10:80; 192.0.2.11:8080"
        )
        self.assertEqual(first["Products"], "Apache Tomcat")
        self.assertEqual(first["KEV_Products"], "Tomcat")
        self.assertEqual(first["Description"], "desc")
        self.assertEqual(first["CWE"], "CWE-502")
        self.assertEqual(first["Due_Date"], "2025-04-15")
        self.assertEqual(report[1]["Severity"], "Medium")


if __name__ == "__main__":
    unittest.main()
