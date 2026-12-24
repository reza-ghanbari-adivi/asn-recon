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
            {"IP": "192.0.2.1", "CVE": "CVE-2025-24813", "Severity": "Critical", "CVSS": "9.8"},
            {"IP": "192.0.2.1", "CVE": "CVE-2025-24813", "Severity": "Critical", "CVSS": "9.8"},
            {"IP": "192.0.2.1", "CVE": "CVE-2024-0001", "Severity": "Medium", "CVSS": "5.3"},
            {"IP": "192.0.2.3", "CVE": "CVE-2020-0000", "Severity": "", "CVSS": ""},
            {"IP": "198.51.100.7", "CVE": "CVE-1999-0001", "Severity": "High", "CVSS": "7.5"},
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


if __name__ == "__main__":
    unittest.main()
