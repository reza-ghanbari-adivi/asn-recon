"""Tests for the merged all-sources CVE inventory."""

import unittest

from src import cve_inventory


class InventoryTests(unittest.TestCase):
    def test_merges_sources_for_same_cve(self):
        kev = [{
            "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2026-142748",
            "Severity": "Critical", "CVSS": "9.8", "Vulnerability_Name": "NemesIIS",
            "Reference": "https://msrc.example", "Applicability": "Needs validation",
            "Evidence_Level": "family",
        }]
        nvd = [{
            "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2026-142748",
            "Severity": "Critical", "CVSS": "9.8", "KEV": "Yes",
            "Description": "ASP.NET code injection.", "Reference": "https://nvd.example",
            "Evidence_Level": "product",
        }]
        nmap = [{
            "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2026-142748",
            "Severity": "Medium", "CVEs": "", "Script_ID": "vulners",
            "Output": "CVE-2026-142748 https://vulners.example",
        }]
        rows = cve_inventory.build_inventory(
            kev_matches=kev, nvd_rows=nvd, nmap_rows=nmap
        )
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["CVE"], "CVE-2026-142748")
        self.assertEqual(row["KEV"], "Yes")
        self.assertEqual(row["Severity"], "Critical")
        for source in ("KEV product-family", "NVD product-level", "Nmap NSE"):
            self.assertIn(source, row["Sources"])
        # Strongest evidence level wins (version < product < family).
        self.assertEqual(row["Evidence_Level"], "version")

    def test_scope_filter_and_nuclei(self):
        rows = cve_inventory.build_inventory(
            nuclei_rows=[{
                "IP": "192.0.2.10", "Port": "80", "Template_ID": "CVE-2024-0001",
                "Template_Name": "Example", "Severity": "High",
                "Reference": "https://example",
            }],
            scope={("192.0.2.10", "80")},
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["Sources"], "Nuclei")
        dropped = cve_inventory.build_inventory(
            nuclei_rows=[{
                "IP": "198.51.100.9", "Port": "80", "Template_ID": "CVE-2024-0001",
            }],
            scope={("192.0.2.10", "80")},
        )
        self.assertEqual(dropped, [])

    def test_product_range_check_is_preserved_until_version_evidence(self):
        product_only = cve_inventory.build_inventory(
            nvd_rows=[{
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-0001",
                "Severity": "High", "CVSS": "7.5", "Evidence_Level": "product",
                "Version_Range_Check": "out_of_range", "Description": "Example",
            }],
        )
        self.assertEqual(product_only[0]["Range_Check"], "out_of_range")
        self.assertEqual(product_only[0]["EPSS"], "")

        with_version = cve_inventory.build_inventory(
            nvd_rows=[
                {
                    "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-0001",
                    "Severity": "High", "CVSS": "7.5",
                    "Evidence_Level": "product",
                    "Version_Range_Check": "out_of_range",
                },
                {
                    "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2024-0001",
                    "Severity": "High", "CVSS": "7.5",
                    "Evidence_Level": "version", "Version_Range_Check": "exact",
                },
            ],
        )
        self.assertEqual(with_version[0]["Evidence_Level"], "version")
        self.assertEqual(with_version[0]["Range_Check"], "")

    def test_kev_not_applicable_rows_are_not_reintroduced(self):
        kev = [
            {
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2017-7269",
                "Severity": "Critical", "CVSS": "9.8",
                "Applicability": "Not applicable", "Evidence_Level": "version",
            },
            {
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2025-24813",
                "Severity": "Critical", "CVSS": "9.8",
                "Applicability": "Needs validation", "Evidence_Level": "version",
            },
        ]
        rows = cve_inventory.build_inventory(kev_matches=kev)
        self.assertEqual([row["CVE"] for row in rows], ["CVE-2025-24813"])
        self.assertEqual(rows[0]["Sources"], "KEV version-gated")

    def test_out_of_range_rows_sort_after_actionable_evidence(self):
        nvd = [
            {
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2017-7269",
                "Severity": "Critical", "CVSS": "9.8",
                "Evidence_Level": "product", "Version_Range_Check": "out_of_range",
            },
            {
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2008-4300",
                "Severity": "Medium", "CVSS": "5.0",
                "Evidence_Level": "product", "Version_Range_Check": "unknown",
            },
            {
                "IP": "192.0.2.10", "Port": "443", "CVE": "CVE-2025-24813",
                "Severity": "Critical", "CVSS": "9.8",
                "Evidence_Level": "version",
            },
        ]
        rows = cve_inventory.build_inventory(nvd_rows=nvd)
        self.assertEqual(
            [row["CVE"] for row in rows],
            ["CVE-2025-24813", "CVE-2008-4300", "CVE-2017-7269"],
        )

    def test_summarize_inventory(self):
        rows = [
            {"IP": "192.0.2.10", "CVE": "CVE-2024-0001", "Severity": "High",
             "Sources": "NVD version; Nmap NSE"},
            {"IP": "192.0.2.11", "CVE": "CVE-2024-0001", "Severity": "Medium",
             "Sources": "Nmap NSE"},
            {"IP": "192.0.2.10", "CVE": "CVE-2024-0002", "Severity": "Low",
             "Sources": "NVD version"},
        ]
        unique, by_host, by_severity, sources = cve_inventory.summarize_inventory(rows)
        self.assertEqual(len(unique), 2)
        self.assertEqual(unique["CVE-2024-0001"]["Severity"], "High")
        self.assertEqual(by_host["192.0.2.10"], {"CVE-2024-0001", "CVE-2024-0002"})
        self.assertEqual(by_severity["High"], 1)
        self.assertEqual(sources["Nmap NSE"], 2)


if __name__ == "__main__":
    unittest.main()
