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
