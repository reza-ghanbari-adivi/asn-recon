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


if __name__ == "__main__":
    unittest.main()
