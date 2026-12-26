import ipaddress
import unittest
from unittest.mock import patch

import dns.exception
import dns.resolver

from src import asn_recon as scanner


class FakeResolver:
    def __init__(self, answers=None, error=None):
        self.answers = answers or []
        self.error = error
        self.calls = []

    def resolve(self, name, record_type):
        self.calls.append((name, record_type))
        if self.error is not None:
            raise self.error
        return self.answers


class TxtAnswer:
    strings = (b"62367 | 87.107.134.0/23 | IR | ripencc",)


class DnsConfigTests(unittest.TestCase):
    def setUp(self):
        scanner.configure_dns(list(scanner.IRANIAN_DNS_SERVERS))

    def tearDown(self):
        scanner.configure_dns(list(scanner.IRANIAN_DNS_SERVERS))

    def test_default_servers_are_iranian(self):
        servers = scanner.dns_servers()
        self.assertEqual(servers, list(scanner.IRANIAN_DNS_SERVERS))
        self.assertIn("178.22.122.100", servers)
        self.assertIn("185.51.200.2", servers)

    def test_parse_accepts_commas_spaces_and_dedupes(self):
        self.assertEqual(
            scanner.parse_dns_servers(
                "178.22.122.100, 185.51.200.2 178.22.122.100"
            ),
            ["178.22.122.100", "185.51.200.2"],
        )

    def test_parse_rejects_invalid_or_empty(self):
        with self.assertRaises(ValueError):
            scanner.parse_dns_servers("not-an-ip")
        with self.assertRaises(ValueError):
            scanner.parse_dns_servers("  ")

    def test_configure_dns_builds_resolver_with_iranian_nameservers(self):
        scanner.configure_dns(["178.22.122.100", "185.51.200.2"])
        resolver = scanner._build_resolver(scanner.dns_servers())
        self.assertEqual(
            resolver.nameservers, ["178.22.122.100", "185.51.200.2"]
        )
        self.assertEqual(resolver.timeout, scanner.DNS_TIMEOUT_SECONDS)
        self.assertEqual(resolver.search, [])


class DnsResolutionTests(unittest.TestCase):
    def setUp(self):
        scanner.configure_dns(list(scanner.IRANIAN_DNS_SERVERS))

    def tearDown(self):
        scanner.configure_dns(list(scanner.IRANIAN_DNS_SERVERS))

    @patch.object(scanner, "_build_system_resolver")
    @patch.object(scanner, "_build_resolver")
    def test_dns_query_uses_configured_iranian_resolvers(
        self, build_configured, build_system
    ):
        configured = FakeResolver(answers=["mail.pna.co.ir."])
        build_configured.return_value = configured

        result = scanner.dns_query("76.134.107.87.in-addr.arpa", "PTR")

        self.assertEqual(result, ["mail.pna.co.ir"])
        build_configured.assert_called_once_with(scanner.dns_servers())
        self.assertEqual(
            configured.calls, [("76.134.107.87.in-addr.arpa", "PTR")]
        )
        build_system.assert_not_called()

    @patch.object(scanner, "_build_system_resolver")
    @patch.object(scanner, "_build_resolver")
    def test_resolve_falls_back_to_system_on_timeout(
        self, build_configured, build_system
    ):
        build_configured.return_value = FakeResolver(
            error=dns.exception.Timeout()
        )
        system = FakeResolver(answers=["192.0.2.10"])
        build_system.return_value = system

        answers = scanner.resolve_answers("app.example", "A")

        self.assertEqual([str(answer) for answer in answers], ["192.0.2.10"])
        self.assertEqual(system.calls, [("app.example", "A")])

    @patch.object(scanner, "_build_system_resolver")
    @patch.object(scanner, "_build_resolver")
    def test_resolve_does_not_fall_back_on_nxdomain(
        self, build_configured, build_system
    ):
        build_configured.return_value = FakeResolver(
            error=dns.resolver.NXDOMAIN()
        )

        self.assertEqual(scanner.resolve_answers("missing.example", "PTR"), [])
        build_system.assert_not_called()

    @patch.object(scanner, "_build_system_resolver")
    @patch.object(scanner, "_build_resolver")
    def test_resolve_does_not_fall_back_when_disabled(
        self, build_configured, build_system
    ):
        scanner.configure_dns(system_fallback=False)
        build_configured.return_value = FakeResolver(
            error=dns.exception.Timeout()
        )

        self.assertEqual(scanner.resolve_answers("app.example", "A"), [])
        build_system.assert_not_called()

    @patch.object(
        scanner, "dns_query", return_value=["mail.pna.co.ir."]
    )
    def test_ptr_for_ip_queries_reverse_name(self, query):
        result = scanner.ptr_for_ip("87.107.134.76")

        query.assert_called_once_with("76.134.107.87.in-addr.arpa.", "PTR")
        self.assertEqual(result, ["mail.pna.co.ir"])

    @patch.object(scanner, "resolve_answers", return_value=[TxtAnswer()])
    def test_txt_answers_use_configured_resolver(self, resolve_answers):
        result = scanner._txt_answers("3.134.107.87.origin.asn.cymru.com")

        resolve_answers.assert_called_once_with(
            "3.134.107.87.origin.asn.cymru.com", "TXT"
        )
        self.assertEqual(result, ["62367 | 87.107.134.0/23 | IR | ripencc"])


class PtrSweepTests(unittest.TestCase):
    @patch.object(scanner, "team_cymru_as_name", return_value="")
    @patch.object(scanner, "team_cymru_origin", return_value=None)
    @patch.object(scanner, "forward_ips", return_value=[])
    @patch.object(scanner, "ptr_for_ip")
    def test_sweep_reverse_resolves_every_in_scope_address(
        self, ptr_for_ip, *_args
    ):
        networks = [ipaddress.ip_network("192.0.2.0/30")]
        rows = [
            {"IP": "192.0.2.1", "Port": "80", "PTR_names_for_IP": ""}
        ]
        ptr_for_ip.side_effect = (
            lambda ip: ["host.example"] if ip == "192.0.2.2" else []
        )

        records, _info = scanner.build_dns_enrichment(
            rows, networks, sweep_all=True
        )

        self.assertEqual(
            sorted(call.args[0] for call in ptr_for_ip.call_args_list),
            ["192.0.2.1", "192.0.2.2"],
        )
        by_ip = {row["IP"]: row for row in records}
        self.assertEqual(by_ip["192.0.2.2"]["Source"], "reverse_dns_sweep")
        self.assertEqual(by_ip["192.0.2.2"]["PTR_names"], "host.example")


if __name__ == "__main__":
    unittest.main()
