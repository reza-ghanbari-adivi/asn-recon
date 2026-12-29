"""Tests for DNS-only subdomain-takeover screening."""

import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dns.resolver

from src import takeover


class FakeQuery:
    """Minimal ``query(name, rdtype)`` double with scripted DNS answers."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, name, rdtype):
        self.calls.append((name, rdtype))
        value = self.answers.get((name, rdtype))
        if value is None:
            return []
        if isinstance(value, Exception):
            raise value
        return list(value)


def not_found(*args, **kwargs):
    return dns.resolver.NXDOMAIN()


class ProviderTests(unittest.TestCase):
    def test_provider_suffix_match(self):
        self.assertEqual(takeover.provider_for("foo.github.io"), "GitHub Pages")
        self.assertEqual(takeover.provider_for("a.b.cloudfront.net."), "Amazon CloudFront")
        self.assertEqual(takeover.provider_for("myapp.herokuapp.com"), "Heroku")
        self.assertEqual(takeover.provider_for("github.io"), "GitHub Pages")
        self.assertEqual(takeover.provider_for("evil-github.io"), "")
        self.assertEqual(takeover.provider_for(""), "")

    def test_valid_hostname(self):
        self.assertTrue(takeover.valid_hostname("www.example.test"))
        self.assertFalse(takeover.valid_hostname("localhost"))
        self.assertFalse(takeover.valid_hostname("bad name.example"))
        self.assertFalse(takeover.valid_hostname(""))


class CnameChainTests(unittest.TestCase):
    def test_dangling_known_provider_is_high(self):
        query = FakeQuery({
            ("www.example.test", "CNAME"): ["old-site.github.io"],
            ("old-site.github.io", "CNAME"): [],
            ("old-site.github.io", "A"): not_found(),
        })
        row, status, provider = takeover.classify_hostname("www.example.test", query=query)
        self.assertEqual(status, "target_nxdomain")
        self.assertEqual(provider, "GitHub Pages")
        self.assertEqual(row["Severity"], "High")
        self.assertEqual(row["Confidence"], "High")
        self.assertEqual(row["Final_Target"], "old-site.github.io")
        self.assertEqual(row["CNAME_Chain"], "www.example.test -> old-site.github.io")
        self.assertIn("DNS-only", row["Evidence"])
        self.assertIn("no http request was sent", row["Evidence"].lower())

    def test_unknown_dangling_target_is_medium(self):
        query = FakeQuery({
            ("app.example.test", "CNAME"): ["gone.vendor.example"],
            ("gone.vendor.example", "A"): not_found(),
        })
        row, status, provider = takeover.classify_hostname("app.example.test", query=query)
        self.assertEqual(status, "target_nxdomain")
        self.assertEqual(provider, "")
        self.assertEqual(row["Severity"], "Medium")
        self.assertEqual(row["Provider"], "—")

    def test_multihop_chain_uses_final_target(self):
        query = FakeQuery({
            ("a.example.test", "CNAME"): ["b.example.test"],
            ("b.example.test", "CNAME"): ["x.azurewebsites.net"],
            ("x.azurewebsites.net", "A"): [],
        })
        row, status, provider = takeover.classify_hostname("a.example.test", query=query)
        self.assertEqual(status, "target_unresolved")
        self.assertEqual(provider, "Microsoft Azure")
        self.assertEqual(
            row["CNAME_Chain"],
            "a.example.test -> b.example.test -> x.azurewebsites.net",
        )

    def test_resolving_target_is_not_a_finding(self):
        query = FakeQuery({
            ("www.example.test", "CNAME"): ["live.example.net"],
            ("live.example.net", "A"): ["203.0.113.5"],
        })
        row, status, provider = takeover.classify_hostname("www.example.test", query=query)
        self.assertIsNone(row)
        self.assertEqual(status, "target_resolves")
        self.assertEqual(provider, "")

    def test_no_cname_is_not_a_finding(self):
        query = FakeQuery({})
        row, status, _ = takeover.classify_hostname("www.example.test", query=query)
        self.assertIsNone(row)
        self.assertEqual(status, "no_cname")

    def test_cname_loop_is_low(self):
        query = FakeQuery({
            ("a.example.test", "CNAME"): ["b.example.test"],
            ("b.example.test", "CNAME"): ["a.example.test"],
        })
        row, status, _ = takeover.classify_hostname("a.example.test", query=query)
        self.assertEqual(status, "loop")
        self.assertEqual(row["Severity"], "Low")
        self.assertIn("loop", row["Evidence"].lower())

    def test_chain_that_is_too_deep_is_not_a_takeover_lead(self):
        records = {}
        names = [f"h{index}.example.test" for index in range(12)]
        for left, right in zip(names, names[1:]):
            records[(left, "CNAME")] = [right]
        query = FakeQuery(records)
        row, status, _ = takeover.classify_hostname("h0.example.test", query=query, max_hops=8)
        self.assertIsNone(row)
        self.assertEqual(status, "too_deep")

    def test_dns_error_is_reported_separately(self):
        query = FakeQuery({
            ("www.example.test", "CNAME"): dns.resolver.NoNameservers(),
        })
        row, status, _ = takeover.classify_hostname("www.example.test", query=query)
        self.assertIsNone(row)
        self.assertEqual(status, "dns_error")


class CheckHostnamesTests(unittest.TestCase):
    def test_filters_to_approved_domains_and_counts(self):
        query = FakeQuery({
            ("www.example.test", "CNAME"): ["old.github.io"],
            ("old.github.io", "A"): not_found(),
            ("mail.example.test", "CNAME"): ["live.example.net"],
            ("live.example.net", "A"): ["203.0.113.9"],
            ("other.test", "CNAME"): ["gone.github.io"],
        })
        rows, coverage = takeover.check_hostnames(
            ["www.example.test", "WWW.example.test", "*.sub.example.test",
             "mail.example.test", "other.test", "not a host"],
            approved_domains=["example.test"],
            query=query,
        )
        self.assertEqual([row["Hostname"] for row in rows], ["www.example.test"])
        self.assertEqual(coverage["checked"], 3)
        self.assertEqual(coverage["with_cname"], 2)
        self.assertEqual(coverage["dangling"], 1)
        self.assertEqual(coverage["resolved_targets"], 1)
        self.assertEqual(coverage["findings"], 1)
        self.assertEqual(coverage["providers"], {"GitHub Pages": 1})
        self.assertNotIn("other.test", {name for name, _ in query.calls})
        # The first lookup for each checked name is always an approved hostname.
        self.assertIn(("www.example.test", "CNAME"), query.calls)
        self.assertIn(("sub.example.test", "CNAME"), query.calls)
        self.assertIn(("mail.example.test", "CNAME"), query.calls)

    def test_no_hostnames_returns_empty_coverage(self):
        rows, coverage = takeover.check_hostnames([], approved_domains=["example.test"])
        self.assertEqual(rows, [])
        self.assertEqual(coverage["checked"], 0)
        self.assertEqual(coverage["findings"], 0)

    def test_write_csv_uses_contract_columns(self):
        rows = [{
            "Hostname": "www.example.test", "CNAME_Chain": "www.example.test -> old.github.io",
            "Final_Target": "old.github.io", "Provider": "GitHub Pages",
            "Signal": "target_nxdomain", "Severity": "High", "Confidence": "High",
            "Evidence": "dangling", "Recommendation": "remove it", "Ignored": "x",
        }]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "takeover_TEST.csv"
            takeover._write_csv(path, takeover.TAKEOVER_COLUMNS, rows)
            with path.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, takeover.TAKEOVER_COLUMNS)
                written = list(reader)
        self.assertEqual(len(written), 1)
        self.assertEqual(written[0]["Provider"], "GitHub Pages")
        self.assertNotIn("Ignored", written[0])

    def test_main_writes_outputs_with_injected_query(self):
        query = FakeQuery({
            ("www.example.test", "CNAME"): ["old.github.io"],
            ("old.github.io", "A"): not_found(),
        })
        with tempfile.TemporaryDirectory() as tmp:
            out_csv = Path(tmp) / "takeover.csv"
            out_json = Path(tmp) / "coverage.json"
            with patch.object(takeover, "make_dns_query", return_value=query):
                rows, coverage = takeover.main([
                    "--hostname", "www.example.test",
                    "--approved-domain", "example.test",
                    "--output", str(out_csv), "--coverage", str(out_json),
                ])
            self.assertEqual(len(rows), 1)
            self.assertTrue(out_csv.is_file())
            self.assertIn("www.example.test", out_csv.read_text(encoding="utf-8"))
            self.assertTrue(out_json.is_file())
            self.assertIn('"dangling": 1', out_json.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
