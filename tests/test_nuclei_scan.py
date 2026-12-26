"""Tests for the optional active Nuclei HTTP template scan."""

import csv
import ipaddress
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import nuclei_scan


NETWORKS = [ipaddress.ip_network("192.0.2.0/24")]


def scan_row(ip, port, service, cert_names=""):
    return {
        "IP": ip,
        "Port": str(port),
        "Service": service,
        "TLS_certificate_names_on_this_port": cert_names,
    }


class TargetTests(unittest.TestCase):
    def test_build_targets_only_in_scope_http_endpoints(self):
        rows = [
            scan_row("192.0.2.10", 80, "http"),
            scan_row("192.0.2.10", 443, "https"),
            scan_row("192.0.2.12", 8443, "ssl/http"),
            scan_row("192.0.2.11", 22, "ssh"),
            scan_row("192.0.2.13", 9000, "http", ""),
            scan_row("198.51.100.7", 80, "http"),
        ]
        targets = nuclei_scan.build_targets(rows, NETWORKS)
        urls = [target["url"] for target in targets]
        self.assertEqual(
            urls,
            [
                "http://192.0.2.10:80",
                "https://192.0.2.10:443",
                "https://192.0.2.12:8443",
                "http://192.0.2.13:9000",
            ],
        )
        self.assertNotIn("198.51.100.7", " ".join(urls))

    def test_in_scope_rejects_out_of_range_and_invalid(self):
        self.assertTrue(nuclei_scan.in_scope("192.0.2.10", NETWORKS))
        self.assertFalse(nuclei_scan.in_scope("198.51.100.10", NETWORKS))
        self.assertFalse(nuclei_scan.in_scope("not-an-ip", NETWORKS))


class CommandTests(unittest.TestCase):
    def test_build_command_uses_conservative_profile(self):
        command = nuclei_scan.build_command(
            "nuclei", "targets.txt", "out.jsonl", ["/templates"],
            tags="kev", rate_limit=25, concurrency=5,
        )
        self.assertIn("-jsonl", command)
        self.assertIn("-silent", command)
        self.assertIn("-duc", command)
        self.assertIn("-ni", command)
        self.assertIn("-dr", command)
        self.assertIn("-or", command)
        self.assertIn("-ot", command)
        self.assertEqual(command[command.index("-pt") + 1], "http")
        self.assertEqual(command[command.index("-tags") + 1], "kev")
        excluded = command[command.index("-etags") + 1].split(",")
        for tag in ("dos", "fuzz", "fuzzing", "intrusive", "bruteforce",
                    "headless", "file", "code", "oast", "ssrf",
                    "default-login"):
            self.assertIn(tag, excluded)
        self.assertEqual(command.count("-t"), 1)
        self.assertEqual(command[command.index("-t") + 1], "/templates")

    def test_build_command_all_omits_tag_filter_but_keeps_exclusions(self):
        command = nuclei_scan.build_command(
            "nuclei", "targets.txt", "out.jsonl", ["/templates"], tags="all",
        )
        self.assertNotIn("-tags", command)
        self.assertIn("-etags", command)
        self.assertIn("-pt", command)


class TemplatePathTests(unittest.TestCase):
    def test_resolve_template_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                nuclei_scan.resolve_template_paths(root, None), [str(root)]
            )
            custom = root / "custom"
            custom.mkdir()
            self.assertEqual(
                nuclei_scan.resolve_template_paths(root, str(custom)),
                [str(custom)],
            )
            with self.assertRaises(nuclei_scan.NucleiUnavailable):
                nuclei_scan.resolve_template_paths(root, str(root / "missing"))


class ParseTests(unittest.TestCase):
    def test_parse_results_filters_scope_dedupes_and_normalizes(self):
        payloads = [
            {
                "template-id": "CVE-2026-0001",
                "matcher-name": "body",
                "matched-at": "http://192.0.2.10:80/test",
                "ip": "192.0.2.10",
                "port": "80",
                "extracted-results": ["x", "y"],
                "timestamp": "2026-12-26T00:00:00Z",
                "info": {
                    "name": "Example check",
                    "severity": "high",
                    "tags": ["kev", "cve"],
                    "reference": ["https://example.test/advisory"],
                    "description": "Example description",
                    "remediation": "Patch the product.",
                },
            },
            # Exact duplicate must be skipped.
            {
                "template-id": "CVE-2026-0001",
                "matcher-name": "body",
                "matched-at": "http://192.0.2.10:80/test",
                "ip": "192.0.2.10",
                "port": "80",
                "info": {"name": "Example check", "severity": "high"},
            },
            # Host/URL-only result uses URL port and falls back to matched-at.
            {
                "template-id": "CVE-2026-0002",
                "matched-at": "https://192.0.2.11:443/path",
                "host": "192.0.2.11",
                "info": {"name": "Second check", "severity": "critical"},
            },
            # Out-of-scope result must be dropped.
            {
                "template-id": "CVE-2026-0003",
                "matched-at": "http://198.51.100.7:80/",
                "ip": "198.51.100.7",
                "port": "80",
                "info": {"name": "Out of scope", "severity": "high"},
            },
        ]
        text = "\n".join(
            json.dumps(item) for item in payloads[:3] + payloads[3:]
        )
        text = "[INF] log line\nnot json\n" + text + "\n"
        rows = nuclei_scan.parse_results(text, NETWORKS)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["IP"], "192.0.2.11")
        self.assertEqual(rows[0]["Port"], "443")
        self.assertEqual(rows[0]["Severity"], "Critical")
        self.assertEqual(rows[0]["Service"], "https")
        self.assertEqual(rows[1]["IP"], "192.0.2.10")
        self.assertEqual(rows[1]["Severity"], "High")
        self.assertEqual(rows[1]["Extracted_Results"], "x; y")
        self.assertEqual(rows[1]["Tags"], "kev, cve")
        self.assertEqual(rows[1]["Reference"], "https://example.test/advisory")
        self.assertEqual(rows[1]["Source"], "nuclei")

    def test_parse_results_ignores_empty_or_malformed(self):
        self.assertEqual(nuclei_scan.parse_results("", NETWORKS), [])
        self.assertEqual(
            nuclei_scan.parse_results("not json\n{}\n", NETWORKS), []
        )


class RunTests(unittest.TestCase):
    def test_run_nuclei_scopes_targets_and_writes_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "nuclei"
            fake_bin.write_text("", encoding="utf-8")
            templates = root / "templates"
            templates.mkdir()
            rows = [
                scan_row("192.0.2.10", 80, "http"),
                scan_row("192.0.2.11", 22, "ssh"),
                scan_row("198.51.100.7", 80, "http"),
            ]
            captured = {}

            def fake_run(command, **kwargs):
                self.assertNotIn("shell", kwargs)
                self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
                targets_path = Path(command[command.index("-l") + 1])
                captured["targets"] = targets_path.read_text().splitlines()
                output_path = Path(command[command.index("-o") + 1])
                output_path.write_text(
                    json.dumps({
                        "template-id": "CVE-2026-0001",
                        "matched-at": "http://192.0.2.10:80/x",
                        "ip": "192.0.2.10",
                        "port": "80",
                        "info": {"name": "Check", "severity": "high"},
                    }) + "\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(command, 0, "", "")

            with mock.patch.object(
                nuclei_scan.subprocess, "run", side_effect=fake_run
            ):
                results = nuclei_scan.run_nuclei(
                    rows, NETWORKS, nuclei_bin=str(fake_bin),
                    template_root=str(templates), timeout=30,
                )
            self.assertEqual(captured["targets"], ["http://192.0.2.10:80"])
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["Template_ID"], "CVE-2026-0001")

            output = root / "nuclei.csv"
            nuclei_scan.write_csv(output, results)
            with output.open(encoding="utf-8", newline="") as handle:
                written = list(csv.DictReader(handle))
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0]["IP"], "192.0.2.10")
            self.assertEqual(written[0]["Severity"], "High")

    def test_run_nuclei_without_targets_does_not_spawn_process(self):
        rows = [scan_row("192.0.2.11", 22, "ssh")]
        with mock.patch.object(nuclei_scan.subprocess, "run") as run:
            results = nuclei_scan.run_nuclei(rows, NETWORKS)
        self.assertEqual(results, [])
        run.assert_not_called()


class CoverageTests(unittest.TestCase):
    def _write_template(self, root, filename, text):
        path = Path(root) / "http" / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_template_coverage_classifies_eligible_excluded_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_template(
                tmp, "CVE-2024-0001.yaml",
                "id: CVE-2024-0001\ninfo:\n  name: First\n  severity: high\n"
                "  tags: cve,cve2024,kev,vuln\nhttp:\n  - method: GET\n",
            )
            self._write_template(
                tmp, "CVE-2024-0002.yaml",
                "id: CVE-2024-0002\ninfo:\n  name: Second\n  severity: critical\n"
                "  tags: cve,cve2024,intrusive,kev\nhttp:\n  - method: PUT\n",
            )
            self._write_template(
                tmp, "not-a-cve.yaml",
                "id: something\ninfo:\n  name: Third\n  tags: kev,cve\n"
                "http:\n  - method: GET\n",
            )
            result = nuclei_scan.template_coverage(
                ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-9999"],
                template_root=tmp, tags="kev",
            )
            self.assertEqual(result["template_count"], 2)
            self.assertEqual(
                result["cves"]["CVE-2024-0001"]["status"], "eligible"
            )
            self.assertEqual(
                result["cves"]["CVE-2024-0002"]["status"], "excluded"
            )
            self.assertEqual(
                result["cves"]["CVE-2024-0002"]["templates"][0]["excluded_by"],
                ["intrusive"],
            )
            self.assertEqual(
                result["cves"]["CVE-2024-9999"]["status"], "no_template"
            )

    def test_template_coverage_flags_templates_outside_selected_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_template(
                tmp, "CVE-2024-0003.yaml",
                "id: CVE-2024-0003\ninfo:\n  name: Other\n  severity: high\n"
                "  tags: cve,cve2024,other\nhttp:\n  - method: GET\n",
            )
            result = nuclei_scan.template_coverage(
                ["CVE-2024-0003"], template_root=tmp, tags="kev",
            )
            self.assertEqual(result["template_count"], 0)
            self.assertEqual(
                result["cves"]["CVE-2024-0003"]["status"], "not_in_profile"
            )


if __name__ == "__main__":
    unittest.main()
