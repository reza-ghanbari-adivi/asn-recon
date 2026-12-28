"""Tests for the Nmap NSE active-check wrapper."""

import ipaddress
import tempfile
import unittest
from pathlib import Path

from src import nmap_vuln

XML_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache Tomcat" version="9.0.91"/>
        <script id="http-vuln-cve2024-0001" output="State: VULNERABLE&#10;CVE-2024-0001"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="7.5"/>
        <script id="ssh-auth-methods" output="Supported authentication methods:"/>
      </port>
    </ports>
    <hostscript>
      <script id="broadcast-igmp-discovery" output="No IGMP devices found"/>
    </hostscript>
  </host>
  <host>
    <address addr="198.51.100.9" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
        <script id="http-vuln-cve2024-9999" output="State: VULNERABLE"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TargetTests(unittest.TestCase):
    def test_build_targets_filters_scope(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "80"},
            {"IP": "192.0.2.10", "Port": "22"},
            {"IP": "198.51.100.9", "Port": "80"},
        ]
        self.assertEqual(
            nmap_vuln.build_targets(rows, networks), {"192.0.2.10": [22, 80]}
        )

    def test_build_command_uses_selector_and_ports(self):
        command = nmap_vuln.build_command(
            "/usr/bin/nmap", {"192.0.2.10": [22, 80]}, "/tmp/out.xml"
        )
        self.assertIn("vuln and not dos", command)
        self.assertIn("22,80", command)
        self.assertEqual(command[-1], "192.0.2.10")

    def test_build_command_requires_targets(self):
        with self.assertRaises(ValueError):
            nmap_vuln.build_command("/usr/bin/nmap", {}, "/tmp/out.xml")


class ParseTests(unittest.TestCase):
    def _xml(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "scan.xml"
        path.write_text(XML_SAMPLE, encoding="utf-8")
        return path

    def test_parse_results_filters_scope_and_extracts_cves(self):
        networks = [ipaddress.ip_network("192.0.2.0/24")]
        rows = [
            {"IP": "192.0.2.10", "Port": "80"},
            {"IP": "192.0.2.10", "Port": "22"},
        ]
        results = nmap_vuln.parse_results(self._xml(), rows, networks)
        ids = {(row["IP"], row["Port"], row["Script_ID"]) for row in results}
        self.assertIn(("192.0.2.10", "80", "http-vuln-cve2024-0001"), ids)
        self.assertIn(("192.0.2.10", "22", "ssh-auth-methods"), ids)
        # Out-of-scope host and its scripts are dropped.
        self.assertFalse(any(row["IP"] == "198.51.100.9" for row in results))
        vuln = next(row for row in results if row["Port"] == "80")
        self.assertEqual(vuln["Severity"], "Medium")
        self.assertEqual(vuln["CVEs"], "CVE-2024-0001")

    def test_classify_severity(self):
        self.assertEqual(
            nmap_vuln.classify_severity("http-vuln-cve2024-0001", "State: VULNERABLE"),
            "Medium",
        )
        self.assertEqual(
            nmap_vuln.classify_severity(
                "http-phpmyadmin-dir-traversal", "State: LIKELY VULNERABLE"
            ),
            "Low",
        )
        self.assertEqual(
            nmap_vuln.classify_severity("ssl-enum-ciphers", "TLS 1.0 enabled"),
            "Low",
        )
        self.assertEqual(
            nmap_vuln.classify_severity("some-info", "hello"), "Info"
        )

    def test_classify_confidence(self):
        self.assertEqual(
            nmap_vuln.classify_confidence("x", "State: VULNERABLE"), "High"
        )
        self.assertEqual(
            nmap_vuln.classify_confidence("x", "State: LIKELY VULNERABLE"),
            "Low (heuristic)",
        )
        self.assertEqual(
            nmap_vuln.classify_confidence("x", "references CVE-2024-0001"),
            "Low (version reference)",
        )
        self.assertEqual(nmap_vuln.classify_confidence("x", "hello"), "Informational")

    def test_noise_is_filtered(self):
        for output in (
            "ERROR: Script execution failed (use -d to debug)",
            "The SMTP server is not Exim: NOT VULNERABLE",
            "No reply from server (TIMEOUT)",
            "Couldn't find any DOM based XSS.",
            "State: UNKNOWN (unable to test)",
            "Could not negotiate a connection",
            "returned less data than it was supposed to",
            "",
        ):
            self.assertTrue(nmap_vuln.is_noise(output), output)
        self.assertFalse(nmap_vuln.is_noise("State: VULNERABLE"))
        # litespeed false positive: script echoed an HTML page, not source code.
        self.assertTrue(nmap_vuln.is_noise(
            "<!DOCTYPE html><html>login</html>", "http-litespeed-sourcecode-download"
        ))
        # phpMyAdmin heuristic fires on IIS generic 500 pages; target file absent.
        self.assertTrue(nmap_vuln.is_noise(
            "State: LIKELY VULNERABLE\n../../../../../etc/passwd not found.",
            "http-phpmyadmin-dir-traversal",
        ))
        self.assertFalse(nmap_vuln.is_noise(
            "State: VULNERABLE (Exploitable)\n../../../../../etc/passwd :\nroot:x:0:0",
            "http-phpmyadmin-dir-traversal",
        ))
        # JBoss JMX check is a false positive on a catch-all IIS login page.
        jmx = "/jmx-console/: Authentication was not required"
        self.assertTrue(nmap_vuln.is_noise(jmx, "http-vuln-cve2010-0738", "Microsoft IIS httpd"))
        self.assertFalse(nmap_vuln.is_noise(jmx, "http-vuln-cve2010-0738", "JBoss AS"))

    def test_extra_classifications(self):
        self.assertEqual(nmap_vuln.classify_severity("http-enum", "/blog/ Blog"), "Info")
        self.assertEqual(
            nmap_vuln.classify_severity(
                "http-vuln-cve2010-0738", "/jmx-console/: Authentication was not required"
            ),
            "Medium",
        )
        self.assertEqual(
            nmap_vuln.classify_confidence(
                "http-vuln-cve2010-0738", "/jmx-console/: Authentication was not required"
            ),
            "High",
        )


if __name__ == "__main__":
    unittest.main()
