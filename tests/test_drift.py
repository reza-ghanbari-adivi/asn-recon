"""Tests for scan-to-scan drift and snapshot persistence."""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from src import drift, fingerprint, takeover


SCAN_COLUMNS = ["IP", "Port", "Protocol", "Service", "Product", "Version"]
FINDING_COLUMNS = ["IP", "Port", "Category", "Finding", "Severity", "Evidence"]
NVD_COLUMNS = ["IP", "Port", "CVE", "Severity", "CVSS", "KEV", "Evidence_Level"]


def write_csv(path, columns, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def scan(ip, port, service, product="", version=""):
    return {"IP": ip, "Port": port, "Protocol": "tcp", "Service": service,
            "Product": product, "Version": version}


def finding(ip, port, title, severity="Medium", category="Configuration"):
    return {"IP": ip, "Port": port, "Category": category, "Finding": title,
            "Severity": severity, "Evidence": "evidence"}


def fp(ip, port, title="Home", body="aa", status="200", server="nginx"):
    return {"IP": ip, "Port": port, "Scheme": "http", "Status": status,
            "Title": title, "Body_SHA256": body, "Server": server}


def take(host, target="old.github.io", severity="High", signal="target_nxdomain"):
    return {"Hostname": host, "Final_Target": target, "Provider": "GitHub Pages",
            "Signal": signal, "Severity": severity, "Evidence": "dangling"}


PREV = "AS64500_20260101_000000"
CUR = "AS64500_20260102_000000"


def build_previous(reports):
    write_csv(reports / f"scan_report_{PREV}.csv", SCAN_COLUMNS, [
        scan("192.0.2.10", "80", "http", "nginx", "1.16.1"),
        scan("192.0.2.11", "22", "ssh", "OpenSSH", "7.4"),
        scan("192.0.2.12", "443", "https", "nginx", "1.16.1"),
    ])
    write_csv(reports / f"findings_{PREV}.csv", FINDING_COLUMNS, [
        finding("192.0.2.10", "80", "Server banner discloses software", "High"),
        finding("192.0.2.12", "443", "Old issue", "Low"),
    ])
    write_csv(reports / f"nvd_matches_{PREV}.csv", NVD_COLUMNS, [
        {"IP": "192.0.2.10", "Port": "80", "CVE": "CVE-2020-0001", "Severity": "High",
         "CVSS": "7.5", "KEV": "No", "Evidence_Level": "version"},
    ])
    write_csv(reports / f"web_fingerprints_{PREV}.csv", fingerprint.FINGERPRINT_COLUMNS, [
        fp("192.0.2.10", "80"),
        fp("192.0.2.12", "443"),
    ])
    write_csv(reports / f"takeover_{PREV}.csv", takeover.TAKEOVER_COLUMNS, [
        take("fixed.example.test"),
    ])


def build_current(reports, with_nvd=True, with_fp=True):
    write_csv(reports / f"scan_report_{CUR}.csv", SCAN_COLUMNS, [
        scan("192.0.2.10", "80", "http", "nginx", "1.18.0"),
        scan("192.0.2.11", "22", "ssh", "OpenSSH", "7.4"),
        scan("192.0.2.13", "8080", "http-proxy", "squid", "6.0"),
    ])
    write_csv(reports / f"findings_{CUR}.csv", FINDING_COLUMNS, [
        finding("192.0.2.10", "80", "Server banner discloses software and version", "High"),
        finding("192.0.2.11", "22", "SSH legacy algorithms enabled", "Medium"),
        finding("192.0.2.13", "8080", "Open proxy allows arbitrary destinations", "High"),
    ])
    if with_nvd:
        write_csv(reports / f"nvd_matches_{CUR}.csv", NVD_COLUMNS, [
            {"IP": "192.0.2.10", "Port": "80", "CVE": "CVE-2020-0001", "Severity": "High",
             "CVSS": "7.5", "KEV": "No", "Evidence_Level": "version"},
            {"IP": "192.0.2.10", "Port": "80", "CVE": "CVE-2021-0002", "Severity": "Critical",
             "CVSS": "9.8", "KEV": "Yes", "Evidence_Level": "version"},
            {"IP": "192.0.2.10", "Port": "80", "CVE": "CVE-2022-0003", "Severity": "Medium",
             "CVSS": "5.0", "KEV": "No", "Evidence_Level": "product"},
        ])
    if with_fp:
        write_csv(reports / f"web_fingerprints_{CUR}.csv", fingerprint.FINGERPRINT_COLUMNS, [
            fp("192.0.2.10", "80", title="Home", body="bb"),
            fp("192.0.2.13", "8080", title="Proxy", body="cc"),
        ])
    write_csv(reports / f"takeover_{CUR}.csv", takeover.TAKEOVER_COLUMNS, [
        take("new.example.test", target="gone.github.io"),
    ])


class NormalizeTests(unittest.TestCase):
    def test_banner_variants_share_a_family(self):
        for label in (
            "Server banner discloses software",
            "Server banner discloses software and version",
            "Server banner discloses software name",
            "  Server banner  discloses software and version ",
        ):
            self.assertEqual(
                drift.normalize_finding(label), "Server banner discloses software"
            )
        self.assertEqual(
            drift.normalize_finding("Missing HTTP security headers"),
            "Missing HTTP security headers",
        )

    def test_other_labels_unchanged(self):
        self.assertEqual(drift.normalize_finding("Tomcat manager interface reachable"),
                         "Tomcat manager interface reachable")
        self.assertEqual(drift.normalize_finding(""), "")


class PreviousTagTests(unittest.TestCase):
    def test_find_previous_tag_returns_latest_earlier_same_asn(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            for tag in (PREV, CUR, "AS64500_20260103_000000", "AS65000_20260102_120000"):
                write_csv(reports / f"scan_report_{tag}.csv", SCAN_COLUMNS, [])
            self.assertEqual(
                drift.find_previous_tag(reports, "AS64500_20260103_000000"), CUR
            )
            self.assertEqual(drift.find_previous_tag(reports, CUR), PREV)
            self.assertIsNone(drift.find_previous_tag(reports, PREV))
            self.assertIsNone(drift.find_previous_tag(reports, "not-a-tag"))


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.reports = Path(self.tmp.name)
        build_previous(self.reports)
        build_current(self.reports)

    def test_snapshot_records_coverage_and_normalised_findings(self):
        snap = drift.build_snapshot(self.reports, CUR)
        self.assertEqual(snap["tag"], CUR)
        self.assertTrue(snap["coverage"]["nvd"])
        self.assertTrue(snap["coverage"]["fingerprints"])
        self.assertTrue(snap["coverage"]["takeover"])
        self.assertFalse(snap["coverage"]["nuclei"])
        self.assertIn("192.0.2.10:80", snap["endpoints"])
        self.assertIn("192.0.2.10:80|Server banner discloses software", snap["findings"])
        self.assertEqual(
            snap["findings"]["192.0.2.10:80|Server banner discloses software"]["raw_finding"],
            "Server banner discloses software and version",
        )
        # product-level fallback rows are not counted as version-matched CVEs
        self.assertEqual(set(snap["cves"]), {"CVE-2020-0001", "CVE-2021-0002"})
        self.assertTrue(snap["cves"]["CVE-2021-0002"]["kev"])

    def test_compare_snapshots_detects_asset_finding_cve_page_and_takeover_changes(self):
        prev = drift.build_snapshot(self.reports, PREV)
        cur = drift.build_snapshot(self.reports, CUR)
        result = drift.compare_snapshots(prev, cur)

        self.assertTrue(result["available"])
        self.assertEqual(result["previous_tag"], PREV)
        self.assertEqual([e["endpoint"] for e in result["endpoints_added"]], ["192.0.2.13:8080"])
        self.assertEqual([e["endpoint"] for e in result["endpoints_removed"]], ["192.0.2.12:443"])
        self.assertEqual(len(result["service_changes"]), 1)
        self.assertEqual(result["service_changes"][0]["field"], "version")
        self.assertEqual(result["service_changes"][0]["previous"], "1.16.1")
        self.assertEqual(result["service_changes"][0]["current"], "1.18.0")

        added = {item["key"] for item in result["findings_added"]}
        self.assertEqual(added, {
            "192.0.2.11:22|SSH legacy algorithms enabled",
            "192.0.2.13:8080|Open proxy allows arbitrary destinations",
        })
        resolved = {item["key"] for item in result["findings_resolved"]}
        self.assertEqual(resolved, {"192.0.2.12:443|Old issue"})
        self.assertEqual(len(result["findings_relabeled"]), 1)
        self.assertEqual(
            result["findings_relabeled"][0]["previous"],
            "Server banner discloses software",
        )
        self.assertEqual(result["counts"]["findings_added"], 2)
        self.assertEqual(result["counts"]["findings_resolved"], 1)
        self.assertEqual(result["counts"]["findings_relabeled"], 1)

        self.assertTrue(result["cve_comparison"]["available"])
        self.assertEqual(
            [item["cve"] for item in result["cve_comparison"]["added"]], ["CVE-2021-0002"]
        )
        self.assertEqual(result["cve_comparison"]["removed"], [])

        self.assertTrue(result["web_comparison"]["available"])
        self.assertEqual(result["web_comparison"]["endpoints_changed"], 1)
        self.assertEqual(result["web_comparison"]["changes"][0]["field"], "body_sha256")

        self.assertTrue(result["takeover"]["available"])
        self.assertEqual([item["hostname"] for item in result["takeover"]["added"]],
                         ["new.example.test"])
        self.assertEqual([item["hostname"] for item in result["takeover"]["resolved"]],
                         ["fixed.example.test"])

    def test_cve_and_page_changes_are_not_claimed_when_prior_data_is_missing(self):
        copy = self.reports / "no_prior_data"
        copy.mkdir()
        build_previous(copy)
        (copy / f"nvd_matches_{PREV}.csv").unlink()
        (copy / f"web_fingerprints_{PREV}.csv").unlink()
        build_current(copy)
        result = drift.build_drift(copy, CUR)

        self.assertFalse(result["cve_comparison"]["available"])
        self.assertIn("unavailable", result["cve_comparison"]["reason"])
        self.assertEqual(result["cve_comparison"]["added"], [])
        self.assertFalse(result["web_comparison"]["available"])
        self.assertEqual(result["web_comparison"]["changes"], [])
        self.assertEqual(result["counts"]["cves_added"], 0)
        self.assertEqual(result["counts"]["web_changes"], 0)
        self.assertEqual(
            set(result["coverage"]["added"]), {"nvd", "fingerprints"}
        )
        # Genuine findings are still compared even when other streams are missing.
        self.assertEqual(result["counts"]["findings_added"], 2)

    def test_missing_stream_in_current_snapshot_is_a_coverage_removal(self):
        copy = self.reports / "current_missing"
        copy.mkdir()
        build_previous(copy)
        build_current(copy, with_nvd=False, with_fp=False)
        result = drift.build_drift(copy, CUR)
        self.assertFalse(result["cve_comparison"]["available"])
        self.assertFalse(result["web_comparison"]["available"])
        self.assertEqual(set(result["coverage"]["removed"]), {"nvd", "fingerprints"})


class PersistenceTests(unittest.TestCase):
    def test_build_drift_writes_snapshot_and_drift_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            build_previous(reports)
            build_current(reports)
            result = drift.build_drift(reports, CUR)
            snapshot_path = reports / f"snapshot_{CUR}.json"
            drift_path = reports / f"drift_{CUR}.json"
            self.assertTrue(snapshot_path.is_file())
            self.assertTrue(drift_path.is_file())
            saved = json.loads(drift_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["counts"], result["counts"])
            self.assertEqual(saved["previous_tag"], PREV)
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["tag"], CUR)

    def test_no_previous_tag_is_a_baseline_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            build_current(reports)
            result = drift.build_drift(reports, CUR)
            self.assertFalse(result["available"])
            self.assertIn("baseline", result["reason"].lower())
            self.assertTrue((reports / f"snapshot_{CUR}.json").is_file())
            saved = json.loads((reports / f"drift_{CUR}.json").read_text(encoding="utf-8"))
            self.assertFalse(saved["available"])

    def test_explicit_previous_tag_without_scan_csv_is_not_compared(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            build_current(reports)
            result = drift.build_drift(reports, CUR, previous_tag="AS64500_19990101_000000")
            self.assertFalse(result["available"])
            self.assertIn("no scan_report", result["reason"])


if __name__ == "__main__":
    unittest.main()
