"""Tests for the offline new-CVE recheck against an existing scan inventory."""

import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import nvd_match, recheck

SCAN_COLUMNS = ["IP", "Port", "Protocol", "Service", "Product", "Version"]


def write_csv(path, columns, rows):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({column: row.get(column, "") for column in columns})


def cve_payload(cve_id, criteria, *, status="Analyzed", score="9.8",
                severity="CRITICAL", range_keys=None):
    match = {"vulnerable": True, "criteria": criteria}
    if range_keys:
        match.update(range_keys)
    return {
        "cve": {
            "id": cve_id,
            "vulnStatus": status,
            "published": "2026-01-02T10:00:00.000",
            "descriptions": [{"lang": "en", "value": f"Description for {cve_id}."}],
            "metrics": {
                "cvssMetricV31": [{
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": float(score),
                        "baseSeverity": severity,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                }]
            },
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
            "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}],
            "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
        }
    }


TOMCAT_RANGE = {
    "versionStartIncluding": "9.0.0",
    "versionEndExcluding": "9.0.99",
}


def write_cache(path, entries):
    payload = {}
    for cve_id, vuln in entries.items():
        payload[f"cve:{cve_id}"] = {
            "fetched_at": "2026-01-02T00:00:00+00:00",
            "key": f"cve:{cve_id}",
            "query": {"cveId": cve_id},
            "totalResults": 1,
            "vulnerabilities": [vuln],
        }
    Path(path).write_text(json.dumps(payload), encoding="utf-8")


ROWS = [
    {"IP": "192.0.2.10", "Port": "80", "Protocol": "tcp", "Service": "http",
     "Product": "Apache Tomcat", "Version": "9.0.91"},
    {"IP": "192.0.2.11", "Port": "80", "Protocol": "tcp", "Service": "http",
     "Product": "Apache Tomcat", "Version": "9.0.99"},
    {"IP": "192.0.2.12", "Port": "22", "Protocol": "tcp", "Service": "ssh",
     "Product": "OpenSSH", "Version": "7.4"},
    {"IP": "192.0.2.13", "Port": "9000", "Protocol": "tcp", "Service": "custom",
     "Product": "CustomApp", "Version": "1.0"},
    {"IP": "192.0.2.14", "Port": "8080", "Protocol": "tcp", "Service": "http",
     "Product": "Apache Tomcat", "Version": ""},
    {"IP": "198.51.100.1", "Port": "80", "Protocol": "tcp", "Service": "http",
     "Product": "Apache Tomcat", "Version": "9.0.91"},
]
NETWORKS = ["192.0.2.0/24"]


class InputTests(unittest.TestCase):
    def test_normalize_cve_ids_uppercases_dedupes_and_validates(self):
        self.assertEqual(
            recheck.normalize_cve_ids(["cve-2026-1234", "CVE-2026-1234, CVE-2026-5678"]),
            ["CVE-2026-1234", "CVE-2026-5678"],
        )
        self.assertEqual(recheck.normalize_cve_ids([" ", ""]), [])
        with self.assertRaises(ValueError):
            recheck.normalize_cve_ids(["NOT-A-CVE"])
        with self.assertRaises(ValueError):
            recheck.normalize_cve_ids(["CVE-26-1"])

    def test_load_scan_rows_requires_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                recheck.load_scan_rows(Path(tmp) / "missing.csv")


class FetchCveTests(unittest.TestCase):
    def test_fetch_cve_reads_cached_payload_and_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            write_cache(cache, {
                "CVE-2026-9999": cve_payload(
                    "CVE-2026-9999", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    range_keys=TOMCAT_RANGE,
                ),
            })
            entry = recheck.fetch_cve("cve-2026-9999", cache_path=cache)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["CVE"], "CVE-2026-9999")
            self.assertEqual(entry["Severity"], "Critical")
            self.assertEqual(entry["CVSS"], "9.8")
            self.assertEqual(entry["CWE"], "CWE-502")
            self.assertEqual(entry["Description"], "Description for CVE-2026-9999.")
            self.assertEqual(len(entry["_CPE_Match"]), 1)

    def test_rejected_or_absent_cve_is_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            write_cache(cache, {
                "CVE-2026-0002": cve_payload(
                    "CVE-2026-0002", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    status="Rejected", range_keys=TOMCAT_RANGE,
                ),
            })
            self.assertIsNone(recheck.fetch_cve("CVE-2026-0002", cache_path=cache))
            self.assertIsNone(recheck.fetch_cve("CVE-2030-0001", cache_path=cache))


class MatchTests(unittest.TestCase):
    def test_version_range_evaluation_and_unmapped_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            write_cache(cache, {
                "CVE-2026-9999": cve_payload(
                    "CVE-2026-9999", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    range_keys=TOMCAT_RANGE,
                ),
                "CVE-2026-0001": cve_payload(
                    "CVE-2026-0001", "cpe:2.3:a:apache:tomcat:-:*:*:*:*:*:*:*",
                    score="7.5", severity="HIGH",
                ),
            })
            entry = recheck.fetch_cve("CVE-2026-9999", cache_path=cache)
            matches, counts = recheck.match_cve_to_endpoints(
                entry, ROWS, networks=NETWORKS, kev_ids={"CVE-2026-9999"},
            )
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["IP"], "192.0.2.10")
        self.assertEqual(matches[0]["Port"], "80")
        self.assertEqual(matches[0]["CVE"], "CVE-2026-9999")
        self.assertEqual(matches[0]["Version_Range_Check"], "in_range")
        self.assertEqual(matches[0]["KEV"], "Yes")
        self.assertIn("falls within", matches[0]["Evidence_Basis"])
        self.assertEqual(counts, {
            "in_scope_endpoints": 5,
            "assessable_endpoints": 3,
            "unmapped_endpoints": 2,
            "matched_endpoints": 1,
        })

    def test_undetermined_range_is_kept_for_manual_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            write_cache(cache, {
                "CVE-2026-0001": cve_payload(
                    "CVE-2026-0001", "cpe:2.3:a:apache:tomcat:-:*:*:*:*:*:*:*",
                    score="7.5", severity="HIGH",
                ),
            })
            entry = recheck.fetch_cve("CVE-2026-0001", cache_path=cache)
            matches, counts = recheck.match_cve_to_endpoints(entry, ROWS, networks=NETWORKS)
        self.assertEqual({row["IP"] for row in matches}, {"192.0.2.10", "192.0.2.11"})
        self.assertTrue(all(row["Version_Range_Check"] == "unknown" for row in matches))
        self.assertTrue(all("undetermined" in row["Evidence_Basis"] for row in matches))
        self.assertEqual(counts["matched_endpoints"], 2)

    def test_recheck_cves_combines_ids_and_reports_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            write_cache(cache, {
                "CVE-2026-9999": cve_payload(
                    "CVE-2026-9999", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    range_keys=TOMCAT_RANGE,
                ),
            })
            result = recheck.recheck_cves(
                ROWS, ["CVE-2026-9999", "CVE-2030-0001"], networks=NETWORKS,
                cache_path=cache, pause=0,
            )
        summary = result["summary"]
        self.assertEqual(summary["cve_ids"], ["CVE-2026-9999", "CVE-2030-0001"])
        self.assertEqual(summary["found"], ["CVE-2026-9999"])
        self.assertEqual(summary["not_found"], ["CVE-2030-0001"])
        self.assertEqual(summary["matched_by_cve"], {"CVE-2026-9999": 1})
        self.assertEqual(summary["unmapped_endpoints"], 2)
        self.assertEqual(len(result["rows"]), 1)

    def test_recheck_requires_cve_ids(self):
        with self.assertRaises(ValueError):
            recheck.recheck_cves(ROWS, [])


class CliTests(unittest.TestCase):
    def test_main_writes_csv_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scan = tmp / "scan_report_AS64500_20260102_000000.csv"
            write_csv(scan, SCAN_COLUMNS, ROWS)
            cache = tmp / "cache.json"
            write_cache(cache, {
                "CVE-2026-9999": cve_payload(
                    "CVE-2026-9999", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                    range_keys=TOMCAT_RANGE,
                ),
            })
            out = tmp / "recheck.csv"
            summary_path = tmp / "recheck.json"
            with patch("sys.stdout"):
                code = recheck.main([
                    "--scan-csv", str(scan), "--cidrs", ",".join(NETWORKS),
                    "--cve", "CVE-2026-9999", "--cache", str(cache),
                    "--kev-csv", str(tmp / "missing_kev.csv"),
                    "--output", str(out), "--summary", str(summary_path),
                ])
            self.assertEqual(code, 0)
            self.assertTrue(out.is_file())
            with out.open(encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, recheck.RECHECK_COLUMNS)
                rows = list(reader)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["IP"], "192.0.2.10")
            self.assertEqual(rows[0]["Version_Range_Check"], "in_range")
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["found"], ["CVE-2026-9999"])
            self.assertEqual(summary["matched_endpoints"], 1)
            self.assertEqual(summary["unmapped_endpoints"], 2)

    def test_main_returns_one_on_invalid_cve(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scan = tmp / "scan.csv"
            write_csv(scan, SCAN_COLUMNS, ROWS)
            with patch("sys.stderr"), patch("sys.stdout"):
                code = recheck.main([
                    "--scan-csv", str(scan), "--cve", "bogus",
                    "--cache", str(tmp / "cache.json"),
                    "--output", str(tmp / "out.csv"),
                ])
            self.assertEqual(code, 1)

    def test_main_returns_one_when_nvd_is_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scan = tmp / "scan.csv"
            write_csv(scan, SCAN_COLUMNS, ROWS)
            with patch.object(recheck, "recheck_cves", side_effect=nvd_match.NvdUnavailable("offline")), \
                    patch("sys.stderr"), patch("sys.stdout"):
                code = recheck.main([
                    "--scan-csv", str(scan), "--cve", "CVE-2026-9999",
                    "--cache", str(tmp / "cache.json"),
                    "--output", str(tmp / "out.csv"),
                ])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
