"""Tests for the optional JSON webhook notification."""

import json
import tempfile
import unittest
import urllib.error
from pathlib import Path

from src import notify


class FakeResponse:
    def __init__(self, status=200):
        self.status = status
        self.read_called = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getcode(self):
        return self.status


class FakeOpener:
    def __init__(self, status=200, error=None):
        self.status = status
        self.error = error
        self.calls = []

    def __call__(self, request, timeout=None):
        self.calls.append((request, timeout))
        if self.error is not None:
            raise self.error
        return FakeResponse(self.status)


def sample_facts():
    return {
        "host_count": 59,
        "endpoint_count": 131,
        "findings_total": 154,
        "issues_total": 23,
        "issues_by_sev": {"Critical": 1, "High": 2, "Medium": 13, "Low": 4, "Info": 3},
        "high_issue_count": 3,
        "nvd_version_unique_count": 527,
        "nvd_version_unique": {
            "CVE-2025-24813": {"KEV": "Yes"},
            "CVE-2023-44487": {"KEV": "Yes"},
            "CVE-2020-0001": {"KEV": ""},
        },
        "advisory_cves": 7,
        "takeover_rows": [{"Hostname": "www.example.test", "Severity": "High"}],
    }


def sample_drift():
    added = [
        {"key": f"192.0.2.{i}:22|Legacy SSH algorithms", "endpoint": f"192.0.2.{i}:22",
         "severity": "Medium", "finding": "Legacy SSH algorithms"}
        for i in range(1, 16)
    ]
    cves = [
        {"cve": "CVE-2026-0001", "severity": "Critical", "kev": True, "endpoints": ["192.0.2.1:443"]},
        {"cve": "CVE-2026-0002", "severity": "High", "kev": False, "endpoints": ["192.0.2.1:443"]},
        {"cve": "CVE-2026-0003", "severity": "Medium", "kev": False, "endpoints": ["192.0.2.1:443"]},
    ]
    return {
        "available": True,
        "previous_tag": "AS64500_20260101_000000",
        "counts": {
            "findings_added": 15, "findings_resolved": 0, "endpoints_added": 2,
            "cves_added": 3, "web_changes": 0, "takeover_findings": 1,
        },
        "findings_added": added,
        "cve_comparison": {"available": True, "added": cves, "removed": []},
        "coverage": {"added": ["nvd"], "removed": []},
        "takeover": {"findings": [
            {"hostname": "www.example.test", "final_target": "old.github.io", "severity": "High"}
        ]},
    }


class PayloadTests(unittest.TestCase):
    def test_summary_and_text_include_counts_kev_and_takeover(self):
        payload = notify.build_payload(
            sample_facts(), drift=None, tag="AS64500_20260102_000000",
            asn="AS64500", report_path="/tmp/reports/monthly/report.pdf",
        )
        self.assertEqual(payload["event"], "assessment.completed")
        self.assertEqual(payload["tag"], "AS64500_20260102_000000")
        self.assertEqual(payload["asn"], "AS64500")
        self.assertEqual(payload["report"], {"file": "report.pdf"})
        summary = payload["summary"]
        self.assertEqual(summary["hosts"], 59)
        self.assertEqual(summary["endpoints"], 131)
        self.assertEqual(summary["grouped_issues"], 23)
        self.assertEqual(summary["critical_high_issues"], 3)
        self.assertEqual(summary["version_matched_cves"], 527)
        self.assertEqual(summary["version_confirmed_kev"], ["CVE-2023-44487", "CVE-2025-24813"])
        self.assertEqual(summary["takeover_findings"], 1)
        self.assertIn("CVE-2025-24813", payload["text"])
        self.assertIn("23 grouped issue(s)", payload["text"])
        self.assertIn("Baseline snapshot", payload["text"])
        self.assertFalse(payload["changes"]["available"])
        self.assertNotIn("nvd_version_unique", json.dumps(payload)[:2000])

    def test_drift_changes_are_summarised_and_capped(self):
        payload = notify.build_payload(sample_facts(), drift=sample_drift(), tag="TAG", asn="AS64500")
        changes = payload["changes"]
        self.assertTrue(changes["available"])
        self.assertEqual(changes["previous_tag"], "AS64500_20260101_000000")
        self.assertEqual(len(changes["new_findings"]), 12)
        self.assertEqual([item["cve"] for item in changes["new_cves"]],
                         ["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual(changes["new_cve_count"], 3)
        self.assertEqual(changes["coverage_added"], ["nvd"])
        self.assertEqual(changes["takeover_review_leads"][0]["hostname"], "www.example.test")
        self.assertIn("Since AS64500_20260101_000000", payload["text"])
        self.assertIn("NEW CVE [Critical] CVE-2026-0001 (KEV)", payload["text"])
        self.assertIn("REVIEW [High] dangling CNAME", payload["text"])
        self.assertLessEqual(len(payload["text"]), notify._TEXT_LIMIT)

    def test_missing_drift_and_facts_do_not_crash(self):
        payload = notify.build_payload({})
        self.assertEqual(payload["summary"]["hosts"], 0)
        self.assertEqual(payload["summary"]["grouped_issues"], 0)
        self.assertFalse(payload["changes"]["available"])
        self.assertNotIn("report", payload)


class SendTests(unittest.TestCase):
    def test_successful_post_sets_json_headers_and_auth(self):
        opener = FakeOpener(status=204)
        result = notify.send_webhook(
            "https://hooks.example.test/notify", {"text": "hello"}, timeout=5,
            token="secret-token", opener=opener,
        )
        self.assertEqual(result, {"ok": True, "status": 204, "error": ""})
        request, timeout = opener.calls[0]
        self.assertEqual(timeout, 5)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Content-type"), "application/json; charset=utf-8")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")
        self.assertEqual(json.loads(request.data.decode("utf-8")), {"text": "hello"})

    def test_no_authorization_header_without_token(self):
        opener = FakeOpener()
        notify.send_webhook("http://127.0.0.1:9/hook", {"ok": 1}, opener=opener)
        request, _ = opener.calls[0]
        self.assertIsNone(request.get_header("Authorization"))

    def test_non_2xx_status_is_a_failure(self):
        result = notify.send_webhook(
            "https://hooks.example.test/notify", {"text": "hello"},
            opener=FakeOpener(status=500),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 500)
        self.assertEqual(result["error"], "HTTP 500")

    def test_http_error_is_reported_not_raised(self):
        error = urllib.error.HTTPError(
            "https://hooks.example.test/notify", 429, "rate limited", {}, None
        )
        result = notify.send_webhook(
            "https://hooks.example.test/notify", {}, opener=FakeOpener(error=error),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 429)
        self.assertEqual(result["error"], "HTTP 429")

    def test_network_error_is_reported_not_raised(self):
        error = urllib.error.URLError("connection refused")
        result = notify.send_webhook(
            "https://hooks.example.test/notify", {}, opener=FakeOpener(error=error),
        )
        self.assertFalse(result["ok"])
        self.assertIsNone(result["status"])
        self.assertIn("connection refused", result["error"])

    def test_invalid_url_is_rejected_without_sending(self):
        opener = FakeOpener()
        for url in ("", "not-a-url", "ftp://hooks.example.test/x", "file:///etc/passwd"):
            result = notify.send_webhook(url, {}, opener=opener)
            self.assertFalse(result["ok"], url)
            self.assertIn("http", result["error"])
        self.assertEqual(opener.calls, [])

    def test_notify_after_report_returns_payload_and_failure_is_non_fatal(self):
        error = urllib.error.URLError("down")
        result = notify.notify_after_report(
            "https://hooks.example.test/notify", sample_facts(), drift=None,
            tag="TAG", asn="AS64500", opener=FakeOpener(error=error),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["payload"]["tag"], "TAG")
        self.assertEqual(result["payload"]["event"], "assessment.completed")


if __name__ == "__main__":
    unittest.main()
