"""Tests for FIRST EPSS enrichment."""

import tempfile
import unittest
import urllib.parse
from pathlib import Path

from src import epss


class EpssTests(unittest.TestCase):
    def test_fetch_batches_caches_and_force_refetches(self):
        calls = []

        def fake_get(url, timeout=30):  # noqa: ARG001
            query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            cves = query["cve"][0].split(",")
            calls.append(cves)
            return {
                "status": "OK",
                "data": [
                    {
                        "cve": cve,
                        "epss": "0.123456",
                        "percentile": "0.900000",
                        "date": "2026-12-27",
                    }
                    for cve in cves
                ],
            }

        original = epss._api_get
        epss._api_get = fake_get
        self.addCleanup(setattr, epss, "_api_get", original)
        cves = [f"CVE-2024-{index:04d}" for index in range(205)]
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "epss_cache.json"
            scores = epss.fetch_epss(cves, cache_path=cache_path)
            self.assertEqual(len(scores), 205)
            self.assertEqual([len(chunk) for chunk in calls], [100, 100, 5])
            self.assertEqual(scores["CVE-2024-0000"]["epss"], "0.12346")
            self.assertEqual(scores["CVE-2024-0000"]["date"], "2026-12-27")
            self.assertTrue(cache_path.is_file())

            # Second call for the same CVEs is served entirely from cache.
            calls.clear()
            again = epss.fetch_epss(cves, cache_path=cache_path)
            self.assertEqual(len(again), 205)
            self.assertEqual(calls, [])

            # force=True bypasses the cache.
            epss.fetch_epss(["CVE-2024-0000"], cache_path=cache_path, force=True)
            self.assertEqual(len(calls), 1)

    def test_fetch_returns_only_scored_cves_and_survives_failure_after_batch(self):
        calls = []

        def fake_get(url, timeout=30):  # noqa: ARG001
            calls.append(url)
            if len(calls) > 1:
                raise epss.EpssUnavailable("rate limited")
            return {
                "status": "OK",
                "data": [{
                    "cve": "CVE-2024-0001", "epss": "0.9",
                    "percentile": "0.99", "date": "2026-12-27",
                }],
            }

        original = epss._api_get
        epss._api_get = fake_get
        self.addCleanup(setattr, epss, "_api_get", original)
        cves = [f"CVE-2024-{index:04d}" for index in range(101)]
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "epss_cache.json"
            with self.assertRaises(epss.EpssUnavailable):
                epss.fetch_epss(cves, cache_path=cache_path)
            # First batch was cached before the second batch failed.
            cache = epss._load_cache(cache_path)
            self.assertIn("CVE-2024-0001", cache["scores"])
            self.assertEqual(len(cache["scores"]), 1)

    def test_annotate_rows_and_summarize(self):
        scores = {
            "CVE-2024-0001": {
                "epss": "0.99753", "percentile": "0.99953", "date": "2026-12-27",
            },
            "CVE-2024-0002": {
                "epss": "0.10000", "percentile": "0.40000", "date": "2026-12-27",
            },
        }
        rows = [
            {"CVE": "CVE-2024-0001"},
            {"CVE": "CVE-2024-0002"},
            {"CVE": "CVE-2024-9999"},
        ]
        epss.annotate_rows(rows, scores)
        self.assertEqual(rows[0]["EPSS"], "0.99753")
        self.assertEqual(rows[0]["EPSS_Percentile"], "0.99953")
        self.assertEqual(rows[0]["EPSS_Date"], "2026-12-27")
        self.assertEqual(rows[2]["EPSS"], "")
        scored, high, date = epss.summarize(scores)
        self.assertEqual(scored, 2)
        self.assertEqual(high, 1)
        self.assertEqual(date, "2026-12-27")

    def test_invalid_cve_values_are_ignored(self):
        self.assertEqual(epss._normalise_cves(["cve-2024-0001", "bad", ""]),
                         ["CVE-2024-0001"])


if __name__ == "__main__":
    unittest.main()
