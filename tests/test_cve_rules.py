"""Tests for version/component applicability gating."""

import unittest

from src import cve_rules


def observation(versions=None, families=None):
    return {
        "families": set(families or ()),
        "versions": dict(versions or {}),
        "version_text": {
            family: ".".join(str(part) for part in version)
            for family, version in (versions or {}).items() if version
        },
    }


class VersionParsingTests(unittest.TestCase):
    def test_parse_version_pads_and_compares(self):
        self.assertEqual(cve_rules.parse_version("9.0.91"), (9, 0, 91))
        self.assertEqual(cve_rules.parse_version("8.5"), (8, 5, 0))
        self.assertEqual(cve_rules.parse_version("9.0.0.M12"), (9, 0, 0, 12))
        self.assertIsNone(cve_rules.parse_version(""))
        self.assertLess(
            cve_rules.parse_version("9.0.91"), cve_rules.parse_version("9.0.98")
        )


class TomcatGatingTests(unittest.TestCase):
    def test_fixed_tomcat_versions_are_excluded(self):
        obs = observation({"tomcat": (9, 0, 91)})
        for cve in (
            "CVE-2016-8735", "CVE-2020-1938", "CVE-2026-34486",
            "CVE-2023-45648", "CVE-2017-12615", "CVE-2017-12617",
        ):
            status, _ = cve_rules.evaluate(cve, obs)
            self.assertEqual(status, cve_rules.NOT_APPLICABLE, cve)

    def test_patched_version_still_inside_partial_put_range_needs_validation(self):
        obs = observation({"tomcat": (9, 0, 91)})
        status, reason = cve_rules.evaluate("CVE-2025-24813", obs)
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)
        self.assertIn("Default Servlet", reason)

    def test_unknown_tomcat_version_needs_validation(self):
        status, _ = cve_rules.evaluate("CVE-2025-24813", observation({"tomcat": None}))
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)


class IisGatingTests(unittest.TestCase):
    def test_iis_10_is_not_affected_by_iis_6_webdav(self):
        obs = observation({"iis": (10, 0, 0)})
        status, reason = cve_rules.evaluate("CVE-2017-7269", obs)
        self.assertEqual(status, cve_rules.NOT_APPLICABLE)
        self.assertIn("outside the affected version range", reason)

    def test_iis_6_still_needs_webdav_check(self):
        obs = observation({"iis": (6, 0, 0)})
        status, _ = cve_rules.evaluate("CVE-2017-7269", obs)
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)

    def test_iis_patch_level_cve_needs_validation(self):
        obs = observation({"iis": (10, 0, 0)})
        status, reason = cve_rules.evaluate("CVE-2026-105519", obs)
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)
        self.assertIn("patch level", reason)


class PrerequisiteTests(unittest.TestCase):
    def test_ssrs_cve_is_excluded_without_ssrs(self):
        obs = observation({}, families=("sqlserver",))
        status, reason = cve_rules.evaluate("CVE-2020-0618", obs)
        self.assertEqual(status, cve_rules.NOT_APPLICABLE)
        self.assertIn("Reporting Services", reason)

    def test_ssrs_cve_needs_validation_when_present(self):
        obs = observation({}, families=("sqlserver", "ssrs"))
        status, _ = cve_rules.evaluate("CVE-2020-0618", obs)
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)

    def test_dotnet_and_sql_patch_level_cves_need_validation(self):
        obs = observation({}, families=("dotnet", "sqlserver"))
        for cve in (
            "CVE-2026-142748", "CVE-2020-0646", "CVE-2020-1147",
            "CVE-2017-8759", "CVE-2024-29059", "CVE-2019-1068",
        ):
            status, _ = cve_rules.evaluate(cve, obs)
            self.assertEqual(status, cve_rules.NEEDS_VALIDATION, cve)

    def test_unknown_cve_defaults_to_needs_validation(self):
        status, _ = cve_rules.evaluate("CVE-2099-0001", observation())
        self.assertEqual(status, cve_rules.NEEDS_VALIDATION)


class ObservationTests(unittest.TestCase):
    def test_best_version_wins_across_rows_and_tech_tokens_add_families(self):
        rows = [
            {"IP": "192.0.2.10", "Port": "80", "Product": "Apache Tomcat", "Version": ""},
            {"IP": "192.0.2.10", "Port": "443", "Product": "Apache Tomcat", "Version": "9.0.91"},
            {"IP": "192.0.2.11", "Port": "443", "Product": "", "Version": ""},
        ]
        hints = {("192.0.2.11", "443"): {"iis", "asp.net"}}
        observations = cve_rules.build_observations(rows, hints)
        self.assertEqual(observations["192.0.2.10"]["versions"]["tomcat"], (9, 0, 91))
        self.assertEqual(observations["192.0.2.10"]["version_text"]["tomcat"], "9.0.91")
        self.assertIn("iis", observations["192.0.2.11"]["families"])
        self.assertIn("dotnet", observations["192.0.2.11"]["families"])

    def test_httpapi_is_iis_family_but_not_a_version_source(self):
        rows = [
            {"IP": "192.0.2.12", "Port": "8081", "Product": "Microsoft HTTPAPI httpd",
             "Version": "2.0"},
        ]
        observations = cve_rules.build_observations(rows)
        self.assertIn("iis", observations["192.0.2.12"]["families"])
        self.assertNotIn("iis", observations["192.0.2.12"]["versions"])

    def test_is_reportable(self):
        self.assertTrue(cve_rules.is_reportable(cve_rules.APPLICABLE))
        self.assertTrue(cve_rules.is_reportable(cve_rules.NEEDS_VALIDATION))
        self.assertFalse(cve_rules.is_reportable(cve_rules.NOT_APPLICABLE))


class EvidenceLevelTests(unittest.TestCase):
    def test_version_rule_with_detected_version_is_version_level(self):
        obs = observation({"tomcat": (9, 0, 91)})
        self.assertEqual(
            cve_rules.evidence_level("CVE-2025-24813", obs),
            cve_rules.EVIDENCE_VERSION,
        )

    def test_family_only_match_is_family_level(self):
        obs = observation({}, families=("dotnet", "iis", "sqlserver"))
        for cve in (
            "CVE-2026-142748", "CVE-2020-0646", "CVE-2026-105519",
            "CVE-2019-1068",
        ):
            self.assertEqual(
                cve_rules.evidence_level(cve, obs), cve_rules.EVIDENCE_FAMILY, cve
            )

    def test_version_rule_without_detected_version_is_family_level(self):
        self.assertEqual(
            cve_rules.evidence_level("CVE-2025-24813", observation({})),
            cve_rules.EVIDENCE_FAMILY,
        )

    def test_row_evidence_level_tolerates_old_csv(self):
        self.assertEqual(
            cve_rules.row_evidence_level({
                "CVE": "CVE-2025-24813",
                "Applicability_Reason": "detected tomcat 9.0.91 is in the affected range",
            }),
            cve_rules.EVIDENCE_VERSION,
        )
        self.assertEqual(
            cve_rules.row_evidence_level({"CVE": "CVE-2020-0646"}),
            cve_rules.EVIDENCE_FAMILY,
        )
        self.assertTrue(cve_rules.is_version_candidate({"Evidence_Level": "version"}))
        self.assertFalse(cve_rules.is_version_candidate({"Evidence_Level": "family"}))


if __name__ == "__main__":
    unittest.main()
