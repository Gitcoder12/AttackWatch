"""Tests for severity mapping and per-IP threat scoring."""

from __future__ import annotations

import unittest

from detection.engine import Alert
from detection.fail_login_detector import FailedLogin
from scoring.threat_score_calculator import calculate_threat_scores, get_severity


class TestThreatScoreCalculator(unittest.TestCase):
    def test_get_severity_thresholds(self) -> None:
        self.assertEqual(get_severity(80), "CRITICAL")
        self.assertEqual(get_severity(60), "HIGH")
        self.assertEqual(get_severity(30), "MEDIUM")
        self.assertEqual(get_severity(10), "LOW")

    def test_calculate_threat_scores_are_ranked_highest_first(self) -> None:
        failed_logins = [
            FailedLogin(source_ip="192.168.1.1", count=3),
            FailedLogin(source_ip="10.0.0.5", count=10),
        ]

        scores = calculate_threat_scores(failed_logins)

        self.assertEqual(scores[0].source_ip, "10.0.0.5")
        self.assertEqual(scores[0].score, 100)
        self.assertEqual(scores[0].severity, "CRITICAL")

        self.assertEqual(scores[1].source_ip, "192.168.1.1")
        self.assertEqual(scores[1].score, 60)
        self.assertEqual(scores[1].severity, "HIGH")

    def test_zero_count_is_not_coerced_to_one(self) -> None:
        scores = calculate_threat_scores([FailedLogin(source_ip="198.51.100.7", count=0)])
        self.assertEqual(len(scores), 1)
        self.assertEqual(scores[0].score, 0)
        self.assertEqual(scores[0].severity, "LOW")

    def test_rule_alert_scoring_applies_bonuses_and_cap(self) -> None:
        alerts = [
            Alert("R001", "SSH Brute Force", "203.0.113.1", "HIGH", "50 events", 50, [22]),
            Alert("R002", "SQL Injection", "203.0.113.2", "CRITICAL", "sqli", 5, [80]),
            Alert("R005", "RDP Brute Force", "203.0.113.2", "MEDIUM", "300 events", 300, [3389]),
        ]
        scores = calculate_threat_scores(alerts)
        self.assertEqual(scores[0].source_ip, "203.0.113.2")
        self.assertEqual(scores[0].score, 100)
        self.assertEqual(scores[0].alerts, 2)
        self.assertEqual(scores[1].source_ip, "203.0.113.1")
        # base 70 + alert_bonus 5 + volume_bonus 5 = 80
        self.assertEqual(scores[1].score, 80)
        self.assertEqual(scores[1].severity, "CRITICAL")


if __name__ == "__main__":
    unittest.main()

