"""Unit tests for rule-based detection, sliding windows, and positive/benign fixtures."""

from __future__ import annotations

import unittest

from detection.engine import detect
from parser.log_parser import parse_logs


class TestDetectionEngine(unittest.TestCase):
    def test_pattern_rule_does_not_false_positive_on_benign_http_traffic(self) -> None:
        rules = [
            {
                "id": "R002",
                "name": "SQL Injection Pattern",
                "protocol": "TCP",
                "port": 80,
                "patterns": ["' OR ", "1=1", "UNION SELECT", "DROP TABLE", "--"],
                "severity": "CRITICAL",
            }
        ]
        benign_logs = parse_logs(
            [
                {
                    "timestamp": "2026-01-01T10:00:00Z",
                    "src_ip": "198.51.100.1",
                    "port": 80,
                    "protocol": "TCP",
                    "event": "http_get",
                    "payload": "GET /index.html HTTP/1.1",
                    "count": 250,
                }
            ]
        )
        self.assertEqual(detect(benign_logs, rules), [])

    def test_pattern_rule_matches_sqli_payload_and_aggregates_count(self) -> None:
        rules = [
            {
                "id": "R002",
                "name": "SQL Injection Pattern",
                "protocol": "TCP",
                "port": 80,
                "patterns": ["' OR ", "1=1", "UNION SELECT", "DROP TABLE", "--"],
                "severity": "CRITICAL",
            }
        ]
        attack_logs = parse_logs(
            [
                {
                    "timestamp": "2026-01-01T10:00:01Z",
                    "src_ip": "198.51.100.15",
                    "port": 80,
                    "protocol": "TCP",
                    "event": "http_request",
                    "payload": "GET /login?user=admin' OR 1=1 --",
                    "count": 2,
                },
                {
                    "timestamp": "2026-01-01T10:00:05Z",
                    "src_ip": "198.51.100.15",
                    "port": 80,
                    "protocol": "TCP",
                    "event": "http_request",
                    "payload": "POST /search UNION SELECT 1,2,3",
                    "count": 3,
                },
            ]
        )
        alerts = detect(attack_logs, rules)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "R002")
        self.assertEqual(alerts[0].severity, "CRITICAL")
        self.assertEqual(alerts[0].count, 5)
        self.assertEqual(alerts[0].ports, [80])

    def test_protocol_and_sliding_window_enforced_for_volume_rules(self) -> None:
        rules = [
            {
                "id": "R001",
                "name": "SSH Brute Force",
                "protocol": "TCP",
                "port": 22,
                "threshold": 20,
                "window_seconds": 60,
                "severity": "HIGH",
            },
            {
                "id": "R004",
                "name": "DNS Tunneling",
                "protocol": "UDP",
                "port": 53,
                "threshold": 50,
                "window_seconds": 60,
                "severity": "HIGH",
            },
        ]
        # Spread SSH attempts over 3 minutes (never >= 20 within any 60s window) + wrong protocol on DNS (TCP)
        benign = parse_logs(
            [
                {"timestamp": "2026-01-01T10:00:00Z", "src_ip": "203.0.113.10", "port": 22, "protocol": "TCP", "count": 10},
                {"timestamp": "2026-01-01T10:02:00Z", "src_ip": "203.0.113.10", "port": 22, "protocol": "TCP", "count": 10},
                {"timestamp": "2026-01-01T10:04:00Z", "src_ip": "203.0.113.10", "port": 22, "protocol": "TCP", "count": 10},
                {"timestamp": "2026-01-01T10:00:00Z", "src_ip": "10.0.0.5", "port": 53, "protocol": "TCP", "count": 80},
            ]
        )
        self.assertEqual(detect(benign, rules), [])

        # Burst within 60 seconds triggers R001, UDP DNS burst triggers R004
        attack = parse_logs(
            [
                {"timestamp": "2026-01-01T10:00:00Z", "src_ip": "203.0.113.10", "port": 22, "protocol": "TCP", "count": 12},
                {"timestamp": "2026-01-01T10:00:45Z", "src_ip": "203.0.113.10", "port": 22, "protocol": "TCP", "count": 10},
                {"timestamp": "2026-01-01T10:00:10Z", "src_ip": "10.0.0.5", "port": 53, "protocol": "UDP", "count": 60},
            ]
        )
        alerts = detect(attack, rules)
        self.assertEqual({a.rule_id for a in alerts}, {"R001", "R004"})

    def test_port_scan_enforces_window_and_ignores_port_zero(self) -> None:
        rules = [
            {
                "id": "R003",
                "name": "Port Scan Detection",
                "threshold_ports": 5,
                "window_seconds": 30,
                "severity": "MEDIUM",
            }
        ]
        # 4 valid ports + port 0 within window -> should NOT fire
        not_a_scan = parse_logs(
            [
                {"timestamp": "2026-01-01T10:00:00Z", "src_ip": "192.0.2.5", "port": 0},
                {"timestamp": "2026-01-01T10:00:01Z", "src_ip": "192.0.2.5", "port": 22},
                {"timestamp": "2026-01-01T10:00:02Z", "src_ip": "192.0.2.5", "port": 80},
                {"timestamp": "2026-01-01T10:00:03Z", "src_ip": "192.0.2.5", "port": 443},
                {"timestamp": "2026-01-01T10:00:04Z", "src_ip": "192.0.2.5", "port": 8080},
                # 5th valid port arrives 60 seconds later -> outside 30s window
                {"timestamp": "2026-01-01T10:01:05Z", "src_ip": "192.0.2.5", "port": 3389},
            ]
        )
        self.assertEqual(detect(not_a_scan, rules), [])

        # 5 valid ports within 10s -> triggers R003
        scan = parse_logs(
            [
                {"timestamp": f"2026-01-01T10:00:0{i}Z", "src_ip": "192.0.2.6", "port": 1000 + i}
                for i in range(5)
            ]
        )
        alerts = detect(scan, rules)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "R003")
        self.assertEqual(alerts[0].count, 5)

    def test_prelabeled_unmatched_critical_surfaces_without_duplicating_rule_matches(self) -> None:
        rules: list[object] = [
            {"id": "R001", "name": "SSH Brute Force", "port": 22, "threshold": 5, "severity": "HIGH"},
            "malformed-rule-ignored",
        ]
        entries = parse_logs(
            [
                {
                    "src_ip": "203.0.113.1",
                    "port": 22,
                    "event": "ssh_login_failure",
                    "severity": "HIGH",
                    "count": 10,
                },
                {
                    "src_ip": "198.51.100.77",
                    "port": 443,
                    "event": "zero_day_exploit_probe",
                    "severity": "CRITICAL",
                    "count": 1,
                },
            ]
        )
        alerts = detect(entries, rules)  # type: ignore[arg-type]
        self.assertEqual(len(alerts), 2)
        by_ip = {a.source_ip: a for a in alerts}
        self.assertEqual(by_ip["203.0.113.1"].rule_id, "R001")
        self.assertEqual(by_ip["198.51.100.77"].rule_id, "SAMPLE")
        self.assertEqual(by_ip["198.51.100.77"].severity, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
