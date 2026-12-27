"""Tests for failed-login aggregation by source IP."""

from __future__ import annotations

import unittest

from detection.fail_login_detector import detect_failed_logins
from parser.log_parser import parse_logs


class TestFailLoginDetector(unittest.TestCase):
    def test_detect_failed_logins(self) -> None:
        log_entries = [
            {
                "timestamp": "2023-04-01T12:00:00Z",
                "source_ip": "192.168.1.1",
                "destination_ip": "192.168.1.2",
                "event_type": "login_failure",
                "status": 403,
                "port": 80,
                "protocol": "TCP",
            },
            {
                "timestamp": "2023-04-01T12:01:00Z",
                "source_ip": "192.168.1.1",
                "destination_ip": "192.168.1.2",
                "event_type": "login_failure",
                "status": 403,
                "port": 80,
                "protocol": "TCP",
            },
            {
                "timestamp": "2023-04-01T12:02:00Z",
                "source_ip": "192.168.1.1",
                "destination_ip": "192.168.1.2",
                "event_type": "login_failure",
                "status": 403,
                "port": 80,
                "protocol": "TCP",
            },
        ]

        parsed_entries = [parse_logs([entry])[0] for entry in log_entries]
        failed_logins = detect_failed_logins(parsed_entries)

        self.assertEqual(len(failed_logins), 1)
        self.assertEqual(failed_logins[0].source_ip, "192.168.1.1")
        self.assertEqual(failed_logins[0].count, 3)

    def test_accumulates_entry_count_and_ssh_rdp_login_failures(self) -> None:
        parsed = parse_logs(
            [
                {"source_ip": "203.0.113.42", "event_type": "ssh_login_failure", "count": 12},
                {"source_ip": "203.0.113.42", "event_type": "ssh_login_failure", "count": 8},
                {"source_ip": "203.0.113.42", "event_type": "login_success", "count": 100},
                {"source_ip": "203.0.113.99", "event_type": "rdp_login_failure", "count": 5},
                {"source_ip": "203.0.113.50", "event_type": "login_failure", "count": 0},
            ]
        )
        results = {item.source_ip: item.count for item in detect_failed_logins([None, *parsed])}
        self.assertEqual(results, {"203.0.113.42": 20, "203.0.113.99": 5})


if __name__ == "__main__":
    unittest.main()

