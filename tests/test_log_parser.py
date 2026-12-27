"""Tests for AttackWatch log parsing, validation, and sanitization."""

from __future__ import annotations

import unittest
from datetime import UTC

from parser.log_parser import (
    parse_log,
    parse_logs,
    parse_logs_with_stats,
    parse_timestamp,
    sanitize_text,
)


class TestLogParser(unittest.TestCase):
    def test_parse_logs(self) -> None:
        logs = [
            {
                "timestamp": "2023-04-01T12:00:00Z",
                "source_ip": "192.168.1.1",
                "destination_ip": "192.168.1.2",
                "event_type": "login_failure",
                "status": 403,
                "port": 80,
                "protocol": "TCP",
            }
        ]

        result = parse_logs(logs)

        self.assertEqual(len(result), 1)
        self.assertIsNotNone(result[0])
        self.assertEqual(result[0].source_ip, "192.168.1.1")

    def test_accepts_short_field_variants_and_payload(self) -> None:
        entry = parse_log(
            {
                "time": "2026-01-01T00:00:00Z",
                "source_ip": None,
                "src_ip": "203.0.113.10",
                "dst": "10.0.0.2",
                "event": "HTTP Request",
                "port": "80",
                "protocol": "tcp",
                "count": 0,
                "request": "GET /login?id=' OR 1=1 --",
            }
        )
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.source_ip, "203.0.113.10")
        self.assertEqual(entry.destination_ip, "10.0.0.2")
        self.assertEqual(entry.event_type, "http_request")
        self.assertEqual(entry.protocol, "TCP")
        self.assertEqual(entry.count, 0)
        self.assertIn("' OR 1=1", entry.payload)

    def test_rejects_malformed_and_injection_records(self) -> None:
        bad_records = [
            None,
            "not-a-dict",
            123,
            {},
            {"source_ip": "203.0.113.1/../../../admin"},
            {"source_ip": "not-an-ip"},
            {"source_ip": "203.0.113.1", "destination_ip": "bad-dest"},
            {"source_ip": "203.0.113.1", "port": -1},
            {"source_ip": "203.0.113.1", "port": 70000},
            {"source_ip": "203.0.113.1", "port": True},
            {"source_ip": "203.0.113.1", "count": -50},
            {"source_ip": "203.0.113.1", "count": False},
            {"source_ip": "203.0.113.1", "status": "invalid"},
        ]
        entries, skipped = parse_logs_with_stats(bad_records)
        self.assertEqual(entries, [])
        self.assertEqual(skipped, len(bad_records))

    def test_strips_ansi_and_control_characters(self) -> None:
        cleaned = sanitize_text("\x1b[31mALERT\x1b[0m\r\nFAKE_LINE\x00")
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertEqual(cleaned, "ALERT FAKE_LINE")

    def test_parse_timestamp_handles_z_and_offsets(self) -> None:
        dt_z = parse_timestamp("2025-06-01T10:23:11Z")
        dt_off = parse_timestamp("2025-06-01T12:23:11+02:00")
        self.assertIsNotNone(dt_z)
        self.assertIsNotNone(dt_off)
        assert dt_z is not None and dt_off is not None
        self.assertEqual(dt_z, dt_off)
        self.assertEqual(dt_z.tzinfo, UTC)
        self.assertIsNone(parse_timestamp("not-a-timestamp"))


if __name__ == "__main__":
    unittest.main()

