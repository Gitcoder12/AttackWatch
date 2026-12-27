"""Unit tests for GeoIP IP classification/safety and webhook alerter security/formatting."""

from __future__ import annotations

import json
import unittest
from typing import Self
from unittest import mock

import alerter
import geoip
from detection.engine import Alert


class _FakeHTTPResponse:
    def __init__(self, payload: bytes, status: int = 200) -> None:
        self._payload = payload
        self.status = status

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestGeoIP(unittest.TestCase):
    def setUp(self) -> None:
        geoip.clear_cache()

    def test_private_documentation_and_invalid_ips_never_make_network_calls(self) -> None:
        with mock.patch("urllib.request.urlopen") as mocked_open:
            self.assertEqual(geoip.lookup("10.0.0.88"), {"country": "Private", "city": "-", "isp": "LAN", "org": "-"})
            self.assertEqual(geoip.lookup("172.16.0.1"), {"country": "Private", "city": "-", "isp": "LAN", "org": "-"})
            self.assertEqual(geoip.lookup("::1"), {"country": "Private", "city": "-", "isp": "LAN", "org": "-"})
            self.assertEqual(
                geoip.lookup("203.0.113.42"),
                {"country": "Documentation", "city": "-", "isp": "RFC 5737", "org": "-"},
            )
            # URL injection attempt must be rejected before any network call
            self.assertIsNone(geoip.lookup("1.2.3.4/../../etc/passwd"))
            self.assertIsNone(geoip.lookup("not-an-ip"))
            mocked_open.assert_not_called()

    def test_public_172_address_is_not_misclassified_as_private_and_is_cached(self) -> None:
        fake_body = json.dumps(
            {
                "status": "success",
                "country": "United States",
                "city": "Mountain View",
                "isp": "Google LLC",
                "org": "Google LLC",
            }
        ).encode("utf-8")

        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(fake_body)) as mocked_open:
            first = geoip.lookup("172.217.14.206")
            second = geoip.lookup("172.217.14.206")

        self.assertEqual(
            first,
            {
                "country": "United States",
                "city": "Mountain View",
                "isp": "Google LLC",
                "org": "Google LLC",
            },
        )
        self.assertEqual(first, second)
        mocked_open.assert_called_once()


class TestAlerter(unittest.TestCase):
    def _sample_alert(self, idx: int = 1) -> Alert:
        return Alert(
            rule_id=f"R{idx:03d}",
            rule_name="SSH Brute Force",
            source_ip=f"203.0.113.{idx}",
            severity="HIGH",
            detail="100 events on port 22",
            count=100,
            ports=[22],
        )

    def test_rejects_disallowed_url_schemes(self) -> None:
        alert = self._sample_alert()
        with mock.patch("urllib.request.urlopen") as mocked_open:
            self.assertFalse(alerter.send_webhook("file:///etc/passwd", [alert]))
            self.assertFalse(alerter.send_webhook("ftp://example.com/hook", [alert]))
            self.assertFalse(alerter.send_webhook("not-a-url", [alert]))
            self.assertFalse(alerter.send_webhook("", [alert]))
            self.assertFalse(alerter.send_webhook("https://discord.com/api/webhooks/1/2", []))
            mocked_open.assert_not_called()

    def test_builds_discord_and_slack_payloads_safely(self) -> None:
        alerts = [self._sample_alert(i) for i in range(1, 13)]

        discord_payload = alerter.build_webhook_payload("https://discord.com/api/webhooks/1/token", alerts)
        self.assertEqual(discord_payload["allowed_mentions"], {"parse": []})
        desc = discord_payload["embeds"][0]["description"]
        self.assertIn("and 2 more alert(s)", desc)
        self.assertLessEqual(len(desc), 3900)

        slack_payload = alerter.build_webhook_payload("https://hooks.slack.com/services/T/B/X", alerts[:1])
        self.assertIn("text", slack_payload)
        self.assertIn("SSH Brute Force", slack_payload["text"])

    def test_send_webhook_posts_json_and_handles_http_status(self) -> None:
        alert = self._sample_alert()
        with mock.patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(b"ok", status=204)) as mocked_open:
            ok = alerter.send_webhook("https://discord.com/api/webhooks/1/token", [alert])
        self.assertTrue(ok)
        mocked_open.assert_called_once()

        with mock.patch("urllib.request.urlopen", side_effect=OSError("network down")):
            self.assertFalse(alerter.send_webhook("https://discord.com/api/webhooks/1/token", [alert]))


if __name__ == "__main__":
    unittest.main()
