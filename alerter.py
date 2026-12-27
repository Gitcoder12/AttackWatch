"""Send alerts to Discord or Slack webhooks (optional)."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from detection.engine import Alert
from parser.log_parser import sanitize_text

LOGGER = logging.getLogger("AttackWatch.Alerter")

_ALLOWED_SCHEMES = {"http", "https"}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_MAX_ALERTS = 10
_MAX_DESCRIPTION_CHARS = 3900


def _validate_webhook_url(url: str) -> urllib.parse.ParseResult | None:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES or not parsed.netloc:
        LOGGER.warning("Webhook rejected: URL must use http:// or https:// with a valid host.")
        return None
    if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        LOGGER.warning("Webhook URL uses unencrypted HTTP (%s); prefer HTTPS.", parsed.hostname)
    return parsed


def _format_alert_line(alert: Alert, *, slack: bool = False) -> str:
    severity = sanitize_text(alert.severity, max_length=32).upper()
    rule_name = sanitize_text(alert.rule_name, max_length=128)
    source_ip = sanitize_text(alert.source_ip, max_length=64)
    detail = sanitize_text(alert.detail, max_length=256)
    if slack:
        return f"*[{severity}]* {rule_name}\nIP `{source_ip}` — {detail}"
    return f"**[{severity}]** {rule_name}\nIP `{source_ip}` — {detail}"


def build_webhook_payload(url: str, alerts: list[Alert]) -> dict[str, Any]:
    """Build a Slack- or Discord-compatible JSON webhook payload."""
    hostname = (urllib.parse.urlparse(url).hostname or "").lower()
    is_slack = hostname.endswith("slack.com")

    lines = [_format_alert_line(alert, slack=is_slack) for alert in alerts[:_MAX_ALERTS]]
    if len(alerts) > _MAX_ALERTS:
        lines.append(f"... and {len(alerts) - _MAX_ALERTS} more alert(s).")

    description = "\n\n".join(lines)
    if len(description) > _MAX_DESCRIPTION_CHARS:
        description = description[: _MAX_DESCRIPTION_CHARS - 16].rstrip() + "\n... (truncated)"

    if is_slack:
        return {"text": f"*AttackWatch Alert ({len(alerts)} alert(s))*\n\n{description}"}

    return {
        "content": None,
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": f"AttackWatch Alert ({len(alerts)} alert(s))",
                "color": 15158332,
                "description": description,
                "footer": {"text": "AttackWatch"},
            }
        ],
    }


def send_webhook(url: str, alerts: list[Alert]) -> bool:
    """POST formatted alerts to a validated Discord/Slack webhook URL."""
    if not url or not alerts:
        return False

    parsed = _validate_webhook_url(url)
    if parsed is None:
        return False

    payload = build_webhook_payload(url, alerts)
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url.strip(),
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "AttackWatch/0.4"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError, ValueError) as exc:
        LOGGER.warning("Webhook delivery failed (%s): %s", parsed.hostname, exc)
        return False

