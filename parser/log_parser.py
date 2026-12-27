"""Parse JSON log records into LogEntry objects. Tolerant of field-name variants."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from models.log_entry import LogEntry

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def sanitize_text(value: Any, *, max_length: int = 2048) -> str:
    """Strip ANSI escape sequences and control characters from untrusted text."""
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _CONTROL_CHAR_RE.sub(" ", text).strip()
    if len(text) > max_length:
        return text[:max_length]
    return text


def parse_timestamp(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    text = value.strip()
    if not text:
        return None
    normalized = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _get(record: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return default


def _parse_int(value: Any, *, default: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise TypeError("Boolean is not a valid integer field.")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError("Non-integer float is not a valid integer field.")
    return int(value)


def _parse_ip(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    candidate = str(value).strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def parse_log(raw: Any) -> LogEntry | None:
    """Validate and normalize a single raw JSON log object into a LogEntry."""
    if not isinstance(raw, dict):
        return None
    try:
        source_ip = _parse_ip(_get(raw, "source_ip", "src_ip", "src"))
        if not source_ip:
            return None

        raw_dest = _get(raw, "destination_ip", "dst_ip", "dst")
        if raw_dest is None or str(raw_dest).strip() == "":
            dest_ip = "0.0.0.0"
        else:
            parsed_dest = _parse_ip(raw_dest)
            if not parsed_dest:
                return None
            dest_ip = parsed_dest

        raw_event = _get(raw, "event_type", "event", "type", default="unknown")
        event = sanitize_text(raw_event, max_length=256).lower().replace(" ", "_") or "unknown"

        status = _parse_int(_get(raw, "status"), default=0)
        port = _parse_int(_get(raw, "port"), default=0)
        if not (0 <= port <= 65535):
            return None

        count = _parse_int(_get(raw, "count"), default=1)
        if count < 0:
            return None

        raw_protocol = _get(raw, "protocol", default="TCP")
        protocol = sanitize_text(raw_protocol, max_length=32).upper() or "TCP"

        raw_ts = _get(raw, "timestamp", "time", default="")
        ts = sanitize_text(raw_ts, max_length=128)

        raw_severity = _get(raw, "severity")
        severity = sanitize_text(raw_severity, max_length=32).upper() if raw_severity is not None else None
        if severity == "":
            severity = None

        raw_payload = _get(raw, "payload", "body", "request", "query", "uri", "message", "detail", default="")
        payload = sanitize_text(raw_payload, max_length=2048) if raw_payload != "" else ""

        return LogEntry(
            timestamp=ts,
            source_ip=source_ip,
            destination_ip=dest_ip,
            event_type=event,
            status=status,
            port=port,
            protocol=protocol,
            count=count,
            severity=severity,
            payload=payload,
        )
    except (ValueError, TypeError):
        return None


def parse_logs_with_stats(logs: Iterable[Any]) -> tuple[list[LogEntry], int]:
    """Parse an iterable of raw records and return (valid_entries, skipped_count)."""
    if isinstance(logs, (str, bytes, dict)):
        raise TypeError("logs must be a list or iterable of log objects.")
    entries: list[LogEntry] = []
    skipped = 0
    for item in logs:
        parsed = parse_log(item)
        if parsed is None:
            skipped += 1
        else:
            entries.append(parsed)
    return entries, skipped


def parse_logs(logs: Iterable[Any]) -> list[LogEntry]:
    """Parse an iterable of raw records, skipping malformed entries safely."""
    entries, _ = parse_logs_with_stats(logs)
    return entries

