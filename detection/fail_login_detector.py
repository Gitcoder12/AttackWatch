"""Aggregate failed login events by source IP."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from models.log_entry import LogEntry


@dataclass
class FailedLogin:
    source_ip: str
    count: int


def detect_failed_logins(log_entries: Iterable[LogEntry | None]) -> list[FailedLogin]:
    """Sum failed login counts per source IP."""
    failed_logins: dict[str, FailedLogin] = {}
    for entry in log_entries:
        if not entry or entry.count <= 0:
            continue
        if entry.event_type == "login_failure" or entry.event_type.endswith("_login_failure"):
            if entry.source_ip in failed_logins:
                failed_logins[entry.source_ip].count += entry.count
            else:
                failed_logins[entry.source_ip] = FailedLogin(entry.source_ip, entry.count)
    return list(failed_logins.values())

