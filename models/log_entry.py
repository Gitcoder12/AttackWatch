"""Normalized network log entry data model."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class LogEntry:
    timestamp: str
    source_ip: str
    destination_ip: str
    event_type: str
    status: int
    port: int
    protocol: str
    count: int = 1
    severity: str | None = None
    payload: str = ""

