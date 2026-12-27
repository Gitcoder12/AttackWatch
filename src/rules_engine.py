"""MITRE ATT&CK stateful threat hunter for streaming log records."""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("AttackWatch.RulesEngine")


@dataclass
class ThreatAlert:
    technique_id: str
    tactic: str
    description: str
    severity: str
    source_ip: str


class ThreatHunter:
    """Scans parsed logs for MITRE ATT&CK patterns."""

    def __init__(self) -> None:
        self.failed_logins: dict[str, int] = defaultdict(int)

    def analyze_log(self, log_entry: dict[str, Any]) -> list[ThreatAlert]:
        """Inspect a single log record and return any triggered MITRE ATT&CK alerts."""
        if not isinstance(log_entry, dict):
            return []

        alerts: list[ThreatAlert] = []
        ip = str(log_entry.get("source_ip") or log_entry.get("src_ip") or "unknown")
        event_type = str(log_entry.get("event_type") or log_entry.get("event") or "").strip().lower()
        status = str(log_entry.get("status", "")).strip().lower()
        port = log_entry.get("port")

        raw_count = log_entry.get("count", 1)
        if isinstance(raw_count, bool):
            count = 1
        else:
            try:
                count = max(1, int(raw_count))
            except (TypeError, ValueError):
                count = 1

        # Tactic 1: Brute Force (T1110)
        if (event_type == "login" and status == "failed") or event_type.endswith("login_failure"):
            self.failed_logins[ip] += count
            if self.failed_logins[ip] >= 5:
                alerts.append(
                    ThreatAlert(
                        technique_id="T1110",
                        tactic="Credential Access",
                        description=f"Multiple failed logins from {ip}",
                        severity="HIGH",
                        source_ip=ip,
                    )
                )
                # Reset to prevent spamming alerts
                self.failed_logins[ip] = 0

        # Tactic 2: Automated Scanning (T1595)
        if event_type in {"network_scan", "port_scan"} or (port == 22 and status == "rejected"):
            alerts.append(
                ThreatAlert(
                    technique_id="T1595",
                    tactic="Reconnaissance",
                    description=f"Suspicious network probing from {ip}",
                    severity="MEDIUM",
                    source_ip=ip,
                )
            )

        return alerts

