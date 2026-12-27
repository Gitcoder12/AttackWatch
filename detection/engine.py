"""Rule-based detection engine with protocol, payload, and sliding-window support."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from models.log_entry import LogEntry
from parser.log_parser import parse_timestamp

_HIGH_PRIORITY_SEVERITIES = {"CRITICAL", "HIGH"}


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    source_ip: str
    severity: str
    detail: str
    count: int
    ports: list[int] = field(default_factory=list)


def _positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _valid_port(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if 0 <= parsed <= 65535 else None


def _positive_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _max_window_count(
    indexed_logs: list[tuple[int, LogEntry]],
    window_seconds: float | None,
) -> tuple[int, set[int]]:
    """Return the maximum event count and matching log indices within window_seconds."""
    if not indexed_logs:
        return 0, set()

    if window_seconds is None:
        return (
            sum(entry.count for _, entry in indexed_logs),
            {idx for idx, _ in indexed_logs},
        )

    timestamped: list[tuple[datetime, int, LogEntry]] = []
    untimestamped: list[tuple[int, LogEntry]] = []
    for idx, entry in indexed_logs:
        ts = parse_timestamp(entry.timestamp)
        if ts is not None:
            timestamped.append((ts, idx, entry))
        else:
            untimestamped.append((idx, entry))

    best_count = 0
    best_indices: set[int] = set()

    if timestamped:
        timestamped.sort(key=lambda item: item[0])
        left = 0
        running = 0
        for right, (right_ts, _, right_entry) in enumerate(timestamped):
            running += right_entry.count
            while (right_ts - timestamped[left][0]).total_seconds() > window_seconds:
                running -= timestamped[left][2].count
                left += 1
            if running > best_count:
                best_count = running
                best_indices = {item[1] for item in timestamped[left : right + 1]}

    if untimestamped:
        untimestamped_count = sum(entry.count for _, entry in untimestamped)
        if untimestamped_count > best_count:
            best_count = untimestamped_count
            best_indices = {idx for idx, _ in untimestamped}

    return best_count, best_indices


def _max_window_ports(
    indexed_logs: list[tuple[int, LogEntry]],
    window_seconds: float | None,
) -> tuple[set[int], set[int]]:
    """Return the largest set of distinct valid ports (1-65535) within window_seconds."""
    valid_logs = [(idx, entry) for idx, entry in indexed_logs if 1 <= entry.port <= 65535]
    if not valid_logs:
        return set(), set()

    if window_seconds is None:
        return (
            {entry.port for _, entry in valid_logs},
            {idx for idx, _ in valid_logs},
        )

    timestamped: list[tuple[datetime, int, LogEntry]] = []
    untimestamped: list[tuple[int, LogEntry]] = []
    for idx, entry in valid_logs:
        ts = parse_timestamp(entry.timestamp)
        if ts is not None:
            timestamped.append((ts, idx, entry))
        else:
            untimestamped.append((idx, entry))

    best_ports: set[int] = set()
    best_indices: set[int] = set()

    if timestamped:
        timestamped.sort(key=lambda item: item[0])
        left = 0
        port_freq: dict[int, int] = defaultdict(int)
        for right, (right_ts, _, right_entry) in enumerate(timestamped):
            port_freq[right_entry.port] += 1
            while (right_ts - timestamped[left][0]).total_seconds() > window_seconds:
                left_port = timestamped[left][2].port
                port_freq[left_port] -= 1
                if port_freq[left_port] <= 0:
                    del port_freq[left_port]
                left += 1
            if len(port_freq) > len(best_ports):
                best_ports = set(port_freq.keys())
                best_indices = {item[1] for item in timestamped[left : right + 1]}

    if untimestamped:
        untimestamped_ports = {entry.port for _, entry in untimestamped}
        if len(untimestamped_ports) > len(best_ports):
            best_ports = untimestamped_ports
            best_indices = {idx for idx, _ in untimestamped}

    return best_ports, best_indices


def detect(entries: list[LogEntry], rules: list[dict[str, Any]]) -> list[Alert]:
    """Evaluate parsed log entries against detection rules and return deduplicated alerts."""
    alerts: list[Alert] = []
    covered_indices: set[int] = set()

    by_ip: dict[str, list[tuple[int, LogEntry]]] = defaultdict(list)
    for idx, entry in enumerate(entries):
        by_ip[entry.source_ip].append((idx, entry))

    for rule in rules:
        if not isinstance(rule, dict):
            continue

        rid = str(rule.get("id", "?") or "?")
        name = str(rule.get("name", "Unknown") or "Unknown")
        severity = str(rule.get("severity", "MEDIUM") or "MEDIUM").upper()
        rule_protocol = str(rule["protocol"]).strip().upper() if rule.get("protocol") else None
        port = _valid_port(rule.get("port"))
        explicit_threshold = _positive_int(rule.get("threshold"))
        threshold = explicit_threshold if explicit_threshold is not None else 10
        threshold_ports = _positive_int(rule.get("threshold_ports"))
        window_seconds = _positive_float(rule.get("window_seconds"))

        raw_patterns = rule.get("patterns")
        patterns = (
            [str(p).lower() for p in raw_patterns if isinstance(p, str) and p]
            if isinstance(raw_patterns, list)
            else []
        )

        raw_event_types = rule.get("event_types")
        event_types = (
            {str(et).strip().lower().replace(" ", "_") for et in raw_event_types if isinstance(et, str) and et.strip()}
            if isinstance(raw_event_types, list)
            else None
        )

        for ip, ip_logs in by_ip.items():
            filtered = ip_logs
            if rule_protocol is not None:
                filtered = [(i, e) for i, e in filtered if e.protocol.upper() == rule_protocol]
            if event_types is not None:
                filtered = [(i, e) for i, e in filtered if e.event_type in event_types]
            if not filtered:
                continue

            # 1. Pattern-based detection (SQL injection, suspicious payloads/event types)
            if patterns:
                scoped = [(i, e) for i, e in filtered if port is None or e.port == port]
                matched: list[tuple[int, LogEntry]] = []
                matched_patterns: list[str] = []
                for idx, entry in scoped:
                    if entry.count <= 0:
                        continue
                    haystack_event = entry.event_type.lower()
                    haystack_payload = entry.payload.lower()
                    hit = next(
                        (p for p in patterns if p in haystack_event or p in haystack_payload),
                        None,
                    )
                    if hit is not None:
                        matched.append((idx, entry))
                        if hit not in matched_patterns:
                            matched_patterns.append(hit)

                if matched:
                    pattern_threshold = explicit_threshold if explicit_threshold is not None else 1
                    total, matched_indices = _max_window_count(matched, window_seconds)
                    if total >= pattern_threshold:
                        ports = sorted({e.port for i, e in matched if i in matched_indices and e.port > 0})
                        sample_event = matched[0][1].event_type
                        alerts.append(
                            Alert(
                                rule_id=rid,
                                rule_name=name,
                                source_ip=ip,
                                severity=severity,
                                detail=f"Pattern match ({', '.join(matched_patterns[:3])}): {sample_event}",
                                count=total,
                                ports=ports,
                            )
                        )
                        covered_indices.update(matched_indices)
                continue

            # 2. Port scan detection: many distinct ports within optional time window
            if threshold_ports is not None:
                ports_found, matched_indices = _max_window_ports(filtered, window_seconds)
                if len(ports_found) >= threshold_ports:
                    alerts.append(
                        Alert(
                            rule_id=rid,
                            rule_name=name,
                            source_ip=ip,
                            severity=severity,
                            detail=f"{len(ports_found)} distinct ports contacted",
                            count=len(ports_found),
                            ports=sorted(ports_found)[:20],
                        )
                    )
                    covered_indices.update(matched_indices)
                continue

            # 3. Port-specific volume threshold (brute force, DNS tunneling, etc.)
            if port is not None:
                matching = [(i, e) for i, e in filtered if e.port == port]
                total, matched_indices = _max_window_count(matching, window_seconds)
                if total >= threshold:
                    alerts.append(
                        Alert(
                            rule_id=rid,
                            rule_name=name,
                            source_ip=ip,
                            severity=severity,
                            detail=f"{total} events on port {port}",
                            count=total,
                            ports=[port],
                        )
                    )
                    covered_indices.update(matched_indices)
                continue

            # 4. Generic high-count threshold across all matching events
            total, matched_indices = _max_window_count(filtered, window_seconds)
            if total >= threshold:
                alerts.append(
                    Alert(
                        rule_id=rid,
                        rule_name=name,
                        source_ip=ip,
                        severity=severity,
                        detail=f"{total} total events",
                        count=total,
                    )
                )
                covered_indices.update(matched_indices)

    # Surface pre-labeled threat records not already matched by a rule
    unmatched_prelabeled: dict[tuple[str, str], list[LogEntry]] = defaultdict(list)
    for idx, entry in enumerate(entries):
        if idx in covered_indices or not entry.severity or entry.count <= 0:
            continue
        unmatched_prelabeled[(entry.source_ip, entry.event_type)].append(entry)

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    for (ip, event_type), group in unmatched_prelabeled.items():
        total = sum(e.count for e in group)
        top_severity = max(
            ((e.severity or "LOW").upper() for e in group),
            key=lambda level: severity_rank.get(level, 0),
        )
        if top_severity in _HIGH_PRIORITY_SEVERITIES or total >= 5:
            ports = sorted({e.port for e in group if e.port > 0})
            port_text = f" port={ports[0]}" if len(ports) == 1 else (f" ports={ports}" if ports else "")
            alerts.append(
                Alert(
                    rule_id="SAMPLE",
                    rule_name=event_type.replace("_", " ").title(),
                    source_ip=ip,
                    severity=top_severity,
                    detail=f"Pre-labeled event: count={total}{port_text}",
                    count=total,
                    ports=ports,
                )
            )

    # Deduplicate case-insensitively by (source_ip, rule_name)
    seen: set[tuple[str, str]] = set()
    unique: list[Alert] = []
    for alert in alerts:
        key = (alert.source_ip, alert.rule_name.lower())
        if key not in seen:
            seen.add(key)
            unique.append(alert)
    return unique

