"""AttackWatch CLI – parse, detect, score, GeoIP, optional webhook."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

if __name__ == "__main__" and __package__ is None:
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

from detection.engine import Alert, detect
from parser.log_parser import parse_logs_with_stats, sanitize_text
from scoring.threat_score_calculator import ThreatScore, calculate_threat_scores

geo_lookup: Callable[[str], dict[str, str] | None] | None
try:
    from geoip import lookup as _geo_lookup
except ImportError:
    geo_lookup = None
else:
    geo_lookup = _geo_lookup

send_webhook: Callable[[str, list[Alert]], bool] | None
try:
    from alerter import send_webhook as _send_webhook
except ImportError:
    send_webhook = None
else:
    send_webhook = _send_webhook

ROOT = Path(__file__).resolve().parent.parent

SEVERITY_COLOR = {
    "CRITICAL": "\033[91m",
    "HIGH": "\033[93m",
    "MEDIUM": "\033[94m",
    "LOW": "\033[92m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def _use_color() -> bool:
    return bool(sys.stdout.isatty() and not os.getenv("NO_COLOR"))


def _resolve_input(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute() or candidate.exists():
        return candidate
    fallback = ROOT / candidate
    return fallback if fallback.exists() else candidate


def load_json(path: str | Path) -> Any:
    """Load JSON from a path (checking CWD first, then repository root)."""
    resolved = _resolve_input(path)
    with resolved.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def print_report(
    alerts: list[Alert],
    scores: list[ThreatScore],
    geo: bool = False,
    *,
    locations: dict[str, dict[str, str] | None] | None = None,
    use_color: bool | None = None,
) -> None:
    """Render a clean, sanitized terminal threat report."""
    color_on = _use_color() if use_color is None else use_color
    bold = BOLD if color_on else ""
    reset = RESET if color_on else ""
    resolved_locations = dict(locations) if locations is not None else {}

    print(f"\n{bold}{'=' * 68}")
    print("  AttackWatch  v0.4  —  Threat Report")
    print(f"{'=' * 68}{reset}")

    if not alerts:
        print("\n  ✓ No threats detected.\n")
        return

    print(f"\n  {bold}Alerts ({len(alerts)}){reset}\n")
    for alert in alerts:
        sev = sanitize_text(alert.severity, max_length=32).upper()
        color = SEVERITY_COLOR.get(sev, "") if color_on else ""
        rule_name = sanitize_text(alert.rule_name, max_length=128)
        source_ip = sanitize_text(alert.source_ip, max_length=64)
        detail = sanitize_text(alert.detail, max_length=256)

        print(f"  {color}{bold}[{sev}]{reset} {rule_name} ({sanitize_text(alert.rule_id, max_length=32)})")
        print(f"           IP      : {source_ip}")
        if geo:
            if source_ip not in resolved_locations and geo_lookup is not None:
                resolved_locations[source_ip] = geo_lookup(source_ip)
            info = resolved_locations.get(source_ip)
            if info:
                city = sanitize_text(info.get("city", "?"), max_length=128)
                country = sanitize_text(info.get("country", "?"), max_length=128)
                isp = sanitize_text(info.get("isp", "?"), max_length=128)
                print(f"           Location: {city}, {country}")
                print(f"           ISP     : {isp}")
        print(f"           Detail  : {detail}  (count={alert.count})")
        if alert.ports:
            print(f"           Ports   : {alert.ports}")
        print()

    print(f"{'-' * 68}")
    print(f"\n  {bold}Threat Scores ({len(scores)}){reset}\n")
    for score in scores:
        sev = sanitize_text(score.severity, max_length=32).upper()
        color = SEVERITY_COLOR.get(sev, "") if color_on else ""
        filled = max(0, min(20, int(score.score) // 5))
        bar = "█" * filled + "░" * (20 - filled)
        source_ip = sanitize_text(score.source_ip, max_length=64)
        print(f"  {color}{score.score:3d}{reset}  [{bar}]  {source_ip:<18} {sev:<8} ({score.alerts} alert(s))")
    print(f"\n{'=' * 68}\n")


def main(argv: list[str] | None = None) -> int:
    """Run the interactive AttackWatch CLI dashboard."""
    parser = argparse.ArgumentParser(description="AttackWatch – network log threat detection")
    parser.add_argument("log_file", nargs="?", default="sample_logs.json", help="JSON log file")
    parser.add_argument("rules_file", nargs="?", default="rules.json", help="Rules JSON file")
    parser.add_argument("--geo", action="store_true", help="Lookup GeoIP for alert source IPs")
    parser.add_argument(
        "--webhook",
        type=str,
        default=os.getenv("ATTACKWATCH_WEBHOOK") or os.getenv("ALERT_WEBHOOK_URL"),
        help="Discord/Slack webhook URL (or ATTACKWATCH_WEBHOOK env var)",
    )
    parser.add_argument("--json-out", type=str, default=None, help="Write full report as JSON")
    args = parser.parse_args(argv)

    log_file = _resolve_input(args.log_file)
    rules_file = _resolve_input(args.rules_file)

    if not log_file.exists():
        print(f"Error: log file not found: {log_file}", file=sys.stderr)
        return 1
    if not rules_file.exists():
        print(f"Error: rules file not found: {rules_file}", file=sys.stderr)
        return 1

    try:
        raw_logs_doc = load_json(log_file)
        if isinstance(raw_logs_doc, dict):
            raw_logs = raw_logs_doc.get("logs", [])
        elif isinstance(raw_logs_doc, list):
            raw_logs = raw_logs_doc
        else:
            raise TypeError("Log input must be a JSON array or an object containing a 'logs' array.")
        if not isinstance(raw_logs, list):
            raise TypeError("Log input 'logs' field must be a JSON array.")

        raw_rules_doc = load_json(rules_file)
        rules = raw_rules_doc.get("rules", []) if isinstance(raw_rules_doc, dict) else raw_rules_doc
        if not isinstance(rules, list):
            raise TypeError("Rules input must be a JSON array or an object containing a 'rules' array.")
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    entries, skipped = parse_logs_with_stats(raw_logs)
    skipped_note = f" ({skipped} malformed skipped)" if skipped else ""
    print(f"Parsed {len(entries)} log entries from {log_file.name}{skipped_note}")
    print(f"Loaded {len(rules)} detection rules")

    alerts = detect(entries, rules)
    scores = calculate_threat_scores(alerts)

    locations: dict[str, dict[str, str] | None] = {}
    if args.geo and geo_lookup is not None:
        for score in scores:
            locations[score.source_ip] = geo_lookup(score.source_ip)

    print_report(alerts, scores, geo=args.geo, locations=locations)

    webhook_sent: bool | None = None
    if args.webhook and send_webhook is not None:
        webhook_sent = send_webhook(args.webhook, alerts)
        print(f"Webhook: {'sent' if webhook_sent else 'failed'}")

    if args.json_out:
        score_rows: list[dict[str, Any]] = []
        for score in scores:
            row = asdict(score)
            if args.geo:
                row["location"] = locations.get(score.source_ip)
            score_rows.append(row)

        report: dict[str, Any] = {
            "summary": {
                "input_records": len(raw_logs),
                "parsed_records": len(entries),
                "alerts": len(alerts),
                "scored_sources": len(scores),
            },
            "alerts": [asdict(alert) for alert in alerts],
            "scores": score_rows,
        }
        if webhook_sent is not None:
            report["webhook_sent"] = webhook_sent

        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Report written → {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

