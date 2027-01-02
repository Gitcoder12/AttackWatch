"""AttackWatch command-line pipeline for rule-based log analysis."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import logging
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from alerter import send_webhook
from dashboard.cli_dashboard import print_report
from detection.engine import Alert, detect
from geoip import lookup as geoip_lookup
from parser.log_parser import parse_logs_with_stats
from scoring.threat_score_calculator import ThreatScore, calculate_threat_scores

ROOT = Path(__file__).resolve().parent
LOGGER = logging.getLogger("AttackWatch")


def load_json(path: str | Path) -> Any:
    """Load JSON from an absolute path, CWD-relative path, or repo-root-relative path."""
    candidate = Path(path)
    if not candidate.is_absolute() and not candidate.exists():
        fallback = ROOT / candidate
        if fallback.exists():
            candidate = fallback
    with candidate.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def run_pipeline(
    logs_path: str | Path = "sample_logs.json",
    rules_path: str | Path = "rules.json",
    output_path: str | Path | None = "report.json",
    *,
    enable_geoip: bool = False,
    webhook_url: str | None = None,
    print_summary: bool = False,
) -> dict[str, Any]:
    """Parse logs, apply rules, score threats, optionally print report, and write JSON."""
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )

    raw_document = load_json(logs_path)
    if isinstance(raw_document, dict):
        raw_logs = raw_document.get("logs", [])
    elif isinstance(raw_document, list):
        raw_logs = raw_document
    else:
        raise TypeError("Log input must be a JSON object containing 'logs' or a JSON array.")
    if not isinstance(raw_logs, list):
        raise TypeError("Log input 'logs' field must be a JSON array.")

    rules_document = load_json(rules_path)
    rules = rules_document.get("rules", []) if isinstance(rules_document, dict) else rules_document
    if not isinstance(rules, list):
        raise TypeError("Rules input must be a JSON array or an object with a 'rules' array.")

    entries, skipped = parse_logs_with_stats(raw_logs)
    if skipped:
        LOGGER.warning("Skipped %d malformed log record(s).", skipped)

    alerts: list[Alert] = detect(entries, rules)
    scores: list[ThreatScore] = calculate_threat_scores(alerts)

    locations: dict[str, dict[str, str] | None] = {}
    score_rows: list[dict[str, Any]] = []
    for score in scores:
        row = asdict(score)
        if enable_geoip:
            location = geoip_lookup(score.source_ip)
            locations[score.source_ip] = location
            row["location"] = location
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

    if webhook_url:
        report["webhook_sent"] = send_webhook(webhook_url, alerts)

    if print_summary:
        print_report(alerts, scores, geo=enable_geoip, locations=locations)

    if output_path is not None:
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        LOGGER.info("Report written to %s", destination)

    LOGGER.info(
        "Pipeline complete: %d records parsed, %d alerts, %d scored sources.",
        len(entries),
        len(alerts),
        len(scores),
    )
    return report


ENVELOPE_SCHEMA = "defense_envelope/v1"


def compute_envelope_digest(payload: dict[str, Any]) -> str:
    """Return canonical SHA-256 hex digest of an envelope without its `sha256` field."""
    body = {key: value for key, value in payload.items() if key != "sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_defense_envelope(
    report: dict[str, Any],
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Convert an AttackWatch pipeline report into a SHA-256 signed defense_envelope/v1."""
    alerts = report.get("alerts", [])
    scores = report.get("scores", [])
    max_threat = max(
        (int(row.get("score", 0)) for row in scores if isinstance(row, dict)),
        default=0,
    )
    high_or_critical = sum(
        1
        for item in alerts
        if isinstance(item, dict) and str(item.get("severity", "")).lower() in {"high", "critical"}
    )
    penalty = min(100, high_or_critical * 18 + len(alerts) * 6 + max_threat // 3)
    defense_score = max(0, 100 - penalty)

    findings = [
        {
            "severity": str(item.get("severity", "medium")).lower(),
            "rule": str(item.get("rule_name", "attackwatch.alert")),
            "source_ip": item.get("source_ip"),
            "timestamp": item.get("timestamp"),
            "message": item.get("description")
            or f"{item.get('rule_name', 'Alert')} from {item.get('source_ip', 'unknown')}",
        }
        for item in alerts
        if isinstance(item, dict)
    ]
    timestamp = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    envelope: dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA,
        "source": "attackwatch",
        "generated_at": timestamp,
        "status": "alert" if findings else "ok",
        "score": defense_score,
        "findings": findings,
        "metrics": {
            **dict(report.get("summary", {})),
            "max_threat_score": max_threat,
            "high_or_critical_alerts": high_or_critical,
        },
    }
    envelope["sha256"] = compute_envelope_digest(envelope)
    return envelope


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(description="Analyze JSON network logs with AttackWatch rules.")
    parser.add_argument("logs", nargs="?", default="sample_logs.json", help="Input log JSON file.")
    parser.add_argument("rules", nargs="?", default="rules.json", help="Detection rules JSON file.")
    parser.add_argument(
        "--geo",
        action="store_true",
        help="Enrich scored source IPs with optional GeoIP lookups.",
    )
    parser.add_argument(
        "--webhook",
        default=os.getenv("ATTACKWATCH_WEBHOOK") or os.getenv("ALERT_WEBHOOK_URL"),
        help="Optional Discord/Slack webhook URL (or ATTACKWATCH_WEBHOOK env var).",
    )
    parser.add_argument(
        "--json-out",
        default="report.json",
        help="Path for the JSON report (default: report.json).",
    )
    parser.add_argument(
        "--envelope-out",
        default=None,
        help="Optional path for SHA-256 signed defense_envelope/v1 JSON.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress the terminal threat report table.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = build_parser().parse_args(argv)
    try:
        report = run_pipeline(
            args.logs,
            args.rules,
            args.json_out,
            enable_geoip=args.geo,
            webhook_url=args.webhook,
            print_summary=not args.quiet,
        )
        if args.envelope_out:
            envelope = build_defense_envelope(report)
            out_path = Path(args.envelope_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        LOGGER.error("Could not complete analysis: %s", exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

