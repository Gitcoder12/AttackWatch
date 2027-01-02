"""Tests for AttackWatch defense_envelope/v1 export."""

from __future__ import annotations

import json
from pathlib import Path

from main import ENVELOPE_SCHEMA, build_defense_envelope, compute_envelope_digest, main


def test_build_defense_envelope_seals_sha256_and_scores_alerts() -> None:
    report = {
        "summary": {"input_records": 5, "parsed_records": 5, "alerts": 2, "scored_sources": 1},
        "alerts": [
            {"rule_name": "ssh_bruteforce", "severity": "high", "source_ip": "198.51.100.7"},
            {"rule_name": "port_scan", "severity": "medium", "source_ip": "198.51.100.7"},
        ],
        "scores": [{"source_ip": "198.51.100.7", "score": 60}],
    }
    envelope = build_defense_envelope(report)
    assert envelope["schema"] == ENVELOPE_SCHEMA
    assert envelope["source"] == "attackwatch"
    assert envelope["status"] == "alert"
    assert envelope["score"] < 100
    assert len(envelope["findings"]) == 2
    assert envelope["sha256"] == compute_envelope_digest(envelope)


def test_cli_envelope_out_writes_verified_document(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    env_path = tmp_path / "attackwatch-envelope.json"
    code = main(["--json-out", str(report_path), "--envelope-out", str(env_path), "-q"])
    assert code == 0
    assert env_path.is_file()
    envelope = json.loads(env_path.read_text(encoding="utf-8"))
    assert envelope["schema"] == ENVELOPE_SCHEMA
    assert envelope["source"] == "attackwatch"
    assert envelope["sha256"] == compute_envelope_digest(envelope)
