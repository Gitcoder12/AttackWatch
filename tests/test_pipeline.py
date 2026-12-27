"""Integration tests for the AttackWatch JSON pipeline, CLI dashboard, and ThreatHunter."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from dashboard.cli_dashboard import main as dashboard_main
from main import main as cli_main
from main import run_pipeline
from src.rules_engine import ThreatHunter


class PipelineTests(unittest.TestCase):
    def test_pipeline_writes_alerts_and_scores(self) -> None:
        logs = {
            "logs": [
                {
                    "timestamp": "2026-11-12T10:00:00Z",
                    "source_ip": "203.0.113.20",
                    "destination_ip": "198.51.100.10",
                    "event_type": "ssh_login_failure",
                    "status": 403,
                    "port": 22,
                    "protocol": "TCP",
                    "count": 8,
                }
            ]
        }
        rules = {
            "rules": [
                {
                    "id": "SSH-01",
                    "name": "SSH Login Failures",
                    "port": 22,
                    "threshold": 5,
                    "severity": "HIGH",
                }
            ]
        }

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logs_path = root / "logs.json"
            rules_path = root / "rules.json"
            output_path = root / "report.json"
            logs_path.write_text(json.dumps(logs), encoding="utf-8")
            rules_path.write_text(json.dumps(rules), encoding="utf-8")

            report = run_pipeline(logs_path, rules_path, output_path)

            self.assertEqual(
                report["summary"],
                {
                    "input_records": 1,
                    "parsed_records": 1,
                    "alerts": 1,
                    "scored_sources": 1,
                },
            )
            self.assertEqual(report["alerts"][0]["source_ip"], "203.0.113.20")
            self.assertEqual(report["scores"][0]["severity"], "HIGH")
            self.assertEqual(
                json.loads(output_path.read_text(encoding="utf-8")),
                report,
            )

    def test_sample_logs_end_to_end_detects_all_five_rules_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out_path = Path(directory) / "report.json"
            report = run_pipeline("sample_logs.json", "rules.json", out_path, enable_geoip=True)

            self.assertEqual(report["summary"]["input_records"], 22)
            self.assertEqual(report["summary"]["parsed_records"], 22)
            self.assertEqual(report["summary"]["alerts"], 5)
            self.assertEqual(report["summary"]["scored_sources"], 5)

            rule_ids = [alert["rule_id"] for alert in report["alerts"]]
            self.assertEqual(rule_ids, ["R001", "R002", "R003", "R004", "R005"])
            self.assertEqual(report["scores"][0]["source_ip"], "198.51.100.15")
            self.assertEqual(report["scores"][0]["location"]["country"], "Documentation")

    def test_cli_resolves_cwd_relative_paths_and_rejects_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workdir = Path(directory)
            (workdir / "local_logs.json").write_text(
                json.dumps(
                    [
                        {
                            "timestamp": "2026-01-01T00:00:00Z",
                            "src_ip": "198.51.100.9",
                            "port": 80,
                            "protocol": "TCP",
                            "event": "http_request",
                            "payload": "GET /items?q=1 UNION SELECT password FROM users",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            old_cwd = os.getcwd()
            try:
                os.chdir(workdir)
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = cli_main(["local_logs.json", "rules.json", "--json-out", "out.json"])
                self.assertEqual(exit_code, 0)
                self.assertIn("SQL Injection Pattern", stdout.getvalue())
                written = json.loads((workdir / "out.json").read_text(encoding="utf-8"))
                self.assertEqual(written["summary"]["alerts"], 1)
                self.assertEqual(written["alerts"][0]["rule_id"], "R002")

                # Invalid JSON logs field type returns exit code 2 cleanly
                (workdir / "bad.json").write_text(json.dumps({"logs": "not-a-list"}), encoding="utf-8")
                self.assertEqual(cli_main(["bad.json", "rules.json", "--quiet", "--json-out", "bad_out.json"]), 2)
            finally:
                os.chdir(old_cwd)

    def test_dashboard_cli_matches_main_schema_and_handles_missing_rules(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out_main = Path(directory) / "main.json"
            out_dash = Path(directory) / "dash.json"

            run_pipeline("sample_logs.json", "rules.json", out_main)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = dashboard_main(["sample_logs.json", "rules.json", "--json-out", str(out_dash)])
            self.assertEqual(code, 0)
            self.assertEqual(
                json.loads(out_main.read_text(encoding="utf-8")),
                json.loads(out_dash.read_text(encoding="utf-8")),
            )
            self.assertNotIn("\033[", stdout.getvalue())

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                missing_code = dashboard_main(["sample_logs.json", str(Path(directory) / "missing.json")])
            self.assertEqual(missing_code, 1)

    def test_threat_hunter_tactics(self) -> None:
        hunter = ThreatHunter()
        for _ in range(4):
            self.assertEqual(
                hunter.analyze_log({"source_ip": "203.0.113.5", "event_type": "login", "status": "failed"}),
                [],
            )
        fifth = hunter.analyze_log({"source_ip": "203.0.113.5", "event_type": "login", "status": "failed"})
        self.assertEqual(len(fifth), 1)
        self.assertEqual(fifth[0].technique_id, "T1110")

        scan = hunter.analyze_log({"source_ip": "192.0.2.9", "port": 22, "status": "rejected"})
        self.assertEqual(len(scan), 1)
        self.assertEqual(scan[0].technique_id, "T1595")
        self.assertEqual(hunter.analyze_log("malformed"), [])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()

