import json
import tempfile
import unittest
import contextlib
import io
from pathlib import Path

from dns_delegation_glue_validator.campaign import (
    run_fleet_timeline,
    run_naive_campaign,
)
from dns_delegation_glue_validator.cli import main as cli_main
from dns_delegation_glue_validator.engine import run_acceptance, run_canonical
from dns_delegation_glue_validator.pressure import run_memory_pressure
from dns_delegation_glue_validator.scenario import (
    CONVERGENCE_LIMIT_MS,
    build_canonical_scenario,
)


class CampaignAcceptanceTest(unittest.TestCase):
    def test_fleet_timeline_converges_and_blocks_bad_glue(self):
        scenario = build_canonical_scenario()
        result = run_fleet_timeline(scenario, resolver_count=12, tick_ms=100, end_ms=5_000)
        self.assertLessEqual(result["max_convergence_ms"], CONVERGENCE_LIMIT_MS)
        self.assertGreater(result["max_convergence_ms"], 0)
        self.assertEqual(result["timeline_failure"], 0)
        self.assertEqual(result["accepted_wrong_answers"], 0)
        special = {item["case"]: item for item in result["special_results"]}
        reuse = special["same_generation_wrong_glue_reuse"]
        self.assertEqual(reuse["post_repair_bad_address_hits"], 0)
        self.assertEqual(reuse["post_repair_hammer_success"], 500)
        self.assertGreaterEqual(reuse["bad_address_hits_first"], 1)

    def test_naive_baseline_reproduces_all_pathologies(self):
        result = run_naive_campaign()
        self.assertTrue(result["all_pathologies_reproduced"])
        self.assertEqual(
            set(result["observed_codes"]),
            {
                "NAIVE_STALE_NS_GLUE_SPLIT",
                "NAIVE_REVOKED_AUTHORITY",
                "NAIVE_DELEGATION_LOOP",
                "NAIVE_CROSS_TENANT_ENDING",
            },
        )

    def test_memory_pressure_reproduces_caps(self):
        result = run_memory_pressure()
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["cap_reproduction_ok"])
        self.assertTrue(result["resolver_bounded_usage_ok"])
        self.assertEqual(len(result["cases"]), 8)

    def test_canonical_small_acceptance_report_passes(self):
        report = run_canonical(workload_queries=1_000, resolver_count=8)
        self.assertTrue(report["ok"], report["violations"])
        self.assertEqual(report["violations"], [])
        self.assertTrue(all(gate["passed"] for gate in report["gates"]))
        self.assertGreaterEqual(sum(1 for gate in report["gates"] if gate["passed"]), 17)
        self.assertGreaterEqual(report["workload"]["success_rate"], 0.9999)
        self.assertEqual(report["workload"]["wrong_answers"], 0)
        self.assertEqual(report["workload"]["failed"], 0)
        self.assertLessEqual(report["convergence"]["max_convergence_ms"], 4_000)

    def test_run_acceptance_writes_json_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report_path = root / "report.json"
            summary_path = root / "summary.json"
            trace_path = root / "trace.jsonl"
            report = run_acceptance(
                output_path=str(report_path),
                summary_path=str(summary_path),
                trace_path=str(trace_path),
                workload_queries=500,
            )
            self.assertTrue(report["ok"])
            self.assertTrue(report_path.exists())
            self.assertTrue(summary_path.exists())
            self.assertTrue(trace_path.exists())
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["violation_count"], 0)
            trace_lines = trace_path.read_text(encoding="utf-8").splitlines()
            self.assertGreater(len(trace_lines), 0)
            for line in trace_lines:
                json.loads(line)


class CliTest(unittest.TestCase):
    def test_pressure_cli_writes_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "pressure.json"
            with contextlib.redirect_stdout(io.StringIO()):
                exit_code = cli_main(["pressure", "--output", str(output)])
            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])

    def test_naive_cli_returns_zero(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["naive"]), 0)


if __name__ == "__main__":
    unittest.main()
