"""Command line interface for the DNS delegation glue validator."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .campaign import run_naive_campaign
from .engine import run_acceptance, run_canonical
from .pressure import run_memory_pressure


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns-delegation-glue-validator",
        description="Deterministic DNS delegation/glue generation convergence validator",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    acceptance = sub.add_parser("acceptance", help="Run canonical scenario, SLO and memory gates")
    acceptance.add_argument("--output", default="artifacts/dns-delegation-glue-report.json")
    acceptance.add_argument("--summary", default="artifacts/acceptance-summary.json")
    acceptance.add_argument("--trace", default="artifacts/dns-delegation-glue-trace.jsonl")
    acceptance.add_argument("--workload-queries", type=int, default=100_000)
    acceptance.add_argument("--quick", action="store_true", help="Use a smaller 5,000-query SLO load")

    run = sub.add_parser("run", help="Run canonical simulation and print key results")
    run.add_argument("--report", default="artifacts/dns-delegation-glue-run.json")
    run.add_argument("--workload-queries", type=int, default=20_000)

    pressure = sub.add_parser("pressure", help="Run memory capacity pressure cases")
    pressure.add_argument("--output", default="artifacts/memory-pressure-report.json")

    naive = sub.add_parser("naive", help="Reproduce unsafe baseline pathologies")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "acceptance":
        workload = 5_000 if args.quick else args.workload_queries
        report = run_acceptance(
            output_path=args.output,
            summary_path=args.summary,
            trace_path=args.trace,
            workload_queries=workload,
        )
        summary = {
            "ok": report["ok"],
            "passed_gates": sum(1 for gate in report["gates"] if gate["passed"]),
            "total_gates": len(report["gates"]),
            "violations": report["violations"],
            "max_convergence_ms": report["convergence"]["max_convergence_ms"],
            "success_rate": report["workload"]["success_rate"],
            "total_queries": report["workload"]["total_queries"],
        }
        _print_json(summary)
        return 0 if report["ok"] else 1
    if args.command == "run":
        report = run_canonical(workload_queries=args.workload_queries)
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
        _print_json(
            {
                "ok": report["ok"],
                "max_convergence_ms": report["convergence"]["max_convergence_ms"],
                "success_rate": report["workload"]["success_rate"],
                "total_queries": report["workload"]["total_queries"],
                "violations": report["violations"],
                "report": args.report,
            }
        )
        return 0 if report["ok"] else 1
    if args.command == "pressure":
        report = run_memory_pressure()
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
        _print_json({"ok": report["ok"], "output": args.output, "cases": len(report["cases"])})
        return 0 if report["ok"] else 1
    if args.command == "naive":
        _print_json(run_naive_campaign())
        return 0
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())
