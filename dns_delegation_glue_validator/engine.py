"""Canonical execution, gate evaluation and artifact reporting."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .campaign import run_bulk_workload, run_fleet_timeline, run_naive_campaign
from .pressure import run_memory_pressure
from .scenario import (
    CONVERGENCE_LIMIT_MS,
    G1_ID,
    G2_ID,
    SHOP,
    build_canonical_scenario,
)
from .verifier import InvariantMonitor


def _gate(gate_id: str, name: str, passed: bool, actual: Any, limit: Any = None, detail: str = "") -> Dict[str, Any]:
    return {
        "id": gate_id,
        "name": name,
        "passed": bool(passed),
        "actual": actual,
        "limit": limit,
        "detail": detail,
    }


def build_gates(report: Dict[str, Any], violations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    timeline = report["timeline"]
    workload = report["workload"]
    naive = report["naive"]
    pressure = report["memory_pressure"]
    scenario_summary = report["scenario"]
    special_by_case = {item["case"]: item for item in timeline.get("special_results", [])}
    reuse_case = special_by_case.get("same_generation_wrong_glue_reuse", {})
    split_case = special_by_case.get("new_ns_old_glue_split", {})

    gates: List[Dict[str, Any]] = [
        _gate(
            "G01-canonical-scenario",
            "Canonical NS/glue/address reuse scenario is constructed",
            True,
            {"zones": 7, "safe_resolvers": timeline["resolver_count"]},
        ),
        _gate(
            "G02-atomic-g2-commit",
            "G2 complete NS/glue generation commits atomically",
            scenario_summary.get("cutover_status") == "COMMITTED",
            scenario_summary.get("cutover_status"),
            "COMMITTED",
        ),
        _gate(
            "G03-failed-updates-rejected",
            "Loop and cross-tenant G3 updates are rejected",
            len(scenario_summary.get("failed_update_statuses", [])) == 2
            and all(status == "REJECTED_VALIDATION" for status in scenario_summary.get("failed_update_statuses", [])),
            scenario_summary.get("failed_update_statuses"),
            "2 REJECTED_VALIDATION",
        ),
        _gate(
            "G04-last-good-delegation",
            "Failed updates retain the previous complete G2 delegation",
            scenario_summary.get("current_shop_generation_id") == G2_ID,
            scenario_summary.get("current_shop_generation_id"),
            G2_ID,
        ),
        _gate(
            "G05-convergence-4s",
            "Every safe resolver converges within four logical seconds",
            timeline.get("max_convergence_ms", 10**9) <= CONVERGENCE_LIMIT_MS,
            timeline.get("max_convergence_ms"),
            CONVERGENCE_LIMIT_MS,
            "Measured from G2 commit to first validated G2 answer.",
        ),
        _gate(
            "G06-timeline-success",
            "Canonical timeline probes have no final failures",
            timeline.get("timeline_failure", 0) == 0,
            timeline.get("timeline_success"),
            0,
        ),
        _gate(
            "G07-no-wrong-timeline-answer",
            "Safe fleet never accepts an out-of-generation answer",
            timeline.get("accepted_wrong_answers", 1) == 0,
            timeline.get("accepted_wrong_answers"),
            0,
        ),
        _gate(
            "G08-split-cache-refresh",
            "New NS + old glue split is detected and refreshed",
            bool(split_case)
            and split_case.get("resolution", {}).get("status") in ("SUCCESS", "CACHED")
            and split_case.get("resolution", {}).get("fingerprint") == report["scenario"].get("g2_fingerprint"),
            split_case.get("resolution", {}).get("reason"),
            "SUCCESS/G2",
        ),
        _gate(
            "G09-reused-bad-glue-quarantined",
            "Reused-address stale glue is rejected and quarantined",
            reuse_case.get("bad_address_hits_first", 0) >= 1
            and any(code in ("RESPONSE_GENERATION_STALE", "RESPONSE_TENANT_CROSS", "ADDRESS_REUSE_MISMATCH", "SERVER_REVOKED")
                    for code in reuse_case.get("resolution", {}).get("violations", [])),
            {
                "first_hits": reuse_case.get("bad_address_hits_first"),
                "violations": reuse_case.get("resolution", {}).get("violations"),
            },
            "rejected",
        ),
        _gate(
            "G10-no-bad-glue-new-queries",
            "500 post-repair queries never hit the quarantined address",
            reuse_case.get("post_repair_bad_address_hits", 1) == 0
            and reuse_case.get("post_repair_hammer_success") == 500,
            {
                "bad_hits": reuse_case.get("post_repair_bad_address_hits"),
                "success": reuse_case.get("post_repair_hammer_success"),
            },
            {"bad_hits": 0, "success": 500},
        ),
        _gate(
            "G11-slo-9999",
            "Bulk normal resolution success rate is at least 99.99%",
            workload.get("success_rate", 0) >= 0.9999,
            workload.get("success_rate"),
            0.9999,
            "Over %s deterministic queries with seeded transient faults." % workload.get("total_queries"),
        ),
        _gate(
            "G12-bulk-zero-wrong",
            "Bulk workload has zero wrong generation/tenant answers",
            workload.get("wrong_answers", 1) == 0,
            workload.get("wrong_answers"),
            0,
        ),
        _gate(
            "G13-bulk-zero-final-failures",
            "Retries and alternate NS make every bulk query final-successful",
            workload.get("failed", 1) == 0,
            workload.get("failed"),
            0,
        ),
        _gate(
            "G14-naive-pathologies",
            "Unsafe baseline reproduces split, revoked, loop and cross-tenant failures",
            naive.get("all_pathologies_reproduced", False),
            naive.get("observed_codes"),
            naive.get("expected_codes"),
        ),
        _gate(
            "G15-memory-caps",
            "NS/glue/chain/pending stores enforce entry and byte limits",
            pressure.get("ok", False),
            pressure.get("cap_reproduction_ok"),
            True,
            "Eight strict overflow cases plus 200-record cache eviction run.",
        ),
        _gate(
            "G16-final-resource-bounds",
            "All resolver stores remain below configured hard limits",
            not any(
                issue["code"] in ("MEMORY_ENTRY_LIMIT", "MEMORY_BYTE_LIMIT", "PENDING_QUERY_LEAK")
                for issue in violations
            ),
            report.get("resource_stats_final"),
            "within limits",
        ),
        _gate(
            "G17-independent-audit",
            "Independent invariant monitor finds no violations",
            len(violations) == 0,
            len(violations),
            0,
        ),
    ]
    return gates


def run_canonical(workload_queries: int = 100_000, resolver_count: int = 24) -> Dict[str, Any]:
    if workload_queries < 1:
        raise ValueError("workload_queries must be positive")
    scenario = build_canonical_scenario()
    timeline = run_fleet_timeline(scenario, resolver_count=resolver_count)
    fleet = list(timeline["resolvers"])
    trace_events = [event.to_dict() for event in timeline["trace"]]
    topology_events = [event.to_dict() for event in scenario.topology.events]

    timeline_report = {
        key: value
        for key, value in timeline.items()
        if key not in ("resolvers", "trace")
    }
    workload = run_bulk_workload(fleet, scenario, total_queries=workload_queries)
    naive = run_naive_campaign()
    pressure = run_memory_pressure()
    resource_stats_final = [resolver.resource_stats() for resolver in fleet]

    report: Dict[str, Any] = {
        "schema": "dns-delegation-glue-validator/v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "requirements": {
            "convergence_limit_ms": CONVERGENCE_LIMIT_MS,
            "success_rate_floor": 0.9999,
            "required_state_families": [
                "ns_records",
                "glue_records",
                "delegation_chains",
                "pending_queries",
            ],
        },
        "scenario": {
            "zone": SHOP,
            "initial_generation_id": G1_ID,
            "current_shop_generation_id": scenario.topology.current_delegation(SHOP).generation_id,
            "g2_fingerprint": scenario.g2.fingerprint(),
            "cutover_status": scenario.cutover_transaction.status if scenario.cutover_transaction else None,
            "failed_update_statuses": [transaction.status for transaction in scenario.failed_transactions],
            "failed_update_codes": [transaction.failure_code for transaction in scenario.failed_transactions],
            "topology_revision": scenario.topology.revision,
            "topology_events": topology_events,
        },
        "convergence": {
            "cutover_at_ms": 1_000,
            "max_convergence_ms": timeline_report["max_convergence_ms"],
            "samples": timeline_report["converged_at_ms"],
        },
        "timeline": timeline_report,
        "workload": workload,
        "naive": naive,
        "memory_pressure": pressure,
        "resource_stats_final": resource_stats_final,
        "resolver_trace_events": trace_events,
        "violations": [],
        "gates": [],
        "ok": False,
    }
    monitor = InvariantMonitor(report)
    violations = monitor.verify()
    report["violations"] = violations
    report["gates"] = build_gates(report, violations)
    report["ok"] = bool(
        violations == []
        and all(gate["passed"] for gate in report["gates"])
        and pressure.get("ok")
        and naive.get("all_pathologies_reproduced")
    )
    return report


def _write_json(path: str, payload: Dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=False)
        handle.write("\n")


def run_acceptance(
    output_path: str = "artifacts/dns-delegation-glue-report.json",
    summary_path: str = "artifacts/acceptance-summary.json",
    trace_path: str = "artifacts/dns-delegation-glue-trace.jsonl",
    workload_queries: int = 100_000,
) -> Dict[str, Any]:
    report = run_canonical(workload_queries=workload_queries)
    _write_json(output_path, report)
    passed = sum(1 for gate in report["gates"] if gate["passed"])
    summary = {
        "ok": report["ok"],
        "passed_gates": passed,
        "total_gates": len(report["gates"]),
        "violation_count": len(report["violations"]),
        "max_convergence_ms": report["convergence"]["max_convergence_ms"],
        "success_rate": report["workload"]["success_rate"],
        "total_queries": report["workload"]["total_queries"],
        "wrong_answers": report["workload"]["wrong_answers"],
        "final_failures": report["workload"]["failed"],
        "naive_pathologies": report["naive"]["observed_codes"],
        "memory_pressure_ok": report["memory_pressure"]["ok"],
        "report_path": os.path.abspath(output_path),
        "trace_path": os.path.abspath(trace_path),
    }
    _write_json(summary_path, summary)
    trace_parent = os.path.dirname(os.path.abspath(trace_path))
    os.makedirs(trace_parent, exist_ok=True)
    with open(trace_path, "w", encoding="utf-8") as handle:
        for event in report["scenario"]["topology_events"]:
            handle.write(json.dumps({"source": "topology", **event}, ensure_ascii=False) + "\n")
        for event in report["resolver_trace_events"]:
            handle.write(json.dumps({"source": "resolver", **event}, ensure_ascii=False) + "\n")
    return report
