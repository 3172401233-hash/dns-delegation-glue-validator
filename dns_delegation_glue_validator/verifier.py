"""Independent post-run invariant auditor."""

from __future__ import annotations

from typing import Any, Dict, List

from .scenario import CONVERGENCE_LIMIT_MS, G2_ID


class InvariantMonitor:
    """Checks the produced report without trusting controller success flags."""

    def __init__(self, report: Dict[str, Any]) -> None:
        self.report = report
        self.violations: List[Dict[str, Any]] = []

    def add(self, code: str, message: str, **details: Any) -> None:
        self.violations.append({"code": code, "message": message, "details": details})

    def verify(self) -> List[Dict[str, Any]]:
        report = self.report
        timeline = report.get("timeline", {})
        workload = report.get("workload", {})
        naive = report.get("naive", {})
        pressure = report.get("memory_pressure", {})
        scenario_summary = report.get("scenario", {})

        convergence_ms = timeline.get("max_convergence_ms", 10**9)
        if convergence_ms > CONVERGENCE_LIMIT_MS:
            self.add(
                "CONVERGENCE_BUDGET_EXCEEDED",
                "Fleet convergence took %s ms; limit is %s ms"
                % (convergence_ms, CONVERGENCE_LIMIT_MS),
                actual_ms=convergence_ms,
                limit_ms=CONVERGENCE_LIMIT_MS,
            )

        if timeline.get("timeline_failure", 0) != 0:
            self.add(
                "TIMELINE_QUERY_FAILURE",
                "Canonical timeline had %s failed probes" % timeline.get("timeline_failure"),
                count=timeline.get("timeline_failure"),
            )
        if timeline.get("accepted_wrong_answers", 0) != 0:
            self.add(
                "WRONG_ANSWER_ACCEPTED",
                "Safe fleet accepted %s answers outside the active generation"
                % timeline.get("accepted_wrong_answers"),
            )

        for special in timeline.get("special_results", []):
            if special.get("case") == "same_generation_wrong_glue_reuse":
                if special.get("post_repair_bad_address_hits", 0) != 0:
                    self.add(
                        "BAD_GLUE_REUSED_AFTER_REPAIR",
                        "New queries continued to hit quarantined reused address",
                        hits=special.get("post_repair_bad_address_hits"),
                    )
                if special.get("post_repair_hammer_success", 0) != 500:
                    self.add(
                        "POST_REPAIR_HAMMER_INCOMPLETE",
                        "Only %s/500 post-repair queries succeeded"
                        % special.get("post_repair_hammer_success"),
                    )

        total = workload.get("total_queries", 0)
        success_rate = workload.get("success_rate", 0.0)
        if total <= 0 or success_rate < 0.9999:
            self.add(
                "SLO_BELOW_99_99",
                "Success rate %r is below 0.9999 over %s queries" % (success_rate, total),
                success_rate=success_rate,
                total=total,
                failed=workload.get("failed"),
            )
        if workload.get("wrong_answers", 0) != 0:
            self.add(
                "BULK_WRONG_ANSWER",
                "Bulk workload accepted %s wrong answers" % workload.get("wrong_answers"),
            )
        if workload.get("failed", 0) != 0:
            self.add(
                "BULK_FAILURES",
                "Bulk workload had %s final failures" % workload.get("failed"),
                samples=workload.get("failure_samples", [])[:5],
            )

        if not naive.get("all_pathologies_reproduced", False):
            self.add(
                "NAIVE_BASELINE_INCOMPLETE",
                "Naive baseline did not reproduce all target pathologies",
                observed=naive.get("observed_codes"),
                expected=naive.get("expected_codes"),
            )

        if not pressure.get("ok", False):
            self.add("MEMORY_PRESSURE_FAILED", "Memory cap reproduction or bounded usage failed")

        if scenario_summary.get("current_shop_generation_id") != G2_ID:
            self.add(
                "LAST_KNOWN_GOOD_NOT_RETAINED",
                "Current shop delegation is %s, expected %s"
                % (scenario_summary.get("current_shop_generation_id"), G2_ID),
            )
        rejected = scenario_summary.get("failed_update_statuses", [])
        if not rejected or any(status == "COMMITTED" for status in rejected):
            self.add("FAILED_UPDATE_NOT_CONTAINED", "Failed G3 update was not rejected")

        for resolver_stats in report.get("resource_stats_final", []):
            resolver_id = resolver_stats.get("resolver_id")
            for family in ("ns_records", "glue_records", "delegation_chains", "pending_queries"):
                usage = resolver_stats.get(family, {})
                if usage.get("entries", 0) > usage.get("max_entries", 0):
                    self.add(
                        "MEMORY_ENTRY_LIMIT",
                        "%s %s exceeded entry cap" % (resolver_id, family),
                        usage=usage,
                    )
                if usage.get("bytes", 0) > usage.get("max_bytes", 0):
                    self.add(
                        "MEMORY_BYTE_LIMIT",
                        "%s %s exceeded byte cap" % (resolver_id, family),
                        usage=usage,
                    )
            if resolver_stats.get("pending_queries", {}).get("entries", 0) != 0:
                self.add(
                    "PENDING_QUERY_LEAK",
                    "%s left pending queries after run" % resolver_id,
                    usage=resolver_stats.get("pending_queries"),
                )
        return self.violations
