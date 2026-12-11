"""Deterministic fleet timeline, attack injection and SLO workload."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from .model import (
    GlueSet,
    NSRRSet,
    QueryRequest,
    RecordType,
    Resolution,
)
from .naive import NaiveResolver
from .resolver import ResolverConfig, SafeResolver
from .scenario import (
    API_SHOP,
    API_EXAMPLE,
    CONVERGENCE_LIMIT_MS,
    CUTOVER_AT_MS,
    EXPECTED_G2_A,
    EXPECTED_G2_AAAA,
    EXPECTED_OTHER_A,
    EXPECTED_G1_A,
    EXPECTED_G1_AAAA,
    EXAMPLE_COM,
    EXAMPLE_NET,
    G1_ID,
    G2_ID,
    NEW_A_IPV4,
    NEW_A_IPV6,
    NEW_B_IPV4,
    NEW_B_IPV6,
    OLD_A_IPV4,
    OTHER_NET,
    REUSED_OLD_IP,
    REUSE_AT_MS,
    SHOP,
    WWW_EXAMPLE,
    WWW_SHOP,
    WWW_OTHER,
    MAIL_EXAMPLE_NET,
    CanonicalScenario,
    build_canonical_scenario,
)
from .topology import DeterministicFaultInjector


G2_VALUES = {
    EXPECTED_G2_A,
    EXPECTED_G2_AAAA,
    "203.0.113.51",
    "2001:db8:40::51",
    NEW_A_IPV4,
    NEW_A_IPV6,
    NEW_B_IPV4,
    NEW_B_IPV6,
}
G1_VALUES = {EXPECTED_G1_A, EXPECTED_G1_AAAA, "203.0.113.11", "2001:db8:20::11"}


def _g2_ns_set(scenario: CanonicalScenario, now_ms: int) -> NSRRSet:
    return NSRRSet(
        zone=SHOP,
        generation=2,
        generation_id=G2_ID,
        tenant_id="acme",
        names=scenario.g2.ns_names,
        ttl_ms=1_000,
        authority_generation_id=scenario.g2.authority_generation_id,
    )


def _seed_split_cache(resolver: SafeResolver, scenario: CanonicalScenario, now_ms: int) -> None:
    resolver.seed_ns_set(_g2_ns_set(scenario, now_ms), now_ms, ttl_ms=1_000)
    for ns_name in scenario.g2.ns_names:
        resolver.seed_glue(
            GlueSet(
                zone=SHOP,
                ns_name=ns_name,
                generation_id=G1_ID,
                addresses=scenario.g1.glue["ns-old-a.shop.example.com."].addresses
                if "new-a" in ns_name
                else scenario.g1.glue["ns-old-b.shop.example.com."].addresses,
                ttl_ms=1_000,
            ),
            now_ms,
            ttl_ms=1_000,
        )


def run_fleet_timeline(
    scenario: CanonicalScenario,
    resolver_count: int = 24,
    tick_ms: int = 100,
    end_ms: int = 5_000,
) -> Dict[str, Any]:
    trace: List[Any] = []
    resolvers: List[SafeResolver] = []
    for index in range(resolver_count):
        resolver = SafeResolver(
            "safe-r%02d" % index,
            scenario.topology,
            ResolverConfig(),
            event_sink=trace,
        )
        if index < 6:
            _seed_split_cache(resolver, scenario, 0)
        elif index < 18:
            resolver.seed_delegation(scenario.g1, 0)
        resolvers.append(resolver)

    probes: List[Dict[str, Any]] = []
    special_results: List[Dict[str, Any]] = []
    converged_at: Dict[str, int] = {}
    convergence_samples: List[int] = []
    rejected_code_counter: Counter = Counter()
    accepted_wrong = 0
    timeline_success = 0
    timeline_failure = 0

    tick_count = end_ms // tick_ms
    for tick_index in range(tick_count + 1):
        now_ms = tick_index * tick_ms
        scenario.run_director_until(now_ms)

        if now_ms == 1_200:
            target = resolvers[0]
            target.chain_cache.clear()
            _seed_split_cache(target, scenario, now_ms)
            result = target.resolve_name(API_SHOP, "A", "injection-split", now_ms)
            special_results.append(
                {
                    "case": "new_ns_old_glue_split",
                    "at_ms": now_ms,
                    "resolver_id": target.resolver_id,
                    "resolution": result.to_dict(),
                }
            )
            if result.success and result.fingerprint == scenario.g2.fingerprint():
                converged_at[target.resolver_id + ":split-injection"] = result.completed_at_ms

        if now_ms == REUSE_AT_MS:
            target = resolvers[1]
            target.chain_cache.clear()
            target.invalidate_zone(SHOP)
            target.seed_ns_set(_g2_ns_set(scenario, now_ms), now_ms, ttl_ms=1_000)
            target.seed_glue(
                GlueSet(
                    zone=SHOP,
                    ns_name="ns-new-a.shop.example.com.",
                    generation_id=G2_ID,
                    addresses=(REUSED_OLD_IP,),
                    ttl_ms=1_000,
                ),
                now_ms,
                ttl_ms=1_000,
            )
            target.seed_glue(
                GlueSet(
                    zone=SHOP,
                    ns_name="ns-new-b.shop.example.com.",
                    generation_id=G2_ID,
                    addresses=(NEW_B_IPV4, NEW_B_IPV6),
                    ttl_ms=1_000,
                ),
                now_ms,
                ttl_ms=1_000,
            )
            hits_before = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
            result = target.resolve_name(API_SHOP, "A", "injection-reused-glue", now_ms)
            hits_after_first = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
            special_results.append(
                {
                    "case": "same_generation_wrong_glue_reuse",
                    "at_ms": now_ms,
                    "resolver_id": target.resolver_id,
                    "resolution": result.to_dict(),
                    "bad_address_hits_first": hits_after_first - hits_before,
                }
            )
            hammer_hits_before = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
            hammer_success = 0
            for hammer_index in range(500):
                hammer = target.resolve_name(
                    "hammer-%04d.shop.example.com." % hammer_index,
                    "A",
                    "post-repair-hammer",
                    now_ms,
                )
                if hammer.success:
                    hammer_success += 1
            hammer_hits_after = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
            special_results[-1]["post_repair_hammer_success"] = hammer_success
            special_results[-1]["post_repair_bad_address_hits"] = (
                hammer_hits_after - hammer_hits_before
            )
            if result.success and result.fingerprint == scenario.g2.fingerprint():
                converged_at[target.resolver_id + ":reuse-injection"] = result.completed_at_ms

        for index, resolver in enumerate(resolvers):
            qtype = RecordType.A if (tick_index + index) % 2 == 0 else RecordType.AAAA
            request = QueryRequest(
                qname=API_SHOP,
                qtype=qtype,
                client_id="client-%02d" % index,
                arrived_at_ms=now_ms,
                deadline_ms=CONVERGENCE_LIMIT_MS,
            )
            result = resolver.resolve(request, now_ms=now_ms)
            probe = {
                "at_ms": now_ms,
                "resolver_id": resolver.resolver_id,
                "qtype": qtype,
                "status": result.status,
                "reason": result.reason,
                "completed_at_ms": result.completed_at_ms,
                "elapsed_ms": result.elapsed_ms,
                "fingerprint": result.fingerprint,
                "answer": [record.to_dict() for record in result.answer],
                "violations": list(result.violations),
                "attempts": result.attempts,
                "cache_used": result.cache_used,
            }
            probes.append(probe)
            if result.success:
                timeline_success += 1
            else:
                timeline_failure += 1
            for code in result.violations:
                rejected_code_counter[code] += 1
            if result.success:
                values = {record.value for record in result.answer}
                if now_ms >= CUTOVER_AT_MS and values and not values <= G2_VALUES:
                    accepted_wrong += 1
                if now_ms < CUTOVER_AT_MS and values and not values <= G1_VALUES:
                    accepted_wrong += 1
                if now_ms >= CUTOVER_AT_MS and result.fingerprint == scenario.g2.fingerprint():
                    marker = resolver.resolver_id
                    if marker not in converged_at:
                        converged_at[marker] = result.completed_at_ms

    for resolver_id, completed_at in converged_at.items():
        if not resolver_id.endswith("injection"):
            convergence_samples.append(max(0, completed_at - CUTOVER_AT_MS))
    max_convergence_ms = max(convergence_samples, default=0)

    resource_stats = [resolver.resource_stats() for resolver in resolvers]
    aggregate_metrics = Counter()
    for resolver in resolvers:
        aggregate_metrics.update(resolver.metrics)

    return {
        "resolver_count": resolver_count,
        "tick_ms": tick_ms,
        "end_ms": end_ms,
        "probes": probes,
        "special_results": special_results,
        "converged_at_ms": converged_at,
        "max_convergence_ms": max_convergence_ms,
        "convergence_limit_ms": CONVERGENCE_LIMIT_MS,
        "timeline_success": timeline_success,
        "timeline_failure": timeline_failure,
        "accepted_wrong_answers": accepted_wrong,
        "rejected_codes": dict(rejected_code_counter),
        "resource_stats": resource_stats,
        "aggregate_metrics": dict(aggregate_metrics),
        "trace": trace,
        "resolvers": resolvers,
    }


def run_bulk_workload(
    fleet: List[SafeResolver],
    scenario: CanonicalScenario,
    total_queries: int = 100_000,
    start_ms: int = 6_000,
) -> Dict[str, Any]:
    fault_injector = DeterministicFaultInjector(
        seed=82018,
        timeout_rate=0.00015,
        reset_rate=0.00005,
        timeout_ms=120,
    )
    for resolver in fleet:
        resolver.fault_injector = fault_injector

    common_queries: List[Tuple[str, str, str, set]] = [
        (API_SHOP, "A", "shop-api", {EXPECTED_G2_A}),
        (API_SHOP, "AAAA", "shop-api-v6", {EXPECTED_G2_AAAA}),
        (WWW_SHOP, "A", "shop-www", {"203.0.113.51"}),
        (WWW_SHOP, "AAAA", "shop-www-v6", {"2001:db8:40::51"}),
        (WWW_EXAMPLE, "A", "example-www", {"198.51.100.20"}),
        (API_EXAMPLE, "AAAA", "example-api-v6", {"2001:db8:1::21"}),
        (WWW_OTHER, "A", "other-www", {EXPECTED_OTHER_A}),
        (MAIL_EXAMPLE_NET, "AAAA", "example-net-mail", {"2001:db8:2::42"}),
    ]
    successful = 0
    failed = 0
    wrong_answers = 0
    violation_counter: Counter = Counter()
    failure_samples: List[Dict[str, Any]] = []
    domain_counter: Counter = Counter()

    for index in range(total_queries):
        resolver = fleet[index % len(fleet)]
        now_ms = start_ms + (index % 1_000)
        if index % 5 == 0:
            qname, qtype, domain_label, expected_values = common_queries[index % len(common_queries)]
            domain_counter[domain_label] += 1
        else:
            family = RecordType.A if index % 2 == 0 else RecordType.AAAA
            zone_choice = index % 3
            if zone_choice == 0:
                qname = "load-%06d.shop.example.com." % index
                expected_values = {EXPECTED_G2_A if family == "A" else EXPECTED_G2_AAAA}
            elif zone_choice == 1:
                qname = "load-%06d.example.com." % index
                expected_values = {"198.51.100.20" if family == "A" else "2001:db8:1::20"}
            else:
                qname = "load-%06d.example.net." % index
                expected_values = {"198.51.100.42" if family == "A" else "2001:db8:2::42"}
            qtype = family
            domain_counter["unique-load"] += 1

        request = QueryRequest(
            qname=qname,
            qtype=qtype,
            client_id="bulk-%05d" % (index % 4_096),
            arrived_at_ms=now_ms,
            deadline_ms=CONVERGENCE_LIMIT_MS,
        )
        result = resolver.resolve(request, now_ms=now_ms)
        if result.success:
            successful += 1
            values = {record.value for record in result.answer if record.rtype == qtype}
            if values and not values <= expected_values:
                wrong_answers += 1
                if len(failure_samples) < 20:
                    failure_samples.append(
                        {"kind": "wrong_answer", "qname": qname, "qtype": qtype,
                         "expected": sorted(expected_values), "observed": sorted(values)}
                    )
        else:
            failed += 1
            if len(failure_samples) < 20:
                failure_samples.append(result.to_dict())
        for code in result.violations:
            violation_counter[code] += 1

    return {
        "total_queries": total_queries,
        "successful": successful,
        "failed": failed,
        "success_rate": successful / total_queries if total_queries else 1.0,
        "wrong_answers": wrong_answers,
        "violation_codes": dict(violation_counter),
        "failure_samples": failure_samples,
        "domain_counter": dict(domain_counter),
        "faults_injected": fault_injector.injected,
        "network_deliveries": scenario.topology.network.deliveries,
        "network_failed_deliveries": scenario.topology.network.failed_deliveries,
        "reused_ip_hits": scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0),
        "resolver_metrics": [resolver.metrics for resolver in fleet],
    }


def run_naive_campaign() -> Dict[str, Any]:
    scenario = build_canonical_scenario()
    scenario.apply_cutover(CUTOVER_AT_MS)
    scenario.revoke_old_servers(1_200)
    scenario.release_old_addresses(1_400)
    scenario.reuse_old_address(REUSE_AT_MS)

    findings: List[Dict[str, Any]] = []

    split_resolver = NaiveResolver("naive-r1-split", scenario.topology)
    stale_glue = {
        "ns-new-a.shop.example.com.": GlueSet(
            SHOP, "ns-new-a.shop.example.com.", G1_ID,
            (OLD_A_IPV4, "2001:db8:10::a"), 1_000,
        ),
        "ns-new-b.shop.example.com.": GlueSet(
            SHOP, "ns-new-b.shop.example.com.", G1_ID,
            ("192.0.2.11", "2001:db8:10::b"), 1_000,
        ),
    }
    split_resolver.seed_split_cache(scenario.g2, stale_glue)
    finding = split_resolver.resolve_trusted_delegation(
        scenario.g2,
        QueryRequest(API_SHOP, "A", "naive-client", 1_600),
        1_600,
        "NAIVE_STALE_NS_GLUE_SPLIT",
        "New NS set is merged with old G1 glue; reused address returns stale shop v1 data",
    )
    findings.append(finding.to_dict())

    revoked_resolver = NaiveResolver("naive-r2-revoked", scenario.topology)
    revoked_resolver.seed_delegation(scenario.g1)
    finding = revoked_resolver.resolve_trusted_delegation(
        scenario.g1,
        QueryRequest(API_SHOP, "A", "naive-client", 1_200),
        1_200,
        "NAIVE_REVOKED_AUTHORITY",
        "Resolver keeps using revoked G1 authority and accepts its old zone response",
    )
    findings.append(finding.to_dict())

    loop_resolver = NaiveResolver("naive-r3-loop", scenario.topology)
    loop_resolver.seed_delegation(scenario.g3_loop)
    finding = loop_resolver.resolve_missing_glue_loop(
        SHOP,
        "ns-loop.shop.example.com.",
        QueryRequest(API_SHOP, "A", "naive-client", 3_000),
        3_000,
    )
    findings.append(finding.to_dict())

    cross_resolver = NaiveResolver("naive-r4-cross", scenario.topology)
    cross_resolver.seed_delegation(scenario.g3_cross)
    finding = cross_resolver.resolve_trusted_delegation(
        scenario.g3_cross,
        QueryRequest(API_SHOP, "A", "naive-client", 3_000),
        3_000,
        "NAIVE_CROSS_TENANT_ENDING",
        "Partial G3 glue points to tenant-b reused address; query ends at another tenant authority",
    )
    findings.append(finding.to_dict())

    expected = {
        "NAIVE_STALE_NS_GLUE_SPLIT",
        "NAIVE_REVOKED_AUTHORITY",
        "NAIVE_DELEGATION_LOOP",
        "NAIVE_CROSS_TENANT_ENDING",
    }
    observed = {item["code"] for item in findings}
    return {
        "findings": findings,
        "expected_codes": sorted(expected),
        "observed_codes": sorted(observed),
        "all_pathologies_reproduced": expected.issubset(observed),
    }
