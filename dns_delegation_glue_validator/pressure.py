"""Deterministic memory-cap reproduction for the four required state families."""

from __future__ import annotations

from typing import Any, Dict, List

from .bounded import BoundedCache, BoundedMap, CapacityExceeded, ResourceLimits
from .model import GlueSet, NSRRSet, PendingQuery
from .resolver import ResolverConfig, SafeResolver
from .topology import DnsTopology


def _strict_overflow_case(store_name: str, store: BoundedMap, value: Any) -> Dict[str, Any]:
    store.put("key-1", value)
    store.put("key-2", value)
    raised = False
    error = ""
    try:
        store.put("key-3", value)
    except CapacityExceeded as exc:
        raised = True
        error = str(exc)
    usage = store.usage()
    return {
        "store": store_name,
        "entry_cap_rejection_reproduced": raised,
        "rejection_message": error,
        "usage_after": usage,
        "within_limits": usage["entries"] <= usage["max_entries"]
        and usage["bytes"] <= usage["max_bytes"],
    }


def _byte_overflow_case(store_name: str, store: BoundedMap, value: Any) -> Dict[str, Any]:
    raised = False
    error = ""
    try:
        store.put("oversized", value)
    except CapacityExceeded as exc:
        raised = True
        error = str(exc)
    usage = store.usage()
    return {
        "store": store_name,
        "byte_cap_rejection_reproduced": raised,
        "rejection_message": error,
        "usage_after": usage,
        "within_limits": usage["bytes"] <= usage["max_bytes"],
    }


def run_memory_pressure() -> Dict[str, Any]:
    cases: List[Dict[str, Any]] = []

    ns_value = NSRRSet(
        zone="pressure-ns.example.",
        generation=1,
        generation_id="pressure-ns-g1",
        tenant_id="tenant-pressure",
        names=("ns1.pressure-ns.example.", "ns2.pressure-ns.example."),
        ttl_ms=1_000,
    )
    glue_value = GlueSet(
        zone="pressure-glue.example.",
        ns_name="ns1.pressure-glue.example.",
        generation_id="pressure-glue-g1",
        addresses=("192.0.2.100", "2001:db8:99::1"),
        ttl_ms=1_000,
    )
    chain_value = {
        "query_key": "chain-pressure",
        "qname": "host.pressure-chain.example.",
        "hops": [{"zone": "pressure-chain.example.", "generation_id": "g1"}],
        "answer": [{"name": "host.pressure-chain.example.", "value": "192.0.2.101"}],
    }
    pending_value = PendingQuery(
        query_id="pending-pressure-1",
        qname="host.pressure-pending.example.",
        qtype="A",
        client_id="pressure-client",
        started_at_ms=0,
        deadline_at_ms=4_000,
    )

    cases.append(
        _strict_overflow_case(
            "ns_records", BoundedMap("ns_records", max_entries=2, max_bytes=65_536), ns_value
        )
    )
    cases.append(
        _strict_overflow_case(
            "glue_records", BoundedMap("glue_records", max_entries=2, max_bytes=65_536), glue_value
        )
    )
    cases.append(
        _strict_overflow_case(
            "delegation_chains",
            BoundedMap("delegation_chains", max_entries=2, max_bytes=65_536),
            chain_value,
        )
    )
    cases.append(
        _strict_overflow_case(
            "pending_queries",
            BoundedMap("pending_queries", max_entries=2, max_bytes=65_536),
            pending_value,
        )
    )

    large_ns = NSRRSet(
        zone="large-ns.example.",
        generation=1,
        generation_id="large-ns-g1",
        tenant_id="tenant-large",
        names=tuple("ns-%03d.large-ns.example." % index for index in range(80)),
    )
    cases.append(
        _byte_overflow_case(
            "ns_records_bytes", BoundedMap("ns_records_bytes", max_entries=1_000, max_bytes=2_048),
            large_ns,
        )
    )
    large_glue = GlueSet(
        zone="large-glue.example.",
        ns_name="ns-large.large-glue.example.",
        generation_id="large-glue-g1",
        addresses=tuple("192.0.2.%d" % (100 + (index % 150)) for index in range(200)),
    )
    cases.append(
        _byte_overflow_case(
            "glue_records_bytes",
            BoundedMap("glue_records_bytes", max_entries=1_000, max_bytes=2_048),
            large_glue,
        )
    )
    large_chain = {"payload": "x" * 8_192}
    cases.append(
        _byte_overflow_case(
            "delegation_chains_bytes",
            BoundedMap("delegation_chains_bytes", max_entries=1_000, max_bytes=2_048),
            large_chain,
        )
    )
    large_pending = PendingQuery(
        query_id="large-pending",
        qname="x" * 3_000 + ".large-pending.example.",
        qtype="A",
        client_id="c" * 3_000,
        started_at_ms=0,
        deadline_at_ms=4_000,
    )
    cases.append(
        _byte_overflow_case(
            "pending_queries_bytes",
            BoundedMap("pending_queries_bytes", max_entries=1_000, max_bytes=2_048),
            large_pending,
        )
    )

    limits = ResourceLimits(
        ns_max_entries=16,
        ns_max_bytes=8_192,
        glue_max_entries=32,
        glue_max_bytes=16_384,
        chain_max_entries=16,
        chain_max_bytes=8_192,
        pending_max_entries=8,
        pending_max_bytes=4_096,
        quarantine_max_entries=8,
        quarantine_max_bytes=4_096,
    )
    resolver = SafeResolver("memory-pressure-resolver", DnsTopology(), ResolverConfig(limits=limits))
    eviction_ok = True
    for index in range(200):
        resolver.ns_cache.put(
            "ns:pressure-%04d.example." % index,
            NSRRSet(
                zone="pressure-%04d.example." % index,
                generation=1,
                generation_id="g1",
                tenant_id="t",
                names=("ns1.pressure-%04d.example." % index,),
            ),
            now_ms=index,
            ttl_ms=10_000,
        )
        resolver.glue_cache.put(
            "glue:pressure-%04d.example.:ns1" % index,
            GlueSet(
                zone="pressure-%04d.example." % index,
                ns_name="ns1.pressure-%04d.example." % index,
                generation_id="g1",
                addresses=("192.0.2.%d" % (index % 250 + 1),),
            ),
            now_ms=index,
            ttl_ms=10_000,
        )
        resolver.chain_cache.put(
            "chain:pressure-%04d.example.:A" % index,
            {"qname": "pressure-%04d.example." % index, "hops": []},
            now_ms=index,
            ttl_ms=10_000,
        )
    for index in range(20):
        resolver.pending.put(
            "pending-%02d" % index,
            PendingQuery(
                query_id="pending-%02d" % index,
                qname="p-%02d.example." % index,
                qtype="A",
                client_id="c",
                started_at_ms=0,
                deadline_at_ms=4_000,
            ),
        ) if index < 8 else _consume_pending_cap(resolver, index)
    resolver_stats = resolver.resource_stats()
    for family in ("ns_records", "glue_records", "delegation_chains", "pending_queries"):
        usage = resolver_stats[family]
        if usage["entries"] > usage["max_entries"] or usage["bytes"] > usage["max_bytes"]:
            eviction_ok = False

    cap_reproduction_ok = all(
        case.get("entry_cap_rejection_reproduced", True)
        and case.get("byte_cap_rejection_reproduced", True)
        and case["within_limits"]
        for case in cases
    )
    return {
        "ok": cap_reproduction_ok and eviction_ok,
        "cap_reproduction_ok": cap_reproduction_ok,
        "resolver_bounded_usage_ok": eviction_ok,
        "cases": cases,
        "resolver_stats": resolver_stats,
        "limits": limits.as_dict(),
    }


def _consume_pending_cap(resolver: SafeResolver, index: int) -> None:
    try:
        resolver.pending.put(
            "pending-%02d" % index,
            PendingQuery(
                query_id="pending-%02d" % index,
                qname="p-%02d.example." % index,
                qtype="A",
                client_id="c",
                started_at_ms=0,
                deadline_at_ms=4_000,
            ),
        )
    except CapacityExceeded:
        resolver.metrics["capacity_rejections"] += 1
