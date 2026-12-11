"""Safe recursive resolver with generation fencing and bounded state."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .bounded import BoundedCache, BoundedMap, CapacityExceeded, ResourceLimits
from .model import (
    ChainRecord,
    DnsRecord,
    DelegationGeneration,
    IssueCode,
    NSRRSet,
    PendingQuery,
    QueryRequest,
    Resolution,
    ResolutionHop,
    Status,
    TraceEvent,
)
from .names import canonical_name, ip_family
from .topology import DeterministicFaultInjector, DnsTopology
from .validation import validate_authoritative_response, validate_delegation_against_topology


@dataclass
class ResolverConfig:
    deadline_ms: int = 4_000
    max_attempts: int = 3
    rtt_ms: int = 20
    max_delegation_ttl_ms: int = 1_000
    ns_ttl_ms: int = 1_000
    chain_ttl_ms: int = 1_000
    quarantine_ttl_ms: int = 2_000
    max_endpoint_candidates: int = 8
    limits: ResourceLimits = field(default_factory=ResourceLimits)


@dataclass
class _AttemptOutcome:
    status: str
    reason: str
    elapsed_ms: int
    hops: List[ResolutionHop]
    answer: Tuple[DnsRecord, ...] = ()
    fingerprint: str = ""
    violations: List[str] = field(default_factory=list)
    blocked_quarantined: int = 0
    rcode: int = 0


def ns_cache_key(zone: str) -> str:
    return "ns:" + canonical_name(zone)


def glue_cache_key(zone: str, ns_name: str) -> str:
    return "glue:%s:%s" % (canonical_name(zone), canonical_name(ns_name))


def chain_cache_key(qname: str, qtype: str) -> str:
    return "chain:%s:%s" % (canonical_name(qname), qtype.upper())


def quarantine_key(address: str) -> str:
    return "quarantine:" + address


class SafeResolver:
    """Resolve through one complete, generation-bound delegation chain."""

    def __init__(
        self,
        resolver_id: str,
        topology: DnsTopology,
        config: Optional[ResolverConfig] = None,
        fault_injector: Optional[DeterministicFaultInjector] = None,
        event_sink: Optional[List[TraceEvent]] = None,
    ) -> None:
        self.resolver_id = resolver_id
        self.topology = topology
        self.config = config or ResolverConfig()
        self.fault_injector = fault_injector
        self.events: List[TraceEvent] = []
        self.event_sink = event_sink if event_sink is not None else self.events
        limits = self.config.limits
        self.ns_cache = BoundedCache(
            "ns_records",
            limits.ns_max_entries,
            limits.ns_max_bytes,
            default_ttl_ms=self.config.ns_ttl_ms,
        )
        self.glue_cache = BoundedCache(
            "glue_records",
            limits.glue_max_entries,
            limits.glue_max_bytes,
            default_ttl_ms=self.config.ns_ttl_ms,
        )
        self.chain_cache = BoundedCache(
            "delegation_chains",
            limits.chain_max_entries,
            limits.chain_max_bytes,
            default_ttl_ms=self.config.chain_ttl_ms,
        )
        self.pending = BoundedMap(
            "pending_queries",
            limits.pending_max_entries,
            limits.pending_max_bytes,
        )
        self.quarantine = BoundedCache(
            "glue_quarantine",
            limits.quarantine_max_entries,
            limits.quarantine_max_bytes,
            default_ttl_ms=self.config.quarantine_ttl_ms,
        )
        self.query_seq = 0
        self.metrics: Dict[str, int] = {
            "queries": 0,
            "success": 0,
            "failure": 0,
            "cache_hits": 0,
            "retries": 0,
            "stale_generation_rejected": 0,
            "cross_tenant_rejected": 0,
            "cycle_detected": 0,
            "quarantined_glue": 0,
            "quarantined_hits_blocked": 0,
            "capacity_rejections": 0,
            "transport_failures": 0,
            "bad_glue_responses_rejected": 0,
        }

    def emit(self, at_ms: int, kind: str, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        event = TraceEvent(at_ms=at_ms, kind=kind, message=message, data=data or {})
        self.events.append(event)
        if self.event_sink is not self.events:
            self.event_sink.append(event)

    def resource_stats(self) -> Dict[str, Any]:
        return {
            "resolver_id": self.resolver_id,
            "ns_records": self.ns_cache.usage(),
            "glue_records": self.glue_cache.usage(),
            "delegation_chains": self.chain_cache.usage(),
            "pending_queries": self.pending.usage(),
            "glue_quarantine": self.quarantine.usage(),
            "metrics": dict(self.metrics),
        }

    def seed_delegation(self, delegation: DelegationGeneration, now_ms: int) -> None:
        self._store_delegation(delegation, now_ms)

    def seed_ns_set(self, ns_set: NSRRSet, now_ms: int, ttl_ms: Optional[int] = None) -> None:
        self.ns_cache.put(ns_cache_key(ns_set.zone), ns_set, now_ms, ttl_ms)

    def seed_glue(self, glue_set, now_ms: int, ttl_ms: Optional[int] = None) -> None:
        self.glue_cache.put(
            glue_cache_key(glue_set.zone, glue_set.ns_name),
            glue_set,
            now_ms,
            ttl_ms,
        )

    def invalidate_zone(self, zone: str) -> None:
        zone_c = canonical_name(zone)
        self.ns_cache.delete(ns_cache_key(zone_c))
        self.glue_cache.remove_prefix("glue:" + zone_c + ":")
        self.chain_cache.remove_if(
            lambda key, record: any(hop.zone == zone_c for hop in record.hops)
        )

    def resolve_name(
        self,
        qname: str,
        qtype: str = "A",
        client_id: str = "default-client",
        now_ms: int = 0,
    ) -> Resolution:
        return self.resolve(
            QueryRequest(qname=qname, qtype=qtype, client_id=client_id),
            now_ms=now_ms,
        )

    def resolve(self, request: QueryRequest, now_ms: Optional[int] = None) -> Resolution:
        started = 0 if now_ms is None else int(now_ms)
        request.qname = canonical_name(request.qname)
        request.qtype = request.qtype.upper()
        self.query_seq += 1
        self.metrics["queries"] += 1
        query_id = request.query_id or "%s-q%06d" % (self.resolver_id, self.query_seq)
        deadline = started + max(1, request.deadline_ms or self.config.deadline_ms)
        pending = PendingQuery(
            query_id=query_id,
            qname=request.qname,
            qtype=request.qtype,
            client_id=request.client_id,
            started_at_ms=started,
            deadline_at_ms=deadline,
        )
        try:
            self.pending.put(query_id, pending)
        except CapacityExceeded as exc:
            self.metrics["capacity_rejections"] += 1
            self.metrics["failure"] += 1
            return self._failure_resolution(
                request, query_id, started, started, IssueCode.CAPACITY_EXCEEDED,
                (), (), 1, (str(exc),),
            )

        cached_record = self.chain_cache.get(chain_cache_key(request.qname, request.qtype), started)
        if (
            cached_record is not None
            and cached_record.status == Status.SUCCESS
            and cached_record.topology_revision == self.topology.revision
        ):
            self.pending.delete(query_id)
            self.metrics["cache_hits"] += 1
            self.metrics["success"] += 1
            return Resolution(
                query_id=query_id,
                qname=request.qname,
                qtype=request.qtype,
                client_id=request.client_id,
                started_at_ms=started,
                completed_at_ms=started + 1,
                status=Status.CACHED,
                reason=IssueCode.OK,
                rcode=cached_record.rcode,
                answer=cached_record.answer,
                hops=cached_record.hops,
                attempts=1,
                cache_used=True,
                fingerprint=cached_record.fingerprint,
            )

        hops: List[ResolutionHop] = []
        violations: List[str] = []
        blocked = 0
        elapsed_total = 0
        last_reason = IssueCode.DEADLINE_EXCEEDED
        deadline_budget_ms = min(request.deadline_ms or self.config.deadline_ms, self.config.deadline_ms)
        resolution: Optional[Resolution] = None
        try:
            for attempt in range(1, self.config.max_attempts + 1):
                pending.attempts = attempt
                if elapsed_total >= deadline_budget_ms:
                    last_reason = IssueCode.DEADLINE_EXCEEDED
                    break
                outcome = self._resolve_once(request, started + elapsed_total)
                elapsed_total += outcome.elapsed_ms
                hops.extend(outcome.hops)
                violations.extend(outcome.violations)
                blocked += outcome.blocked_quarantined
                if outcome.status == Status.SUCCESS:
                    completed = started + elapsed_total
                    resolution = Resolution(
                        query_id=query_id,
                        qname=request.qname,
                        qtype=request.qtype,
                        client_id=request.client_id,
                        started_at_ms=started,
                        completed_at_ms=completed,
                        status=Status.SUCCESS,
                        reason=IssueCode.OK,
                rcode=outcome.rcode,
                        answer=outcome.answer,
                        hops=tuple(hops),
                        attempts=attempt,
                        fingerprint=outcome.fingerprint,
                        violations=tuple(dict.fromkeys(violations)),
                        blocked_quarantined=blocked,
                    )
                    self._store_chain_record(request, resolution, outcome, completed)
                    self.metrics["success"] += 1
                    return resolution
                last_reason = outcome.reason
                self.metrics["retries"] += 1
                target_zone = self.topology.target_zone(request.qname)
                if target_zone is not None:
                    self.invalidate_zone(target_zone)
                self.emit(
                    started + elapsed_total,
                    "resolution_retry",
                    "Resolver %s retrying %s after %s" % (
                        self.resolver_id, request.qname, outcome.reason
                    ),
                    {"attempt": attempt, "codes": outcome.violations},
                )
                if attempt >= self.config.max_attempts:
                    break
        finally:
            self.pending.delete(query_id)

        self.metrics["failure"] += 1
        return self._failure_resolution(
            request,
            query_id,
            started,
            started + elapsed_total,
            last_reason,
            tuple(hops),
            (),
            self.config.max_attempts,
            tuple(dict.fromkeys(violations)),
            blocked,
        )

    def _failure_resolution(
        self,
        request: QueryRequest,
        query_id: str,
        started: int,
        completed: int,
        reason: str,
        hops: Tuple[ResolutionHop, ...],
        answer: Tuple[DnsRecord, ...],
        attempts: int,
        violations: Tuple[str, ...],
        blocked: int = 0,
    ) -> Resolution:
        return Resolution(
            query_id=query_id,
            qname=request.qname,
            qtype=request.qtype,
            client_id=request.client_id,
            started_at_ms=started,
            completed_at_ms=completed,
            status=Status.FAILED,
            reason=reason,
            answer=answer,
            hops=hops,
            attempts=attempts,
            violations=violations,
            blocked_quarantined=blocked,
        )

    def _store_chain_record(
        self,
        request: QueryRequest,
        resolution: Resolution,
        outcome: _AttemptOutcome,
        completed_at: int,
    ) -> None:
        record = ChainRecord(
            query_key=chain_cache_key(request.qname, request.qtype),
            qname=request.qname,
            qtype=request.qtype,
            client_id=request.client_id,
            status=Status.SUCCESS,
            reason=IssueCode.OK,
            fingerprint=outcome.fingerprint,
            topology_revision=self.topology.revision,
            hops=resolution.hops,
            answer=resolution.answer,
            rcode=resolution.rcode,
            elapsed_ms=resolution.elapsed_ms,
            created_at_ms=completed_at,
        )
        try:
            self.chain_cache.put(
                chain_cache_key(request.qname, request.qtype),
                record,
                completed_at,
                self.config.chain_ttl_ms,
            )
        except CapacityExceeded:
            self.metrics["capacity_rejections"] += 1

    def _store_delegation(self, delegation: DelegationGeneration, now_ms: int) -> bool:
        ttl = min(int(delegation.ttl_ms), self.config.max_delegation_ttl_ms)
        ns_set = NSRRSet(
            zone=delegation.zone,
            generation=delegation.generation,
            generation_id=delegation.generation_id,
            tenant_id=delegation.tenant_id,
            names=delegation.ns_names,
            ttl_ms=ttl,
            authority_generation_id=delegation.authority_generation_id,
        )
        try:
            self.ns_cache.put(ns_cache_key(delegation.zone), ns_set, now_ms, ttl)
            for glue_set in delegation.glue.values():
                self.glue_cache.put(
                    glue_cache_key(delegation.zone, glue_set.ns_name),
                    glue_set,
                    now_ms,
                    min(int(glue_set.ttl_ms), ttl),
                )
            return True
        except CapacityExceeded:
            self.metrics["capacity_rejections"] += 1
            return False

    def _cached_delegation(
        self, zone: str, now_ms: int
    ) -> Tuple[Optional[DelegationGeneration], List[str]]:
        zone_c = canonical_name(zone)
        ns_entry = self.ns_cache.get_entry(ns_cache_key(zone_c), now_ms)
        if ns_entry is None:
            return None, [IssueCode.MISSING_GLUE]
        ns_set = ns_entry.value
        glue_map: Dict[str, Any] = {}
        issues: List[str] = []
        for ns_name in ns_set.names:
            glue_entry = self.glue_cache.get_entry(glue_cache_key(zone_c, ns_name), now_ms)
            if glue_entry is None:
                issues.append(IssueCode.MISSING_GLUE)
                continue
            glue_set = glue_entry.value
            if glue_set.generation_id != ns_set.generation_id:
                issues.append(IssueCode.GLUE_GENERATION_SPLIT)
                continue
            glue_map[ns_name] = glue_set
        if issues:
            return None, issues
        delegation = DelegationGeneration(
            zone=zone_c,
            generation=ns_set.generation,
            generation_id=ns_set.generation_id,
            tenant_id=ns_set.tenant_id,
            ns_names=ns_set.names,
            glue=glue_map,
            ttl_ms=ns_set.ttl_ms,
            published_at_ms=ns_entry.created_at_ms,
            authority_generation_id=ns_set.authority_generation_id or ns_set.generation_id,
        )
        return delegation, []

    def _hop(
        self,
        stage: str,
        zone: str,
        generation_id: str,
        tenant_id: str,
        ns_name: str,
        address: str,
        server_id: str,
        status: str,
        code: str,
        elapsed_ms: int,
        detail: str = "",
    ) -> ResolutionHop:
        family = ip_family(address) if address else ""
        return ResolutionHop(
            stage=stage,
            zone=canonical_name(zone) if zone else "",
            generation_id=generation_id,
            tenant_id=tenant_id,
            ns_name=canonical_name(ns_name) if ns_name else "",
            address=address,
            family=family,
            server_id=server_id,
            status=status,
            code=code,
            elapsed_ms=elapsed_ms,
            detail=detail,
        )

    def _load_referral(
        self,
        child_zone: str,
        now_ms: int,
        hops: List[ResolutionHop],
    ) -> Tuple[Optional[DelegationGeneration], str]:
        cached, issues = self._cached_delegation(child_zone, now_ms)
        if cached is not None:
            hops.append(
                self._hop(
                    "referral-cache",
                    child_zone,
                    cached.generation_id,
                    cached.tenant_id,
                    "",
                    "",
                    "cache",
                    Status.SUCCESS,
                    IssueCode.OK,
                    0,
                    "complete NS/glue generation cache",
                )
            )
            return cached, IssueCode.OK

        if issues and IssueCode.GLUE_GENERATION_SPLIT in issues:
            self.metrics["stale_generation_rejected"] += 1
            self.emit(
                now_ms,
                "generation_split_rejected",
                "Cached NS/glue generations differ for %s; refreshing" % child_zone,
                {"codes": issues},
            )
            self.invalidate_zone(child_zone)

        parent_servers = self.topology.parent_authorities(child_zone)
        last_code = IssueCode.AUTHORITY_UNREACHABLE
        for server in parent_servers:
            for address in sorted(server.addresses):
                result = self.topology.exchange_referral(
                    child_zone,
                    address,
                    now_ms,
                    rtt_ms=self.config.rtt_ms,
                    fault_injector=self.fault_injector,
                )
                if not result.ok or result.response is None:
                    self.metrics["transport_failures"] += 1
                    last_code = result.error_code
                    hops.append(
                        self._hop(
                            "referral", child_zone, "", server.tenant_id,
                            server.ns_name, address, server.server_id,
                            Status.FAILED, result.error_code, result.elapsed_ms,
                            "parent referral transport failed",
                        )
                    )
                    continue
                response = result.response
                candidate = response.delegation
                if candidate is None:
                    last_code = IssueCode.UPDATE_VALIDATION_FAILED
                    hops.append(
                        self._hop(
                            "referral", child_zone, "", server.tenant_id,
                            server.ns_name, address, server.server_id,
                            Status.FAILED, IssueCode.UPDATE_VALIDATION_FAILED,
                            result.elapsed_ms, "parent returned no complete delegation",
                        )
                    )
                    continue
                topology_issues = validate_delegation_against_topology(
                    candidate, self.topology, now_ms
                )
                if topology_issues:
                    codes = [issue.code for issue in topology_issues]
                    last_code = codes[0]
                    self._count_codes(codes)
                    hops.append(
                        self._hop(
                            "referral", child_zone, candidate.generation_id,
                            candidate.tenant_id, server.ns_name, address,
                            server.server_id, Status.FAILED, codes[0],
                            result.elapsed_ms, "; ".join(codes),
                        )
                    )
                    continue
                self._store_delegation(candidate, now_ms)
                hops.append(
                    self._hop(
                        "referral", child_zone, candidate.generation_id,
                        candidate.tenant_id, server.ns_name, address,
                        server.server_id, Status.SUCCESS, IssueCode.OK,
                        result.elapsed_ms, "complete parent referral accepted",
                    )
                )
                return candidate, IssueCode.OK
        return None, last_code

    def _count_codes(self, codes: List[str]) -> None:
        for code in codes:
            if code in (IssueCode.RESPONSE_GENERATION_STALE, IssueCode.GLUE_GENERATION_SPLIT):
                self.metrics["stale_generation_rejected"] += 1
            if code in (
                IssueCode.RESPONSE_TENANT_CROSS,
                IssueCode.TENANT_MISMATCH,
                IssueCode.CROSS_TENANT_CHAIN,
                IssueCode.ADDRESS_REUSE_MISMATCH,
            ):
                self.metrics["cross_tenant_rejected"] += 1
            if code == IssueCode.DELEGATION_CYCLE:
                self.metrics["cycle_detected"] += 1

    def _quarantine_address(self, address: str, codes: List[str], now_ms: int) -> None:
        try:
            self.quarantine.put(
                quarantine_key(address),
                {"address": address, "codes": codes, "at_ms": now_ms},
                now_ms,
                self.config.quarantine_ttl_ms,
            )
            self.metrics["quarantined_glue"] += 1
        except CapacityExceeded:
            self.metrics["capacity_rejections"] += 1

    def _resolve_once(self, request: QueryRequest, now_ms: int) -> _AttemptOutcome:
        hops: List[ResolutionHop] = []
        violations: List[str] = []
        elapsed = 0
        blocked = 0
        zone_chain = self.topology.zone_chain(request.qname)
        target_zone = self.topology.target_zone(request.qname)
        if target_zone is None:
            return _AttemptOutcome(
                Status.FAILED, IssueCode.UNKNOWN_ZONE, 0, hops,
                violations=[IssueCode.UNKNOWN_ZONE],
            )
        if len(zone_chain) != len(set(zone_chain)):
            self.metrics["cycle_detected"] += 1
            return _AttemptOutcome(
                Status.FAILED, IssueCode.DELEGATION_CYCLE, 0, hops,
                violations=[IssueCode.DELEGATION_CYCLE],
            )
        if len(zone_chain) > self.config.max_endpoint_candidates + 8:
            return _AttemptOutcome(
                Status.FAILED, IssueCode.CHAIN_TOO_DEEP, 0, hops,
                violations=[IssueCode.CHAIN_TOO_DEEP],
            )

        delegations: Dict[str, DelegationGeneration] = {}
        for child_zone in zone_chain[1:]:
            hop_count_before = len(hops)
            delegation, code = self._load_referral(child_zone, now_ms, hops)
            elapsed += sum(
                hop.elapsed_ms
                for hop in hops[hop_count_before:]
                if hop.stage.startswith("referral")
            )
            if delegation is None:
                violations.append(code)
                return _AttemptOutcome(
                    Status.RETRY, code, elapsed, hops, violations=violations,
                )
            delegations[child_zone] = delegation

        delegation = delegations[target_zone]
        if not delegation.is_complete():
            violations.append(IssueCode.GLUE_GENERATION_SPLIT)
            return _AttemptOutcome(
                Status.RETRY, IssueCode.GLUE_GENERATION_SPLIT, elapsed, hops,
                violations=violations,
            )

        candidates: List[Tuple[str, str, str]] = []
        for ns_name in delegation.ns_names:
            glue_set = delegation.glue[ns_name]
            for address in glue_set.addresses:
                family = ip_family(address)
                preference = 0 if family == request.qtype else 1
                candidates.append((preference, ns_name, address, family))  # type: ignore
        candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        candidates = [(ns, addr, family) for _pref, ns, addr, family in candidates][
            : self.config.max_endpoint_candidates
        ]

        attempted = set()
        last_code = IssueCode.AUTHORITY_UNREACHABLE
        for ns_name, address, family in candidates:
            endpoint_key = (ns_name, address)
            if endpoint_key in attempted:
                continue
            attempted.add(endpoint_key)
            if self.quarantine.get(quarantine_key(address), now_ms) is not None:
                blocked += 1
                self.metrics["quarantined_hits_blocked"] += 1
                hops.append(
                    self._hop(
                        "authority", target_zone, delegation.generation_id,
                        delegation.tenant_id, ns_name, address, "quarantine",
                        Status.FAILED, IssueCode.QUARANTINED_GLUE, 0,
                        "bad glue is quarantined and not contacted",
                    )
                )
                continue

            result = self.topology.exchange(
                address,
                request.qname,
                request.qtype,
                now_ms,
                rtt_ms=self.config.rtt_ms,
                fault_injector=self.fault_injector,
                context="authority:" + self.resolver_id,
            )
            elapsed += result.elapsed_ms
            if not result.ok or result.response is None:
                self.metrics["transport_failures"] += 1
                last_code = result.error_code
                hops.append(
                    self._hop(
                        "authority", target_zone, delegation.generation_id,
                        delegation.tenant_id, ns_name, address, result.server_id,
                        Status.FAILED, result.error_code, result.elapsed_ms,
                        "authority transport failure",
                    )
                )
                violations.append(result.error_code)
                continue

            response = result.response
            codes = validate_authoritative_response(
                response, delegation, self.topology, now_ms
            )
            if codes:
                last_code = codes[0]
                self.metrics["bad_glue_responses_rejected"] += 1
                self._count_codes(codes)
                self._quarantine_address(address, codes, now_ms)
                self.glue_cache.delete(glue_cache_key(target_zone, ns_name))
                violations.extend(codes)
                hops.append(
                    self._hop(
                        "authority", target_zone, delegation.generation_id,
                        delegation.tenant_id, ns_name, address, response.server_id,
                        Status.FAILED, codes[0], result.elapsed_ms,
                        "rejected response codes=" + ",".join(codes),
                    )
                )
                continue

            if response.rcode == 2:
                last_code = IssueCode.AUTHORITY_UNREACHABLE
                hops.append(
                    self._hop(
                        "authority", target_zone, delegation.generation_id,
                        delegation.tenant_id, ns_name, address, response.server_id,
                        Status.FAILED, IssueCode.AUTHORITY_UNREACHABLE,
                        result.elapsed_ms, "authority returned SERVFAIL",
                    )
                )
                continue

            hops.append(
                self._hop(
                    "authority", target_zone, delegation.generation_id,
                    delegation.tenant_id, ns_name, address, response.server_id,
                    Status.SUCCESS, IssueCode.OK, result.elapsed_ms,
                    "validated authoritative %s response" % response.generation_id,
                )
            )
            return _AttemptOutcome(
                Status.SUCCESS,
                IssueCode.OK,
                elapsed,
                hops,
                answer=tuple(response.records),
                fingerprint=delegation.fingerprint(),
                violations=violations,
                blocked_quarantined=blocked,
                rcode=response.rcode,
            )

        return _AttemptOutcome(
            Status.RETRY,
            last_code,
            elapsed,
            hops,
            violations=violations or [last_code],
            blocked_quarantined=blocked,
        )
