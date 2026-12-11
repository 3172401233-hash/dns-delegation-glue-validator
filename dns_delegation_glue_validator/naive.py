"""Deliberately unsafe resolver baseline used to reproduce the incident."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .model import (
    AuthorityResponse,
    DelegationGeneration,
    GlueSet,
    IssueCode,
    QueryRequest,
    ResolutionHop,
    Status,
)
from .names import canonical_name
from .topology import DnsTopology


@dataclass
class NaiveFinding:
    code: str
    resolver_id: str
    qname: str
    qtype: str
    at_ms: int
    detail: str
    observed_values: Tuple[str, ...] = ()
    path: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "resolver_id": self.resolver_id,
            "qname": self.qname,
            "qtype": self.qtype,
            "at_ms": self.at_ms,
            "detail": self.detail,
            "observed_values": list(self.observed_values),
            "path": self.path,
        }


class NaiveResolver:
    """A minimal legacy resolver with the exact unsafe cache assumptions.

    It trusts generation-mismatched NS/glue entries, never validates response
    tenant/generation, and has no delegation-cycle guard.  It is intentionally
    not used by the safe acceptance path.
    """

    def __init__(self, resolver_id: str, topology: DnsTopology) -> None:
        self.resolver_id = resolver_id
        self.topology = topology
        self.ns_by_zone: Dict[str, DelegationGeneration] = {}
        self.glue: Dict[Tuple[str, str], GlueSet] = {}
        self.findings: List[NaiveFinding] = []
        self.queries = 0

    def seed_delegation(self, delegation: DelegationGeneration) -> None:
        self.ns_by_zone[delegation.zone] = delegation
        for glue_set in delegation.glue.values():
            self.glue[(delegation.zone, glue_set.ns_name)] = glue_set

    def seed_split_cache(
        self,
        ns_generation: DelegationGeneration,
        stale_glue: Dict[str, GlueSet],
    ) -> None:
        self.ns_by_zone[ns_generation.zone] = ns_generation
        for ns_name, glue_set in stale_glue.items():
            self.glue[(ns_generation.zone, canonical_name(ns_name))] = glue_set

    def _path_hop(self, **kwargs: Any) -> Dict[str, Any]:
        hop = ResolutionHop(
            stage=kwargs.get("stage", "authority"),
            zone=kwargs.get("zone", ""),
            generation_id=kwargs.get("generation_id", ""),
            tenant_id=kwargs.get("tenant_id", ""),
            ns_name=kwargs.get("ns_name", ""),
            address=kwargs.get("address", ""),
            family=kwargs.get("family", ""),
            server_id=kwargs.get("server_id", ""),
            status=kwargs.get("status", Status.SUCCESS),
            code=kwargs.get("code", IssueCode.OK),
            elapsed_ms=kwargs.get("elapsed_ms", 20),
            detail=kwargs.get("detail", ""),
        )
        return hop.to_dict()

    def resolve_trusted_delegation(
        self,
        delegation: DelegationGeneration,
        request: QueryRequest,
        now_ms: int,
        finding_code: str,
        detail: str,
    ) -> NaiveFinding:
        self.queries += 1
        path: List[Dict[str, Any]] = []
        response: Optional[AuthorityResponse] = None
        chosen = None
        for ns_name in delegation.ns_names:
            glue_set = self.glue.get((delegation.zone, ns_name)) or delegation.glue.get(ns_name)
            if glue_set is None:
                continue
            for address in glue_set.addresses:
                chosen = (ns_name, address, glue_set.generation_id)
                result = self.topology.exchange(
                    address, request.qname, request.qtype, now_ms, rtt_ms=20
                )
                path.append(
                    self._path_hop(
                        zone=delegation.zone,
                        generation_id=glue_set.generation_id,
                        ns_name=ns_name,
                        address=address,
                        server_id=result.server_id,
                        status=Status.SUCCESS if result.ok else Status.FAILED,
                        code=result.error_code if not result.ok else IssueCode.OK,
                        elapsed_ms=result.elapsed_ms,
                        detail="naive cache trusts glue generation %s" % glue_set.generation_id,
                    )
                )
                if result.ok and result.response is not None:
                    response = result.response
                    break
            if response is not None:
                break
        values = tuple(record.value for record in (response.records if response else ()))
        finding = NaiveFinding(
            code=finding_code,
            resolver_id=self.resolver_id,
            qname=request.qname,
            qtype=request.qtype,
            at_ms=now_ms,
            detail=detail,
            observed_values=values,
            path=path,
        )
        if chosen is not None:
            finding.path.append(
                self._path_hop(
                    stage="decision",
                    zone=delegation.zone,
                    generation_id=delegation.generation_id,
                    detail="selected %s via %s" % (chosen[0], chosen[1]),
                )
            )
        self.findings.append(finding)
        return finding

    def resolve_missing_glue_loop(
        self,
        zone: str,
        ns_name: str,
        request: QueryRequest,
        now_ms: int,
        max_depth: int = 16,
    ) -> NaiveFinding:
        self.queries += 1
        zone_c = canonical_name(zone)
        ns_c = canonical_name(ns_name)
        path: List[Dict[str, Any]] = []
        current_name = ns_c
        for depth in range(max_depth):
            path.append(
                self._path_hop(
                    stage="recursive-glue-resolution",
                    zone=zone_c,
                    ns_name=current_name,
                    status=Status.FAILED,
                    code=IssueCode.MISSING_GLUE,
                    detail="NS name is inside the delegated zone; resolving it re-enters the same referral",
                )
            )
            current_name = ns_c
        finding = NaiveFinding(
            code=IssueCode.NAIVE_DELEGATION_LOOP,
            resolver_id=self.resolver_id,
            qname=request.qname,
            qtype=request.qtype,
            at_ms=now_ms,
            detail="Missing in-bailiwick glue creates a recursive delegation cycle; naive resolver has no cycle guard",
            path=path,
        )
        self.findings.append(finding)
        return finding
