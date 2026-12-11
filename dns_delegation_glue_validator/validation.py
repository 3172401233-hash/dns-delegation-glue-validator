"""Independent validation of delegation generations and DNS responses."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .model import (
    AuthorityResponse,
    DelegationGeneration,
    IssueCode,
)
from .names import canonical_name


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    message: str
    zone: str = ""
    ns_name: str = ""
    address: str = ""

    def to_dict(self):
        return {
            "code": self.code,
            "message": self.message,
            "zone": self.zone,
            "ns_name": self.ns_name,
            "address": self.address,
        }


def validate_delegation_structure(delegation: DelegationGeneration) -> List[ValidationIssue]:
    issues: List[ValidationIssue] = []
    zone = delegation.zone
    if not delegation.ns_names:
        issues.append(ValidationIssue(IssueCode.EMPTY_NS_SET, "NS set is empty", zone))
        return issues
    seen = set()
    for ns_name in delegation.ns_names:
        try:
            normalized = canonical_name(ns_name)
        except ValueError as exc:
            issues.append(ValidationIssue(IssueCode.INVALID_DOMAIN, str(exc), zone, str(ns_name)))
            continue
        if normalized in seen:
            issues.append(ValidationIssue(IssueCode.DUPLICATE_NS, "Duplicate NS name", zone, normalized))
        seen.add(normalized)
        glue = delegation.glue.get(normalized)
        if glue is None:
            issues.append(
                ValidationIssue(IssueCode.MISSING_GLUE, "No complete glue set for NS", zone, normalized)
            )
            continue
        if glue.generation_id != delegation.generation_id:
            issues.append(
                ValidationIssue(
                    IssueCode.GLUE_GENERATION_SPLIT,
                    "Glue generation %s does not match delegation %s"
                    % (glue.generation_id, delegation.generation_id),
                    zone,
                    normalized,
                )
            )
        if not glue.addresses:
            issues.append(ValidationIssue(IssueCode.EMPTY_GLUE, "Glue has no addresses", zone, normalized))
    for ns_name, glue in delegation.glue.items():
        if ns_name not in set(delegation.ns_names):
            issues.append(
                ValidationIssue(
                    IssueCode.GLUE_NAME_MISMATCH,
                    "Glue exists for NS not in NS RRset",
                    zone,
                    ns_name,
                )
            )
        if glue.zone != zone:
            issues.append(
                ValidationIssue(
                    IssueCode.GLUE_NAME_MISMATCH,
                    "Glue zone does not match delegation zone",
                    zone,
                    ns_name,
                )
            )
    return issues


def validate_delegation_against_topology(
    delegation: DelegationGeneration,
    topology,
    now_ms: int,
) -> List[ValidationIssue]:
    issues = validate_delegation_structure(delegation)
    for ns_name, address in delegation.all_addresses():
        lease = topology.network.active_binding(address, now_ms)
        if lease is None:
            issues.append(
                ValidationIssue(
                    IssueCode.ADDRESS_NOT_BOUND,
                    "Glue address has no active authoritative endpoint lease",
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
            continue
        server = topology.servers.get(lease.server_id)
        if server is None:
            issues.append(
                ValidationIssue(
                    IssueCode.AUTHORITY_UNREACHABLE,
                    "Lease points to unknown server",
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
            continue
        if server.status != "active":
            issues.append(
                ValidationIssue(
                    IssueCode.SERVER_REVOKED,
                    "Authority server %s is %s" % (server.server_id, server.status),
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
        if not server.healthy:
            issues.append(
                ValidationIssue(
                    IssueCode.SERVER_NOT_READY,
                    "Authority server %s is not healthy" % server.server_id,
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
        if lease.tenant_id != delegation.tenant_id or server.tenant_id != delegation.tenant_id:
            issues.append(
                ValidationIssue(
                    IssueCode.TENANT_MISMATCH,
                    "Glue endpoint belongs to another tenant",
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
        if lease.generation_id != delegation.generation_id:
            issues.append(
                ValidationIssue(
                    IssueCode.ADDRESS_REUSE_MISMATCH,
                    "Address lease generation does not match delegation generation",
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
        version = server.zone_versions.get(delegation.zone)
        if version is None:
            issues.append(
                ValidationIssue(
                    IssueCode.RESPONSE_GENERATION_STALE,
                    "Server does not serve the delegation zone",
                    delegation.zone,
                    ns_name,
                    address,
                )
            )
        else:
            if version.generation_id != delegation.authority_generation_id:
                issues.append(
                    ValidationIssue(
                        IssueCode.RESPONSE_GENERATION_STALE,
                        "Server zone version %s is not delegation authority %s"
                        % (version.generation_id, delegation.authority_generation_id),
                        delegation.zone,
                        ns_name,
                        address,
                    )
                )
            if version.tenant_id != delegation.tenant_id:
                issues.append(
                    ValidationIssue(
                        IssueCode.RESPONSE_TENANT_CROSS,
                        "Server zone tenant %s is not delegation tenant %s"
                        % (version.tenant_id, delegation.tenant_id),
                        delegation.zone,
                        ns_name,
                        address,
                    )
                )
    return issues


def validate_authoritative_response(
    response: AuthorityResponse,
    delegation: DelegationGeneration,
    topology=None,
    now_ms: Optional[int] = None,
) -> List[str]:
    codes: List[str] = []
    if response.zone != delegation.zone:
        codes.append(IssueCode.DELEGATION_CYCLE if response.zone in delegation.zone else IssueCode.RESPONSE_TENANT_CROSS)
    if response.generation_id != delegation.authority_generation_id:
        codes.append(IssueCode.RESPONSE_GENERATION_STALE)
    if response.tenant_id != delegation.tenant_id:
        codes.append(IssueCode.RESPONSE_TENANT_CROSS)
    if not response.authoritative:
        codes.append(IssueCode.RESPONSE_GENERATION_STALE)
    if topology is not None and now_ms is not None:
        lease = topology.network.active_binding(response.address, now_ms)
        if lease is None:
            codes.append(IssueCode.ADDRESS_NOT_BOUND)
        else:
            if lease.tenant_id != delegation.tenant_id:
                codes.append(IssueCode.ADDRESS_REUSE_MISMATCH)
            if lease.generation_id != delegation.generation_id:
                codes.append(IssueCode.ADDRESS_REUSE_MISMATCH)
            server = topology.servers.get(response.server_id)
            if server is not None and server.status != "active":
                codes.append(IssueCode.SERVER_REVOKED)
    return sorted(set(codes))


def has_cycle(chain_zones: Sequence[str]) -> bool:
    seen = set()
    for zone in chain_zones:
        if zone in seen:
            return True
        seen.add(zone)
    return False
