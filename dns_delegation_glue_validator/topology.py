"""In-process DNS topology, address leases and deterministic transport."""

from __future__ import annotations

import random
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Sequence, Tuple

from .model import (
    AddressLease,
    AuthorityResponse,
    AuthorityServer,
    DelegationGeneration,
    IssueCode,
    RCode,
    TraceEvent,
)
from .names import canonical_name, normalize_ip


@dataclass
class ZoneInfo:
    zone: str
    tenant_id: str
    parent_zone: Optional[str]
    parent_authority_ids: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.zone = canonical_name(self.zone)
        if self.parent_zone is not None:
            self.parent_zone = canonical_name(self.parent_zone)


@dataclass
class TransportResult:
    ok: bool
    elapsed_ms: int
    response: Optional[AuthorityResponse] = None
    error_code: str = IssueCode.OK
    lease: Optional[AddressLease] = None
    address: str = ""
    server_id: str = ""


class DeterministicFaultInjector:
    """Fixed-seed fault model used by the SLO workload."""

    def __init__(
        self,
        seed: int = 82018,
        timeout_rate: float = 0.0,
        reset_rate: float = 0.0,
        timeout_ms: int = 250,
    ) -> None:
        self.random = random.Random(seed)
        self.timeout_rate = timeout_rate
        self.reset_rate = reset_rate
        self.timeout_ms = timeout_ms
        self.attempts = 0
        self.injected = 0

    def fault_for(self, context: str, now_ms: int) -> Optional[str]:
        self.attempts += 1
        roll = self.random.random()
        if roll < self.timeout_rate:
            self.injected += 1
            return "TIMEOUT"
        if roll < self.timeout_rate + self.reset_rate:
            self.injected += 1
            return "RESET"
        return None


class Network:
    """Address-to-server lease registry with explicit reuse intervals."""

    def __init__(self) -> None:
        self.bindings: Dict[str, List[AddressLease]] = {}
        self.deliveries = 0
        self.failed_deliveries = 0
        self.address_hits: Dict[str, int] = {}

    def add_lease(self, lease: AddressLease) -> None:
        ip = normalize_ip(lease.ip)
        lease = replace(lease, ip=ip)
        self.bindings.setdefault(ip, []).append(lease)
        self.bindings[ip].sort(key=lambda item: (item.valid_from_ms, item.server_id))

    def release(self, ip: str, server_id: str, at_ms: int) -> int:
        ip = normalize_ip(ip)
        released = 0
        for lease in self.bindings.get(ip, []):
            if lease.server_id == server_id and lease.valid_until_ms is None:
                lease.valid_until_ms = at_ms
                released += 1
        return released

    def active_binding(self, ip: str, now_ms: int) -> Optional[AddressLease]:
        ip = normalize_ip(ip)
        active = [lease for lease in self.bindings.get(ip, []) if lease.active_at(now_ms)]
        if not active:
            return None
        return max(active, key=lambda lease: (lease.valid_from_ms, lease.server_id))

    def record_hit(self, address: str) -> None:
        self.address_hits[normalize_ip(address)] = (
            self.address_hits.get(normalize_ip(address), 0) + 1
        )


class DnsTopology:
    """Authoritative zones, parent delegations and network delivery."""

    def __init__(self) -> None:
        self.zones: Dict[str, ZoneInfo] = {}
        self.servers: Dict[str, AuthorityServer] = {}
        self.delegations: Dict[str, DelegationGeneration] = {}
        self.history: Dict[str, List[DelegationGeneration]] = {}
        self.network = Network()
        self.revision = 0
        self.events: List[TraceEvent] = []

    def add_zone(
        self,
        zone: str,
        tenant_id: str,
        parent_zone: Optional[str] = None,
        parent_authority_ids: Sequence[str] = (),
    ) -> ZoneInfo:
        info = ZoneInfo(
            zone=zone,
            tenant_id=tenant_id,
            parent_zone=parent_zone,
            parent_authority_ids=tuple(parent_authority_ids),
        )
        self.zones[info.zone] = info
        return info

    def add_server(self, server: AuthorityServer) -> AuthorityServer:
        self.servers[server.server_id] = server
        return server

    def add_lease(
        self,
        ip: str,
        server_id: str,
        tenant_id: str,
        zone: str,
        generation_id: str,
        valid_from_ms: int,
        valid_until_ms: Optional[int] = None,
    ) -> AddressLease:
        lease = AddressLease(
            ip=ip,
            server_id=server_id,
            tenant_id=tenant_id,
            zone=zone,
            generation_id=generation_id,
            valid_from_ms=valid_from_ms,
            valid_until_ms=valid_until_ms,
        )
        self.network.add_lease(lease)
        return lease

    def release_address(self, ip: str, server_id: str, at_ms: int) -> None:
        self.network.release(ip, server_id, at_ms)
        self.add_event(
            at_ms,
            "address_released",
            "Address %s released by %s" % (ip, server_id),
            {"ip": ip, "server_id": server_id},
        )

    def publish_delegation(
        self,
        delegation: DelegationGeneration,
        now_ms: int,
        event_kind: str = "delegation_published",
    ) -> None:
        previous = self.delegations.get(delegation.zone)
        self.delegations[delegation.zone] = delegation
        self.history.setdefault(delegation.zone, []).append(delegation)
        self.revision += 1
        self.add_event(
            now_ms,
            event_kind,
            "Published complete delegation %s generation %s"
            % (delegation.zone, delegation.generation_id),
            {
                "zone": delegation.zone,
                "generation_id": delegation.generation_id,
                "fingerprint": delegation.fingerprint(),
                "previous_generation_id": (
                    previous.generation_id if previous else None
                ),
            },
        )

    def current_delegation(self, zone: str) -> Optional[DelegationGeneration]:
        return self.delegations.get(canonical_name(zone))

    def zone_chain(self, qname: str) -> List[str]:
        target = canonical_name(qname)
        matching = [zone for zone in self.zones if _is_within(target, zone)]
        matching.sort(key=lambda zone: 0 if zone == "." else len(zone.split(".")), reverse=True)
        ordered = list(reversed(matching))
        if not ordered or ordered[0] != ".":
            ordered.insert(0, ".")
        return ordered

    def target_zone(self, qname: str) -> Optional[str]:
        chain = self.zone_chain(qname)
        configured = [zone for zone in chain if zone in self.zones]
        return configured[-1] if configured else None

    def parent_authorities(self, zone: str) -> List[AuthorityServer]:
        info = self.zones.get(canonical_name(zone))
        if info is None:
            return []
        servers = [self.servers[server_id] for server_id in info.parent_authority_ids if server_id in self.servers]
        return [server for server in servers if server.status == "active" and server.healthy]

    def exchange(
        self,
        address: str,
        qname: str,
        qtype: str,
        now_ms: int,
        rtt_ms: int = 20,
        fault_injector: Optional[DeterministicFaultInjector] = None,
        context: str = "query",
    ) -> TransportResult:
        address = normalize_ip(address)
        self.network.deliveries += 1
        self.network.record_hit(address)
        fault = fault_injector.fault_for(context, now_ms) if fault_injector else None
        if fault == "TIMEOUT":
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=(fault_injector.timeout_ms if fault_injector else 250),
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                address=address,
            )
        if fault == "RESET":
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                address=address,
            )
        lease = self.network.active_binding(address, now_ms)
        if lease is None:
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.ADDRESS_NOT_BOUND,
                address=address,
            )
        server = self.servers.get(lease.server_id)
        if server is None:
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                lease=lease,
                address=address,
                server_id=lease.server_id,
            )
        response = server.answer(qname, qtype, now_ms + rtt_ms)
        response = replace(response, address=address)
        return TransportResult(
            ok=True,
            elapsed_ms=rtt_ms,
            response=response,
            lease=lease,
            address=address,
            server_id=server.server_id,
        )

    def exchange_referral(
        self,
        child_zone: str,
        address: str,
        now_ms: int,
        rtt_ms: int = 20,
        fault_injector: Optional[DeterministicFaultInjector] = None,
    ) -> TransportResult:
        """Fetch the parent's complete referral for a child zone."""
        child = canonical_name(child_zone)
        address = normalize_ip(address)
        self.network.deliveries += 1
        self.network.record_hit(address)
        fault = fault_injector.fault_for("referral:" + child, now_ms) if fault_injector else None
        if fault == "TIMEOUT":
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=fault_injector.timeout_ms if fault_injector else 250,
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                address=address,
            )
        if fault == "RESET":
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                address=address,
            )
        lease = self.network.active_binding(address, now_ms)
        if lease is None:
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.ADDRESS_NOT_BOUND,
                address=address,
            )
        server = self.servers.get(lease.server_id)
        if server is None:
            self.network.failed_deliveries += 1
            return TransportResult(
                ok=False,
                elapsed_ms=5,
                error_code=IssueCode.AUTHORITY_UNREACHABLE,
                lease=lease,
                address=address,
                server_id=lease.server_id,
            )
        delegation = self.current_delegation(child)
        parent_zone = self.zones[child].parent_zone if child in self.zones else "."
        if delegation is None:
            response = AuthorityResponse(
                server_id=server.server_id,
                address=address,
                qname=child,
                qtype="NS",
                zone=parent_zone or ".",
                tenant_id=server.tenant_id,
                generation_id="",
                serial=0,
                rcode=RCode.SERVFAIL,
                records=(),
                responded_at_ms=now_ms + rtt_ms,
                authoritative=True,
            )
        else:
            response = AuthorityResponse(
                server_id=server.server_id,
                address=address,
                qname=child,
                qtype="NS",
                zone=parent_zone or ".",
                tenant_id=delegation.tenant_id,
                generation_id=delegation.generation_id,
                serial=delegation.generation,
                rcode=RCode.NOERROR,
                records=(),
                responded_at_ms=now_ms + rtt_ms,
                authoritative=True,
                delegation=delegation,
            )
        return TransportResult(
            ok=True,
            elapsed_ms=rtt_ms,
            response=response,
            lease=lease,
            address=address,
            server_id=server.server_id,
        )

    def add_event(self, at_ms: int, kind: str, message: str, data: Optional[Dict] = None) -> TraceEvent:
        event = TraceEvent(at_ms=at_ms, kind=kind, message=message, data=data or {})
        self.events.append(event)
        return event


def _is_within(name: str, zone: str) -> bool:
    if zone == ".":
        return True
    return name == zone or name.endswith("." + zone)
