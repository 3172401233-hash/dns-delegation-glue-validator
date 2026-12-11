"""Domain objects for one atomic DNS delegation generation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .bounded import byte_size
from .names import (
    canonical_name,
    digest,
    ip_family,
    is_subdomain,
    normalize_ip,
)


class RecordType:
    A = "A"
    AAAA = "AAAA"
    NS = "NS"
    CNAME = "CNAME"
    SOA = "SOA"


class RCode:
    NOERROR = 0
    SERVFAIL = 2
    NXDOMAIN = 3


class Status:
    SUCCESS = "SUCCESS"
    RETRY = "RETRY"
    FAILED = "FAILED"
    CACHED = "CACHED"


class IssueCode:
    OK = "OK"
    EMPTY_NS_SET = "EMPTY_NS_SET"
    INVALID_DOMAIN = "INVALID_DOMAIN"
    DUPLICATE_NS = "DUPLICATE_NS"
    MISSING_GLUE = "MISSING_GLUE"
    EMPTY_GLUE = "EMPTY_GLUE"
    INVALID_IP = "INVALID_IP"
    GLUE_GENERATION_SPLIT = "GLUE_GENERATION_SPLIT"
    GLUE_NAME_MISMATCH = "GLUE_NAME_MISMATCH"
    TENANT_MISMATCH = "TENANT_MISMATCH"
    ADDRESS_NOT_BOUND = "ADDRESS_NOT_BOUND"
    ADDRESS_REUSE_MISMATCH = "ADDRESS_REUSE_MISMATCH"
    SERVER_REVOKED = "SERVER_REVOKED"
    SERVER_NOT_READY = "SERVER_NOT_READY"
    RESPONSE_GENERATION_STALE = "RESPONSE_GENERATION_STALE"
    RESPONSE_TENANT_CROSS = "RESPONSE_TENANT_CROSS"
    STALE_ZONE_DATA = "STALE_ZONE_DATA"
    DELEGATION_CYCLE = "DELEGATION_CYCLE"
    CHAIN_TOO_DEEP = "CHAIN_TOO_DEEP"
    CROSS_TENANT_CHAIN = "CROSS_TENANT_CHAIN"
    AUTHORITY_UNREACHABLE = "AUTHORITY_UNREACHABLE"
    QUARANTINED_GLUE = "QUARANTINED_GLUE"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"
    UNKNOWN_ZONE = "UNKNOWN_ZONE"
    UPDATE_VALIDATION_FAILED = "UPDATE_VALIDATION_FAILED"
    UPDATE_PUBLISH_FAILED = "UPDATE_PUBLISH_FAILED"
    NAIVE_STALE_NS_GLUE_SPLIT = "NAIVE_STALE_NS_GLUE_SPLIT"
    NAIVE_REVOKED_AUTHORITY = "NAIVE_REVOKED_AUTHORITY"
    NAIVE_ADDRESS_REUSE_OLD_ZONE = "NAIVE_ADDRESS_REUSE_OLD_ZONE"
    NAIVE_DELEGATION_LOOP = "NAIVE_DELEGATION_LOOP"
    NAIVE_CROSS_TENANT_ENDING = "NAIVE_CROSS_TENANT_ENDING"


@dataclass(frozen=True)
class DnsRecord:
    name: str
    rtype: str
    value: str
    ttl_ms: int = 60_000

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", canonical_name(self.name))
        if self.rtype in (RecordType.A, RecordType.AAAA):
            object.__setattr__(self, "value", normalize_ip(self.value))

    def memory_bytes(self) -> int:
        return byte_size(self.name) + byte_size(self.rtype) + byte_size(self.value) + 24

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "rtype": self.rtype,
            "value": self.value,
            "ttl_ms": self.ttl_ms,
        }


@dataclass(frozen=True)
class GlueSet:
    zone: str
    ns_name: str
    generation_id: str
    addresses: Tuple[str, ...]
    ttl_ms: int = 60_000

    def __post_init__(self) -> None:
        object.__setattr__(self, "zone", canonical_name(self.zone))
        object.__setattr__(self, "ns_name", canonical_name(self.ns_name))
        if not self.generation_id:
            raise ValueError("glue generation_id is required")
        addresses = tuple(normalize_ip(address) for address in self.addresses)
        if not addresses:
            raise ValueError("glue must contain at least one address")
        object.__setattr__(self, "addresses", addresses)

    @property
    def families(self) -> Tuple[str, ...]:
        return tuple(sorted({ip_family(address) for address in self.addresses}))

    def memory_bytes(self) -> int:
        return (
            byte_size(self.zone)
            + byte_size(self.ns_name)
            + byte_size(self.generation_id)
            + byte_size(self.addresses)
            + 40
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "zone": self.zone,
            "ns_name": self.ns_name,
            "generation_id": self.generation_id,
            "addresses": list(self.addresses),
            "ttl_ms": self.ttl_ms,
            "families": list(self.families),
        }


@dataclass(frozen=True)
class NSRRSet:
    zone: str
    generation: int
    generation_id: str
    tenant_id: str
    names: Tuple[str, ...]
    ttl_ms: int = 60_000
    authority_generation_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "zone", canonical_name(self.zone))
        names = tuple(canonical_name(name) for name in self.names)
        if not names:
            raise ValueError("NS set must not be empty")
        object.__setattr__(self, "names", names)

    def memory_bytes(self) -> int:
        return (
            byte_size(self.zone)
            + byte_size(self.generation_id)
            + byte_size(self.tenant_id)
            + byte_size(self.names)
            + 48
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "zone": self.zone,
            "generation": self.generation,
            "generation_id": self.generation_id,
            "tenant_id": self.tenant_id,
            "names": list(self.names),
            "ttl_ms": self.ttl_ms,
            "authority_generation_id": self.authority_generation_id or self.generation_id,
        }


@dataclass
class DelegationGeneration:
    """One complete, atomic NS + glue + authority-generation delegation."""

    zone: str
    generation: int
    generation_id: str
    tenant_id: str
    ns_names: Tuple[str, ...]
    glue: Dict[str, GlueSet] = field(default_factory=dict)
    ttl_ms: int = 60_000
    published_at_ms: int = 0
    authority_generation_id: str = ""

    def __post_init__(self) -> None:
        self.zone = canonical_name(self.zone)
        self.ns_names = tuple(canonical_name(name) for name in self.ns_names)
        normalized_glue: Dict[str, GlueSet] = {}
        for key, glue_set in self.glue.items():
            normalized_key = canonical_name(key)
            if glue_set.ns_name != normalized_key:
                raise ValueError("glue key and ns_name mismatch")
            normalized_glue[normalized_key] = glue_set
        self.glue = normalized_glue
        if not self.authority_generation_id:
            self.authority_generation_id = self.generation_id

    def glue_for(self, ns_name: str) -> Optional[GlueSet]:
        return self.glue.get(canonical_name(ns_name))

    def all_addresses(self) -> Tuple[Tuple[str, str], ...]:
        result: List[Tuple[str, str]] = []
        for ns_name in self.ns_names:
            glue_set = self.glue.get(ns_name)
            if glue_set is not None:
                for address in glue_set.addresses:
                    result.append((ns_name, address))
        return tuple(result)

    def is_complete(self) -> bool:
        if not self.ns_names or len(set(self.ns_names)) != len(self.ns_names):
            return False
        if set(self.glue) != set(self.ns_names):
            return False
        for ns_name in self.ns_names:
            glue_set = self.glue[ns_name]
            if glue_set.generation_id != self.generation_id:
                return False
            if not glue_set.addresses:
                return False
        return True

    def fingerprint(self) -> str:
        payload = {
            "zone": self.zone,
            "generation": self.generation,
            "generation_id": self.generation_id,
            "tenant_id": self.tenant_id,
            "ns_names": list(self.ns_names),
            "glue": {
                ns: list(glue.addresses)
                for ns, glue in sorted(self.glue.items())
            },
            "authority_generation_id": self.authority_generation_id,
        }
        return digest(payload)

    def memory_bytes(self) -> int:
        return byte_size(self.zone) + byte_size(self.generation_id) + byte_size(
            self.tenant_id
        ) + byte_size(self.ns_names) + byte_size(self.glue) + 64

    def to_dict(self) -> Dict[str, Any]:
        return {
            "zone": self.zone,
            "generation": self.generation,
            "generation_id": self.generation_id,
            "tenant_id": self.tenant_id,
            "ns_names": list(self.ns_names),
            "glue": {name: glue.to_dict() for name, glue in sorted(self.glue.items())},
            "ttl_ms": self.ttl_ms,
            "published_at_ms": self.published_at_ms,
            "authority_generation_id": self.authority_generation_id,
            "fingerprint": self.fingerprint(),
            "complete": self.is_complete(),
        }


@dataclass(frozen=True)
class ZoneVersion:
    zone: str
    generation_id: str
    serial: int
    tenant_id: str
    records: Tuple[DnsRecord, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "zone", canonical_name(self.zone))

    def records_for(self, qname: str, qtype: str) -> Tuple[DnsRecord, ...]:
        target = canonical_name(qname)
        exact = tuple(
            record
            for record in self.records
            if record.name == target and record.rtype == qtype
        )
        if exact:
            return exact
        wildcard = canonical_name("*." + self.zone) if self.zone != "." else "*."
        wildcard_matches = tuple(
            record
            for record in self.records
            if record.name == wildcard and record.rtype == qtype
        )
        if wildcard_matches and is_subdomain(target, self.zone):
            labels = target[:-1].split(".") if target != "." else []
            zone_labels = self.zone[:-1].split(".") if self.zone != "." else []
            if len(labels) == len(zone_labels) + 1:
                return wildcard_matches
        return tuple(
            record
            for record in self.records
            if record.name == target and record.rtype == qtype
        )

    def has_name(self, qname: str) -> bool:
        target = canonical_name(qname)
        if any(record.name == target for record in self.records):
            return True
        wildcard = canonical_name("*." + self.zone) if self.zone != "." else "*."
        return any(record.name == wildcard for record in self.records)

    def digest(self) -> str:
        return digest(
            {
                "zone": self.zone,
                "generation_id": self.generation_id,
                "serial": self.serial,
                "tenant_id": self.tenant_id,
                "records": [record.to_dict() for record in self.records],
            }
        )

    def memory_bytes(self) -> int:
        return (
            byte_size(self.zone)
            + byte_size(self.generation_id)
            + byte_size(self.tenant_id)
            + byte_size(self.records)
            + 40
        )


@dataclass
class AuthorityServer:
    server_id: str
    ns_name: str
    tenant_id: str
    addresses: Tuple[str, ...]
    zone_versions: Dict[str, ZoneVersion] = field(default_factory=dict)
    status: str = "active"
    healthy: bool = True

    def __post_init__(self) -> None:
        self.ns_name = canonical_name(self.ns_name)
        self.addresses = tuple(normalize_ip(address) for address in self.addresses)

    def serves(self, zone: str) -> bool:
        return canonical_name(zone) in self.zone_versions

    def answer(
        self,
        qname: str,
        qtype: str,
        now_ms: int,
    ) -> "AuthorityResponse":
        target = canonical_name(qname)
        candidates = [
            version
            for zone, version in self.zone_versions.items()
            if is_subdomain(target, zone)
        ]
        if not candidates:
            return AuthorityResponse(
                server_id=self.server_id,
                address=self.addresses[0] if self.addresses else "",
                qname=target,
                qtype=qtype,
                zone=".",
                tenant_id=self.tenant_id,
                generation_id="",
                serial=0,
                rcode=RCode.SERVFAIL,
                records=(),
                responded_at_ms=now_ms,
                authoritative=False,
            )
        version = max(candidates, key=lambda item: len(item.zone.split(".")))
        records = version.records_for(target, qtype)
        if records:
            rcode = RCode.NOERROR
        elif version.has_name(target):
            rcode = RCode.NOERROR
        else:
            rcode = RCode.NXDOMAIN
        return AuthorityResponse(
            server_id=self.server_id,
            address=self.addresses[0] if self.addresses else "",
            qname=target,
            qtype=qtype,
            zone=version.zone,
            tenant_id=version.tenant_id,
            generation_id=version.generation_id,
            serial=version.serial,
            rcode=rcode,
            records=records,
            responded_at_ms=now_ms,
            authoritative=True,
            zone_digest=version.digest(),
        )

    def memory_bytes(self) -> int:
        return (
            byte_size(self.server_id)
            + byte_size(self.ns_name)
            + byte_size(self.tenant_id)
            + byte_size(self.addresses)
            + byte_size(self.zone_versions)
            + 48
        )


@dataclass(frozen=True)
class AuthorityResponse:
    server_id: str
    address: str
    qname: str
    qtype: str
    zone: str
    tenant_id: str
    generation_id: str
    serial: int
    rcode: int
    records: Tuple[DnsRecord, ...]
    responded_at_ms: int
    authoritative: bool = True
    zone_digest: str = ""
    delegation: Optional[DelegationGeneration] = None

    def memory_bytes(self) -> int:
        return (
            byte_size(self.server_id)
            + byte_size(self.address)
            + byte_size(self.qname)
            + byte_size(self.zone)
            + byte_size(self.tenant_id)
            + byte_size(self.generation_id)
            + byte_size(self.records)
            + byte_size(self.delegation)
            + 80
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "address": self.address,
            "qname": self.qname,
            "qtype": self.qtype,
            "zone": self.zone,
            "tenant_id": self.tenant_id,
            "generation_id": self.generation_id,
            "serial": self.serial,
            "rcode": self.rcode,
            "records": [record.to_dict() for record in self.records],
            "responded_at_ms": self.responded_at_ms,
            "authoritative": self.authoritative,
            "zone_digest": self.zone_digest,
        }


@dataclass
class AddressLease:
    ip: str
    server_id: str
    tenant_id: str
    zone: str
    generation_id: str
    valid_from_ms: int
    valid_until_ms: Optional[int] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip", normalize_ip(self.ip))
        object.__setattr__(self, "zone", canonical_name(self.zone))

    def active_at(self, now_ms: int) -> bool:
        return (
            now_ms >= self.valid_from_ms
            and (self.valid_until_ms is None or now_ms < self.valid_until_ms)
        )

    def memory_bytes(self) -> int:
        return byte_size(self.ip) + byte_size(self.server_id) + byte_size(
            self.tenant_id
        ) + byte_size(self.zone) + byte_size(self.generation_id) + 48


@dataclass
class QueryRequest:
    qname: str
    qtype: str = RecordType.A
    client_id: str = "default-client"
    query_id: str = ""
    arrived_at_ms: int = 0
    deadline_ms: int = 4_000

    def __post_init__(self) -> None:
        self.qname = canonical_name(self.qname)
        self.qtype = self.qtype.upper()


@dataclass
class PendingQuery:
    query_id: str
    qname: str
    qtype: str
    client_id: str
    started_at_ms: int
    deadline_at_ms: int
    attempts: int = 0

    def memory_bytes(self) -> int:
        return (
            byte_size(self.query_id)
            + byte_size(self.qname)
            + byte_size(self.qtype)
            + byte_size(self.client_id)
            + 64
        )

    def expired(self, now_ms: int) -> bool:
        return now_ms >= self.deadline_at_ms


@dataclass
class ResolutionHop:
    stage: str
    zone: str
    generation_id: str
    tenant_id: str
    ns_name: str
    address: str
    family: str
    server_id: str
    status: str
    code: str
    elapsed_ms: int
    detail: str = ""

    def memory_bytes(self) -> int:
        return byte_size(self.__dict__)

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ChainRecord:
    query_key: str
    qname: str
    qtype: str
    client_id: str
    status: str
    reason: str
    fingerprint: str
    topology_revision: int
    hops: Tuple[ResolutionHop, ...]
    answer: Tuple[DnsRecord, ...]
    rcode: int
    elapsed_ms: int
    created_at_ms: int

    def memory_bytes(self) -> int:
        return (
            byte_size(self.query_key)
            + byte_size(self.qname)
            + byte_size(self.qtype)
            + byte_size(self.client_id)
            + byte_size(self.reason)
            + byte_size(self.fingerprint)
            + byte_size(self.hops)
            + byte_size(self.answer)
            + 96
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_key": self.query_key,
            "qname": self.qname,
            "qtype": self.qtype,
            "client_id": self.client_id,
            "status": self.status,
            "reason": self.reason,
            "fingerprint": self.fingerprint,
            "topology_revision": self.topology_revision,
            "hops": [hop.to_dict() for hop in self.hops],
            "answer": [record.to_dict() for record in self.answer],
            "rcode": self.rcode,
            "elapsed_ms": self.elapsed_ms,
            "created_at_ms": self.created_at_ms,
        }


@dataclass
class Resolution:
    query_id: str
    qname: str
    qtype: str
    client_id: str
    started_at_ms: int
    completed_at_ms: int
    status: str
    reason: str = IssueCode.OK
    rcode: int = RCode.NOERROR
    answer: Tuple[DnsRecord, ...] = ()
    hops: Tuple[ResolutionHop, ...] = ()
    attempts: int = 1
    cache_used: bool = False
    fingerprint: str = ""
    violations: Tuple[str, ...] = ()
    blocked_quarantined: int = 0

    @property
    def success(self) -> bool:
        return self.status == Status.SUCCESS or self.status == Status.CACHED

    @property
    def elapsed_ms(self) -> int:
        return max(0, self.completed_at_ms - self.started_at_ms)

    def expected_value(self) -> Optional[str]:
        for record in self.answer:
            if record.rtype == self.qtype:
                return record.value
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_id": self.query_id,
            "qname": self.qname,
            "qtype": self.qtype,
            "client_id": self.client_id,
            "started_at_ms": self.started_at_ms,
            "completed_at_ms": self.completed_at_ms,
            "elapsed_ms": self.elapsed_ms,
            "status": self.status,
            "reason": self.reason,
            "rcode": self.rcode,
            "answer": [record.to_dict() for record in self.answer],
            "hops": [hop.to_dict() for hop in self.hops],
            "attempts": self.attempts,
            "cache_used": self.cache_used,
            "fingerprint": self.fingerprint,
            "violations": list(self.violations),
            "blocked_quarantined": self.blocked_quarantined,
        }


@dataclass
class TraceEvent:
    at_ms: int
    kind: str
    message: str
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "at_ms": self.at_ms,
            "kind": self.kind,
            "message": self.message,
            "data": self.data,
        }
