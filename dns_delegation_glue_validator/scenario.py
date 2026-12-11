"""Deterministic canonical DNS delegation/glue cutover scenario."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .model import (
    AuthorityServer,
    DelegationGeneration,
    DnsRecord,
    GlueSet,
    ZoneVersion,
)
from .topology import DnsTopology
from .update import DelegationUpdateManager, UpdateTransaction


ROOT = "."
COM = "com."
NET = "net."
EXAMPLE_COM = "example.com."
SHOP = "shop.example.com."
EXAMPLE_NET = "example.net."
OTHER_NET = "other.example.net."

API_SHOP = "api.shop.example.com."
WWW_SHOP = "www.shop.example.com."
WWW_EXAMPLE = "www.example.com."
API_EXAMPLE = "api.example.com."
WWW_OTHER = "www.other.example.net."
MAIL_EXAMPLE_NET = "mail.example.net."

CUTOVER_AT_MS = 1_000
REVOKE_OLD_AT_MS = 1_100
RELEASE_OLD_AT_MS = 1_400
REUSE_AT_MS = 1_500
FAILED_UPDATE_AT_MS = 3_000
CONVERGENCE_LIMIT_MS = 4_000

G1_ID = "shop.example.com:g1"
G2_ID = "shop.example.com:g2"
G3_LOOP_ID = "shop.example.com:g3-loop"
G3_CROSS_ID = "shop.example.com:g3-cross"
SHOP_ZONE_V1 = "shop-zone-v1"
SHOP_ZONE_V2 = "shop-zone-v2"

OLD_A_IPV4 = "192.0.2.10"
OLD_A_IPV6 = "2001:db8:10::a"
OLD_B_IPV4 = "192.0.2.11"
OLD_B_IPV6 = "2001:db8:10::b"
NEW_A_IPV4 = "198.51.100.50"
NEW_A_IPV6 = "2001:db8:30::50"
NEW_B_IPV4 = "198.51.100.51"
NEW_B_IPV6 = "2001:db8:30::51"
REUSED_OLD_IP = OLD_A_IPV4

EXPECTED_G1_A = "203.0.113.10"
EXPECTED_G1_AAAA = "2001:db8:20::10"
EXPECTED_G2_A = "203.0.113.50"
EXPECTED_G2_AAAA = "2001:db8:40::50"
EXPECTED_OTHER_A = "203.0.113.70"


def record(name: str, rtype: str, value: str, ttl_ms: int = 30_000) -> DnsRecord:
    return DnsRecord(name=name, rtype=rtype, value=value, ttl_ms=ttl_ms)


def make_delegation(
    zone: str,
    generation: int,
    generation_id: str,
    tenant_id: str,
    ns_glue: Dict[str, Tuple[str, ...]],
    ttl_ms: int = 1_000,
    published_at_ms: int = 0,
    authority_generation_id: Optional[str] = None,
) -> DelegationGeneration:
    ns_names = tuple(ns_glue.keys())
    glue: Dict[str, GlueSet] = {}
    for ns_name, addresses in ns_glue.items():
        glue[ns_name] = GlueSet(
            zone=zone,
            ns_name=ns_name,
            generation_id=generation_id,
            addresses=tuple(addresses),
            ttl_ms=ttl_ms,
        )
    return DelegationGeneration(
        zone=zone,
        generation=generation,
        generation_id=generation_id,
        tenant_id=tenant_id,
        ns_names=ns_names,
        glue=glue,
        ttl_ms=ttl_ms,
        published_at_ms=published_at_ms,
        authority_generation_id=authority_generation_id or generation_id,
    )


@dataclass
class CanonicalScenario:
    topology: DnsTopology
    manager: DelegationUpdateManager
    g1: DelegationGeneration
    g2: DelegationGeneration
    g3_loop: DelegationGeneration
    g3_cross: DelegationGeneration
    cutover_transaction: Optional[UpdateTransaction] = None
    failed_transactions: List[UpdateTransaction] = field(default_factory=list)
    timeline_events: List[Dict[str, object]] = field(default_factory=list)

    def note(self, at_ms: int, name: str, detail: str) -> None:
        self.timeline_events.append({"at_ms": at_ms, "event": name, "detail": detail})
        self.topology.add_event(at_ms, name, detail)

    def apply_cutover(self, now_ms: int = CUTOVER_AT_MS) -> UpdateTransaction:
        transaction = self.manager.apply(self.g2, now_ms)
        if transaction.status != "COMMITTED":
            raise RuntimeError("Canonical G2 cutover failed: %s" % transaction.failure_message)
        self.cutover_transaction = transaction
        self.note(now_ms, "g2_committed", "Complete G2 NS/glue/authority generation published")
        return transaction

    def revoke_old_servers(self, now_ms: int = REVOKE_OLD_AT_MS) -> None:
        for server_id in ("shop-auth-old-a", "shop-auth-old-b"):
            server = self.topology.servers[server_id]
            server.status = "revoked"
            server.healthy = False
        self.note(now_ms, "old_servers_revoked", "G1 authorities revoked; they must not serve new delegation")

    def release_old_addresses(self, now_ms: int = RELEASE_OLD_AT_MS) -> None:
        self.topology.release_address(OLD_A_IPV4, "shop-auth-old-a", now_ms)
        self.topology.release_address(OLD_A_IPV6, "shop-auth-old-a", now_ms)
        self.topology.release_address(OLD_B_IPV4, "shop-auth-old-b", now_ms)
        self.topology.release_address(OLD_B_IPV6, "shop-auth-old-b", now_ms)
        self.note(now_ms, "old_addresses_released", "Old glue address leases released")

    def reuse_old_address(self, now_ms: int = REUSE_AT_MS) -> None:
        self.note(
            now_ms,
            "address_reused_cross_tenant",
            "%s is leased to tenant-b authority with stale shop v1 data" % REUSED_OLD_IP,
        )

    def attempt_failed_loop_update(self, now_ms: int = FAILED_UPDATE_AT_MS) -> UpdateTransaction:
        transaction = self.manager.apply(self.g3_loop, now_ms)
        self.failed_transactions.append(transaction)
        self.note(
            now_ms,
            "g3_loop_rejected",
            "Partial loop update rejected; current delegation remains %s" % self.topology.current_delegation(SHOP).generation_id,
        )
        return transaction

    def attempt_failed_cross_update(self, now_ms: int = FAILED_UPDATE_AT_MS + 100) -> UpdateTransaction:
        transaction = self.manager.apply(self.g3_cross, now_ms)
        self.failed_transactions.append(transaction)
        self.note(
            now_ms + 100,
            "g3_cross_rejected",
            "Cross-tenant glue update rejected; current delegation remains %s" % self.topology.current_delegation(SHOP).generation_id,
        )
        return transaction

    def run_director_until(self, now_ms: int) -> None:
        if now_ms >= CUTOVER_AT_MS and self.cutover_transaction is None:
            self.apply_cutover(CUTOVER_AT_MS)
        if now_ms >= REVOKE_OLD_AT_MS and self.topology.servers["shop-auth-old-a"].status == "active":
            self.revoke_old_servers(REVOKE_OLD_AT_MS)
        if now_ms >= RELEASE_OLD_AT_MS:
            old_lease = self.topology.network.active_binding(OLD_A_IPV4, RELEASE_OLD_AT_MS - 1)
            if old_lease is not None and old_lease.server_id == "shop-auth-old-a":
                self.release_old_addresses(RELEASE_OLD_AT_MS)
        if now_ms >= REUSE_AT_MS:
            active = self.topology.network.active_binding(REUSED_OLD_IP, REUSE_AT_MS)
            if active is not None and active.server_id == "other-tenant-auth-a":
                self.reuse_old_address(REUSE_AT_MS)
        if now_ms >= FAILED_UPDATE_AT_MS and not self.failed_transactions:
            self.attempt_failed_loop_update(FAILED_UPDATE_AT_MS)
        if now_ms >= FAILED_UPDATE_AT_MS + 100 and len(self.failed_transactions) == 1:
            self.attempt_failed_cross_update(FAILED_UPDATE_AT_MS + 100)


def build_canonical_scenario() -> CanonicalScenario:
    topology = DnsTopology()

    topology.add_zone(ROOT, "platform", None, ())
    topology.add_zone(COM, "registry", ROOT, ("root-auth-a",))
    topology.add_zone(EXAMPLE_COM, "acme", COM, ("com-auth-a",))
    topology.add_zone(SHOP, "acme", EXAMPLE_COM, ("example-parent-a",))
    topology.add_zone(NET, "registry-net", ROOT, ("root-auth-a",))
    topology.add_zone(EXAMPLE_NET, "globex", NET, ("net-auth-a",))
    topology.add_zone(OTHER_NET, "globex", EXAMPLE_NET, ("example-net-parent-a",))

    root_records = (record("a.root-servers.test.", "A", "198.51.100.1"),)
    com_records = (record("ns.com.", "A", "198.51.100.10"),)
    example_records = (
        record(WWW_EXAMPLE, "A", "198.51.100.20"),
        record(WWW_EXAMPLE, "AAAA", "2001:db8:1::20"),
        record(API_EXAMPLE, "A", "198.51.100.21"),
        record(API_EXAMPLE, "AAAA", "2001:db8:1::21"),
        record("ns1.example.com.", "A", "198.51.100.20"),
        record("*.example.com.", "A", "198.51.100.20"),
        record("*.example.com.", "AAAA", "2001:db8:1::20"),
    )
    net_records = (record("ns.net.", "A", "198.51.100.30"),)
    example_net_records = (
        record(MAIL_EXAMPLE_NET, "A", "198.51.100.42"),
        record(MAIL_EXAMPLE_NET, "AAAA", "2001:db8:2::42"),
        record("ns1.example.net.", "A", "198.51.100.40"),
        record("*.example.net.", "A", "198.51.100.42"),
        record("*.example.net.", "AAAA", "2001:db8:2::42"),
    )
    other_records = (
        record(WWW_OTHER, "A", EXPECTED_OTHER_A),
        record(WWW_OTHER, "AAAA", "2001:db8:2::70"),
        record("ns1.other.example.net.", "A", "198.51.100.41"),
    )
    shop_v1_records = (
        record(API_SHOP, "A", EXPECTED_G1_A),
        record(API_SHOP, "AAAA", EXPECTED_G1_AAAA),
        record(WWW_SHOP, "A", "203.0.113.11"),
        record(WWW_SHOP, "AAAA", "2001:db8:20::11"),
    )
    shop_v2_records = (
        record(API_SHOP, "A", EXPECTED_G2_A),
        record(API_SHOP, "AAAA", EXPECTED_G2_AAAA),
        record(WWW_SHOP, "A", "203.0.113.51"),
        record(WWW_SHOP, "AAAA", "2001:db8:40::51"),
        record("*.shop.example.com.", "A", EXPECTED_G2_A),
        record("*.shop.example.com.", "AAAA", EXPECTED_G2_AAAA),
    )
    stale_shop_on_tenant_b = tuple(shop_v1_records)

    topology.add_server(
        AuthorityServer(
            "root-auth-a", "a.root-servers.test.", "platform",
            ("198.51.100.1", "2001:db8:1::1"),
            {ROOT: ZoneVersion(ROOT, "root-v1", 1, "platform", root_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "com-auth-a", "ns.com.", "registry",
            ("198.51.100.10", "2001:db8:1::10"),
            {COM: ZoneVersion(COM, "com-v1", 1, "registry", com_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "example-parent-a", "ns1.example.com.", "acme",
            ("198.51.100.20", "2001:db8:1::20"),
            {EXAMPLE_COM: ZoneVersion(
                EXAMPLE_COM, "example-v1", 2026121201, "acme", example_records
            )},
        )
    )
    topology.add_server(
        AuthorityServer(
            "net-auth-a", "ns.net.", "registry-net",
            ("198.51.100.30", "2001:db8:1::30"),
            {NET: ZoneVersion(NET, "net-v1", 1, "registry-net", net_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "example-net-parent-a", "ns1.example.net.", "globex",
            ("198.51.100.40", "2001:db8:2::40"),
            {EXAMPLE_NET: ZoneVersion(
                EXAMPLE_NET, "example-net-v1", 1, "globex", example_net_records
            )},
        )
    )
    topology.add_server(
        AuthorityServer(
            "other-tenant-auth-a", "ns1.other.example.net.", "globex",
            ("198.51.100.41", "2001:db8:2::41", REUSED_OLD_IP),
            {
                OTHER_NET: ZoneVersion(
                    OTHER_NET, "other-v1", 1, "globex", other_records
                ),
                SHOP: ZoneVersion(
                    SHOP, SHOP_ZONE_V1, 2026121201, "globex", stale_shop_on_tenant_b
                ),
            },
        )
    )
    topology.add_server(
        AuthorityServer(
            "shop-auth-old-a", "ns-old-a.shop.example.com.", "acme",
            (OLD_A_IPV4, OLD_A_IPV6),
            {SHOP: ZoneVersion(SHOP, SHOP_ZONE_V1, 2026121201, "acme", shop_v1_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "shop-auth-old-b", "ns-old-b.shop.example.com.", "acme",
            (OLD_B_IPV4, OLD_B_IPV6),
            {SHOP: ZoneVersion(SHOP, SHOP_ZONE_V1, 2026121201, "acme", shop_v1_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "shop-auth-new-a", "ns-new-a.shop.example.com.", "acme",
            (NEW_A_IPV4, NEW_A_IPV6),
            {SHOP: ZoneVersion(SHOP, SHOP_ZONE_V2, 2026121202, "acme", shop_v2_records)},
        )
    )
    topology.add_server(
        AuthorityServer(
            "shop-auth-new-b", "ns-new-b.shop.example.com.", "acme",
            (NEW_B_IPV4, NEW_B_IPV6),
            {SHOP: ZoneVersion(SHOP, SHOP_ZONE_V2, 2026121202, "acme", shop_v2_records)},
        )
    )

    parent_delegations = [
        make_delegation(
            COM, 1, "com.registry:g1", "registry",
            {"ns.com.": ("198.51.100.10", "2001:db8:1::10")},
            authority_generation_id="com-v1",
        ),
        make_delegation(
            EXAMPLE_COM, 1, "example.com:g1", "acme",
            {"ns1.example.com.": ("198.51.100.20", "2001:db8:1::20")},
            authority_generation_id="example-v1",
        ),
        make_delegation(
            NET, 1, "net.registry:g1", "registry-net",
            {"ns.net.": ("198.51.100.30", "2001:db8:1::30")},
            authority_generation_id="net-v1",
        ),
        make_delegation(
            EXAMPLE_NET, 1, "example.net:g1", "globex",
            {"ns1.example.net.": ("198.51.100.40", "2001:db8:2::40")},
            authority_generation_id="example-net-v1",
        ),
        make_delegation(
            OTHER_NET, 1, "other.example.net:g1", "globex",
            {"ns1.other.example.net.": ("198.51.100.41", "2001:db8:2::41")},
            authority_generation_id="other-v1",
        ),
    ]
    g1 = make_delegation(
        SHOP, 1, G1_ID, "acme",
        {
            "ns-old-a.shop.example.com.": (OLD_A_IPV4, OLD_A_IPV6),
            "ns-old-b.shop.example.com.": (OLD_B_IPV4, OLD_B_IPV6),
        },
        ttl_ms=1_000,
        authority_generation_id=SHOP_ZONE_V1,
    )
    g2 = make_delegation(
        SHOP, 2, G2_ID, "acme",
        {
            "ns-new-a.shop.example.com.": (NEW_A_IPV4, NEW_A_IPV6),
            "ns-new-b.shop.example.com.": (NEW_B_IPV4, NEW_B_IPV6),
        },
        ttl_ms=1_000,
        published_at_ms=CUTOVER_AT_MS,
        authority_generation_id=SHOP_ZONE_V2,
    )
    g3_loop = DelegationGeneration(
        zone=SHOP,
        generation=3,
        generation_id=G3_LOOP_ID,
        tenant_id="acme",
        ns_names=("ns-loop.shop.example.com.",),
        glue={},
        ttl_ms=1_000,
        published_at_ms=FAILED_UPDATE_AT_MS,
        authority_generation_id="shop-zone-v3-loop",
    )
    g3_cross = make_delegation(
        SHOP, 3, G3_CROSS_ID, "acme",
        {"ns-cross.shop.example.com.": (REUSED_OLD_IP,)},
        ttl_ms=1_000,
        published_at_ms=FAILED_UPDATE_AT_MS + 100,
        authority_generation_id="shop-zone-v3-cross",
    )

    for delegation in parent_delegations + [g1]:
        topology.publish_delegation(delegation, 0, event_kind="initial_delegation_published")

    leases = [
        ("198.51.100.1", "root-auth-a", "platform", ROOT, "root-v1", 0),
        ("2001:db8:1::1", "root-auth-a", "platform", ROOT, "root-v1", 0),
        ("198.51.100.10", "com-auth-a", "registry", COM, "com.registry:g1", 0),
        ("2001:db8:1::10", "com-auth-a", "registry", COM, "com.registry:g1", 0),
        ("198.51.100.20", "example-parent-a", "acme", EXAMPLE_COM, "example.com:g1", 0),
        ("2001:db8:1::20", "example-parent-a", "acme", EXAMPLE_COM, "example.com:g1", 0),
        ("198.51.100.30", "net-auth-a", "registry-net", NET, "net.registry:g1", 0),
        ("2001:db8:1::30", "net-auth-a", "registry-net", NET, "net.registry:g1", 0),
        ("198.51.100.40", "example-net-parent-a", "globex", EXAMPLE_NET, "example.net:g1", 0),
        ("2001:db8:2::40", "example-net-parent-a", "globex", EXAMPLE_NET, "example.net:g1", 0),
        ("198.51.100.41", "other-tenant-auth-a", "globex", OTHER_NET, "other.example.net:g1", 0),
        ("2001:db8:2::41", "other-tenant-auth-a", "globex", OTHER_NET, "other.example.net:g1", 0),
        (OLD_A_IPV4, "shop-auth-old-a", "acme", SHOP, G1_ID, 0),
        (OLD_A_IPV6, "shop-auth-old-a", "acme", SHOP, G1_ID, 0),
        (OLD_B_IPV4, "shop-auth-old-b", "acme", SHOP, G1_ID, 0),
        (OLD_B_IPV6, "shop-auth-old-b", "acme", SHOP, G1_ID, 0),
        (NEW_A_IPV4, "shop-auth-new-a", "acme", SHOP, G2_ID, CUTOVER_AT_MS),
        (NEW_A_IPV6, "shop-auth-new-a", "acme", SHOP, G2_ID, CUTOVER_AT_MS),
        (NEW_B_IPV4, "shop-auth-new-b", "acme", SHOP, G2_ID, CUTOVER_AT_MS),
        (NEW_B_IPV6, "shop-auth-new-b", "acme", SHOP, G2_ID, CUTOVER_AT_MS),
        (REUSED_OLD_IP, "other-tenant-auth-a", "globex", OTHER_NET, "other.example.net:g1", REUSE_AT_MS),
    ]
    for ip, server_id, tenant, zone, generation_id, valid_from in leases:
        topology.add_lease(ip, server_id, tenant, zone, generation_id, valid_from)

    manager = DelegationUpdateManager(topology)
    scenario = CanonicalScenario(
        topology=topology,
        manager=manager,
        g1=g1,
        g2=g2,
        g3_loop=g3_loop,
        g3_cross=g3_cross,
    )
    return scenario
