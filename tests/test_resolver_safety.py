import unittest

from dns_delegation_glue_validator.model import GlueSet, NSRRSet
from dns_delegation_glue_validator.resolver import ResolverConfig, SafeResolver
from dns_delegation_glue_validator.scenario import (
    API_SHOP,
    EXPECTED_G1_A,
    EXPECTED_G2_A,
    EXPECTED_OTHER_A,
    MAIL_EXAMPLE_NET,
    NEW_B_IPV4,
    REUSED_OLD_IP,
    SHOP,
    WWW_EXAMPLE,
    WWW_OTHER,
    build_canonical_scenario,
)


class SafeResolverNormalPathTest(unittest.TestCase):
    def setUp(self):
        self.scenario = build_canonical_scenario()
        self.resolver = SafeResolver("test-safe", self.scenario.topology, ResolverConfig())

    def test_initial_g1_chain_resolves(self):
        result = self.resolver.resolve_name(API_SHOP, "A", now_ms=0)
        self.assertTrue(result.success, result.to_dict())
        self.assertEqual(result.expected_value(), EXPECTED_G1_A)
        self.assertEqual(result.fingerprint, self.scenario.g1.fingerprint())
        self.assertGreaterEqual(len(result.hops), 4)
        self.assertTrue(any(hop.stage == "authority" and hop.status == "SUCCESS" for hop in result.hops))

    def test_unaffected_domains_keep_resolving(self):
        cases = [
            (WWW_EXAMPLE, "A", "198.51.100.20"),
            (WWW_OTHER, "A", EXPECTED_OTHER_A),
            (MAIL_EXAMPLE_NET, "A", "198.51.100.42"),
            (WWW_EXAMPLE, "AAAA", "2001:db8:1::20"),
        ]
        for qname, qtype, expected in cases:
            with self.subTest(qname=qname, qtype=qtype):
                result = self.resolver.resolve_name(qname, qtype, now_ms=0)
                self.assertTrue(result.success, result.to_dict())
                self.assertEqual(result.expected_value(), expected)

    def test_g2_cutover_resolves_new_addresses(self):
        self.scenario.apply_cutover(1_000)
        result = self.resolver.resolve_name(API_SHOP, "A", now_ms=1_000)
        self.assertTrue(result.success, result.to_dict())
        self.assertEqual(result.expected_value(), EXPECTED_G2_A)
        self.assertEqual(result.fingerprint, self.scenario.g2.fingerprint())


class SafeResolverIncidentTest(unittest.TestCase):
    def test_new_ns_set_with_old_glue_is_refreshed_without_using_old_glue(self):
        scenario = build_canonical_scenario()
        scenario.apply_cutover(1_000)
        resolver = SafeResolver("test-split", scenario.topology, ResolverConfig())
        ns_set = NSRRSet(
            zone=SHOP,
            generation=2,
            generation_id="shop.example.com:g2",
            tenant_id="acme",
            names=scenario.g2.ns_names,
            ttl_ms=1_000,
            authority_generation_id=scenario.g2.authority_generation_id,
        )
        resolver.seed_ns_set(ns_set, 1_200, ttl_ms=1_000)
        for ns_name, old_glue in [
            ("ns-new-a.shop.example.com.", scenario.g1.glue["ns-old-a.shop.example.com."]),
            ("ns-new-b.shop.example.com.", scenario.g1.glue["ns-old-b.shop.example.com."]),
        ]:
            resolver.seed_glue(
                GlueSet(
                    zone=SHOP,
                    ns_name=ns_name,
                    generation_id="shop.example.com:g1",
                    addresses=old_glue.addresses,
                    ttl_ms=1_000,
                ),
                1_200,
                ttl_ms=1_000,
            )

        result = resolver.resolve_name(API_SHOP, "A", now_ms=1_200)
        self.assertTrue(result.success, result.to_dict())
        self.assertEqual(result.expected_value(), EXPECTED_G2_A)
        self.assertEqual(result.fingerprint, scenario.g2.fingerprint())
        self.assertEqual(scenario.topology.network.address_hits.get("192.0.2.10", 0), 0)
        self.assertGreaterEqual(resolver.metrics["stale_generation_rejected"], 1)

    def test_revoked_authority_response_is_rejected_and_g2_recovered(self):
        scenario = build_canonical_scenario()
        scenario.apply_cutover(1_000)
        scenario.revoke_old_servers(1_100)
        resolver = SafeResolver("test-revoked", scenario.topology, ResolverConfig())
        resolver.seed_delegation(scenario.g1, 1_100)

        result = resolver.resolve_name(API_SHOP, "A", now_ms=1_200)
        self.assertTrue(result.success, result.to_dict())
        self.assertEqual(result.expected_value(), EXPECTED_G2_A)
        self.assertEqual(result.attempts, 2)
        self.assertIn("SERVER_REVOKED", result.violations)
        self.assertTrue(any(hop.code == "SERVER_REVOKED" for hop in result.hops))
        self.assertGreaterEqual(resolver.metrics["bad_glue_responses_rejected"], 2)
        self.assertGreaterEqual(resolver.metrics["quarantined_glue"], 2)
        self.assertEqual(len(resolver.pending), 0)

    def test_reused_address_cross_tenant_stale_data_is_quarantined(self):
        scenario = build_canonical_scenario()
        scenario.apply_cutover(1_000)
        scenario.revoke_old_servers(1_100)
        scenario.release_old_addresses(1_400)
        resolver = SafeResolver("test-reuse", scenario.topology, ResolverConfig())
        ns_set = NSRRSet(
            zone=SHOP,
            generation=2,
            generation_id="shop.example.com:g2",
            tenant_id="acme",
            names=scenario.g2.ns_names,
            ttl_ms=1_000,
            authority_generation_id=scenario.g2.authority_generation_id,
        )
        resolver.seed_ns_set(ns_set, 1_600, ttl_ms=1_000)
        resolver.seed_glue(
            GlueSet(
                zone=SHOP,
                ns_name="ns-new-a.shop.example.com.",
                generation_id="shop.example.com:g2",
                addresses=(REUSED_OLD_IP,),
                ttl_ms=1_000,
            ),
            1_600,
            ttl_ms=1_000,
        )
        resolver.seed_glue(
            GlueSet(
                zone=SHOP,
                ns_name="ns-new-b.shop.example.com.",
                generation_id="shop.example.com:g2",
                addresses=(NEW_B_IPV4, "2001:db8:30::51"),
                ttl_ms=1_000,
            ),
            1_600,
            ttl_ms=1_000,
        )

        first = resolver.resolve_name(API_SHOP, "A", now_ms=1_600)
        self.assertTrue(first.success, first.to_dict())
        self.assertEqual(first.expected_value(), EXPECTED_G2_A)
        self.assertIn("RESPONSE_GENERATION_STALE", first.violations)
        self.assertIn("RESPONSE_TENANT_CROSS", first.violations)
        self.assertIn("ADDRESS_REUSE_MISMATCH", first.violations)
        self.assertEqual(scenario.topology.network.address_hits.get(REUSED_OLD_IP), 1)

        hits_before = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
        for index in range(50):
            follow_up = resolver.resolve_name(
                "post-repair-%02d.shop.example.com." % index, "A", now_ms=1_600
            )
            self.assertTrue(follow_up.success, follow_up.to_dict())
        hits_after = scenario.topology.network.address_hits.get(REUSED_OLD_IP, 0)
        self.assertEqual(hits_after - hits_before, 0)
        self.assertEqual(len(resolver.pending), 0)

    def test_pending_store_has_real_capacity(self):
        resolver = SafeResolver("test-pending-cap", build_canonical_scenario().topology)
        from dns_delegation_glue_validator.bounded import CapacityExceeded
        from dns_delegation_glue_validator.model import PendingQuery

        resolver.pending.max_entries = 1
        resolver.pending.put(
            "p1",
            PendingQuery("p1", "a.example.", "A", "c", 0, 4_000),
        )
        with self.assertRaises(CapacityExceeded):
            resolver.pending.put(
                "p2",
                PendingQuery("p2", "b.example.", "A", "c", 0, 4_000),
            )
