import unittest

from dns_delegation_glue_validator.scenario import (
    G1_ID,
    G2_ID,
    SHOP,
    build_canonical_scenario,
)
from dns_delegation_glue_validator.validation import validate_delegation_structure


class DelegationGenerationTest(unittest.TestCase):
    def test_canonical_g1_and_g2_are_complete_one_generation(self):
        scenario = build_canonical_scenario()
        self.assertTrue(scenario.g1.is_complete())
        self.assertTrue(scenario.g2.is_complete())
        self.assertEqual(scenario.g1.generation_id, G1_ID)
        self.assertEqual(scenario.g2.generation_id, G2_ID)
        self.assertNotEqual(scenario.g1.fingerprint(), scenario.g2.fingerprint())

    def test_loop_candidate_is_incomplete(self):
        scenario = build_canonical_scenario()
        issues = validate_delegation_structure(scenario.g3_loop)
        codes = {issue.code for issue in issues}
        self.assertIn("MISSING_GLUE", codes)
        self.assertFalse(scenario.g3_loop.is_complete())

    def test_cross_tenant_candidate_fails_topology_validation(self):
        scenario = build_canonical_scenario()
        transaction = scenario.manager.propose(scenario.g3_cross, 3_000)
        self.assertEqual(transaction.status, "REJECTED_VALIDATION")
        codes = {issue.code for issue in transaction.issues}
        self.assertTrue(
            codes & {"TENANT_MISMATCH", "ADDRESS_REUSE_MISMATCH", "RESPONSE_TENANT_CROSS"}
        )
        self.assertEqual(
            scenario.topology.current_delegation(SHOP).generation_id,
            G1_ID,
        )

    def test_publish_failure_retains_previous_complete_delegation(self):
        scenario = build_canonical_scenario()
        transaction = scenario.manager.propose(scenario.g2, 1_000)
        self.assertEqual(transaction.status, "VALIDATED")
        rolled_back = scenario.manager.commit(
            transaction, 1_000, simulate_publish_failure=True
        )
        self.assertEqual(rolled_back.status, "FAILED_ROLLED_BACK")
        self.assertEqual(
            scenario.topology.current_delegation(SHOP).generation_id, G1_ID
        )
        committed = scenario.apply_cutover(1_000)
        self.assertEqual(committed.status, "COMMITTED")
        self.assertEqual(
            scenario.topology.current_delegation(SHOP).generation_id, G2_ID
        )

    def test_failed_g3_updates_keep_g2(self):
        scenario = build_canonical_scenario()
        scenario.apply_cutover(1_000)
        loop = scenario.attempt_failed_loop_update(3_000)
        cross = scenario.attempt_failed_cross_update(3_100)
        self.assertEqual(loop.status, "REJECTED_VALIDATION")
        self.assertEqual(cross.status, "REJECTED_VALIDATION")
        self.assertEqual(
            scenario.topology.current_delegation(SHOP).generation_id, G2_ID
        )
        self.assertEqual(len(scenario.failed_transactions), 2)
