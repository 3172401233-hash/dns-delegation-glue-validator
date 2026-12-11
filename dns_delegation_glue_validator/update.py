"""Atomic delegation generation updates with last-known-good rollback."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .model import DelegationGeneration, IssueCode, TraceEvent
from .topology import DnsTopology
from .validation import ValidationIssue, validate_delegation_against_topology


class UpdateError(RuntimeError):
    def __init__(self, code: str, message: str, issues: Optional[List[ValidationIssue]] = None):
        super().__init__(message)
        self.code = code
        self.issues = issues or []


@dataclass
class UpdateTransaction:
    transaction_id: str
    candidate: DelegationGeneration
    previous: Optional[DelegationGeneration]
    created_at_ms: int
    status: str = "STAGED"
    issues: List[ValidationIssue] = field(default_factory=list)
    failure_code: str = ""
    failure_message: str = ""
    committed_at_ms: Optional[int] = None

    def to_dict(self) -> Dict:
        return {
            "transaction_id": self.transaction_id,
            "status": self.status,
            "created_at_ms": self.created_at_ms,
            "committed_at_ms": self.committed_at_ms,
            "candidate_generation_id": self.candidate.generation_id,
            "previous_generation_id": self.previous.generation_id if self.previous else None,
            "issues": [issue.to_dict() for issue in self.issues],
            "failure_code": self.failure_code,
            "failure_message": self.failure_message,
        }


class DelegationUpdateManager:
    """Validate a complete generation and publish it as one topology swap."""

    def __init__(self, topology: DnsTopology) -> None:
        self.topology = topology
        self.transactions: List[UpdateTransaction] = []
        self.committed_count = 0
        self.failed_count = 0
        self._transaction_seq = 0

    def propose(
        self,
        candidate: DelegationGeneration,
        now_ms: int,
        validate_topology: bool = True,
    ) -> UpdateTransaction:
        self._transaction_seq += 1
        transaction = UpdateTransaction(
            transaction_id="update-%s-%04d" % (candidate.zone.rstrip("."), self._transaction_seq),
            candidate=candidate,
            previous=self.topology.current_delegation(candidate.zone),
            created_at_ms=now_ms,
        )
        issues = validate_delegation_against_topology(
            candidate, self.topology, now_ms
        ) if validate_topology else []
        transaction.issues = issues
        if issues:
            transaction.status = "REJECTED_VALIDATION"
            transaction.failure_code = IssueCode.UPDATE_VALIDATION_FAILED
            transaction.failure_message = "; ".join(issue.code for issue in issues)
            self.failed_count += 1
            self.transactions.append(transaction)
            self.topology.add_event(
                now_ms,
                "delegation_update_rejected",
                "Rejected incomplete or unsafe delegation %s" % candidate.generation_id,
                {
                    "transaction_id": transaction.transaction_id,
                    "codes": [issue.code for issue in issues],
                },
            )
            return transaction
        transaction.status = "VALIDATED"
        self.transactions.append(transaction)
        return transaction

    def commit(
        self,
        transaction: UpdateTransaction,
        now_ms: int,
        simulate_publish_failure: bool = False,
    ) -> UpdateTransaction:
        if transaction.status in ("COMMITTED", "ROLLED_BACK"):
            return transaction
        if transaction.status == "REJECTED_VALIDATION":
            return transaction
        if transaction.issues:
            transaction.status = "FAILED_ROLLED_BACK"
            transaction.failure_code = IssueCode.UPDATE_VALIDATION_FAILED
            self.failed_count += 1
            return transaction

        if simulate_publish_failure:
            transaction.status = "FAILED_ROLLED_BACK"
            transaction.failure_code = IssueCode.UPDATE_PUBLISH_FAILED
            transaction.failure_message = "Parent publish failed before atomic swap"
            self.failed_count += 1
            self.topology.add_event(
                now_ms,
                "delegation_update_failed",
                "Publish failure for %s; previous complete delegation retained"
                % transaction.candidate.generation_id,
                {
                    "transaction_id": transaction.transaction_id,
                    "retained_generation_id": (
                        transaction.previous.generation_id if transaction.previous else None
                    ),
                },
            )
            return transaction

        current = self.topology.current_delegation(transaction.candidate.zone)
        if current is not transaction.previous and current is not None:
            transaction.status = "FAILED_ROLLED_BACK"
            transaction.failure_code = IssueCode.UPDATE_PUBLISH_FAILED
            transaction.failure_message = "Delegation changed under transaction; refusing mixed publish"
            self.failed_count += 1
            return transaction

        self.topology.publish_delegation(transaction.candidate, now_ms)
        transaction.status = "COMMITTED"
        transaction.committed_at_ms = now_ms
        self.committed_count += 1
        return transaction

    def apply(
        self,
        candidate: DelegationGeneration,
        now_ms: int,
        simulate_publish_failure: bool = False,
        validate_topology: bool = True,
    ) -> UpdateTransaction:
        transaction = self.propose(candidate, now_ms, validate_topology=validate_topology)
        if transaction.status == "REJECTED_VALIDATION":
            return transaction
        return self.commit(
            transaction,
            now_ms,
            simulate_publish_failure=simulate_publish_failure,
        )

    def last_transaction(self) -> Optional[UpdateTransaction]:
        return self.transactions[-1] if self.transactions else None

    def audit(self) -> List[Dict]:
        return [transaction.to_dict() for transaction in self.transactions]
