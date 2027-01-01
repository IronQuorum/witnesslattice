"""Reconcile durable authorization reservations with signed gateway decisions."""

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import islice
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ConfigDict, Field

from .action import ActionRequest
from .attestation import STATEMENT_TYPE, decode_envelope, verify_statement
from .fleet_budget import MAX_FLEET_ACTIONS, FleetBudgetSnapshot, FleetDispatch
from .handoff import HandoffArchive, HandoffDenied, HandoffEvidenceMissing
from .policy_gateway import POLICY_PREDICATE_TYPE
from .task_contract import ContractDocument, ContractModel, Identifier, SHA256


MAX_REVIEW_RECEIPTS = 100_000


class _ChargeEvidence(ContractModel):
    permitted: bool
    reason: Identifier
    remaining_actions: int | None
    expires_at: float | None


class _DecisionEvidence(ContractModel):
    model_config = ConfigDict(extra="ignore")

    decision_id: Identifier
    tenant: Identifier
    run_id: Identifier
    decided_at: int = Field(gt=0)
    action: ActionRequest
    authenticated_workload: Identifier | None
    handoff_sha256: SHA256 | None = None
    fleet_charge: _ChargeEvidence | None = None
    expected_policy_sha256: SHA256
    evaluated_policy_sha256: SHA256 | None
    approval_id: Identifier | None = None
    mode: Literal["observe", "enforce"]
    permitted: bool


@dataclass(frozen=True)
class FleetReviewEntry:
    decision_id: str
    status: Literal["matched", "charged_denied", "denied", "failed", "unverified"]
    reason: str
    ordinal: int | None = None


@dataclass(frozen=True)
class FleetReview:
    tenant: str
    run_id: str
    contract_sha256: str
    entries: tuple[FleetReviewEntry, ...]
    rejected_receipts: int
    missing_charge_ordinals: tuple[int, ...]
    rejected_handoff_receipts: int | None = None


def _decision(
    document: ContractDocument, receipt: bytes, key: Ed25519PublicKey,
) -> tuple[_DecisionEvidence, str]:
    envelope = decode_envelope(receipt)
    statement = verify_statement(envelope, key)
    if (
        statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != POLICY_PREDICATE_TYPE
        or statement.get("subject") != [{"name": "task-contract", "digest": {"sha256": document.sha256}}]
    ):
        raise ValueError("Fleet review received a different receipt subject")
    decision = _DecisionEvidence.model_validate(statement["predicate"])
    contract = document.contract
    if (decision.tenant, decision.run_id, decision.expected_policy_sha256) != (
        contract.tenant, contract.run_id, contract.policy_sha256,
    ):
        raise ValueError("Decision evidence belongs to a different run or policy")
    if decision.permitted:
        if decision.mode != "enforce" or decision.evaluated_policy_sha256 != contract.policy_sha256:
            raise ValueError("Permitted decision does not show enforcement of the approved policy")
        action = decision.action
        contract.match_action(action.tool, action.operation, action.resource)
    return decision, hashlib.sha256(envelope.payload).hexdigest()


def _match_dispatch(
    snapshot: FleetBudgetSnapshot, dispatch: FleetDispatch, versions: dict[str, _DecisionEvidence],
    handoffs: HandoffArchive | None,
) -> FleetReviewEntry:
    decision_id, ordinal = dispatch.decision_id, dispatch.ordinal
    if not versions:
        return FleetReviewEntry(decision_id, "unverified", "signed_decision_missing", ordinal)
    if len(versions) != 1:
        return FleetReviewEntry(decision_id, "failed", "signed_decisions_conflict", ordinal)
    decision = next(iter(versions.values()))
    charge = decision.fleet_charge
    if (
        charge is None or not charge.permitted or decision.mode != "enforce"
        or charge.expires_at != snapshot.expires_at or charge.remaining_actions != snapshot.action_limit - ordinal
        or (decision.authenticated_workload, decision.handoff_sha256) != (dispatch.workload, dispatch.handoff_sha256)
        or decision.decided_at < int(dispatch.charged_at)
    ):
        return FleetReviewEntry(decision_id, "failed", "signed_decision_conflicts_with_charge", ordinal)
    if not decision.permitted:
        return FleetReviewEntry(decision_id, "charged_denied", "signed_denial_matches_spent_charge", ordinal)
    if handoffs is None:
        return FleetReviewEntry(decision_id, "matched", "signed_permission_matches_charge", ordinal)
    return _match_lineage(decision, dispatch, handoffs)


def _match_lineage(decision: _DecisionEvidence, dispatch: FleetDispatch, handoffs: HandoffArchive) -> FleetReviewEntry:
    decision_id, ordinal = dispatch.decision_id, dispatch.ordinal
    action = decision.action
    decided_at = max(decision.decided_at, dispatch.charged_at)
    if dispatch.handoff_sha256 is None:
        root = handoffs.root_workload
        if (action.agent_id, dispatch.workload) != (root.agent_id, root.spiffe_id):
            return FleetReviewEntry(decision_id, "unverified", "worker_permission_lacks_handoff", ordinal)
        if decided_at >= handoffs.verifier.root.expires_at:
            return FleetReviewEntry(decision_id, "failed", "root_authority_expired_at_decision", ordinal)
        return FleetReviewEntry(decision_id, "matched", "root_permission_matches_charge", ordinal)
    try:
        grant = handoffs.verify_lineage(dispatch.handoff_sha256, recorded_at=decided_at)
    except HandoffEvidenceMissing:
        return FleetReviewEntry(decision_id, "unverified", "handoff_or_parent_missing", ordinal)
    except HandoffDenied:
        return FleetReviewEntry(decision_id, "failed", "handoff_lineage_invalid_at_decision", ordinal)
    scope = action.destination, action.tool, action.operation, action.resource
    authorized = next((item for item in grant.actions if item.scope == scope), None)
    if (
        (action.agent_id, dispatch.workload) != (grant.recipient, grant.recipient_spiffe_id)
        or authorized is None or (authorized.grant.requires_approval and decision.approval_id is None)
    ):
        return FleetReviewEntry(decision_id, "failed", "signed_action_exceeds_handoff", ordinal)
    return FleetReviewEntry(decision_id, "matched", "signed_permission_matches_handoff_lineage", ordinal)


def reconcile_fleet_budget(
    document: ContractDocument, snapshot: FleetBudgetSnapshot, receipts: Iterable[bytes], key: Ed25519PublicKey,
    *, handoffs: HandoffArchive | None = None,
) -> FleetReview:
    """Report missing, late, conflicting, or unbudgeted gateway decisions for one run."""
    if (snapshot.tenant, snapshot.run_id, snapshot.contract_sha256) != (
        document.contract.tenant, document.contract.run_id, document.sha256,
    ):
        raise ValueError("Fleet budget snapshot is for a different contract")
    if handoffs is not None and handoffs.verifier.document.sha256 != document.sha256:
        raise ValueError("Handoff archive is for a different fleet contract")
    ordinals = {dispatch.ordinal for dispatch in snapshot.dispatches}
    if (
        not 0 <= snapshot.actions_charged <= snapshot.action_limit <= MAX_FLEET_ACTIONS
        or len(ordinals) != len(snapshot.dispatches)
        or any(not 1 <= ordinal <= snapshot.actions_charged for ordinal in ordinals)
    ):
        raise ValueError("Fleet budget snapshot has inconsistent charge positions")

    evidence = defaultdict(dict)
    rejected = 0
    for count, receipt in enumerate(islice(receipts, MAX_REVIEW_RECEIPTS + 1), start=1):
        if count > MAX_REVIEW_RECEIPTS:
            raise ValueError("Fleet review exceeds the decision receipt limit")
        try:
            decision, digest = _decision(document, receipt, key)
        except (KeyError, TypeError, ValueError):
            rejected += 1
            continue
        evidence[decision.decision_id][digest] = decision

    entries = []
    for dispatch in snapshot.dispatches:
        entries.append(_match_dispatch(snapshot, dispatch, evidence.pop(dispatch.decision_id, {}), handoffs))
    for decision_id, versions in sorted(evidence.items()):
        if len(versions) != 1:
            entries.append(FleetReviewEntry(decision_id, "failed", "signed_decisions_conflict"))
            continue
        decision = next(iter(versions.values()))
        if decision.permitted or (decision.fleet_charge is not None and decision.fleet_charge.permitted):
            entries.append(FleetReviewEntry(decision_id, "unverified", "durable_charge_missing"))
        else:
            entries.append(FleetReviewEntry(decision_id, "denied", "signed_decision_withheld_permission"))

    missing = tuple(ordinal for ordinal in range(1, snapshot.actions_charged + 1) if ordinal not in ordinals)
    return FleetReview(
        snapshot.tenant, snapshot.run_id, snapshot.contract_sha256, tuple(entries), rejected, missing,
        handoffs.rejected_receipts if handoffs is not None else None,
    )
