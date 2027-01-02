"""Independent contract and OPA checks with signed decision evidence."""

import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .action import ActionRequest, DelegatedAuthority
from .approval import ApprovalDenied, OperationApproval, verify_approval
from .attestation import STATEMENT_TYPE, sign_statement
from .containment import ContainmentLedger, ContainmentUnavailable
from .fleet_budget import FleetBudgetLedger, FleetBudgetUnavailable
from .opa import OpaPolicy, PolicyUnavailable
from .release_integrity import ReleaseAdmission
from .task_contract import ContractDocument
from .workload_identity import Workload, WorkloadIdentityBroker, WorkloadIdentityError


POLICY_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/policy-decision/v1"
Mode = Literal["observe", "enforce"]


@dataclass(frozen=True)
class GatewayDecision:
    permitted: bool
    policy_allowed: bool
    reason: str
    receipt: bytes = field(repr=False)
    approval: OperationApproval | None = field(default=None, repr=False)
    authenticated_workload: str | None = None
    valid_until: float | None = None


@dataclass(frozen=True)
class _PolicyCheck:
    allowed: bool
    reason: str
    revision: str | None = None
    approval: OperationApproval | None = None


class PolicyGateway:
    """Evaluate protected action scope outside the agent runtime."""

    def __init__(
        self, identity: WorkloadIdentityBroker, policy: OpaPolicy,
        signing_key: Ed25519PrivateKey, record: Callable[[bytes], None], *,
        mode: Mode = "observe",
        approval_keys: Mapping[tuple[str, str], Ed25519PublicKey] | None = None,
        fleet_budget: FleetBudgetLedger | None = None,
        release_admission: ReleaseAdmission | None = None,
        containment: ContainmentLedger | None = None,
    ):
        if mode not in ("observe", "enforce"):
            raise ValueError("Gateway mode must be observe or enforce")
        self._identity = identity
        self._policy = policy
        self._signing_key = signing_key
        self._record = record
        self._mode = mode
        self._approval_keys = dict(approval_keys or {})
        self._fleet_budget = fleet_budget
        self._release_admission = release_admission
        self._containment = containment

    def _containment_reason(self, document: ContractDocument, delegation: DelegatedAuthority | None) -> str | None:
        if self._containment is None:
            return None
        try:
            return self._containment.blocked_reason(document, delegation.handoff_ids if delegation else ())
        except ContainmentUnavailable:
            return "containment_state_unavailable"

    def _evaluate(
        self, document: ContractDocument, action: ActionRequest, workload: Workload,
        arguments: bytes | None, approval_receipt: bytes | None,
    ) -> _PolicyCheck:
        contract = document.contract
        if action.destination not in workload.destinations:
            return _PolicyCheck(False, "destination_not_registered")
        try:
            grant = contract.match_action(action.tool, action.operation, action.resource)
        except ValueError:
            return _PolicyCheck(False, "outside_contract")
        approval = None
        if grant.requires_approval:
            if arguments is None or approval_receipt is None:
                return _PolicyCheck(False, "approval_required")
            try:
                approval = verify_approval(document, action, arguments, approval_receipt, self._approval_keys)
            except ApprovalDenied:
                return _PolicyCheck(False, "approval_invalid")
        try:
            decision = self._policy.evaluate({
                "tenant": contract.tenant,
                "run_id": contract.run_id,
                "requester": contract.requester,
                "workload": workload.spiffe_id,
                "action": action.model_dump(mode="json"),
                "approval_id": approval.approval_id if approval is not None else None,
            })
        except PolicyUnavailable:
            return _PolicyCheck(False, "policy_unavailable", approval=approval)
        if decision.policy_sha256 != contract.policy_sha256:
            return _PolicyCheck(False, "policy_revision_mismatch", decision.policy_sha256, approval)
        if approval is not None and approval.expires_at <= time.time():
            return _PolicyCheck(False, "approval_expired", decision.policy_sha256, approval)
        reason = "policy_allowed" if decision.allow else "policy_denied"
        return _PolicyCheck(decision.allow, reason, decision.policy_sha256, approval)

    def authorize(
        self, document: ContractDocument, action: ActionRequest, token: str, *,
        arguments: bytes | None = None, approval_receipt: bytes | None = None,
        delegation: DelegatedAuthority | None = None,
    ) -> GatewayDecision:
        """Record a signed decision before releasing an enforcement result."""
        contract = document.contract
        workload_id = None
        try:
            workload = self._identity.authenticate(contract.tenant, action.agent_id, token)
        except WorkloadIdentityError:
            decision = _PolicyCheck(False, "identity_denied")
        else:
            workload_id = workload.spiffe_id
            if delegation is not None and delegation.recipient_spiffe_id != workload_id:
                decision = _PolicyCheck(False, "delegated_identity_mismatch")
            else:
                blocked = self._containment_reason(document, delegation)
                decision = _PolicyCheck(False, blocked) if blocked else self._evaluate(
                    document, action, workload, arguments, approval_receipt,
                )

        approval = decision.approval
        decision_id = str(uuid4())
        release = None
        if self._release_admission is not None and decision.allowed and workload_id is not None:
            release = self._release_admission.check(
                contract.tenant, action.agent_id, workload_id, as_of=int(time.time()),
            )
            if not release.permitted:
                decision = _PolicyCheck(False, release.reason, decision.revision, approval)

        authority_deadlines = [item.expires_at for item in (approval, delegation) if item is not None]
        if release is not None and release.valid_until is not None:
            authority_deadlines.append(release.valid_until)
        charge = None
        if self._fleet_budget is not None and decision.allowed and self._mode == "enforce" and workload_id is not None:
            try:
                charge = self._fleet_budget.charge(
                    document, decision_id, workload_id, handoff_sha256=delegation.receipt_sha256 if delegation else None,
                    authority_expires_at=min(authority_deadlines, default=None),
                )
            except FleetBudgetUnavailable:
                decision = _PolicyCheck(False, "fleet_budget_unavailable", decision.revision, approval)
            else:
                if not charge.permitted:
                    decision = _PolicyCheck(False, charge.reason, decision.revision, approval)
                elif charge.expires_at is not None:
                    authority_deadlines.append(charge.expires_at)

        if self._containment is not None and decision.allowed:
            blocked = self._containment_reason(document, delegation)
            if blocked is not None:
                decision = _PolicyCheck(False, blocked, decision.revision, approval)

        decided_at = time.time()
        if delegation is not None and delegation.expires_at <= decided_at:
            decision = _PolicyCheck(False, "delegated_authority_expired", decision.revision, decision.approval)
        if decision.allowed and approval is not None and approval.expires_at <= decided_at:
            decision = _PolicyCheck(False, "approval_expired", decision.revision, approval)
        if release is not None and release.valid_until is not None and release.valid_until <= decided_at:
            decision = _PolicyCheck(False, "runtime_release_evidence_expired", decision.revision, approval)
        if charge is not None and charge.expires_at is not None and charge.permitted and charge.expires_at <= decided_at:
            decision = _PolicyCheck(False, "fleet_time_limit", decision.revision, approval)
        permitted = decision.allowed and self._mode == "enforce"
        receipt = sign_statement({
            "_type": STATEMENT_TYPE,
            "subject": [{"name": "task-contract", "digest": {"sha256": document.sha256}}],
            "predicateType": POLICY_PREDICATE_TYPE,
            "predicate": {
                "decision_id": decision_id,
                "decided_at": int(decided_at),
                "tenant": contract.tenant,
                "run_id": contract.run_id,
                "action": action.model_dump(mode="json"),
                "authenticated_workload": workload_id,
                "expected_policy_sha256": contract.policy_sha256,
                "evaluated_policy_sha256": decision.revision,
                "approval_id": approval.approval_id if approval is not None else None,
                "approved_arguments_sha256": approval.arguments_sha256 if approval is not None else None,
                **({
                    "handoff_sha256": delegation.receipt_sha256, "handoff_lineage": list(delegation.handoff_ids),
                } if delegation is not None else {}),
                **({"fleet_charge": asdict(charge)} if charge is not None else {}),
                **({"release_evidence": asdict(release)} if release is not None else {}),
                "mode": self._mode,
                "policy_allowed": decision.allowed,
                "permitted": permitted,
                "reason": decision.reason,
            },
        }, self._signing_key)
        self._record(receipt)
        return GatewayDecision(
            permitted, decision.allowed, decision.reason, receipt, approval, workload_id,
            min(authority_deadlines, default=None),
        )
