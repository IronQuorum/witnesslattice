"""Independent contract and OPA checks with signed decision evidence."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .attestation import STATEMENT_TYPE, sign_statement
from .opa import OpaPolicy, PolicyUnavailable
from .task_contract import ContractDocument, ContractModel, Identifier
from .workload_identity import Workload, WorkloadIdentityBroker, WorkloadIdentityError


POLICY_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/policy-decision/v1"
Mode = Literal["observe", "enforce"]


class ActionRequest(ContractModel):
    agent_id: Identifier
    destination: Identifier
    tool: Identifier
    operation: Identifier
    resource: Identifier


@dataclass(frozen=True)
class GatewayDecision:
    permitted: bool
    policy_allowed: bool
    reason: str
    receipt: bytes = field(repr=False)


class PolicyGateway:
    """Evaluate protected action scope outside the agent runtime."""

    def __init__(
        self, identity: WorkloadIdentityBroker, policy: OpaPolicy,
        signing_key: Ed25519PrivateKey, record: Callable[[bytes], None], *,
        mode: Mode = "observe",
    ):
        if mode not in ("observe", "enforce"):
            raise ValueError("Gateway mode must be observe or enforce")
        self._identity = identity
        self._policy = policy
        self._signing_key = signing_key
        self._record = record
        self._mode = mode

    def _evaluate(
        self, document: ContractDocument, action: ActionRequest, workload: Workload,
    ) -> tuple[bool, str, str | None]:
        contract = document.contract
        if action.destination not in workload.destinations:
            return False, "destination_not_registered", None
        try:
            grant = contract.match_action(action.tool, action.operation, action.resource)
        except ValueError:
            return False, "outside_contract", None
        if grant.requires_approval:
            return False, "approval_required", None
        try:
            decision = self._policy.evaluate({
                "tenant": contract.tenant,
                "run_id": contract.run_id,
                "requester": contract.requester,
                "workload": workload.spiffe_id,
                "action": action.model_dump(mode="json"),
            })
        except PolicyUnavailable:
            return False, "policy_unavailable", None
        if decision.policy_sha256 != contract.policy_sha256:
            return False, "policy_revision_mismatch", decision.policy_sha256
        reason = "policy_allowed" if decision.allow else "policy_denied"
        return decision.allow, reason, decision.policy_sha256

    def authorize(self, document: ContractDocument, action: ActionRequest, token: str) -> GatewayDecision:
        """Record a signed decision before releasing an enforcement result."""
        contract = document.contract
        workload_id = None
        try:
            workload = self._identity.authenticate(contract.tenant, action.agent_id, token)
        except WorkloadIdentityError:
            allowed, reason, evaluated_revision = False, "identity_denied", None
        else:
            workload_id = workload.spiffe_id
            allowed, reason, evaluated_revision = self._evaluate(document, action, workload)

        permitted = allowed and self._mode == "enforce"
        receipt = sign_statement({
            "_type": STATEMENT_TYPE,
            "subject": [{"name": "task-contract", "digest": {"sha256": document.sha256}}],
            "predicateType": POLICY_PREDICATE_TYPE,
            "predicate": {
                "decision_id": str(uuid4()),
                "decided_at": int(time.time()),
                "tenant": contract.tenant,
                "run_id": contract.run_id,
                "action": action.model_dump(mode="json"),
                "authenticated_workload": workload_id,
                "expected_policy_sha256": contract.policy_sha256,
                "evaluated_policy_sha256": evaluated_revision,
                "mode": self._mode,
                "policy_allowed": allowed,
                "permitted": permitted,
                "reason": reason,
            },
        }, self._signing_key)
        self._record(receipt)
        return GatewayDecision(permitted, allowed, reason, receipt)
