"""Protect shared context reads and publications through the independent gateway."""

import hashlib
import time
from collections.abc import Sequence

from .action import ActionRequest
from .context_revisions import (
    ContextIntent, ContextProvenance, ContextReference, ContextRevision, ContextRevisionStore, _canonical,
)
from .handoff import HandoffDenied, HandoffVerifier
from .policy_gateway import GatewayDecision, PolicyGateway
from .task_contract import ContractDocument


class ContextDenied(ValueError):
    """The workload cannot access this context under current authority."""


def context_resource(workspace: str, name: str) -> str:
    """Derive an unambiguous action resource for one workspace and context name."""
    return "context:" + hashlib.sha256(_canonical((workspace, name))).hexdigest()


class ContextGateway:
    """Apply a task contract and current workload policy to each context boundary."""

    def __init__(
        self, document: ContractDocument, store: ContextRevisionStore, gateway: PolicyGateway, destination: str,
        *, handoffs: HandoffVerifier | None = None,
    ):
        if (store.scope.tenant, store.scope.run_id, store.scope.contract_sha256) != (
            document.contract.tenant, document.contract.run_id, document.sha256,
        ) or (handoffs is not None and handoffs.document.sha256 != document.sha256):
            raise ValueError("Context gateway components must use the same task contract")
        self._document = document
        self._store = store
        self._gateway = gateway
        self._destination = destination
        self._handoffs = handoffs

    def _authorize(
        self, name: str, operation: str, agent_id: str, token: str, arguments: bytes, *,
        approval_receipt: bytes | None, lineage: Sequence[bytes],
    ) -> GatewayDecision:
        action = ActionRequest(
            agent_id=agent_id, destination=self._destination, tool="shared-context", operation=operation,
            resource=context_resource(self._store.scope.workspace, name),
        )
        if lineage:
            if self._handoffs is None:
                raise ContextDenied("Context gateway has no trusted handoff configuration")
            try:
                decision = self._handoffs.authorize_action(
                    self._gateway, lineage, action, token, arguments=arguments, approval_receipt=approval_receipt,
                )
            except HandoffDenied as error:
                raise ContextDenied(str(error)) from None
        else:
            if self._handoffs is not None and agent_id != self._handoffs.root.agent_id:
                raise ContextDenied("Worker requires a signed handoff to access protected context")
            decision = self._gateway.authorize(
                self._document, action, token, arguments=arguments, approval_receipt=approval_receipt,
            )
        if not decision.permitted or decision.authenticated_workload is None:
            raise ContextDenied(decision.reason)
        return decision

    def publish(
        self, intent: ContextIntent, payload: bytes, agent_id: str, token: str, *,
        approval_receipt: bytes | None = None, lineage: Sequence[bytes] = (),
    ) -> ContextReference:
        if intent.workspace != self._store.scope.workspace:
            raise ContextDenied("Publication belongs to a different workspace")
        decision = self._authorize(
            intent.name, "publish", agent_id, token, intent.canonical_bytes(), approval_receipt=approval_receipt,
            lineage=lineage,
        )
        return self._store.publish(intent, ContextProvenance(
            writer_workload=decision.authenticated_workload, source_sha256=intent.source_sha256,
            decision_sha256=hashlib.sha256(decision.receipt).hexdigest(),
        ), payload, valid_until=decision.valid_until)

    def read(
        self, reference: ContextReference, agent_id: str, token: str, *,
        approval_receipt: bytes | None = None, lineage: Sequence[bytes] = (),
    ) -> ContextRevision:
        if reference.scope != self._store.scope:
            raise ContextDenied("Reference belongs to a different workspace or task")
        decision = self._authorize(
            reference.name, "read", agent_id, token, reference.canonical_bytes(), approval_receipt=approval_receipt,
            lineage=lineage,
        )
        revision = self._store.read(reference)
        if decision.valid_until is not None and time.time() >= decision.valid_until:
            raise ContextDenied("Context read authorization expired")
        return revision
