"""Apply an approved sandbox ticket route once and verify the resulting state."""

import json
import time
from dataclasses import dataclass, field
from typing import Protocol

from .action import ActionRequest
from .operation_ledger import OperationIntent, OperationLedger, OperationReadback, Reservation
from .policy_gateway import PolicyGateway
from .task_contract import ContractDocument, ContractModel, Identifier


class TicketRouteUnavailable(ValueError):
    """The sandbox ticketing system did not provide conclusive evidence."""


class TicketStateConflict(TicketRouteUnavailable):
    """Independently observed ticket state contradicts the route."""


class TicketRoute(ContractModel):
    queue: Identifier

    def arguments(self) -> bytes:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()


class TicketWriter(Protocol):
    honors_idempotency_key: bool

    def route(self, intent: OperationIntent, queue: str) -> None:
        """Submit a scoped route using the verified operation's destination key."""


class TicketReader(Protocol):
    def observe(self, intent: OperationIntent, queue: str) -> OperationReadback:
        """Read the operation and authoritative queue through separate credentials."""


@dataclass(frozen=True)
class RoutingResult:
    state: str
    reason: str
    policy_receipt: bytes = field(repr=False)
    evidence_sha256: str | None = None


class ProtectedTicketRouter:
    """Combine current approval, durable reservation, and independent ticket readback."""

    def __init__(self, gateway: PolicyGateway, ledger: OperationLedger, writer: TicketWriter, reader: TicketReader):
        self._gateway = gateway
        self._ledger = ledger
        self._writer = writer
        self._reader = reader

    def route(
        self, document: ContractDocument, action: ActionRequest, change: TicketRoute, *,
        operation_key: str, workload_token: str, approval_receipt: bytes,
    ) -> RoutingResult:
        if (action.tool, action.operation) != ("tickets", "route") or not action.resource.startswith("ticket:"):
            return RoutingResult("denied", "unsupported_ticket_action", b"")
        arguments = change.arguments()
        permission = self._gateway.authorize(
            document, action, workload_token, arguments=arguments, approval_receipt=approval_receipt,
        )
        approval = permission.approval
        if not permission.permitted or approval is None:
            return RoutingResult("denied", "approval_or_policy_denied", permission.receipt)
        intent = OperationIntent(
            tenant=document.contract.tenant, operation_key=operation_key, run_id=document.contract.run_id,
            contract_sha256=document.sha256, action=action, arguments_sha256=approval.arguments_sha256,
            approver=approval.approver, approval_id=approval.approval_id,
        )
        reservation = self._ledger.reserve(intent)
        if reservation.state == "unresolved":
            observed, reason = self._observe(intent, change.queue)
            if observed is None:
                return RoutingResult("unresolved", reason, permission.receipt)
            reservation = self._ledger.reconcile(
                intent, observed, destination_honors_idempotency_key=self._writer.honors_idempotency_key,
            )
            if reservation.attempt_token is not None:
                permission = self._gateway.authorize(
                    document, action, workload_token, arguments=arguments, approval_receipt=approval_receipt,
                )
                if not permission.permitted or permission.approval is None:
                    self._ledger.record_attempt(intent, reservation.attempt_token, None)
                    return RoutingResult("unresolved", "resumed_policy_denied", permission.receipt)
                approval = permission.approval

        if reservation.attempt_token is None:
            return self._result(reservation, "ledger_state", permission.receipt)
        if approval.expires_at <= time.time():
            pending = self._ledger.record_attempt(intent, reservation.attempt_token, None)
            return self._result(pending, "approval_expired_before_dispatch", permission.receipt)

        try:
            self._writer.route(intent, change.queue)
        except TicketRouteUnavailable:
            # A lost response can follow a committed write. Read back before retrying.
            pass
        observed, reason = self._observe(intent, change.queue)
        state = self._ledger.record_attempt(intent, reservation.attempt_token, observed)
        return self._result(state, reason, permission.receipt)

    def _observe(self, intent: OperationIntent, queue: str) -> tuple[OperationReadback | None, str]:
        try:
            observation = self._reader.observe(intent, queue)
        except TicketStateConflict:
            return None, "destination_state_conflict"
        except TicketRouteUnavailable:
            return None, "destination_state_unavailable"
        return observation, "destination_readback"

    @staticmethod
    def _result(reservation: Reservation, reason: str, receipt: bytes) -> RoutingResult:
        return RoutingResult(reservation.state, reason, receipt, reservation.evidence_sha256)
