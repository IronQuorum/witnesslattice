"""Authorize an A2A handoff from gateway-held lineage evidence."""

import hashlib
import time
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import islice
from threading import Lock
from typing import Literal

from a2a import types
from a2a.helpers.proto_helpers import new_text_message
from google.protobuf.json_format import MessageToDict
from pydantic import ValidationError

from .action import ActionRequest
from .handoff import MAX_HANDOFF_DEPTH, HandoffDenied, HandoffVerifier
from .policy_gateway import GatewayDecision, PolicyGateway
from .task_contract import ContractModel, Identifier, SHA256


EXTENSION_URI = "https://github.com/IronQuorum/witnesslattice/extensions/verified-handoff/v1"
MAX_REFERENCE_BYTES = 1024
MAX_LINEAGE_BYTES = 64 * 1024
MAX_PENDING_HANDOFFS = 1024


class HandoffReference(ContractModel):
    version: Literal["witnesslattice.a2a-handoff/v1"]
    receipt_sha256: SHA256


class _MessageRoute(ContractModel):
    context_id: Identifier
    message_id: Identifier


@dataclass(frozen=True)
class _PendingHandoff:
    contract_sha256: str
    context_id: str
    receipt_sha256: str
    expires_at: int
    receipts: tuple[bytes, ...]


class A2AHandoffStore:
    """Create opaque A2A messages and resolve them inside the independent gateway."""

    def __init__(self, capacity: int = MAX_PENDING_HANDOFFS):
        if type(capacity) is not int or not 0 < capacity <= MAX_PENDING_HANDOFFS:
            raise ValueError("Invalid A2A handoff capacity")
        self._capacity = capacity
        self._messages: dict[str, _PendingHandoff] = {}
        self._lock = Lock()

    def create(
        self, verifier: HandoffVerifier, receipts: Iterable[bytes], issuer_token: str, *, context_id: str,
    ) -> types.Message:
        chain = tuple(islice(receipts, MAX_HANDOFF_DEPTH + 1))
        if len(chain) > MAX_HANDOFF_DEPTH or sum(map(len, chain)) > MAX_LINEAGE_BYTES:
            raise HandoffDenied("A2A handoff exceeds the lineage limit")
        grant = verifier.verify_chain(chain)
        if grant is None:
            raise HandoffDenied("A2A handoff requires a signed grant")
        verifier.authenticate(grant.issuer, issuer_token)

        message = new_text_message(
            "Ask the Witnesslattice gateway to authorize the delegated action.",
            context_id=context_id, role=types.Role.ROLE_AGENT,
        )
        route = _MessageRoute(context_id=context_id, message_id=message.message_id)
        digest = hashlib.sha256(chain[-1]).hexdigest()
        reference = HandoffReference(version="witnesslattice.a2a-handoff/v1", receipt_sha256=digest)
        message.extensions.append(EXTENSION_URI)
        message.metadata.update({EXTENSION_URI: reference.model_dump(mode="json")})

        with self._lock:
            now = time.time()
            expired = [key for key, entry in self._messages.items() if entry.expires_at <= now]
            for key in expired:
                del self._messages[key]
            if grant.expires_at <= now or len(self._messages) >= self._capacity or route.message_id in self._messages:
                raise HandoffDenied("A2A handoff is expired or gateway storage is unavailable")
            self._messages[route.message_id] = _PendingHandoff(
                verifier.document.sha256, route.context_id, digest, grant.expires_at, chain,
            )
        return message

    def authorize(
        self, verifier: HandoffVerifier, gateway: PolicyGateway, message: types.Message, action: ActionRequest,
        receiver_token: str, *, expected_context_id: str, arguments: bytes | None = None,
        approval_receipt: bytes | None = None,
    ) -> GatewayDecision:
        """Resolve the authentic route and check authority for this specific action."""
        denied = "A2A handoff does not match the recorded route"
        value = message.metadata.fields.get(EXTENSION_URI)
        if (
            message.role != types.Role.ROLE_AGENT or EXTENSION_URI not in message.extensions or value is None
            or value.WhichOneof("kind") != "struct_value" or value.ByteSize() > MAX_REFERENCE_BYTES
        ):
            raise HandoffDenied(denied)
        try:
            route = _MessageRoute(context_id=message.context_id, message_id=message.message_id)
            reference = HandoffReference.model_validate(MessageToDict(value.struct_value))
        except ValidationError:
            raise HandoffDenied(denied) from None
        with self._lock:
            entry = self._messages.get(route.message_id)
        if (
            entry is None or entry.expires_at <= time.time() or entry.contract_sha256 != verifier.document.sha256
            or entry.context_id != route.context_id or route.context_id != expected_context_id
            or entry.receipt_sha256 != reference.receipt_sha256
        ):
            raise HandoffDenied(denied)
        return verifier.authorize_action(
            gateway, entry.receipts, action, receiver_token, arguments=arguments, approval_receipt=approval_receipt,
        )
