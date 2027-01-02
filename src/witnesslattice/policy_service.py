"""Expose an HTTPS policy decision endpoint for one enrolled root workload."""

import asyncio
import base64
import hashlib
import json

from aiohttp import web
from pydantic import Field, TypeAdapter

from .action import ActionRequest
from .approval import MAX_APPROVAL_ARGUMENT_BYTES
from .attestation import MAX_ENVELOPE_BYTES
from .json_fields import unique_fields
from .policy_gateway import PolicyGateway
from .task_contract import ContractDocument, ContractModel, Identifier
from .workload_identity import MAX_TOKEN_LENGTH


MAX_GATEWAY_REQUEST_BYTES = 256 * 1024
MAX_APPROVAL_BASE64 = 4 * ((MAX_ENVELOPE_BYTES + 2) // 3)


class PolicyRequest(ContractModel):
    action: ActionRequest
    arguments: str | None = Field(default=None, max_length=MAX_APPROVAL_ARGUMENT_BYTES)
    approval_receipt: str | None = Field(default=None, max_length=MAX_APPROVAL_BASE64)


def _token(request: web.Request) -> str | None:
    credentials = request.headers.getall("Authorization", ())
    if len(credentials) != 1:
        return None
    scheme, _, token = credentials[0].partition(" ")
    if (
        scheme.lower() != "bearer" or not token or len(token) > MAX_TOKEN_LENGTH
        or not token.isascii() or not token.isprintable() or " " in token
    ):
        return None
    return token


def _response(status: int, reason: str, **details) -> web.Response:
    return web.json_response({"reason": reason, **details}, status=status, headers={"Cache-Control": "no-store"})


async def _read_policy_request(request: web.Request) -> tuple[PolicyRequest, bytes | None, bytes | None]:
    raw = await request.read()
    payload = PolicyRequest.model_validate(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields))
    arguments = payload.arguments.encode("utf-8") if payload.arguments is not None else None
    approval = (
        base64.b64decode(payload.approval_receipt, validate=True) if payload.approval_receipt is not None else None
    )
    if (arguments is not None and len(arguments) > MAX_APPROVAL_ARGUMENT_BYTES) or (
        approval is not None and len(approval) > MAX_ENVELOPE_BYTES
    ):
        raise ValueError("Policy arguments or approval are outside the supported limits")
    return payload, arguments, approval


def create_policy_app(document: ContractDocument, gateway: PolicyGateway, *, root_agent_id: str) -> web.Application:
    """Use the operator's fixed task contract and the gateway's independently verified credentials."""
    root = TypeAdapter(Identifier).validate_python(root_agent_id)

    async def authorize(request: web.Request) -> web.Response:
        if not request.secure:
            return _response(403, "tls_required")
        token = _token(request)
        if token is None:
            return _response(401, "workload_token_required")
        try:
            payload, arguments, approval = await _read_policy_request(request)
        except web.HTTPRequestEntityTooLarge:
            return _response(413, "policy_request_too_large")
        except (TypeError, ValueError, RecursionError):
            return _response(400, "invalid_policy_request")
        if payload.action.agent_id != root:
            return _response(403, "workload_outside_root_scope")
        try:
            decision = await asyncio.to_thread(
                gateway.authorize, document, payload.action, token, arguments=arguments, approval_receipt=approval,
            )
        except (OSError, ValueError):
            return _response(503, "gateway_evidence_unavailable")
        status = 200 if decision.permitted else 401 if decision.reason == "identity_denied" else 403
        return _response(
            status, decision.reason, permitted=decision.permitted,
            policy_allowed=decision.policy_allowed, receipt=base64.b64encode(decision.receipt).decode("ascii"),
            receipt_sha256=hashlib.sha256(decision.receipt).hexdigest(),
        )

    app = web.Application(
        client_max_size=MAX_GATEWAY_REQUEST_BYTES, handler_args={"max_field_size": MAX_TOKEN_LENGTH + 16},
    )
    app.router.add_post("/v1/actions/authorize", authorize)
    return app
