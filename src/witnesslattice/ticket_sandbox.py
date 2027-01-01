"""Reference HTTP adapters for controlled sandbox ticket routing."""

import hashlib
import json
import re
import time
from urllib.parse import urlsplit

import httpx
from pydantic import Field, model_validator

from .json_fields import unique_fields
from .operation_ledger import OperationIntent, OperationReadback
from .task_contract import ContractModel, Identifier
from .ticket_routing import TicketRouteUnavailable, TicketStateConflict


MAX_RESPONSE_BYTES = 32 * 1024


class TicketSandboxProfile(ContractModel):
    tenant: Identifier
    site: str
    destination: Identifier
    resources: tuple[Identifier, ...] = Field(strict=False, min_length=1, max_length=128)
    queues: tuple[Identifier, ...] = Field(strict=False, min_length=1, max_length=32)

    @model_validator(mode="after")
    def validate_origin(self):
        url = urlsplit(self.site)
        loopback = url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
        if (
            not url.hostname or (url.scheme != "https" and not loopback) or url.path not in ("", "/")
            or url.username is not None or url.password is not None or url.query or url.fragment
        ):
            raise ValueError("Sandbox site must be an HTTPS or local loopback origin")
        return self


class _SandboxEndpoint:
    def __init__(self, profile: TicketSandboxProfile, token: str):
        if not token:
            raise ValueError("Configure an independently scoped sandbox credential")
        self._profile = profile
        self._token = token

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._profile.site, headers={"Authorization": f"Bearer {self._token}"},
            timeout=8.0, follow_redirects=False, trust_env=False,
        )

    def _ticket_key(self, intent: OperationIntent, queue: str) -> str:
        action = intent.action
        match = re.fullmatch(r"ticket:([A-Z][A-Z0-9]{0,31}-[1-9][0-9]{0,12})", action.resource)
        if (
            intent.tenant != self._profile.tenant or action.destination != self._profile.destination
            or (action.tool, action.operation) != ("tickets", "route")
            or action.resource not in self._profile.resources or queue not in self._profile.queues or match is None
        ):
            raise TicketRouteUnavailable("Sandbox route is outside the registered scope")
        return match[1]


class SandboxTicketWriter(_SandboxEndpoint):
    """Submit routes to the reference service using its explicit idempotency key."""

    honors_idempotency_key = True

    def route(self, intent: OperationIntent, queue: str) -> None:
        key = self._ticket_key(intent, queue)
        try:
            with self._client() as client, client.stream(
                "POST", f"/tickets/{key}/route",
                headers={"Idempotency-Key": intent.destination_key},
                json={"queue": queue, "intent_sha256": intent.sha256},
            ) as response:
                if response.status_code not in (200, 201, 204):
                    raise TicketRouteUnavailable("Sandbox did not acknowledge the requested route")
        except httpx.HTTPError:
            raise TicketRouteUnavailable("Ticket route acknowledgement is unavailable") from None


class SandboxTicketReader(_SandboxEndpoint):
    """Read queue state and the matching operation through a separate account."""

    def observe(self, intent: OperationIntent, queue: str) -> OperationReadback:
        key = self._ticket_key(intent, queue)
        try:
            with self._client() as client, client.stream(
                "GET", f"/tickets/{key}/operations/{intent.destination_key}",
                params={"intent_sha256": intent.sha256},
            ) as reply:
                if reply.status_code != 200:
                    raise TicketRouteUnavailable("Sandbox did not provide operation evidence")
                body = bytearray()
                for chunk in reply.iter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise TicketRouteUnavailable("Sandbox evidence exceeds the allowed size")
                    body.extend(chunk)
            record = json.loads(body.decode(), object_pairs_hook=unique_fields)
            if record["ticket"] != key or record["intent_sha256"] != intent.sha256:
                raise TicketStateConflict("Sandbox evidence refers to a different operation")
            if record["status"] == "applied" and record["queue"] != queue:
                raise TicketStateConflict("Sandbox ticket is in a different queue")
            return OperationReadback(
                tenant=intent.tenant, operation_key=intent.operation_key, intent_sha256=intent.sha256,
                status=record["status"], observed_at=time.time(), evidence_sha256=hashlib.sha256(body).hexdigest(),
            )
        except TicketRouteUnavailable:
            raise
        except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
            raise TicketRouteUnavailable("Sandbox ticket state is unavailable") from None
