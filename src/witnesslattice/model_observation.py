"""Observe model endpoint requests and responses under a task contract."""

import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import model_validator

from .attestation import STATEMENT_TYPE, sign_statement
from .json_fields import unique_fields
from .policy_gateway import ActionRequest, PolicyGateway
from .task_contract import ContractDocument, ContractModel, Identifier


MODEL_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/model-observation/v1"
MAX_PROMPT_BYTES = 32 * 1024
MAX_CONTEXT_BYTES = 8 * 1024
MAX_MODEL_RESPONSE_BYTES = 256 * 1024
MAX_COMPLETION_TOKENS = 512


class ModelCallDenied(ValueError):
    """The requested model call is outside the approved contract."""


class ModelProfile(ContractModel):
    tenant: Identifier
    resource: Identifier
    destination: Identifier
    endpoint: str
    model: Identifier
    kind: Literal["local", "hosted"]
    configured_revision: Identifier | None = None

    @model_validator(mode="after")
    def check_endpoint(self):
        url = urlsplit(self.endpoint)
        local_address = self.kind == "local" and url.hostname in ("127.0.0.1", "::1")
        if (
            not url.hostname or not url.path.endswith("/v1/chat/completions")
            or url.username is not None or url.password is not None or url.query or url.fragment
            or len(self.endpoint) > 2048 or any(character.isspace() for character in self.endpoint)
            or (url.scheme != "https" and not (url.scheme == "http" and local_address))
        ):
            raise ValueError("Model endpoint must use HTTPS or trusted local loopback HTTP")
        if self.kind == "local" and not re.fullmatch(
            r"(?:[0-9a-f]{40}|sha256:[0-9a-f]{64})", self.configured_revision or "",
        ):
            raise ValueError("A local model requires a pinned artifact revision")
        return self


@dataclass(frozen=True)
class ModelObservation:
    status: Literal["observed", "unavailable", "invalid_response", "incomplete"]
    receipt: bytes = field(repr=False)
    text: str | None = field(default=None, repr=False)


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _chat_response(response: bytes, expected_model: str) -> tuple[str | None, str | None, str]:
    try:
        record = json.loads(response.decode("utf-8"), object_pairs_hook=unique_fields)
        model = record["model"]
        if not isinstance(model, str) or len(model) > 256:
            return None, None, "invalid_response"
        if model != expected_model:
            return None, model, "invalid_response"
        choice = record["choices"][0]
        if choice["finish_reason"] != "stop":
            return None, model, "incomplete"
        message = choice["message"]
        content = message["content"]
        if message["role"] != "assistant" or not isinstance(content, str) or not content:
            return None, model, "invalid_response"
    except (ValueError, RecursionError, TypeError, KeyError, IndexError):
        return None, None, "invalid_response"
    return content, model, "observed"


class ModelObserver:
    """Capture actual bytes at the gateway while keeping model content out of receipts."""

    def __init__(
        self, profile: ModelProfile, policy: PolicyGateway,
        signing_key: Ed25519PrivateKey, record: Callable[[bytes], None], *,
        api_key: str | None = None,
    ):
        self._profile = profile
        self._policy = policy
        self._signing_key = signing_key
        self._record = record
        self._api_key = api_key

    def _client(self) -> httpx.Client:
        return httpx.Client(trust_env=False, follow_redirects=False, timeout=20.0)

    def _complete(self, body: bytes) -> tuple[int | None, bytes | None]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        status = None
        deadline = time.monotonic() + 25
        try:
            with self._client() as client, client.stream(
                "POST", self._profile.endpoint, content=body, headers=headers,
            ) as response:
                status = response.status_code
                result = bytearray()
                for chunk in response.iter_bytes():
                    if len(result) + len(chunk) > MAX_MODEL_RESPONSE_BYTES or time.monotonic() > deadline:
                        return status, None
                    result.extend(chunk)
                return status, bytes(result)
        except httpx.HTTPError:
            return status, None

    def invoke(
        self, document: ContractDocument, action: ActionRequest, agent_token: str, prompt: str, *,
        context: str | None = None,
    ) -> ModelObservation:
        contract = document.contract
        profile = self._profile
        prompt_bytes = prompt.encode("utf-8")
        context_bytes = context.encode("utf-8") if context is not None else b""
        if (
            not prompt_bytes or len(prompt_bytes) > MAX_PROMPT_BYTES or _sha256(prompt_bytes) != contract.request_sha256
            or len(context_bytes) > MAX_CONTEXT_BYTES
            or contract.tenant != profile.tenant or action.destination != profile.destination
            or (action.tool, action.operation, action.resource) != ("model", "complete", profile.resource)
        ):
            raise ModelCallDenied("Model profile or prompt is outside the task contract")
        permission = self._policy.authorize(document, action, agent_token)
        if not permission.permitted:
            raise ModelCallDenied("Independent gateway refused the model request")

        messages = [{"role": "user", "content": prompt}]
        if context:
            messages.append({"role": "user", "content": context})
        body = json.dumps({
            "model": profile.model, "messages": messages,
            "stream": False, "max_completion_tokens": MAX_COMPLETION_TOKENS,
        }, separators=(",", ":")).encode("utf-8")
        http_status, response = self._complete(body)
        text, reported_model, status = None, None, "unavailable"
        if http_status == 200 and response is not None:
            text, reported_model, status = _chat_response(response, profile.model)

        receipt = sign_statement({
            "_type": STATEMENT_TYPE,
            "subject": [{"name": "task-contract", "digest": {"sha256": document.sha256}}],
            "predicateType": MODEL_PREDICATE_TYPE,
            "predicate": {
                "tenant": contract.tenant,
                "run_id": contract.run_id,
                "observed_at": int(time.time()),
                "destination": profile.destination,
                "endpoint": profile.endpoint,
                "endpoint_kind": profile.kind,
                "requested_model": profile.model,
                "configured_revision": profile.configured_revision,
                "reported_model": reported_model,
                "prompt_sha256": contract.request_sha256,
                "context_sha256": _sha256(context_bytes) if context is not None else None,
                "request_sha256": _sha256(body),
                "response_sha256": _sha256(response) if response is not None else None,
                "policy_decision_sha256": _sha256(permission.receipt),
                "http_status": http_status,
                "status": status,
            },
        }, self._signing_key)
        self._record(receipt)
        return ModelObservation(status, receipt, text)
