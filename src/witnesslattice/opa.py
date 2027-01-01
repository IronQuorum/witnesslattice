"""A bounded data API client for a gateway-administered OPA instance."""

import json
from http.client import HTTPException
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .json_fields import unique_fields
from .task_contract import ContractModel, SHA256


MAX_RESPONSE_BYTES = 16 * 1024


class PolicyUnavailable(ValueError):
    """A policy decision could not be obtained or validated."""


class PolicyDecision(ContractModel):
    allow: bool
    policy_sha256: SHA256


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OpaPolicy:
    """Read the policy decision and its revision from a trusted OPA endpoint."""

    def __init__(self, base_url: str):
        parts = urlsplit(base_url)
        if (
            not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or parts.scheme not in ("http", "https")
            or (parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "::1"))
        ):
            raise ValueError("OPA requires an HTTPS origin or a loopback HTTP origin")
        self._url = f"{parts.scheme}://{parts.netloc}/v1/data/witnesslattice/gateway/decision?strict-builtin-errors=true"
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    def evaluate(self, context: dict) -> PolicyDecision:
        request = Request(
            self._url,
            data=json.dumps({"input": context}, allow_nan=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=5.0) as response:
                if response.status != 200:
                    raise PolicyUnavailable("OPA rejected the policy request")
                data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise PolicyUnavailable("OPA response exceeds the size limit")
            record = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
            return PolicyDecision.model_validate(record["result"])
        except PolicyUnavailable:
            raise
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            raise PolicyUnavailable("OPA did not return a usable policy decision") from None
