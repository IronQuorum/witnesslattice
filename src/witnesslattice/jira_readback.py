"""Read one approved Jira ticket independently of an agent's tools."""

import json
import re
from datetime import datetime, timezone
from typing import Literal, Self
from urllib.parse import urlsplit

import httpx
from pydantic import Field, model_validator

from .json_fields import unique_fields
from .outcome_readback import ReadbackSnapshot, ReadbackUnavailable
from .task_contract import ContractModel, Identifier


MAX_TICKET_BYTES = 256 * 1024
JIRA_FIELDS = frozenset({"status", "assignee"})


def _ticket_key(resource: str) -> str:
    match = re.fullmatch(r"ticket:([A-Z][A-Z0-9]{0,31}-[1-9][0-9]{0,12})", resource)
    if match is None:
        raise ReadbackUnavailable("Jira ticket is outside the supported resource profile")
    return match[1]


class JiraReadbackProfile(ContractModel):
    version: Literal["witnesslattice.jira-readback/v1"]
    tenant: Identifier
    source: Identifier
    site: str
    resources: tuple[Identifier, ...] = Field(strict=False, min_length=1, max_length=128)

    @model_validator(mode="after")
    def check_site_and_scope(self) -> Self:
        url = urlsplit(self.site)
        if (
            url.scheme != "https" or not url.hostname or url.path not in ("", "/")
            or url.username is not None or url.password is not None or url.query or url.fragment
            or len(self.site) > 2048 or any(character.isspace() for character in self.site)
        ):
            raise ValueError("Readback site must be an administrator-configured HTTPS origin")
        if len(set(self.resources)) != len(self.resources):
            raise ValueError("Readback resources must be unique")
        for resource in self.resources:
            _ticket_key(resource)
        return self


class JiraReadback:
    """Resolve status and assignee through a verifier-owned Jira service account."""

    def __init__(self, profile: JiraReadbackProfile, email: str, token: str):
        if not email or ":" in email or not token:
            raise ValueError("Configure a separate Jira read-only service account")
        self._profile = profile
        self._auth = (email, token)

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self._profile.site, auth=self._auth, follow_redirects=False, trust_env=False, timeout=8.0,
            headers={"Accept": "application/json"},
        )

    def _ticket(self, key: str, fields: tuple[str, ...]) -> dict:
        try:
            with self._client() as client, client.stream(
                "GET", f"/rest/api/3/issue/{key}", params={"fields": ",".join(fields)},
            ) as response:
                if response.status_code != 200:
                    raise ReadbackUnavailable("Jira refused the scoped read")
                data = bytearray()
                for chunk in response.iter_bytes():
                    if len(data) + len(chunk) > MAX_TICKET_BYTES:
                        raise ReadbackUnavailable("Jira ticket response is too large")
                    data.extend(chunk)
            record = json.loads(data.decode(), object_pairs_hook=unique_fields)
            if record["key"] != key or not isinstance(record["fields"], dict):
                raise ReadbackUnavailable("Jira returned a different or incomplete ticket")
            return record["fields"]
        except ReadbackUnavailable:
            raise
        except (httpx.HTTPError, ValueError, KeyError, TypeError, RecursionError):
            raise ReadbackUnavailable("Jira state could not be read") from None

    def read(self, tenant: str, resource: str, fields: tuple[str, ...]) -> ReadbackSnapshot:
        if tenant != self._profile.tenant or resource not in self._profile.resources:
            raise ReadbackUnavailable("Ticket is outside the verifier's registered scope")
        selected = tuple(name for name in fields if name in JIRA_FIELDS)
        if not selected:
            raise ReadbackUnavailable("No supported ticket fields were requested")
        ticket = self._ticket(_ticket_key(resource), selected)
        observed = {}
        for name in selected:
            if name not in ticket:
                continue
            detail = ticket[name]
            if name == "assignee" and detail is None:
                observed[name] = None
            elif isinstance(detail, dict):
                value = detail.get("name" if name == "status" else "accountId")
                if isinstance(value, str) and len(value) <= 256:
                    observed[name] = value
        captured = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        return ReadbackSnapshot(
            source=self._profile.source, tenant=tenant, resource=resource, observed_at=captured, fields=observed,
        )
