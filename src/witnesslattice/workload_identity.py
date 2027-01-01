"""Tenant-scoped workload identities and a gateway-side SPIFFE credential resolver."""

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from spiffe import WorkloadApiClient
from spiffe.errors import PySpiffeError
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.svid.jwt_svid import JwtSvid

from .json_fields import unique_fields
from .task_contract import ContractModel, Identifier


MAX_REGISTRY_BYTES = 8 * 1024 * 1024
MAX_TOKEN_LENGTH = 16 * 1024


class WorkloadIdentityError(ValueError):
    """An identity or destination credential failed the configured trust policy."""


class Workload(ContractModel):
    tenant: Identifier
    agent_id: Identifier
    owner: Identifier
    spiffe_id: Identifier
    destinations: tuple[Identifier, ...] = Field(strict=False)


class Destination(ContractModel):
    tenant: Identifier
    id: Identifier
    audience: Identifier
    broker_spiffe_id: Identifier


class WorkloadRegistry(ContractModel):
    version: Literal["witnesslattice.workloads/v1"]
    trust_domains: tuple[Identifier, ...] = Field(strict=False, min_length=1)
    workloads: tuple[Workload, ...] = Field(strict=False)
    destinations: tuple[Destination, ...] = Field(strict=False)

    @model_validator(mode="after")
    def verify_registry_bindings(self) -> Self:
        if len(set(self.trust_domains)) != len(self.trust_domains):
            raise WorkloadIdentityError("Duplicate trust domain")
        for domain in self.trust_domains:
            identity = _spiffe_id(f"spiffe://{domain}")
            if str(identity.trust_domain) != domain:
                raise WorkloadIdentityError("Invalid trust domain")

        destinations = {(destination.tenant, destination.id) for destination in self.destinations}
        if len(destinations) != len(self.destinations):
            raise WorkloadIdentityError("Duplicate tenant destination")
        # An audience identifies one protected destination across the registry.
        if len({item.audience for item in self.destinations}) != len(self.destinations):
            raise WorkloadIdentityError("Duplicate destination audience")

        identities = {workload.spiffe_id for workload in self.workloads}
        if len(identities) != len(self.workloads):
            raise WorkloadIdentityError("Duplicate workload identity")
        if len({(item.tenant, item.agent_id) for item in self.workloads}) != len(self.workloads):
            raise WorkloadIdentityError("Duplicate tenant agent")

        for workload in self.workloads:
            self.require_trust_domain(workload.spiffe_id)
            if len(set(workload.destinations)) != len(workload.destinations):
                raise WorkloadIdentityError("Duplicate destination in workload scope")
            if any((workload.tenant, name) not in destinations for name in workload.destinations):
                raise WorkloadIdentityError("Workload references an unregistered tenant destination")
        for destination in self.destinations:
            self.require_trust_domain(destination.broker_spiffe_id)
            if destination.broker_spiffe_id in identities:
                raise WorkloadIdentityError("Agents and the credential broker require separate identities")
        return self

    def require_trust_domain(self, value: str) -> SpiffeId:
        identity = _spiffe_id(value)
        if not identity.path or str(identity.trust_domain) not in self.trust_domains:
            raise WorkloadIdentityError("Workload identity is outside the registered trust domains")
        return identity


def _spiffe_id(value: str) -> SpiffeId:
    try:
        identity = SpiffeId(value)
    except (PySpiffeError, ValueError, TypeError) as error:
        raise WorkloadIdentityError("Invalid SPIFFE ID") from error
    if str(identity) != value:
        raise WorkloadIdentityError("SPIFFE ID must use its canonical form")
    return identity


def load_registry(path: Path) -> WorkloadRegistry:
    with path.open("rb") as source:
        data = source.read(MAX_REGISTRY_BYTES + 1)
    if len(data) > MAX_REGISTRY_BYTES:
        raise WorkloadIdentityError("Workload registry is too large")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise WorkloadIdentityError("Workload registry must contain valid UTF-8 JSON") from error
    return WorkloadRegistry.model_validate(document)


@dataclass(frozen=True)
class DestinationCredential:
    audience: str
    expires_at: int
    token: str = field(repr=False)


class WorkloadIdentityBroker:
    """Authenticate agents and obtain destination credentials in the gateway process."""

    def __init__(
        self,
        client: WorkloadApiClient,
        registry: WorkloadRegistry,
        *,
        gateway_audience: str,
        maximum_remaining_seconds: int = 600,
    ):
        if (
            not gateway_audience or gateway_audience != gateway_audience.strip()
            or type(maximum_remaining_seconds) is not int or maximum_remaining_seconds <= 0
        ):
            raise WorkloadIdentityError("A gateway audience and positive credential lifetime are required")
        if any(destination.audience == gateway_audience for destination in registry.destinations):
            raise WorkloadIdentityError("The gateway audience must be separate from destination audiences")
        self._client = client
        self._workloads = {(item.tenant, item.agent_id): item for item in registry.workloads}
        self._destinations = {(item.tenant, item.id): item for item in registry.destinations}
        self._gateway_audience = gateway_audience
        self._maximum_remaining_seconds = maximum_remaining_seconds

    def _check_credential(self, svid: JwtSvid, expected_identity: str, audience: str) -> None:
        if str(svid.spiffe_id) != expected_identity or svid.audience != {audience}:
            raise WorkloadIdentityError("Credential identity or audience does not match")
        remaining = svid.expiry - time.time()
        if not 0 < remaining <= self._maximum_remaining_seconds:
            raise WorkloadIdentityError("Credential is expired or exceeds the allowed remaining lifetime")

    def _authenticate(self, tenant: str, agent_id: str, token: str) -> tuple[Workload, JwtSvid]:
        workload = self._workloads.get((tenant, agent_id))
        if workload is None:
            raise WorkloadIdentityError("Agent is not registered in this tenant")
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
            raise WorkloadIdentityError("A bounded workload credential is required")
        try:
            svid = self._client.validate_jwt_svid(token, self._gateway_audience, timeout=5.0)
        except PySpiffeError:
            raise WorkloadIdentityError("Workload credential could not be validated") from None
        self._check_credential(svid, workload.spiffe_id, self._gateway_audience)
        return workload, svid

    def authenticate(self, tenant: str, agent_id: str, token: str) -> Workload:
        """Return registration metadata for a validated workload."""
        workload, _ = self._authenticate(tenant, agent_id, token)
        return workload

    def resolve_destination(
        self, tenant: str, agent_id: str, token: str, destination_id: str
    ) -> DestinationCredential:
        """Fetch a credential for the registered destination on behalf of the gateway."""
        workload, agent_svid = self._authenticate(tenant, agent_id, token)
        if destination_id not in workload.destinations:
            raise WorkloadIdentityError("Destination is outside the registered workload scope")
        destination = self._destinations[(tenant, destination_id)]
        try:
            svid = self._client.fetch_jwt_svid(
                {destination.audience}, subject=_spiffe_id(destination.broker_spiffe_id), timeout=5.0
            )
        except PySpiffeError:
            raise WorkloadIdentityError("Destination credential could not be obtained") from None
        if agent_svid.expiry <= time.time():
            raise WorkloadIdentityError("Workload credential expired during destination resolution")
        self._check_credential(svid, destination.broker_spiffe_id, destination.audience)
        return DestinationCredential(destination.audience, svid.expiry, svid.token)
