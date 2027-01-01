"""Verify task postconditions using independently scoped readback sources."""

import hashlib
import json
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .claim_receipts import (
    DEFAULT_MAX_AGE_SECONDS, ClaimVerdict, Observation, Observations, Timestamp, sign_observations, verify_claims,
)
from .task_contract import ContractDocument, ContractModel, Identifier, OutcomeValue


class ReadbackUnavailable(ValueError):
    """The independent reader could not establish current destination state."""


class ReadbackSnapshot(ContractModel):
    source: Identifier
    tenant: Identifier
    resource: Identifier
    observed_at: Timestamp
    fields: dict[Identifier, OutcomeValue]


class ReadbackSource(Protocol):
    def read(self, tenant: str, resource: str, fields: tuple[str, ...]) -> ReadbackSnapshot:
        """Read scoped destination state using independently managed credentials."""


@dataclass(frozen=True)
class TrustedReader:
    source: ReadbackSource
    signing_key: Ed25519PrivateKey = field(repr=False)


@dataclass(frozen=True)
class OutcomeReport:
    verdicts: tuple[ClaimVerdict, ...]
    receipts: dict[str, bytes] = field(repr=False)


def verify_outcomes(
    document: ContractDocument, readers: Mapping[str, TrustedReader], *,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> OutcomeReport:
    """Sign conclusive, in-scope observations and evaluate every task criterion."""
    if type(max_age_seconds) is not int or max_age_seconds <= 0:
        raise ValueError("Readback freshness must be a positive number of seconds")
    contract = document.contract
    groups = defaultdict(list)
    for criterion in contract.required_outcomes:
        groups[(criterion.source, criterion.resource)].append(criterion)

    observations = defaultdict(list)
    observed_at = {}
    for (source_id, resource), criteria in groups.items():
        reader = readers.get(source_id)
        if reader is None:
            continue
        fields = tuple(sorted({criterion.field for criterion in criteria}))
        try:
            snapshot = reader.source.read(contract.tenant, resource, fields)
            captured = datetime.fromisoformat(snapshot.observed_at)
        except ValueError:
            continue
        age = (datetime.now(timezone.utc) - captured).total_seconds()
        if (snapshot.source, snapshot.tenant, snapshot.resource) != (source_id, contract.tenant, resource):
            continue
        if not 0 <= age <= max_age_seconds:
            continue
        bounded_fields = {name: snapshot.fields[name] for name in fields if name in snapshot.fields}
        payload = snapshot.model_dump(mode="json", exclude={"fields"})
        payload["fields"] = bounded_fields
        evidence = hashlib.sha256(json.dumps(payload, sort_keys=True, allow_nan=False).encode()).hexdigest()
        for criterion in criteria:
            if criterion.field in bounded_fields:
                observations[source_id].append(Observation(
                    criterion_id=criterion.id, resource=resource, field=criterion.field,
                    value=bounded_fields[criterion.field], evidence_sha256=evidence,
                ))
                observed_at[source_id] = min(captured, observed_at.get(source_id, captured))

    receipts = {}
    keys = {}
    for source_id, fields in observations.items():
        reader = readers[source_id]
        timestamp = observed_at[source_id].isoformat().replace("+00:00", "Z")
        receipts[source_id] = sign_observations(
            document, source_id, Observations(observed_at=timestamp, observations=tuple(fields)), reader.signing_key,
        )
        keys[source_id] = reader.signing_key.public_key()
    verdicts = verify_claims(document, receipts.values(), keys, max_age_seconds=max_age_seconds)
    return OutcomeReport(tuple(verdicts), receipts)
