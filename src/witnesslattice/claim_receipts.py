"""Portable in-toto receipts for observations bound to an exact task contract."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, StringConstraints, field_validator

from .attestation import (
    MAX_ENVELOPE_BYTES,
    STATEMENT_TYPE,
    VerificationError,
    decode_envelope,
    sign_statement,
    verify_statement,
)
from .json_fields import unique_fields
from .task_contract import (
    SHA256,
    ContractDocument,
    ContractModel,
    Identifier,
    OutcomeCriterion,
    OutcomeValue,
)


CLAIMS_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/task-claims/v1"
DEFAULT_MAX_AGE_SECONDS = 300
MAX_RECEIPTS = 128
Timestamp = Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")]


class Observation(ContractModel):
    criterion_id: Identifier
    resource: Identifier
    field: Identifier
    value: OutcomeValue
    evidence_sha256: SHA256


class Observations(ContractModel):
    observed_at: Timestamp
    observations: tuple[Observation, ...] = Field(strict=False, min_length=1, max_length=128)

    @field_validator("observed_at")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        datetime.fromisoformat(value)
        return value


class ClaimsPredicate(Observations):
    tenant: Identifier
    run_id: Identifier
    source: Identifier
    contract_sha256: SHA256


@dataclass(frozen=True)
class ClaimVerdict:
    criterion_id: str
    verdict: Literal["verified", "failed", "unverified"]
    source: str
    evidence_sha256: str | None


def load_observations(path: Path) -> Observations:
    with path.open("rb") as source:
        data = source.read(MAX_ENVELOPE_BYTES + 1)
    if len(data) > MAX_ENVELOPE_BYTES:
        raise ValueError("Observation document is too large")
    try:
        payload = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("Observation document must contain valid UTF-8 JSON") from error
    return Observations.model_validate(payload)


def _contract_subject(document: ContractDocument) -> list[dict]:
    return [{"name": "task-contract", "digest": {"sha256": document.sha256}}]


def _check_observation_scope(
    predicate: ClaimsPredicate, criteria: Mapping[str, OutcomeCriterion]
) -> None:
    seen = set()
    for observed in predicate.observations:
        criterion = criteria.get(observed.criterion_id)
        if criterion is None or (
            predicate.source, observed.resource, observed.field
        ) != (criterion.source, criterion.resource, criterion.field):
            raise VerificationError("Observation is outside the expected criterion scope")
        if observed.criterion_id in seen:
            raise VerificationError("Duplicate observation for a required criterion")
        seen.add(observed.criterion_id)


def sign_observations(
    document: ContractDocument,
    source: str,
    observations: Observations,
    private_key: Ed25519PrivateKey,
) -> bytes:
    contract = document.contract
    predicate = ClaimsPredicate(
        **observations.model_dump(),
        tenant=contract.tenant,
        run_id=contract.run_id,
        source=source,
        contract_sha256=document.sha256,
    )
    _check_observation_scope(predicate, {item.id: item for item in contract.required_outcomes})
    envelope = sign_statement({
        "_type": STATEMENT_TYPE,
        "subject": _contract_subject(document),
        "predicateType": CLAIMS_PREDICATE_TYPE,
        "predicate": predicate.model_dump(),
    }, private_key, key_id=source)
    if len(envelope) > MAX_ENVELOPE_BYTES:
        raise VerificationError("Signed observations exceed the attestation size limit")
    return envelope


def _verified_observations(
    receipt: bytes,
    document: ContractDocument,
    trusted_sources: Mapping[str, Ed25519PublicKey],
    now: datetime,
    max_age_seconds: int,
) -> ClaimsPredicate:
    envelope = decode_envelope(receipt)
    source = envelope.key_id
    if not isinstance(source, str) or source not in trusted_sources:
        raise VerificationError("Receipt source has no trusted key")
    statement = verify_statement(envelope, trusted_sources[source])
    if (
        statement.get("_type") != STATEMENT_TYPE
        or statement.get("predicateType") != CLAIMS_PREDICATE_TYPE
        or statement.get("subject") != _contract_subject(document)
    ):
        raise VerificationError("Receipt does not match the expected task contract")
    predicate = ClaimsPredicate.model_validate(statement.get("predicate"))
    if (
        predicate.source,
        predicate.tenant,
        predicate.run_id,
        predicate.contract_sha256,
    ) != (source, document.contract.tenant, document.contract.run_id, document.sha256):
        raise VerificationError("Receipt binding does not match the contract and trusted source")
    age = (now - datetime.fromisoformat(predicate.observed_at)).total_seconds()
    if age < 0 or age > max_age_seconds:
        raise VerificationError("Observation timestamp is outside the accepted freshness window")
    return predicate


def verify_claims(
    document: ContractDocument,
    receipts: Iterable[bytes],
    trusted_sources: Mapping[str, Ed25519PublicKey],
    *,
    now: datetime | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> list[ClaimVerdict]:
    """Check signed source observations and assess each required outcome."""
    now = datetime.now(UTC) if now is None else now
    if now.utcoffset() is None or max_age_seconds <= 0:
        raise ValueError("Verification requires a timezone-aware clock and a positive maximum age")
    criteria = {item.id: item for item in document.contract.required_outcomes}
    verified: dict[str, Observation] = {}
    for count, receipt in enumerate(receipts, start=1):
        if count > MAX_RECEIPTS:
            raise VerificationError("Too many observation receipts")
        predicate = _verified_observations(receipt, document, trusted_sources, now, max_age_seconds)
        _check_observation_scope(predicate, criteria)
        for observed in predicate.observations:
            if observed.criterion_id in verified:
                raise VerificationError("Duplicate observation across receipts")
            verified[observed.criterion_id] = observed

    verdicts = []
    for identifier, criterion in criteria.items():
        observation = verified.get(identifier)
        if observation is None:
            verdicts.append(ClaimVerdict(identifier, "unverified", criterion.source, None))
            continue
        matches = type(observation.value) is type(criterion.equals) and observation.value == criterion.equals
        verdicts.append(ClaimVerdict(
            identifier, "verified" if matches else "failed", criterion.source, observation.evidence_sha256
        ))
    return verdicts
