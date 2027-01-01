"""Detect release drift using separate approval and runtime observation signatures."""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from .attestation import STATEMENT_TYPE, decode_envelope, sign_statement, verify_statement
from .task_contract import ContractModel, Identifier, SHA256


APPROVED_RELEASE = "https://github.com/IronQuorum/witnesslattice/predicate/approved-agent-release/v1"
RUNTIME_RELEASE = "https://github.com/IronQuorum/witnesslattice/predicate/runtime-release-observation/v1"
ArtifactStatus = Literal["verified", "drift", "unverified"]


class ReleaseScope(ContractModel):
    tenant: Identifier
    agent_id: Identifier
    workload_id: Identifier
    deployment: Identifier


class ReleaseArtifacts(ContractModel):
    runtime_image_sha256: SHA256 | None = None
    model_manifest_sha256: SHA256 | None = None
    instructions_sha256: SHA256 | None = None
    tool_inventory_sha256: SHA256 | None = None


class ApprovedRelease(ContractModel):
    scope: ReleaseScope
    release_id: Identifier
    artifacts: ReleaseArtifacts
    approved_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)

    @model_validator(mode="after")
    def complete_and_current_window(self) -> Self:
        if self.approved_at >= self.expires_at or any(value is None for value in self.artifacts.model_dump().values()):
            raise ValueError("An approved release requires every artifact digest and a positive validity interval")
        return self


class RuntimeReleaseObservation(ContractModel):
    scope: ReleaseScope
    collector: Identifier
    artifacts: ReleaseArtifacts
    observed_at: int = Field(gt=0)


class ReleaseTarget(ContractModel):
    scope: ReleaseScope
    active_release_id: Identifier
    observer: Identifier
    maximum_observation_age: int = Field(default=300, gt=0, le=86_400)


@dataclass(frozen=True)
class ArtifactFinding:
    artifact: str
    status: ArtifactStatus
    approved_sha256: str | None
    observed_sha256: str | None


@dataclass(frozen=True)
class ReleaseReview:
    status: ArtifactStatus
    reason: str
    findings: tuple[ArtifactFinding, ...] = ()


def _subject(scope: ReleaseScope) -> list[dict]:
    data = json.dumps(scope.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return [{"name": "registered-agent-deployment", "digest": {"sha256": hashlib.sha256(data).hexdigest()}}]


def _release_statement(
    predicate_type: str, evidence: ApprovedRelease | RuntimeReleaseObservation, signer: Ed25519PrivateKey,
) -> bytes:
    return sign_statement({
        "_type": STATEMENT_TYPE, "predicateType": predicate_type,
        "subject": _subject(evidence.scope), "predicate": evidence.model_dump(mode="json"),
    }, signer)


def sign_approved_release(evidence: ApprovedRelease, signer: Ed25519PrivateKey) -> bytes:
    """Sign the artifact digests an operator approved for an exact deployment."""
    validated = ApprovedRelease.model_validate(evidence.model_dump(mode="json"))
    return _release_statement(APPROVED_RELEASE, validated, signer)


def sign_runtime_release(evidence: RuntimeReleaseObservation, signer: Ed25519PrivateKey) -> bytes:
    """Sign the artifact digests an independent runtime observer could establish."""
    validated = RuntimeReleaseObservation.model_validate(evidence.model_dump(mode="json"))
    return _release_statement(RUNTIME_RELEASE, validated, signer)


def _release_predicate(receipt: bytes, key: Ed25519PublicKey, scope: ReleaseScope, predicate_type: str) -> dict:
    statement = verify_statement(decode_envelope(receipt), key)
    if (
        statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != predicate_type
        or statement.get("subject") != _subject(scope)
    ):
        raise ValueError("Release receipt is for a different deployment or role")
    return statement["predicate"]


class ReleaseVerifier:
    """Compare a deployment with an independently approved active release."""

    def __init__(self, target: ReleaseTarget, approver: Ed25519PublicKey, observer: Ed25519PublicKey):
        if approver.public_bytes_raw() == observer.public_bytes_raw():
            raise ValueError("Release approval and runtime observation require distinct public keys")
        self._target = target
        self._approver = approver
        self._observer = observer

    def review(self, baseline: bytes | None, observation: bytes | None, *, as_of: int) -> ReleaseReview:
        if type(as_of) is not int or as_of <= 0:
            raise ValueError("Release review requires a positive Unix review timestamp")
        scope = self._target.scope
        if baseline is None:
            return ReleaseReview("unverified", "release_approval_missing")
        try:
            approved = ApprovedRelease.model_validate(_release_predicate(baseline, self._approver, scope, APPROVED_RELEASE))
        except (ValueError, TypeError, KeyError):
            return ReleaseReview("unverified", "release_approval_invalid")
        if approved.scope != scope or approved.release_id != self._target.active_release_id:
            return ReleaseReview("unverified", "release_approval_scope_mismatch")
        if not approved.approved_at <= as_of < approved.expires_at:
            return ReleaseReview("unverified", "release_approval_inactive")
        if observation is None:
            return ReleaseReview("unverified", "runtime_observation_missing")
        try:
            live = RuntimeReleaseObservation.model_validate(_release_predicate(observation, self._observer, scope, RUNTIME_RELEASE))
        except (ValueError, TypeError, KeyError):
            return ReleaseReview("unverified", "runtime_observation_invalid")
        if (live.scope, live.collector) != (scope, self._target.observer):
            return ReleaseReview("unverified", "runtime_observation_scope_mismatch")
        if not approved.approved_at <= live.observed_at <= as_of or as_of - live.observed_at > self._target.maximum_observation_age:
            return ReleaseReview("unverified", "runtime_observation_outside_review_window")
        return _compare_artifacts(approved.artifacts, live.artifacts)


def _compare_artifacts(approved: ReleaseArtifacts, observed: ReleaseArtifacts) -> ReleaseReview:
    accepted = approved.model_dump()
    collected = observed.model_dump()
    findings = []
    for artifact, expected in accepted.items():
        actual = collected[artifact]
        if actual is None:
            status = "unverified"
        elif actual != expected:
            status = "drift"
        else:
            status = "verified"
        findings.append(ArtifactFinding(artifact, status, expected, actual))
    statuses = {item.status for item in findings}
    if "drift" in statuses:
        return ReleaseReview("drift", "runtime_artifact_drift", tuple(findings))
    if "unverified" in statuses:
        return ReleaseReview("unverified", "runtime_artifact_evidence_incomplete", tuple(findings))
    return ReleaseReview("verified", "runtime_artifacts_match_approved_release", tuple(findings))
