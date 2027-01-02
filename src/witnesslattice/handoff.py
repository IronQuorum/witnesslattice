"""Issue and verify scoped handoff receipts outside the agent runtime."""

import hashlib
import time
from collections.abc import Iterable, Sequence
from itertools import islice
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field

from .action import MAX_HANDOFF_DEPTH, ActionRequest, DelegatedAuthority
from .attestation import MAX_ENVELOPE_BYTES, STATEMENT_TYPE, decode_envelope, sign_statement, verify_statement
from .containment import ContainmentLedger, ContainmentUnavailable
from .policy_gateway import GatewayDecision, PolicyGateway
from .task_contract import ActionGrant, ContractDocument, ContractModel, Identifier, SHA256
from .workload_identity import Workload, WorkloadIdentityBroker, WorkloadIdentityError, WorkloadRegistry


HANDOFF_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/agent-handoff/v1"
MAX_HANDOFF_SECONDS = 600
MAX_ARCHIVE_RECEIPTS = 40_000
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024


class HandoffDenied(ValueError):
    """The caller could not establish active delegated authority."""


class HandoffEvidenceMissing(HandoffDenied):
    """The archive did not contain the referenced grant or one of its parents."""


class HandoffRoot(ContractModel):
    agent_id: Identifier
    authority_id: Identifier
    expires_at: int = Field(gt=0)


class HandoffAction(ContractModel):
    destination: Identifier
    grant: ActionGrant

    @property
    def scope(self) -> tuple[str, ...]:
        return self.destination, *self.grant.scope


class HandoffGrant(ContractModel):
    handoff_id: Identifier
    parent_sha256: SHA256 | None
    tenant: Identifier
    run_id: Identifier
    issuer: Identifier
    issuer_spiffe_id: Identifier
    recipient: Identifier
    recipient_spiffe_id: Identifier
    actions: tuple[HandoffAction, ...] = Field(strict=False, min_length=1, max_length=64)
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)


class HandoffVerifier:
    """Verify lineage with a pinned authority key and the current workload registry."""

    def __init__(
        self, document: ContractDocument, root: HandoffRoot, registry: WorkloadRegistry,
        identity: WorkloadIdentityBroker, key: Ed25519PublicKey,
    ):
        self.document = document
        self.root = root
        self.key = key
        self._identity = identity
        self._workloads = {(w.tenant, w.agent_id): w for w in registry.workloads}
        self._contract_actions = {grant.scope: grant for grant in document.contract.allowed_actions}

    def workload(self, agent_id: str) -> Workload:
        item = self._workloads.get((self.document.contract.tenant, agent_id))
        if item is None:
            raise HandoffDenied("Handoff participant is outside the registered tenant")
        return item

    def authenticate(self, agent_id: str, token: str) -> Workload:
        expected = self.workload(agent_id)
        try:
            active = self._identity.authenticate(expected.tenant, agent_id, token)
        except WorkloadIdentityError:
            raise HandoffDenied("Handoff participant could not be authenticated") from None
        if active != expected:
            raise HandoffDenied("Authenticated workload differs from the handoff registry")
        return active

    def check_record(
        self, grant: HandoffGrant, parent: HandoffGrant | None, parent_sha: str | None, now: float,
    ) -> None:
        contract = self.document.contract
        issuer = self.workload(grant.issuer)
        recipient = self.workload(grant.recipient)
        expected_issuer = parent.recipient if parent is not None else self.root.agent_id
        parent_expiry = parent.expires_at if parent is not None else self.root.expires_at
        if (
            (grant.tenant, grant.run_id) != (contract.tenant, contract.run_id)
            or grant.issuer != expected_issuer or grant.issuer == grant.recipient
            or grant.issuer_spiffe_id != issuer.spiffe_id or grant.recipient_spiffe_id != recipient.spiffe_id
            or grant.parent_sha256 != parent_sha or grant.expires_at > parent_expiry
            or (parent is not None and grant.issued_at < parent.issued_at)
            or not grant.issued_at <= now < grant.expires_at
            or grant.expires_at - grant.issued_at > MAX_HANDOFF_SECONDS
        ):
            raise HandoffDenied("Handoff identity, lineage, or lifetime does not match")

        parent_actions = {item.scope: item for item in parent.actions} if parent is not None else None
        if len({item.scope for item in grant.actions}) != len(grant.actions):
            raise HandoffDenied("Handoff action scope must be unique")
        for item in grant.actions:
            approved = self._contract_actions.get(item.grant.scope)
            if (
                approved != item.grant or item.destination not in issuer.destinations
                or item.destination not in recipient.destinations
                or (parent_actions is not None and parent_actions.get(item.scope) != item)
            ):
                raise HandoffDenied("Handoff exceeds the approved action, destination, or approval scope")

    def _read_grant(self, receipt: bytes) -> HandoffGrant:
        try:
            envelope = decode_envelope(receipt)
            if envelope.key_id != self.root.authority_id:
                raise HandoffDenied("Unexpected handoff authority")
            statement = verify_statement(envelope, self.key)
            if (
                statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != HANDOFF_PREDICATE_TYPE
                or statement.get("subject") != self.subject()
            ):
                raise HandoffDenied("Handoff receipt belongs to a different task contract")
            return HandoffGrant.model_validate(statement["predicate"])
        except HandoffDenied:
            raise
        except (ValueError, TypeError, KeyError):
            raise HandoffDenied("Handoff receipt could not be verified") from None

    def _check_chain(self, grants: Iterable[tuple[HandoffGrant, str]], now: float) -> tuple[HandoffGrant, ...]:
        previous, previous_sha = None, None
        seen = set()
        lineage = []
        for current, digest in grants:
            self.check_record(current, previous, previous_sha, now)
            if current.handoff_id in seen:
                raise HandoffDenied("Repeated handoff in the lineage")
            seen.add(current.handoff_id)
            lineage.append(current)
            previous, previous_sha = current, digest
        return tuple(lineage)

    def _verify_lineage(self, receipts: Sequence[bytes]) -> tuple[HandoffGrant, ...]:
        if len(receipts) > MAX_HANDOFF_DEPTH:
            raise HandoffDenied("Handoff lineage exceeds the maximum depth")
        grants = ((self._read_grant(receipt), hashlib.sha256(receipt).hexdigest()) for receipt in receipts)
        return self._check_chain(grants, time.time())

    def verify_chain(self, receipts: Sequence[bytes]) -> HandoffGrant | None:
        lineage = self._verify_lineage(receipts)
        return lineage[-1] if lineage else None

    def subject(self) -> list[dict]:
        return [{"name": "task-contract", "digest": {"sha256": self.document.sha256}}]

    def authorize_action(
        self, gate: PolicyGateway, receipts: Sequence[bytes], action: ActionRequest, token: str, *,
        arguments: bytes | None = None, approval_receipt: bytes | None = None,
    ) -> GatewayDecision:
        """Check the exact delegated action before the independent policy gate."""
        chain = tuple(receipts)
        lineage = self._verify_lineage(chain)
        leaf = lineage[-1] if lineage else None
        authenticated = self.authenticate(action.agent_id, token)
        if leaf is None or (leaf.recipient, leaf.recipient_spiffe_id) != (authenticated.agent_id, authenticated.spiffe_id):
            raise HandoffDenied("Calling workload is outside the active handoff")
        proposed = (action.destination, action.tool, action.operation, action.resource)
        if not any(item.scope == proposed for item in leaf.actions):
            raise HandoffDenied("Action is outside the active handoff scope")
        authority = DelegatedAuthority(
            receipt_sha256=hashlib.sha256(chain[-1]).hexdigest(),
            recipient_spiffe_id=leaf.recipient_spiffe_id, expires_at=leaf.expires_at,
            handoff_ids=tuple(grant.handoff_id for grant in lineage),
        )
        return gate.authorize(
            self.document, action, token, arguments=arguments, approval_receipt=approval_receipt, delegation=authority,
        )


class HandoffIssuer:
    """Sign narrower grants using the gateway-held authority key."""

    def __init__(
        self, verifier: HandoffVerifier, signing_key: Ed25519PrivateKey, *, containment: ContainmentLedger | None = None,
    ):
        if signing_key.public_key().public_bytes_raw() != verifier.key.public_bytes_raw():
            raise ValueError("Handoff signing key differs from the trusted authority")
        self._verifier = verifier
        self._signing_key = signing_key
        self._containment = containment

    def issue(
        self, issuer: str, token: str, recipient: str, actions: Sequence[HandoffAction], *,
        expires_at: int, parent_receipts: Sequence[bytes] = (),
    ) -> bytes:
        verifier = self._verifier
        chain = tuple(parent_receipts)
        if len(chain) >= MAX_HANDOFF_DEPTH:
            raise HandoffDenied("Child would exceed the maximum handoff depth")
        lineage = verifier._verify_lineage(chain)
        parent = lineage[-1] if lineage else None
        sender = verifier.authenticate(issuer, token)
        receiver = verifier.workload(recipient)
        parent_sha = hashlib.sha256(chain[-1]).hexdigest() if chain else None
        now = time.time()
        record = HandoffGrant(
            handoff_id=uuid4().hex, parent_sha256=parent_sha,
            tenant=verifier.document.contract.tenant, run_id=verifier.document.contract.run_id,
            issuer=issuer, issuer_spiffe_id=sender.spiffe_id, recipient=recipient, recipient_spiffe_id=receiver.spiffe_id,
            actions=tuple(actions), issued_at=int(now), expires_at=expires_at,
        )
        verifier.check_record(record, parent, parent_sha, now)
        if self._containment is not None:
            try:
                blocked = self._containment.blocked_reason(
                    verifier.document, tuple(grant.handoff_id for grant in lineage),
                )
            except ContainmentUnavailable:
                raise HandoffDenied("containment_state_unavailable") from None
            if blocked is not None:
                raise HandoffDenied(blocked)
            verifier.check_record(record, parent, parent_sha, time.time())
        receipt = sign_statement({
            "_type": STATEMENT_TYPE, "subject": verifier.subject(), "predicateType": HANDOFF_PREDICATE_TYPE,
            "predicate": record.model_dump(mode="json"),
        }, self._signing_key, key_id=verifier.root.authority_id)
        if len(receipt) > MAX_ENVELOPE_BYTES:
            raise HandoffDenied("Handoff receipt exceeds the size limit")
        return receipt


class HandoffArchive:
    """Index signed grant evidence for historical review with archived trust configuration."""

    def __init__(self, verifier: HandoffVerifier, receipts: Iterable[bytes]):
        self.verifier = verifier
        self.root_workload = verifier.workload(verifier.root.agent_id)
        self.rejected_receipts = 0
        self._grants: dict[str, HandoffGrant] = {}
        self._invalid: set[str] = set()
        total_bytes = 0
        for count, receipt in enumerate(islice(receipts, MAX_ARCHIVE_RECEIPTS + 1), start=1):
            if count > MAX_ARCHIVE_RECEIPTS:
                raise ValueError("Handoff archive exceeds the receipt limit")
            if not isinstance(receipt, bytes):
                self.rejected_receipts += 1
                continue
            total_bytes += len(receipt)
            if total_bytes > MAX_ARCHIVE_BYTES:
                raise ValueError("Handoff archive exceeds the evidence size limit")
            digest = hashlib.sha256(receipt).hexdigest()
            if digest in self._grants:
                continue
            try:
                self._grants[digest] = verifier._read_grant(receipt)
            except HandoffDenied:
                self.rejected_receipts += 1
                self._invalid.add(digest)

    def verify_lineage(self, leaf_sha256: str, *, recorded_at: float) -> HandoffGrant:
        """Check a historical chain at the timestamp recorded by the independent gateway."""
        if not leaf_sha256 or not recorded_at > 0:
            raise HandoffDenied("Historical handoff requires a receipt digest and recorded authorization time")
        grants = []
        digest = leaf_sha256
        while digest is not None:
            if len(grants) >= MAX_HANDOFF_DEPTH:
                raise HandoffDenied("Archived handoff lineage exceeds the maximum depth")
            grant = self._grants.get(digest)
            if grant is None:
                if digest in self._invalid:
                    raise HandoffDenied("Archived handoff receipt did not verify")
                raise HandoffEvidenceMissing("Archived handoff or parent evidence is missing")
            grants.append((grant, digest))
            digest = grant.parent_sha256
        self.verifier._check_chain(reversed(grants), recorded_at)
        return grants[0][0]
