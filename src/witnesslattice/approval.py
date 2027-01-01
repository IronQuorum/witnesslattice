"""Bind a trusted human approval to the exact action and argument bytes."""

import hashlib
import time
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from .action import ActionRequest
from .attestation import STATEMENT_TYPE, VerificationError, decode_envelope, sign_statement, verify_statement
from .task_contract import ContractDocument, ContractModel, Identifier, SHA256


APPROVAL_PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/operation-approval/v1"
MAX_APPROVAL_SECONDS = 15 * 60
MAX_APPROVAL_ARGUMENT_BYTES = 64 * 1024


class ApprovalDenied(ValueError):
    """The current operation lacks a valid trusted human approval."""


class OperationApproval(ContractModel):
    approval_id: Identifier
    approver: Identifier
    tenant: Identifier
    run_id: Identifier
    action: ActionRequest
    arguments_sha256: SHA256
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)

    @model_validator(mode="after")
    def check_lifetime(self):
        if not 0 < self.expires_at - self.issued_at <= MAX_APPROVAL_SECONDS:
            raise ValueError("Approval must expire within fifteen minutes of issuance")
        return self


def _argument_digest(arguments: bytes) -> str:
    if len(arguments) > MAX_APPROVAL_ARGUMENT_BYTES:
        raise ApprovalDenied("Operation arguments exceed the approval profile limit")
    return hashlib.sha256(arguments).hexdigest()


def _contract_subject(document: ContractDocument) -> list[dict]:
    return [{"name": "task-contract", "digest": {"sha256": document.sha256}}]


def sign_approval(
    document: ContractDocument, action: ActionRequest, arguments: bytes, *,
    approval_id: str, approver: str, expires_at: int, private_key: Ed25519PrivateKey,
) -> bytes:
    contract = document.contract
    contract.match_action(action.tool, action.operation, action.resource)
    approval = OperationApproval(
        approval_id=approval_id, approver=approver, tenant=contract.tenant, run_id=contract.run_id,
        action=action, arguments_sha256=_argument_digest(arguments),
        issued_at=int(time.time()), expires_at=expires_at,
    )
    return sign_statement({
        "_type": STATEMENT_TYPE,
        "subject": _contract_subject(document),
        "predicateType": APPROVAL_PREDICATE_TYPE,
        "predicate": approval.model_dump(mode="json"),
    }, private_key, key_id=approver)


def verify_approval(
    document: ContractDocument, action: ActionRequest, arguments: bytes, receipt: bytes,
    trusted_approvers: Mapping[tuple[str, str], Ed25519PublicKey],
) -> OperationApproval:
    """Verify the signature, operation binding, current lifetime, and tenant trust."""
    contract = document.contract
    argument_digest = _argument_digest(arguments)
    try:
        envelope = decode_envelope(receipt)
        if not isinstance(envelope.key_id, str):
            raise ApprovalDenied("Approval has no trusted approver")
        key = trusted_approvers.get((contract.tenant, envelope.key_id))
        if key is None:
            raise ApprovalDenied("Approval has no trusted approver")
        statement = verify_statement(envelope, key)
        if (
            statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != APPROVAL_PREDICATE_TYPE
            or statement.get("subject") != _contract_subject(document)
        ):
            raise ApprovalDenied("Approval is bound to a different task contract")
        approval = OperationApproval.model_validate(statement.get("predicate"))
    except ApprovalDenied:
        raise
    except (VerificationError, ValueError):
        raise ApprovalDenied("Approval receipt could not be verified") from None
    if (
        approval.approver != envelope.key_id or (approval.tenant, approval.run_id) != (contract.tenant, contract.run_id)
        or approval.action != action or approval.arguments_sha256 != argument_digest
    ):
        raise ApprovalDenied("Approval does not authorize this operation")
    if not approval.issued_at <= time.time() < approval.expires_at:
        raise ApprovalDenied("Approval is expired or not yet effective")
    return approval
