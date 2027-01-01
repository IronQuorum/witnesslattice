"""Exact actions evaluated by the independent gateway."""

from pydantic import Field

from .task_contract import ContractModel, Identifier, SHA256


class ActionRequest(ContractModel):
    agent_id: Identifier
    destination: Identifier
    tool: Identifier
    operation: Identifier
    resource: Identifier


class DelegatedAuthority(ContractModel):
    receipt_sha256: SHA256
    recipient_spiffe_id: Identifier
    expires_at: int = Field(gt=0)
