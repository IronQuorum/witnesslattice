"""Exact actions evaluated by the independent gateway."""

from pydantic import Field

from .task_contract import ContractModel, Identifier, SHA256


MAX_HANDOFF_DEPTH = 8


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
    handoff_ids: tuple[Identifier, ...] = Field(strict=False, min_length=1, max_length=MAX_HANDOFF_DEPTH)
