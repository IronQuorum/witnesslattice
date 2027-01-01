"""Exact actions evaluated by the independent gateway."""

from .task_contract import ContractModel, Identifier


class ActionRequest(ContractModel):
    agent_id: Identifier
    destination: Identifier
    tool: Identifier
    operation: Identifier
    resource: Identifier
