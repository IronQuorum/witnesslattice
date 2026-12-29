"""Schema and exact action matching for a proposed AI task."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .json_fields import unique_fields


MAX_CONTRACT_BYTES = 64 * 1024
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@+=,-]{0,255}$")]
SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
OutcomeValue = str | bool | int | float | None


class ContractModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, allow_inf_nan=False, hide_input_in_errors=True
    )


class ActionGrant(ContractModel):
    tool: Identifier
    operation: Identifier
    resource: Identifier
    requires_approval: bool = True

    @property
    def scope(self) -> tuple[str, str, str]:
        return self.tool, self.operation, self.resource


class OutcomeCriterion(ContractModel):
    id: Identifier
    source: Identifier
    resource: Identifier
    field: Identifier
    equals: OutcomeValue


class TaskContract(ContractModel):
    version: Literal["witnesslattice.task/v1"]
    tenant: Identifier
    run_id: Identifier
    requester: Identifier
    request_sha256: SHA256
    policy_sha256: SHA256
    # JSON arrays become immutable tuples while their elements remain strictly typed.
    allowed_actions: tuple[ActionGrant, ...] = Field(strict=False, max_length=128)
    required_outcomes: tuple[OutcomeCriterion, ...] = Field(
        strict=False, min_length=1, max_length=128
    )

    @model_validator(mode="after")
    def unique_actions_and_outcomes(self) -> Self:
        if len({grant.scope for grant in self.allowed_actions}) != len(self.allowed_actions):
            raise ValueError("Duplicate action scope in task contract")
        if len({outcome.id for outcome in self.required_outcomes}) != len(self.required_outcomes):
            raise ValueError("Duplicate outcome ID in task contract")
        return self

    def match_action(self, tool: str, operation: str, resource: str) -> ActionGrant:
        """Find the exact scope and return its approval requirement."""
        scope = (tool, operation, resource)
        for grant in self.allowed_actions:
            if grant.scope == scope:
                return grant
        raise ValueError("Action is outside the task contract scope")


@dataclass(frozen=True)
class ContractDocument:
    contract: TaskContract
    sha256: str


def parse_contract(document: bytes) -> TaskContract:
    """Parse a bounded UTF-8 JSON contract without coercing its field types."""
    if len(document) > MAX_CONTRACT_BYTES:
        raise ValueError("Task contract is too large")
    try:
        record = json.loads(document.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("Task contract must contain valid UTF-8 JSON") from error
    return TaskContract.model_validate(record)


def load_contract_document(path: Path) -> ContractDocument:
    with path.open("rb") as source:
        data = source.read(MAX_CONTRACT_BYTES + 1)
    return ContractDocument(parse_contract(data), hashlib.sha256(data).hexdigest())


def load_contract(path: Path) -> TaskContract:
    return load_contract_document(path).contract
