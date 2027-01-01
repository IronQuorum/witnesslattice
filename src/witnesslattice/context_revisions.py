"""Store immutable context revisions under the gateway's task and workspace."""

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self

from pydantic import Field, model_validator

from .sqlite_ledger import ensure_database, write_transaction
from .task_contract import ContractDocument, ContractModel, Identifier, SHA256


MAX_CONTEXT_BYTES = 1024 * 1024
MAX_CONTEXT_REVISIONS = 256


class ContextConflict(ValueError):
    """The requested revision or workspace conflicts with stored context."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ContextScope(ContractModel):
    tenant: Identifier
    run_id: Identifier
    contract_sha256: SHA256
    workspace: Identifier


class ContextIntent(ContractModel):
    workspace: Identifier
    name: Identifier
    expected_version: int = Field(ge=0, lt=MAX_CONTEXT_REVISIONS)
    expected_payload_sha256: SHA256 | None = None
    source_sha256: SHA256
    payload_sha256: SHA256

    @model_validator(mode="after")
    def paired_parent(self) -> Self:
        if (self.expected_version == 0) != (self.expected_payload_sha256 is None):
            raise ValueError("Context updates must identify the exact prior version and digest")
        return self

    def canonical_bytes(self) -> bytes:
        return _canonical(self.model_dump(mode="json"))


class ContextReference(ContractModel):
    scope: ContextScope
    name: Identifier
    version: int = Field(ge=1, le=MAX_CONTEXT_REVISIONS)
    payload_sha256: SHA256

    def canonical_bytes(self) -> bytes:
        return _canonical(self.model_dump(mode="json"))


class ContextProvenance(ContractModel):
    writer_workload: Identifier
    source_sha256: SHA256
    decision_sha256: SHA256


@dataclass(frozen=True)
class ContextRevision:
    reference: ContextReference
    provenance: ContextProvenance
    payload: bytes = field(repr=False)


class ContextRevisionStore:
    """Append revisions in a workspace mapped to one gateway-held task contract."""

    def __init__(self, database: Path, document: ContractDocument, workspace: str):
        self._scope = ContextScope(
            tenant=document.contract.tenant, run_id=document.contract.run_id,
            contract_sha256=document.sha256, workspace=workspace,
        )
        self._database = database
        self._key = self.scope.tenant, self.scope.run_id, self.scope.workspace
        ensure_database(database)
        with write_transaction(database) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS context_workspaces (
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    contract_sha256 TEXT NOT NULL,
                    PRIMARY KEY (tenant, run_id, workspace)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS context_revisions (
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    workspace TEXT NOT NULL,
                    name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    payload BLOB NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    intent_sha256 TEXT NOT NULL,
                    writer_workload TEXT NOT NULL,
                    source_sha256 TEXT NOT NULL,
                    decision_sha256 TEXT NOT NULL,
                    PRIMARY KEY (tenant, run_id, workspace, name, version),
                    UNIQUE (tenant, run_id, workspace, decision_sha256)
                )
                """
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO context_workspaces (tenant, run_id, workspace, contract_sha256)
                VALUES (?, ?, ?, ?)
                """,
                (*self._key, self.scope.contract_sha256),
            )
            active = connection.execute(
                "SELECT contract_sha256 FROM context_workspaces WHERE tenant = ? AND run_id = ? AND workspace = ?",
                self._key,
            ).fetchone()
            if active["contract_sha256"] != self.scope.contract_sha256:
                raise ContextConflict("Workspace already has a different task contract")

    @property
    def scope(self) -> ContextScope:
        return self._scope

    def _revision(self, row: sqlite3.Row) -> ContextRevision:
        payload = row["payload"]
        if not isinstance(payload, bytes) or len(payload) > MAX_CONTEXT_BYTES or (
            hashlib.sha256(payload).hexdigest() != row["payload_sha256"]
        ):
            raise ContextConflict("Stored context does not match its payload digest")
        return ContextRevision(
            ContextReference(scope=self.scope, name=row["name"], version=row["version"], payload_sha256=row["payload_sha256"]),
            ContextProvenance(
                writer_workload=row["writer_workload"], source_sha256=row["source_sha256"], decision_sha256=row["decision_sha256"],
            ), payload,
        )

    def publish(
        self, intent: ContextIntent, provenance: ContextProvenance, payload: bytes, *, valid_until: float | None = None,
    ) -> ContextReference:
        """Commit one gateway-authorized revision without replacing existing bytes."""
        if (intent.workspace, intent.source_sha256) != (self.scope.workspace, provenance.source_sha256):
            raise ContextConflict("Context write refers to a different workspace or source")
        if not isinstance(payload, bytes) or len(payload) > MAX_CONTEXT_BYTES or (
            hashlib.sha256(payload).hexdigest() != intent.payload_sha256
        ):
            raise ContextConflict("Context payload does not match the proposed revision")
        intent_sha256 = hashlib.sha256(intent.canonical_bytes()).hexdigest()
        with write_transaction(self._database) as connection:
            if valid_until is not None and time.time() >= valid_until:
                raise ContextConflict("Context write authorization expired")
            existing = connection.execute(
                """
                SELECT * FROM context_revisions
                WHERE tenant = ? AND run_id = ? AND workspace = ? AND decision_sha256 = ?
                """,
                (*self._key, provenance.decision_sha256),
            ).fetchone()
            if existing is not None:
                revision = self._revision(existing)
                if existing["intent_sha256"] != intent_sha256 or revision.provenance != provenance:
                    raise ContextConflict("Decision was used for a different context revision")
                return revision.reference
            current = connection.execute(
                """
                SELECT version, payload_sha256 FROM context_revisions
                WHERE tenant = ? AND run_id = ? AND workspace = ? AND name = ?
                ORDER BY version DESC LIMIT 1
                """,
                (*self._key, intent.name),
            ).fetchone()
            parent = (current["version"], current["payload_sha256"]) if current is not None else (0, None)
            if parent != (intent.expected_version, intent.expected_payload_sha256):
                raise ContextConflict("Context write does not match the current version")
            if valid_until is not None and time.time() >= valid_until:
                raise ContextConflict("Context write authorization expired")
            version = intent.expected_version + 1
            connection.execute(
                """
                INSERT INTO context_revisions (tenant, run_id, workspace, name, version, payload, payload_sha256,
                                               intent_sha256, writer_workload, source_sha256, decision_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (*self._key, intent.name, version, payload, intent.payload_sha256, intent_sha256,
                 provenance.writer_workload, provenance.source_sha256, provenance.decision_sha256),
            )
            return ContextReference(scope=self.scope, name=intent.name, version=version, payload_sha256=intent.payload_sha256)

    def read(self, reference: ContextReference) -> ContextRevision:
        """Read the exact referenced version and verify the stored payload digest."""
        if reference.scope != self.scope:
            raise ContextConflict("Context reference is for a different workspace or task")
        with closing(sqlite3.connect(self._database, timeout=5.0)) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                """
                SELECT * FROM context_revisions
                WHERE tenant = ? AND run_id = ? AND workspace = ? AND name = ? AND version = ?
                """,
                (*self._key, reference.name, reference.version),
            ).fetchone()
        if row is None or row["payload_sha256"] != reference.payload_sha256:
            raise ContextConflict("Exact context reference is unavailable")
        return self._revision(row)
