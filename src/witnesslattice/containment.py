"""Persist independently administered stops for task runs and handoff grants."""

import sqlite3
import time
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from .sqlite_ledger import ensure_database, write_transaction
from .task_contract import ContractDocument, ContractModel, Identifier, SHA256


class ContainmentUnavailable(ValueError):
    """The gateway could not establish current containment state."""


class ContainmentEvent(ContractModel):
    tenant: Identifier
    run_id: Identifier
    contract_sha256: SHA256
    kind: Literal["run", "handoff"]
    handoff_id: Identifier | None
    operator: Identifier
    recorded_at: int = Field(gt=0)

    @model_validator(mode="after")
    def validate_target(self):
        if (self.kind == "handoff") != (self.handoff_id is not None):
            raise ValueError("Handoff revocation requires the signed grant identifier")
        return self


class ContainmentLedger:
    """Use a local operator-owned journal independent of the workload runtime."""

    def __init__(self, database: Path, *, create: bool = True):
        self._database = database
        self._read_uri = database.absolute().as_uri() + "?mode=ro"
        if not create:
            try:
                with closing(self._read_connection()) as connection:
                    connection.execute(
                        "SELECT tenant, run_id, contract_sha256, kind, handoff_id, operator, recorded_at "
                        "FROM containment_events LIMIT 0"
                    )
            except sqlite3.Error:
                raise ContainmentUnavailable("An existing containment journal is required") from None
            return
        ensure_database(database)
        with write_transaction(database) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS containment_events (
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    contract_sha256 TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    handoff_id TEXT NOT NULL,
                    operator TEXT NOT NULL,
                    recorded_at INTEGER NOT NULL,
                    PRIMARY KEY (tenant, run_id, kind, handoff_id)
                )
                """
            )

    def _read_connection(self) -> sqlite3.Connection:
        return sqlite3.connect(self._read_uri, uri=True, timeout=5.0)

    def _record(
        self, document: ContractDocument, kind: Literal["run", "handoff"], handoff_id: str | None, operator: str,
    ) -> None:
        event = ContainmentEvent(
            tenant=document.contract.tenant, run_id=document.contract.run_id, contract_sha256=document.sha256,
            kind=kind, handoff_id=handoff_id, operator=operator, recorded_at=int(time.time()),
        )
        try:
            with write_transaction(self._database, require_existing=True) as connection:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO containment_events (
                        tenant, run_id, contract_sha256, kind, handoff_id, operator, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event.tenant, event.run_id, event.contract_sha256, event.kind, event.handoff_id or "",
                     event.operator, event.recorded_at),
                )
        except sqlite3.Error:
            raise ContainmentUnavailable("Containment event could not be recorded") from None

    def suspend_run(self, document: ContractDocument, *, operator: str) -> None:
        """Suspend new protected operations for the exact tenant and root run."""
        self._record(document, "run", None, operator)

    def revoke_handoff(self, document: ContractDocument, handoff_id: str, *, operator: str) -> None:
        """Revoke a signed grant and any authorization relying on it as an ancestor."""
        self._record(document, "handoff", handoff_id, operator)

    def blocked_reason(self, document: ContractDocument, handoff_ids: Sequence[str] = ()) -> str | None:
        """Look up a suspension or any revoked ancestor in the current signed lineage."""
        markers = ", ".join("?" for _ in handoff_ids) or "NULL"
        try:
            with closing(self._read_connection()) as connection:
                row = connection.execute(
                    f"""
                    SELECT kind FROM containment_events
                    WHERE tenant = ? AND run_id = ? AND (kind = 'run' OR handoff_id IN ({markers}))
                    ORDER BY CASE kind WHEN 'run' THEN 0 ELSE 1 END
                    LIMIT 1
                    """,
                    (document.contract.tenant, document.contract.run_id, *handoff_ids),
                ).fetchone()
        except sqlite3.Error:
            raise ContainmentUnavailable("Containment journal could not be read") from None
        if row is None:
            return None
        return "root_run_suspended" if row[0] == "run" else "handoff_revoked"
