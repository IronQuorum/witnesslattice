"""Durable, single-node operation reservations for protected writes."""

import hashlib
import json
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import Field

from .action import ActionRequest
from .task_contract import ContractModel, Identifier, SHA256


State = Literal["pending", "applied", "rolled_back", "unresolved"]
MAX_READBACK_AGE_SECONDS = 300


class OperationConflict(ValueError):
    """The requested operation transition conflicts with durable state."""


class OperationIntent(ContractModel):
    tenant: Identifier
    operation_key: Identifier
    run_id: Identifier
    contract_sha256: SHA256
    action: ActionRequest
    arguments_sha256: SHA256
    approver: Identifier
    approval_id: Identifier

    @property
    def sha256(self) -> str:
        payload = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(payload).hexdigest()

    @property
    def destination_key(self) -> str:
        payload = json.dumps((self.tenant, self.action.destination, self.operation_key)).encode()
        return hashlib.sha256(payload).hexdigest()


class OperationReadback(ContractModel):
    tenant: Identifier
    operation_key: Identifier
    intent_sha256: SHA256
    status: Literal["applied", "rolled_back", "absent", "unavailable"]
    evidence_sha256: SHA256
    observed_at: float = Field(gt=0)


@dataclass(frozen=True)
class Reservation:
    state: State
    evidence_sha256: str | None = None
    attempt_token: str | None = field(default=None, repr=False)


class OperationLedger:
    """Persist operation state before dispatch and require readback to retry."""

    def __init__(
        self, database: Path, *, clock: Callable[[], float] = time.time,
        lease_seconds: int = 60, max_attempts: int = 2,
    ):
        if type(lease_seconds) is not int or lease_seconds <= 0 or type(max_attempts) is not int or max_attempts <= 0:
            raise ValueError("Operation lease and attempt limit must be positive integers")
        self._database = database
        self._clock = clock
        self._lease_seconds = lease_seconds
        self._max_attempts = max_attempts
        try:
            fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            os.close(fd)
        except FileExistsError:
            if not stat.S_ISREG(database.lstat().st_mode):
                raise ValueError("Operation ledger requires a regular database file") from None
        with self._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS operations (
                    tenant TEXT NOT NULL,
                    operation_key TEXT NOT NULL,
                    intent_sha256 TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('pending', 'applied', 'rolled_back', 'unresolved')),
                    attempt_token TEXT,
                    attempt_count INTEGER NOT NULL,
                    attempt_started_at REAL NOT NULL,
                    lease_until REAL,
                    evidence_sha256 TEXT,
                    retry_evidence_sha256 TEXT,
                    PRIMARY KEY (tenant, operation_key),
                    UNIQUE (tenant, approver, approval_id)
                )
                """
            )

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._database, timeout=5.0)) as connection:
            connection.row_factory = sqlite3.Row
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                yield connection

    @staticmethod
    def _key(intent: OperationIntent) -> tuple[str, str]:
        return intent.tenant, intent.operation_key

    def _row(self, connection: sqlite3.Connection, intent: OperationIntent) -> sqlite3.Row | None:
        row = connection.execute(
            "SELECT * FROM operations WHERE tenant = ? AND operation_key = ?", self._key(intent),
        ).fetchone()
        if row is not None and row["intent_sha256"] != intent.sha256:
            raise OperationConflict("Operation key is already bound to a different intent")
        return row

    def _update(
        self, connection: sqlite3.Connection, intent: OperationIntent, state: State,
        evidence: str | None = None, *, token: str | None = None, expires_at: float | None = None,
    ) -> Reservation:
        connection.execute(
            """
            UPDATE operations SET state = ?, attempt_token = ?, lease_until = ?, evidence_sha256 = ?
            WHERE tenant = ? AND operation_key = ?
            """,
            (state, token, expires_at, evidence, *self._key(intent)),
        )
        return Reservation(state, evidence, token)

    def reserve(self, intent: OperationIntent) -> Reservation:
        """Allow one initial sender and return existing state to concurrent callers."""
        with self._transaction() as connection:
            row = self._row(connection, intent)
            if row is not None:
                if row["state"] == "pending" and row["lease_until"] <= self._clock():
                    return self._update(connection, intent, "unresolved")
                return Reservation(row["state"], row["evidence_sha256"])
            token = uuid4().hex
            now = self._clock()
            try:
                connection.execute(
                    """
                    INSERT INTO operations (tenant, operation_key, intent_sha256, approver, approval_id,
                                            state, attempt_token, attempt_count, attempt_started_at, lease_until)
                    VALUES (?, ?, ?, ?, ?, 'pending', ?, 1, ?, ?)
                    """,
                    (*self._key(intent), intent.sha256, intent.approver, intent.approval_id,
                     token, now, now + self._lease_seconds),
                )
            except sqlite3.IntegrityError:
                raise OperationConflict("Approval is already bound to another operation") from None
            return Reservation("pending", attempt_token=token)

    @staticmethod
    def _check_readback(intent: OperationIntent, observation: OperationReadback) -> None:
        if (observation.tenant, observation.operation_key, observation.intent_sha256) != (
            intent.tenant, intent.operation_key, intent.sha256,
        ):
            raise OperationConflict("Readback is scoped to a different operation")

    def _fresh(self, row: sqlite3.Row, observation: OperationReadback) -> bool:
        now = self._clock()
        return row["attempt_started_at"] <= observation.observed_at <= now and (
            now - observation.observed_at <= MAX_READBACK_AGE_SECONDS
        )

    def record_attempt(
        self, intent: OperationIntent, attempt_token: str, observation: OperationReadback | None,
    ) -> Reservation:
        """Close the sender's current reservation using independent evidence when available."""
        if observation is not None:
            self._check_readback(intent, observation)
        with self._transaction() as connection:
            row = self._row(connection, intent)
            if row is None or row["state"] != "pending" or row["attempt_token"] != attempt_token:
                raise OperationConflict("Sender no longer has the current reservation")
            if observation is not None and self._fresh(row, observation):
                state = observation.status if observation.status in ("applied", "rolled_back") else "unresolved"
                return self._update(connection, intent, state, observation.evidence_sha256)
            return self._update(connection, intent, "unresolved")

    def reconcile(
        self, intent: OperationIntent, observation: OperationReadback, *,
        destination_honors_idempotency_key: bool = False,
    ) -> Reservation:
        """Resolve an uncertain write or reserve one scoped retry at an idempotent destination."""
        self._check_readback(intent, observation)
        with self._transaction() as connection:
            row = self._row(connection, intent)
            if row is None:
                raise OperationConflict("Operation must be reserved before reconciliation")
            state = row["state"]
            if state == "pending" and row["lease_until"] > self._clock():
                return Reservation("pending", row["evidence_sha256"])
            if state == "rolled_back" or (state == "applied" and observation.status != "rolled_back"):
                return Reservation(state, row["evidence_sha256"])
            if not self._fresh(row, observation):
                if state == "pending":
                    return self._update(connection, intent, "unresolved")
                return Reservation(state, row["evidence_sha256"])
            if observation.status in ("applied", "rolled_back"):
                return self._update(connection, intent, observation.status, observation.evidence_sha256)
            if (
                observation.status == "absent" and destination_honors_idempotency_key is True
                and row["attempt_count"] < self._max_attempts
                and row["retry_evidence_sha256"] != observation.evidence_sha256
            ):
                now = self._clock()
                connection.execute(
                    """
                    UPDATE operations SET attempt_count = attempt_count + 1, attempt_started_at = ?,
                                          retry_evidence_sha256 = ?
                    WHERE tenant = ? AND operation_key = ?
                    """,
                    (now, observation.evidence_sha256, *self._key(intent)),
                )
                return self._update(
                    connection, intent, "pending", observation.evidence_sha256,
                    token=uuid4().hex, expires_at=now + self._lease_seconds,
                )
            return self._update(connection, intent, "unresolved", observation.evidence_sha256)
