"""Persist verified policy decisions in a task-scoped gateway journal."""

import hashlib
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .attestation import MAX_ENVELOPE_BYTES, STATEMENT_TYPE, decode_envelope, verify_statement
from .policy_gateway import POLICY_PREDICATE_TYPE
from .sqlite_ledger import ensure_database, write_transaction
from .task_contract import ContractDocument


class PolicyReceiptUnavailable(ValueError):
    """A signed decision could not be recorded or recovered for this task."""


class PolicyReceiptJournal:
    """Write receipts before returning an authorization, with a separate scoped reader."""

    def __init__(self, database: Path, document: ContractDocument, key: Ed25519PublicKey):
        self._database = database
        self._scope = document.contract.tenant, document.contract.run_id, document.sha256
        self._key = key
        ensure_database(database)
        try:
            with write_transaction(database, require_existing=True) as connection:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS gateway_policy_receipts (
                        tenant TEXT NOT NULL,
                        run_id TEXT NOT NULL,
                        contract_sha256 TEXT NOT NULL,
                        receipt_sha256 TEXT NOT NULL,
                        receipt BLOB NOT NULL,
                        recorded_at INTEGER NOT NULL,
                        PRIMARY KEY (tenant, run_id, contract_sha256, receipt_sha256)
                    )
                    """
                )
        except sqlite3.Error:
            raise PolicyReceiptUnavailable("Gateway policy receipt journal could not be initialized") from None

    def _verify(self, receipt: bytes) -> None:
        statement = verify_statement(decode_envelope(receipt), self._key)
        tenant, run_id, contract_sha256 = self._scope
        predicate = statement.get("predicate")
        if (
            statement.get("_type") != STATEMENT_TYPE or statement.get("predicateType") != POLICY_PREDICATE_TYPE
            or statement.get("subject") != [{"name": "task-contract", "digest": {"sha256": contract_sha256}}]
            or not isinstance(predicate, dict) or (predicate.get("tenant"), predicate.get("run_id")) != (tenant, run_id)
        ):
            raise PolicyReceiptUnavailable("Gateway policy receipt is for a different task")

    def record(self, receipt: bytes) -> None:
        self._verify(receipt)
        digest = hashlib.sha256(receipt).hexdigest()
        try:
            with write_transaction(self._database, require_existing=True) as connection:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO gateway_policy_receipts (
                        tenant, run_id, contract_sha256, receipt_sha256, receipt, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (*self._scope, digest, receipt, int(time.time())),
                )
        except sqlite3.Error:
            raise PolicyReceiptUnavailable("Gateway policy receipt could not be committed") from None

    def read(self, digest: str) -> bytes | None:
        uri = self._database.absolute().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as connection:
                row = connection.execute(
                    """
                    SELECT CASE WHEN typeof(receipt) = 'blob' AND length(receipt) <= ? THEN receipt END
                    FROM gateway_policy_receipts
                    WHERE tenant = ? AND run_id = ? AND contract_sha256 = ? AND receipt_sha256 = ?
                    """,
                    (MAX_ENVELOPE_BYTES, *self._scope, digest),
                ).fetchone()
        except sqlite3.Error:
            raise PolicyReceiptUnavailable("Gateway policy receipt journal is unavailable") from None
        if row is None:
            return None
        receipt = row[0]
        if receipt is None or hashlib.sha256(receipt).hexdigest() != digest:
            raise PolicyReceiptUnavailable("Stored policy receipt does not match its digest")
        self._verify(receipt)
        return receipt
