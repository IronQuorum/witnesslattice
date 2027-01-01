"""Enforce a durable, shared action and elapsed-time budget for one root run."""

import math
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pydantic import Field

from .sqlite_ledger import ensure_database, write_transaction
from .task_contract import ContractDocument, ContractModel


class FleetBudgetUnavailable(ValueError):
    """A gateway could not durably charge an action to its run."""


class FleetLimits(ContractModel):
    max_actions: int = Field(ge=1, le=50_000)
    max_seconds: int = Field(ge=1, le=86_400)


@dataclass(frozen=True)
class FleetCharge:
    permitted: bool
    reason: str
    remaining_actions: int | None = None
    expires_at: float | None = None


class FleetBudgetLedger:
    """Share one budget across root and delegated workers on a single node."""

    def __init__(self, database: Path, *, clock: Callable[[], float] = time.time):
        self._database = database
        self._clock = clock
        ensure_database(database)
        with write_transaction(database) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_runs (
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    contract_sha256 TEXT NOT NULL,
                    max_actions INTEGER NOT NULL,
                    max_seconds INTEGER NOT NULL,
                    started_at REAL NOT NULL,
                    last_charge_at REAL NOT NULL,
                    actions_charged INTEGER NOT NULL,
                    PRIMARY KEY (tenant, run_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_dispatches (
                    decision_id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    ordinal INTEGER NOT NULL,
                    workload TEXT NOT NULL,
                    handoff_sha256 TEXT,
                    charged_at REAL NOT NULL,
                    UNIQUE (tenant, run_id, ordinal)
                )
                """
            )

    def register_run(self, document: ContractDocument, limits: FleetLimits) -> None:
        """Register operator-approved limits without resetting an existing run."""
        tenant, run_id = document.contract.tenant, document.contract.run_id
        config = document.sha256, limits.max_actions, limits.max_seconds
        with write_transaction(self._database) as connection:
            previous = connection.execute(
                "SELECT contract_sha256, max_actions, max_seconds FROM fleet_runs WHERE tenant = ? AND run_id = ?",
                (tenant, run_id),
            ).fetchone()
            if previous is not None:
                if tuple(previous) != config:
                    raise ValueError("Fleet run already has a different contract or budget")
                return
            now = self._clock()
            if not math.isfinite(now) or now <= 0:
                raise ValueError("Fleet clock is unavailable")
            connection.execute(
                """
                INSERT INTO fleet_runs (tenant, run_id, contract_sha256, max_actions, max_seconds,
                                        started_at, last_charge_at, actions_charged)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (tenant, run_id, *config, now, now),
            )

    def charge(
        self, document: ContractDocument, decision_id: str, workload: str, *,
        handoff_sha256: str | None = None, authority_expires_at: float | None = None,
    ) -> FleetCharge:
        """Charge exactly one fresh gateway decision before allowing it to dispatch."""
        tenant, run_id = document.contract.tenant, document.contract.run_id
        try:
            with write_transaction(self._database) as connection:
                run = connection.execute(
                    "SELECT * FROM fleet_runs WHERE tenant = ? AND run_id = ?", (tenant, run_id),
                ).fetchone()
                if run is None or run["contract_sha256"] != document.sha256:
                    return FleetCharge(False, "fleet_run_not_registered")
                now = self._clock()
                expires_at = run["started_at"] + run["max_seconds"]
                remaining = run["max_actions"] - run["actions_charged"]
                if not run["last_charge_at"] <= now < expires_at:
                    return FleetCharge(False, "fleet_time_limit", remaining, expires_at)
                if authority_expires_at is not None and now >= authority_expires_at:
                    return FleetCharge(False, "fleet_authority_expired", remaining, expires_at)
                if remaining == 0:
                    return FleetCharge(False, "fleet_action_limit", remaining, expires_at)

                next_ordinal = run["actions_charged"] + 1
                connection.execute(
                    """
                    INSERT INTO fleet_dispatches (decision_id, tenant, run_id, ordinal, workload, handoff_sha256, charged_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (decision_id, tenant, run_id, next_ordinal, workload, handoff_sha256, now),
                )
                connection.execute(
                    """
                    UPDATE fleet_runs SET actions_charged = ?, last_charge_at = ? WHERE tenant = ? AND run_id = ?
                    """,
                    (next_ordinal, now, tenant, run_id),
                )
                return FleetCharge(True, "fleet_action_charged", remaining - 1, expires_at)
        except sqlite3.Error:
            raise FleetBudgetUnavailable("Fleet budget storage could not commit the action") from None
