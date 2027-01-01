import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock

from witnesslattice.fleet_budget import FleetBudgetLedger, FleetBudgetUnavailable, FleetLimits
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
START = 1_800_000_000


class FleetBudgetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "fleet.sqlite"
        self.contract_file = Path(temp.name) / "contract.json"
        self.document = load_contract_document(EXAMPLES / "task-contract.json")
        self.clock = Mock(return_value=START)
        self.ledger = FleetBudgetLedger(self.database, clock=self.clock)
        self.limits = FleetLimits(max_actions=2, max_seconds=60)

    def _worker(self, number):
        return self.ledger.charge(self.document, f"decision-{number}", f"spiffe://fixture.test/worker-{number}")

    def test_parallel_fanout_cannot_overspend_and_restart_keeps_charges(self):
        self.limits = FleetLimits(max_actions=833, max_seconds=60)
        self.ledger.register_run(self.document, self.limits)
        self.assertEqual(self.ledger.snapshot(self.document).dispatches, ())
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = tuple(pool.map(self._worker, range(1700)))
        allowed = [item.remaining_actions for item in results if item.permitted]
        self.assertEqual(sorted(allowed), list(range(833)))
        self.assertEqual({item.reason for item in results if not item.permitted}, {"fleet_action_limit"})
        snapshot = self.ledger.snapshot(self.document)
        self.assertEqual(snapshot.actions_charged, 833)
        self.assertEqual([item.ordinal for item in snapshot.dispatches], list(range(1, 834)))
        reopened = FleetBudgetLedger(self.database, clock=self.clock)
        reopened.register_run(self.document, self.limits)
        self.assertEqual(reopened.charge(self.document, "later-request", "fixture-agent").reason, "fleet_action_limit")

    def test_run_registration_is_immutable_and_exact(self):
        self.assertEqual(self._worker(0).reason, "fleet_run_not_registered")
        self.ledger.register_run(self.document, self.limits)
        raw = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        raw["request_sha256"] = "e" * 64
        self.contract_file.write_text(json.dumps(raw), encoding="utf-8")
        modified = load_contract_document(self.contract_file)
        self.assertEqual(self.ledger.charge(modified, "mismatched", "fixture-agent").reason, "fleet_run_not_registered")
        with self.assertRaisesRegex(ValueError, "different contract or budget"):
            self.ledger.register_run(modified, self.limits)
        with self.assertRaisesRegex(ValueError, "different contract or budget"):
            self.ledger.register_run(self.document, FleetLimits(max_actions=4, max_seconds=60))
        self.assertTrue(self._worker(1).permitted)

    def test_duplicate_decision_and_expiry_never_grant_again(self):
        self.ledger.register_run(self.document, self.limits)
        self.assertEqual(self._worker(0).remaining_actions, 1)
        with self.assertRaises(FleetBudgetUnavailable):
            self._worker(0)
        self.assertEqual(self.ledger.charge(
            self.document, "expired-handoff", "fixture-agent", authority_expires_at=START,
        ).reason, "fleet_authority_expired")
        self.clock.return_value = START - 1
        self.assertEqual(self._worker(1).reason, "fleet_time_limit")
        self.clock.return_value = START + 59
        self.assertEqual(self._worker(1).remaining_actions, 0)
        self.clock.return_value = START + 60
        self.assertEqual(self._worker(2).reason, "fleet_time_limit")
