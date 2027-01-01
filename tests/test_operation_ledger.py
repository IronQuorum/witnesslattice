import hashlib
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from witnesslattice.action import ActionRequest
from witnesslattice.operation_ledger import OperationConflict, OperationIntent, OperationLedger, OperationReadback


NOW = 1_800_000_000


class OperationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "operations.sqlite3"
        self.now = NOW
        self.ledger = OperationLedger(self.path, clock=lambda: self.now, lease_seconds=30)
        self.intent = OperationIntent(
            tenant="customer", operation_key="ticket-update-1", run_id="run-1", contract_sha256="a" * 64,
            action=ActionRequest(
                agent_id="support-worker", destination="sandbox-ticketing", tool="tickets",
                operation="update", resource="ticket:SUP-101",
            ),
            arguments_sha256="b" * 64, approver="support-owner", approval_id="approval-1",
        )

    def observation(self, state, *, intent=None, observed_at=None):
        intent = intent or self.intent
        timestamp = self.now if observed_at is None else observed_at
        return OperationReadback(
            tenant=intent.tenant, operation_key=intent.operation_key, intent_sha256=intent.sha256,
            status=state, observed_at=timestamp,
            evidence_sha256=hashlib.sha256(f"{state}:{timestamp}".encode()).hexdigest(),
        )

    def test_timeout_after_destination_applied_does_not_dispatch_twice(self):
        applied = set()
        reservation = self.ledger.reserve(self.intent)
        self.assertIsNotNone(reservation.attempt_token)

        def simulate_write():
            applied.add(self.intent.destination_key)
            raise TimeoutError("fixture: response lost after the destination committed")

        with self.assertRaises(TimeoutError):
            simulate_write()
        self.assertEqual(self.ledger.record_attempt(self.intent, reservation.attempt_token, None).state, "unresolved")
        self.assertIsNone(self.ledger.reserve(self.intent).attempt_token)
        reopened = OperationLedger(self.path, clock=lambda: self.now)
        independent = self.observation("applied" if self.intent.destination_key in applied else "absent")
        self.assertEqual(reopened.reconcile(self.intent, independent).state, "applied")
        self.assertIsNone(reopened.reserve(self.intent).attempt_token)
        self.assertEqual(len(applied), 1)

    def test_only_one_concurrent_sender_acquires_the_same_operation(self):
        barrier = Barrier(2)

        def compete():
            barrier.wait(timeout=3)
            return self.ledger.reserve(self.intent)

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.submit(compete), pool.submit(compete)
            results = [first.result(timeout=5), second.result(timeout=5)]
        self.assertEqual(sum(result.attempt_token is not None for result in results), 1)

    def test_changed_operation_and_reused_approval_are_refused(self):
        self.ledger.reserve(self.intent)
        changed = self.intent.model_copy(update={"arguments_sha256": "c" * 64})
        with self.assertRaisesRegex(OperationConflict, "different intent"):
            self.ledger.reserve(changed)
        copied = self.intent.model_copy(update={"operation_key": "another-operation"})
        with self.assertRaisesRegex(OperationConflict, "Approval is already bound"):
            self.ledger.reserve(copied)
        separate = self.intent.model_copy(update={"tenant": "other-customer"})
        self.assertNotEqual(separate.destination_key, self.intent.destination_key)

    def test_crash_recovery_requires_fresh_absence_and_provider_idempotency(self):
        initial = self.ledger.reserve(self.intent)
        before_attempt = self.observation("absent", observed_at=self.now - 1)
        self.now += 31
        restarted = OperationLedger(self.path, clock=lambda: self.now, lease_seconds=30)
        self.assertEqual(restarted.reconcile(self.intent, before_attempt, destination_honors_idempotency_key=True).state,
                         "unresolved")
        absent = self.observation("absent")
        self.assertIsNone(restarted.reconcile(self.intent, absent).attempt_token)
        retry = restarted.reconcile(self.intent, absent, destination_honors_idempotency_key=True)
        self.assertIsNotNone(retry.attempt_token)
        self.assertNotEqual(initial.attempt_token, retry.attempt_token)
        with self.assertRaisesRegex(OperationConflict, "no longer has"):
            restarted.record_attempt(self.intent, initial.attempt_token, self.observation("applied"))
        self.assertIsNone(restarted.reserve(self.intent).attempt_token)
        restarted.record_attempt(self.intent, retry.attempt_token, None)
        self.assertIsNone(restarted.reconcile(self.intent, absent, destination_honors_idempotency_key=True).attempt_token)
        self.now += 1
        self.assertIsNone(restarted.reconcile(
            self.intent, self.observation("absent"), destination_honors_idempotency_key=True,
        ).attempt_token)

    def test_wrong_readback_binding_cannot_override_verified_application(self):
        sender = self.ledger.reserve(self.intent)
        different = self.intent.model_copy(update={"tenant": "other"})
        with self.assertRaisesRegex(OperationConflict, "different operation"):
            self.ledger.record_attempt(self.intent, sender.attempt_token, self.observation("applied", intent=different))
        result = self.ledger.record_attempt(self.intent, sender.attempt_token, self.observation("applied"))
        self.assertEqual(result.state, "applied")
        self.assertEqual(self.ledger.reconcile(
            self.intent, self.observation("absent"), destination_honors_idempotency_key=True,
        ).state, "applied")
        self.assertEqual(self.ledger.reconcile(self.intent, self.observation("rolled_back")).state, "rolled_back")


if __name__ == "__main__":
    unittest.main()
