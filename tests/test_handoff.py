import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import create_autospec, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.a2a_handoff import EXTENSION_URI, A2AHandoffStore
from witnesslattice.action import ActionRequest
from witnesslattice.attestation import decode_envelope, sign_statement, verify_statement
from witnesslattice.cli import main
from witnesslattice.containment import ContainmentLedger, ContainmentUnavailable
from witnesslattice.fleet_budget import FleetBudgetLedger, FleetBudgetUnavailable, FleetLimits
from witnesslattice.fleet_review import reconcile_fleet_budget
from witnesslattice.handoff import HandoffAction, HandoffArchive, HandoffDenied, HandoffIssuer, HandoffRoot, HandoffVerifier
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, WorkloadIdentityError, WorkloadRegistry


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
NOW = 1_800_000_000
DESTINATION = "review-service"


class HandoffTests(unittest.TestCase):
    def setUp(self):
        files = tempfile.TemporaryDirectory()
        self.addCleanup(files.cleanup)
        self.contract_file = Path(files.name) / "contract.json"
        self.contract = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        protected = dict(
            self.contract["allowed_actions"][0], operation="approve-release", requires_approval=True,
        )
        self.contract["allowed_actions"].append(protected)
        self.document = self.save_contract()
        raw_registry = json.loads((EXAMPLES / "workload-registry.json").read_bytes())
        template = raw_registry["workloads"][0]
        raw_registry["workloads"] = [
            dict(template, agent_id=name, spiffe_id=f"spiffe://demo.ironquorum.test/agents/{name}")
            for name in ("lead", "worker", "checker")
        ]
        self.registry = WorkloadRegistry.model_validate(raw_registry)
        self.by_id = {workload.agent_id: workload for workload in self.registry.workloads}
        self.identity = create_autospec(WorkloadIdentityBroker, instance=True)
        self.identity.authenticate.side_effect = self.authenticate
        self.authority_key = Ed25519PrivateKey.generate()
        self.root = HandoffRoot(agent_id="lead", authority_id="fixture-authority", expires_at=NOW + 300)
        self.verifier = self.make_verifier(self.document)
        self.issuer = HandoffIssuer(self.verifier, self.authority_key)
        self.read, self.approval = (
            HandoffAction(destination=DESTINATION, grant=grant) for grant in self.document.contract.allowed_actions
        )
        self.action = ActionRequest(
            agent_id="checker", destination=DESTINATION, tool=self.read.grant.tool,
            operation=self.read.grant.operation, resource=self.read.grant.resource,
        )
        clock = patch("witnesslattice.handoff.time.time", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.policy = create_autospec(OpaPolicy, instance=True)
        self.policy.evaluate.return_value = PolicyDecision(
            allow=True, policy_sha256=self.contract["policy_sha256"],
        )
        self.gateway_key = Ed25519PrivateKey.generate()
        self.records = []
        self.gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce",
        )

    def save_contract(self):
        self.contract_file.write_text(json.dumps(self.contract), encoding="utf-8")
        return load_contract_document(self.contract_file)

    def make_verifier(self, document, registry=None):
        return HandoffVerifier(
            document, self.root, registry or self.registry, self.identity, self.authority_key.public_key(),
        )

    def authenticate(self, tenant, agent_id, token):
        workload = self.by_id.get(agent_id)
        if workload is None or workload.tenant != tenant or token != f"{agent_id}-token":
            raise WorkloadIdentityError("invalid fixture identity")
        return workload

    def chain(self):
        parent = self.issuer.issue("lead", "lead-token", "worker", (self.read, self.approval), expires_at=NOW + 60)
        child = self.issuer.issue(
            "worker", "worker-token", "checker", (self.read,), expires_at=NOW + 30, parent_receipts=(parent,),
        )
        return parent, child

    def test_child_receipt_binds_scope_and_policy_decision(self):
        parent, child = self.chain()
        grant = self.verifier.verify_chain((parent, child))
        self.assertEqual(grant.actions, (self.read,))
        self.assertEqual(grant.parent_sha256, hashlib.sha256(parent).hexdigest())
        self.assertEqual(grant.recipient_spiffe_id, self.by_id["checker"].spiffe_id)
        result = self.verifier.authorize_action(self.gate, (parent, child), self.action, "checker-token")
        self.assertTrue(result.permitted)
        self.assertEqual(self.records, [result.receipt])
        predicate = verify_statement(decode_envelope(result.receipt), self.gateway_key.public_key())["predicate"]
        self.assertEqual(predicate["handoff_sha256"], hashlib.sha256(child).hexdigest())
        self.assertEqual(predicate["authenticated_workload"], grant.recipient_spiffe_id)
        self.assertNotIn("checker-token", str(predicate))

    def test_parent_binding_and_current_workload_scope_are_required(self):
        parent, child = self.chain()
        other_parent = self.chain()[0]
        for broken in ((child,), (other_parent, child), (parent, child[:-3])):
            with self.subTest(lengths=tuple(map(len, broken))), self.assertRaises(HandoffDenied):
                self.verifier.verify_chain(broken)
        self.contract["run_id"] = "another-review"
        with self.assertRaisesRegex(HandoffDenied, "different task contract"):
            self.make_verifier(self.save_contract()).verify_chain((parent, child))
        narrowed = self.by_id["worker"].model_copy(update={"destinations": ()})
        registry = self.registry.model_copy(update={"workloads": (self.by_id["lead"], narrowed, self.by_id["checker"])})
        with self.assertRaisesRegex(HandoffDenied, "approved action"):
            self.make_verifier(self.document, registry).verify_chain((parent, child))

    def test_rejects_expanded_scope_and_weakened_approval(self):
        parent = self.issuer.issue("lead", "lead-token", "worker", (self.read,), expires_at=NOW + 60)
        weakened = HandoffAction(destination=DESTINATION, grant=self.approval.grant.model_copy(
            update={"requires_approval": False},
        ))
        with self.assertRaisesRegex(HandoffDenied, "approval scope"):
            self.issuer.issue("lead", "lead-token", "worker", (weakened,), expires_at=NOW + 30)
        with self.assertRaisesRegex(HandoffDenied, "approval scope"):
            self.issuer.issue(
                "worker", "worker-token", "checker", (self.approval,), expires_at=NOW + 30, parent_receipts=(parent,),
            )
        with self.assertRaisesRegex(HandoffDenied, "lifetime"):
            self.issuer.issue(
                "worker", "worker-token", "checker", (self.read,), expires_at=NOW + 61, parent_receipts=(parent,),
            )

    def test_handoff_does_not_replace_required_approval(self):
        receipt = self.issuer.issue("lead", "lead-token", "checker", (self.approval,), expires_at=NOW + 60)
        action = self.action.model_copy(update={"operation": self.approval.grant.operation})
        decision = self.verifier.authorize_action(self.gate, (receipt,), action, "checker-token")
        self.assertFalse(decision.permitted)
        self.assertEqual(decision.reason, "approval_required")
        self.policy.evaluate.assert_not_called()

    def test_identity_substitution_or_outside_action_never_reaches_policy(self):
        chain = self.chain()
        with self.assertRaisesRegex(HandoffDenied, "authenticated"):
            self.verifier.authorize_action(self.gate, chain, self.action, "worker-token")
        with self.assertRaisesRegex(HandoffDenied, "active handoff"):
            worker = self.action.model_copy(update={"agent_id": "worker"})
            self.verifier.authorize_action(self.gate, chain, worker, "worker-token")
        with self.assertRaisesRegex(HandoffDenied, "handoff scope"):
            extra = self.action.model_copy(update={"operation": self.approval.grant.operation})
            self.verifier.authorize_action(self.gate, chain, extra, "checker-token")
        self.policy.evaluate.assert_not_called()

    def test_expiry_while_opa_is_evaluating_cannot_return_permission(self):
        chain = self.chain()

        def elapsed(_request):
            self.clock.return_value = NOW + 30
            return self.policy.evaluate.return_value

        self.policy.evaluate.side_effect = elapsed
        result = self.verifier.authorize_action(self.gate, chain, self.action, "checker-token")
        self.assertFalse(result.permitted)
        self.assertEqual(result.reason, "delegated_authority_expired")
        with self.assertRaisesRegex(HandoffDenied, "lifetime"):
            self.verifier.verify_chain(chain)

    def test_a2a_message_carries_opaque_reference_and_checks_current_authority(self):
        chain = self.chain()
        store = A2AHandoffStore()
        with self.assertRaisesRegex(HandoffDenied, "authenticated"):
            store.create(self.verifier, chain, "checker-token", context_id="ticket-thread")
        message = store.create(self.verifier, chain, "worker-token", context_id="ticket-thread")
        wire = message.SerializeToString()
        self.assertNotIn(self.action.resource.encode(), wire)
        self.assertNotIn(self.by_id["checker"].spiffe_id.encode(), wire)
        self.assertNotIn(b"worker-token", wire)
        incoming = type(message).FromString(wire)
        result = store.authorize(
            self.verifier, self.gate, incoming, self.action, "checker-token", expected_context_id="ticket-thread",
        )
        self.assertTrue(result.permitted)
        self.policy.evaluate.return_value = PolicyDecision(allow=False, policy_sha256=self.contract["policy_sha256"])
        result = store.authorize(
            self.verifier, self.gate, incoming, self.action, "checker-token", expected_context_id="ticket-thread",
        )
        self.assertFalse(result.permitted)
        self.assertEqual(result.reason, "policy_denied")

    def test_a2a_route_substitution_and_context_mismatch_are_denied(self):
        store = A2AHandoffStore()
        message = store.create(self.verifier, self.chain(), "worker-token", context_id="ticket-thread")
        moved = type(message).FromString(message.SerializeToString())
        moved.message_id = "another-message"
        changed = type(message).FromString(message.SerializeToString())
        changed.metadata.fields[EXTENSION_URI].struct_value.update({"receipt_sha256": "0" * 64})
        for request, expected in (
            (moved, "ticket-thread"), (changed, "ticket-thread"), (message, "another-thread"),
        ):
            with self.subTest(expected=expected), self.assertRaisesRegex(HandoffDenied, "recorded route"):
                store.authorize(
                    self.verifier, self.gate, request, self.action, "checker-token", expected_context_id=expected,
                )
        with self.assertRaisesRegex(HandoffDenied, "authenticated"):
            store.authorize(
                self.verifier, self.gate, message, self.action, "worker-token", expected_context_id="ticket-thread",
            )
        self.policy.evaluate.assert_not_called()

    def test_a2a_retry_has_to_reverify_expiry_and_active_routes_are_not_evicted(self):
        store = A2AHandoffStore(capacity=1)
        chain = self.chain()
        message = store.create(self.verifier, chain, "worker-token", context_id="ticket-thread")
        with self.assertRaisesRegex(HandoffDenied, "storage"):
            store.create(self.verifier, chain, "worker-token", context_id="second-thread")
        self.clock.return_value = NOW + 30
        with self.assertRaisesRegex(HandoffDenied, "recorded route"):
            store.authorize(
                self.verifier, self.gate, message, self.action, "checker-token", expected_context_id="ticket-thread",
            )
        self.policy.evaluate.assert_not_called()
        next_grant = self.issuer.issue("lead", "lead-token", "checker", (self.read,), expires_at=NOW + 60)
        self.assertTrue(store.create(self.verifier, (next_grant,), "lead-token", context_id="second-thread").message_id)

    def test_root_and_delegated_authority_draw_from_the_same_budget(self):
        budget = FleetBudgetLedger(self.contract_file.with_suffix(".sqlite"), clock=self.clock)
        budget.register_run(self.document, FleetLimits(max_actions=2, max_seconds=60))
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", fleet_budget=budget,
        )
        root_action = self.action.model_copy(update={"agent_id": "lead"})
        self.assertTrue(gate.authorize(self.document, root_action, "lead-token").permitted)
        chain = self.chain()
        result = self.verifier.authorize_action(gate, chain, self.action, "checker-token")
        self.assertTrue(result.permitted)
        predicate = verify_statement(decode_envelope(result.receipt), self.gateway_key.public_key())["predicate"]
        self.assertEqual(predicate["fleet_charge"]["remaining_actions"], 0)
        self.assertEqual(predicate["handoff_sha256"], hashlib.sha256(chain[-1]).hexdigest())
        rejected = self.verifier.authorize_action(gate, chain, self.action, "checker-token")
        self.assertFalse(rejected.permitted)
        self.assertEqual(rejected.reason, "fleet_action_limit")
        with patch.object(budget, "charge", side_effect=FleetBudgetUnavailable):
            unavailable = gate.authorize(self.document, root_action, "lead-token")
        self.assertFalse(unavailable.permitted)
        self.assertEqual(unavailable.reason, "fleet_budget_unavailable")

    def test_fleet_review_handles_missing_late_duplicate_and_conflicting_decisions(self):
        budget = FleetBudgetLedger(self.contract_file.with_suffix(".sqlite"), clock=self.clock)
        budget.register_run(self.document, FleetLimits(max_actions=2, max_seconds=60))
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", fleet_budget=budget,
        )
        root = self.action.model_copy(update={"agent_id": "lead"})
        first = gate.authorize(self.document, root, "lead-token").receipt
        second = self.verifier.authorize_action(gate, self.chain(), self.action, "checker-token").receipt
        third = gate.authorize(self.document, root, "lead-token").receipt
        unbudgeted = self.gate.authorize(self.document, root, "lead-token").receipt
        snapshot = budget.snapshot(self.document)
        key = self.gateway_key.public_key()
        review = reconcile_fleet_budget(self.document, snapshot, (second, second, third, unbudgeted, b"invalid"), key)
        self.assertEqual([item.status for item in review.entries[:2]], ["unverified", "matched"])
        self.assertEqual({item.reason for item in review.entries[2:]}, {
            "durable_charge_missing", "signed_decision_withheld_permission",
        })
        self.assertEqual(review.rejected_receipts, 1)
        self.assertEqual(review.missing_charge_ordinals, ())
        review = reconcile_fleet_budget(self.document, snapshot, (second, first), key)
        self.assertEqual([item.status for item in review.entries], ["matched", "matched"])
        partial = reconcile_fleet_budget(self.document, replace(snapshot, dispatches=snapshot.dispatches[1:]), (second,), key)
        self.assertEqual(partial.missing_charge_ordinals, (1,))

        inconsistent = verify_statement(decode_envelope(first), key)
        inconsistent["predicate"]["authenticated_workload"] = self.by_id["checker"].spiffe_id
        conflict = sign_statement(inconsistent, self.gateway_key)
        review = reconcile_fleet_budget(self.document, snapshot, (second, first, conflict), key)
        self.assertEqual(review.entries[0].reason, "signed_decisions_conflict")
        review = reconcile_fleet_budget(self.document, snapshot, (second, conflict), key)
        self.assertEqual(review.entries[0].reason, "signed_decision_conflicts_with_charge")

    def test_historical_fleet_review_requires_complete_handoffs_for_worker_permissions(self):
        budget = FleetBudgetLedger(self.contract_file.with_suffix(".sqlite"), clock=self.clock)
        budget.register_run(self.document, FleetLimits(max_actions=3, max_seconds=60))
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", fleet_budget=budget,
        )
        root = self.action.model_copy(update={"agent_id": "lead"})
        parent, child = self.chain()
        receipts = (
            gate.authorize(self.document, root, "lead-token").receipt,
            self.verifier.authorize_action(gate, (parent, child), self.action, "checker-token").receipt,
            gate.authorize(self.document, self.action, "checker-token").receipt,
        )
        self.clock.return_value = NOW + 120
        snapshot = budget.snapshot(self.document)
        key = self.gateway_key.public_key()
        with self.assertRaises(HandoffDenied):
            self.verifier.verify_chain((parent, child))
        partial = reconcile_fleet_budget(
            self.document, snapshot, receipts, key, handoffs=HandoffArchive(self.verifier, (child, b"invalid")),
        )
        self.assertEqual([item.reason for item in partial.entries], [
            "root_permission_matches_charge", "handoff_or_parent_missing", "worker_permission_lacks_handoff",
        ])
        self.assertEqual(partial.rejected_handoff_receipts, 1)

        archive = HandoffArchive(self.verifier, (child, parent, child))
        complete = reconcile_fleet_budget(self.document, snapshot, reversed(receipts), key, handoffs=archive)
        self.assertEqual(complete.entries[1].reason, "signed_permission_matches_handoff_lineage")
        self.assertEqual(complete.entries[1].status, "matched")

        later = verify_statement(decode_envelope(receipts[1]), key)
        later["predicate"]["decided_at"] = NOW + 31
        late_receipt = sign_statement(later, self.gateway_key)
        late = reconcile_fleet_budget(
            self.document, snapshot, (receipts[0], late_receipt, receipts[2]), key, handoffs=archive,
        )
        self.assertEqual(late.entries[1].reason, "handoff_lineage_invalid_at_decision")

        widened = verify_statement(decode_envelope(receipts[1]), key)
        widened["predicate"]["action"]["operation"] = self.approval.grant.operation
        widened["predicate"]["approval_id"] = "fixture-review"
        out_of_scope = sign_statement(widened, self.gateway_key)
        failed = reconcile_fleet_budget(
            self.document, snapshot, (receipts[0], out_of_scope, receipts[2]), key, handoffs=archive,
        )
        self.assertEqual(failed.entries[1].reason, "signed_action_exceeds_handoff")

    def test_revoked_parent_stops_descendants_and_survives_envelope_serialization(self):
        ledger = ContainmentLedger(self.contract_file.with_suffix(".sqlite"))
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", containment=ledger,
        )
        parent, child = self.chain()
        self.assertTrue(self.verifier.authorize_action(gate, (parent, child), self.action, "checker-token").permitted)
        parent_grant = self.verifier.verify_chain((parent,))
        ledger.revoke_handoff(self.document, parent_grant.handoff_id, operator="operator")
        child_decision = self.verifier.authorize_action(gate, (parent, child), self.action, "checker-token")
        self.assertFalse(child_decision.permitted)
        self.assertEqual(child_decision.reason, "handoff_revoked")
        self.assertTrue(self.verifier.authorize_action(gate, self.chain(), self.action, "checker-token").permitted)
        equivalent = json.dumps(json.loads(parent), indent=2).encode()
        worker_action = self.action.model_copy(update={"agent_id": "worker"})
        parent_decision = self.verifier.authorize_action(gate, (equivalent,), worker_action, "worker-token")
        self.assertFalse(parent_decision.permitted)
        self.assertEqual(parent_decision.reason, "handoff_revoked")

    def test_root_suspension_persists_and_leaves_earlier_evidence_intact(self):
        path = self.contract_file.with_suffix(".sqlite")
        ledger = ContainmentLedger(path)
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", containment=ledger,
        )
        root_action = self.action.model_copy(update={"agent_id": "lead"})
        before = gate.authorize(self.document, root_action, "lead-token")
        self.assertTrue(before.permitted)
        actor = ContainmentLedger(path)
        actor.suspend_run(self.document, operator="operator")
        actor.suspend_run(self.document, operator="operator")
        self.assertEqual(ContainmentLedger(path).blocked_reason(self.document), "root_run_suspended")
        root = gate.authorize(self.document, root_action, "lead-token")
        child = self.verifier.authorize_action(gate, self.chain(), self.action, "checker-token")
        self.assertEqual((root.reason, child.reason), ("root_run_suspended", "root_run_suspended"))
        evidence = verify_statement(decode_envelope(self.records[0]), self.gateway_key.public_key())
        self.assertTrue(evidence["predicate"]["permitted"])
        self.contract["tenant"] = "tenant-other"
        self.assertIsNone(ledger.blocked_reason(self.save_contract()))

    def test_gateway_rechecks_suspension_after_policy_and_denies_when_state_is_unavailable(self):
        ledger = ContainmentLedger(self.contract_file.with_suffix(".sqlite"))
        gate = PolicyGateway(
            self.identity, self.policy, self.gateway_key, self.records.append, mode="enforce", containment=ledger,
        )
        action = self.action.model_copy(update={"agent_id": "lead"})

        def stop_during_policy(_):
            ledger.suspend_run(self.document, operator="operator")
            return self.policy.evaluate.return_value

        self.policy.evaluate.side_effect = stop_during_policy
        result = gate.authorize(self.document, action, "lead-token")
        self.assertFalse(result.permitted)
        self.assertEqual(result.reason, "root_run_suspended")
        with patch.object(ledger, "blocked_reason", side_effect=ContainmentUnavailable):
            missing = gate.authorize(self.document, action, "lead-token")
        self.assertFalse(missing.permitted)
        self.assertEqual(missing.reason, "containment_state_unavailable")

    def test_operator_commands_use_existing_state_and_block_new_grants(self):
        path = self.contract_file.with_suffix(".sqlite")
        options = [
            "--contract", str(self.contract_file), "--containment-db", str(path), "--operator", "fixture-operator",
        ]
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["suspend-run", *options]), 1)
        self.assertFalse(path.exists())
        with sqlite3.connect(path) as simple:
            simple.execute("CREATE TABLE unrelated(id INTEGER)")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["suspend-run", *options]), 1)
        with sqlite3.connect(path) as simple:
            self.assertEqual(simple.execute("SELECT name FROM sqlite_master").fetchall(), [("unrelated",)])

        ledger = ContainmentLedger(path)
        issuer = HandoffIssuer(self.verifier, self.authority_key, containment=ledger)
        parent = issuer.issue("lead", "lead-token", "worker", (self.read,), expires_at=NOW + 60)
        parent_id = self.verifier.verify_chain((parent,)).handoff_id
        with redirect_stdout(io.StringIO()) as result:
            self.assertEqual(main(["revoke-handoff", *options, "--handoff-id", parent_id]), 0)
        self.assertEqual(json.loads(result.getvalue())["handoff_id"], parent_id)
        with self.assertRaisesRegex(HandoffDenied, "handoff_revoked"):
            issuer.issue(
                "worker", "worker-token", "checker", (self.read,), expires_at=NOW + 30, parent_receipts=(parent,),
            )
        with redirect_stdout(io.StringIO()) as result:
            self.assertEqual(main(["suspend-run", *options]), 0)
        self.assertEqual(json.loads(result.getvalue())["status"], "suspended")
        with self.assertRaisesRegex(HandoffDenied, "root_run_suspended"):
            issuer.issue("lead", "lead-token", "worker", (self.read,), expires_at=NOW + 50)
