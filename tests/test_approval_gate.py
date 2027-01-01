import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.action import ActionRequest
from witnesslattice.approval import ApprovalDenied, sign_approval, verify_approval
from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, WorkloadIdentityError, load_registry


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
NOW = 1_800_000_000
ARGS = b'{"approved_change":"fixture"}'


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        raw = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        raw["allowed_actions"][0]["operation"] = "propose-change"
        raw["allowed_actions"][0]["requires_approval"] = True
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "contract.json"
            file.write_text(json.dumps(raw), encoding="utf-8")
            self.document = load_contract_document(file)
        self.action = ActionRequest(
            agent_id="ci-reviewer", destination="review-service", tool="github",
            operation="propose-change", resource="IronQuorum/wardlattice/pull/1",
        )
        self.approver = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.trust = {(self.document.contract.tenant, "review-owner"): self.approver.public_key()}
        clock = patch("witnesslattice.approval.time.time", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.receipt = sign_approval(
            self.document, self.action, ARGS, approval_id="approval-1", approver="review-owner",
            expires_at=NOW + 60, private_key=self.approver,
        )
        self.identity = create_autospec(WorkloadIdentityBroker, instance=True)
        self.identity.authenticate.return_value = load_registry(EXAMPLES / "workload-registry.json").workloads[0]
        self.opa = create_autospec(OpaPolicy, instance=True)
        self.opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=self.document.contract.policy_sha256)
        self.decisions = []
        self.gateway = PolicyGateway(
            self.identity, self.opa, self.signer, self.decisions.append, mode="enforce", approval_keys=self.trust,
        )

    def authorize(self, arguments=ARGS):
        return self.gateway.authorize(
            self.document, self.action, "fresh-workload-token", arguments=arguments, approval_receipt=self.receipt,
        )

    def test_exact_approval_is_included_in_a_separate_gateway_decision(self):
        decision = self.authorize()
        self.assertTrue(decision.permitted)
        statement = verify_statement(decode_envelope(decision.receipt), self.signer.public_key())
        self.assertEqual(statement["predicate"]["approval_id"], "approval-1")
        self.assertNotIn(ARGS.decode(), str(statement))
        self.assertNotIn("fresh-workload-token", str(statement))

    def test_changed_bytes_or_absent_proof_denies_before_policy_evaluation(self):
        self.assertEqual(self.authorize(b'{"approved_change":"altered"}').reason, "approval_invalid")
        self.assertEqual(self.gateway.authorize(self.document, self.action, "token").reason, "approval_required")
        self.opa.evaluate.assert_not_called()

    def test_signature_contract_and_tenant_scopes_are_required(self):
        changed = self.action.model_copy(update={"destination": "different-service"})
        with self.assertRaisesRegex(ApprovalDenied, "does not authorize"):
            verify_approval(self.document, changed, ARGS, self.receipt, self.trust)
        with self.assertRaisesRegex(ApprovalDenied, "no trusted approver"):
            verify_approval(self.document, self.action, ARGS, self.receipt, {("other", "review-owner"): self.approver.public_key()})
        with self.assertRaises(ApprovalDenied):
            verify_approval(self.document, self.action, ARGS, self.receipt, {
                (self.document.contract.tenant, "review-owner"): Ed25519PrivateKey.generate().public_key(),
            })

    def test_expired_approvals_fail_when_a_task_resumes(self):
        self.clock.return_value = NOW + 60
        self.assertEqual(self.authorize().reason, "approval_invalid")
        self.opa.evaluate.assert_not_called()

    def test_current_identity_and_policy_are_checked_after_pause(self):
        self.assertTrue(self.authorize().permitted)
        self.identity.authenticate.side_effect = WorkloadIdentityError("revoked")
        self.assertEqual(self.authorize().reason, "identity_denied")
        self.identity.authenticate.side_effect = None
        self.opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256="0" * 64)
        self.assertEqual(self.authorize().reason, "policy_revision_mismatch")
        self.assertEqual(self.identity.authenticate.call_count, 3)

    def test_approval_expiring_during_policy_read_cannot_permit_action(self):
        self.clock.side_effect = (NOW + 59, NOW + 60, NOW + 60)
        self.assertEqual(self.authorize().reason, "approval_expired")
        self.assertFalse(verify_statement(
            decode_envelope(self.decisions[-1]), self.signer.public_key(),
        )["predicate"]["permitted"])


if __name__ == "__main__":
    unittest.main()
