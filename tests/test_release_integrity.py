import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, create_autospec, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from witnesslattice.action import ActionRequest
from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.cli import main
from witnesslattice.fleet_budget import FleetBudgetLedger, FleetCharge
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.release_integrity import (
    ApprovedRelease,
    ReleaseAdmission,
    ReleaseArtifacts,
    ReleaseEnrollment,
    ReleaseScope,
    ReleaseTarget,
    ReleaseVerifier,
    RuntimeReleaseObservation,
    sign_approved_release,
    sign_runtime_release,
)
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, load_registry


NOW = 1_800_000_000
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ReleaseIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.approver = Ed25519PrivateKey.generate()
        self.collector = Ed25519PrivateKey.generate()
        self.scope = ReleaseScope(
            tenant="ironquorum-demo", agent_id="ci-reviewer",
            workload_id="spiffe://demo.ironquorum.test/agents/ci-reviewer", deployment="staging/reviewer",
        )
        self.target = ReleaseTarget(scope=self.scope, active_release_id="release-2", observer="staging-controller")
        artifacts = ReleaseArtifacts(
            runtime_image_sha256="a" * 64, model_manifest_sha256="b" * 64,
            instructions_sha256="c" * 64, tool_inventory_sha256="d" * 64,
        )
        self.baseline = ApprovedRelease(
            scope=self.scope, release_id=self.target.active_release_id, artifacts=artifacts,
            approved_at=NOW - 600, expires_at=NOW + 60,
        )
        self.observation = RuntimeReleaseObservation(
            scope=self.scope, collector=self.target.observer, artifacts=artifacts, observed_at=NOW - 5,
        )
        self.verifier = ReleaseVerifier(self.target, self.approver.public_key(), self.collector.public_key())

    def review(self, *, baseline=None, observation=None):
        return self.verifier.review(
            sign_approved_release(baseline or self.baseline, self.approver),
            sign_runtime_release(observation or self.observation, self.collector), as_of=NOW,
        )

    def test_exact_release_and_observed_artifacts_verify(self):
        review = self.review()
        self.assertEqual(review.status, "verified")
        self.assertEqual(len(review.findings), 4)
        self.assertTrue(all(item.status == "verified" for item in review.findings))

    def test_reports_unauthorized_model_instructions_and_tools_and_unknown_image(self):
        modified = self.observation.model_copy(update={"artifacts": ReleaseArtifacts(
            model_manifest_sha256="d" * 64, instructions_sha256="e" * 64, tool_inventory_sha256="f" * 64,
        )})
        review = self.review(observation=modified)
        self.assertEqual(review.status, "drift")
        self.assertEqual({item.artifact: item.status for item in review.findings}, {
            "runtime_image_sha256": "unverified", "model_manifest_sha256": "drift",
            "instructions_sha256": "drift", "tool_inventory_sha256": "drift",
        })

    def test_missing_artifact_evidence_leaves_release_unverified(self):
        partial = self.observation.artifacts.model_copy(update={"tool_inventory_sha256": None})
        review = self.review(observation=self.observation.model_copy(update={"artifacts": partial}))
        self.assertEqual((review.status, review.reason), ("unverified", "runtime_artifact_evidence_incomplete"))
        with self.assertRaisesRegex(ValueError, "every artifact"):
            sign_approved_release(self.baseline.model_copy(update={"artifacts": partial}), self.approver)

    def test_an_active_release_cannot_roll_back_or_substitute_a_deployment(self):
        old = self.baseline.model_copy(update={"release_id": "release-1"})
        previous = self.review(baseline=old)
        self.assertEqual(previous.reason, "release_approval_scope_mismatch")
        other = self.observation.model_copy(update={"scope": self.scope.model_copy(update={
            "deployment": "production/reviewer",
        })})
        self.assertEqual(self.review(observation=other).reason, "runtime_observation_invalid")
        other = self.observation.model_copy(update={"collector": "agent-supplied-sensor"})
        self.assertEqual(self.review(observation=other).reason, "runtime_observation_scope_mismatch")

    def test_approver_cannot_impersonate_observer_and_stale_evidence_is_unverified(self):
        with self.assertRaisesRegex(ValueError, "distinct public keys"):
            ReleaseVerifier(self.target, self.approver.public_key(), self.approver.public_key())
        review = self.verifier.review(
            sign_approved_release(self.baseline, self.approver), sign_runtime_release(self.observation, self.approver),
            as_of=NOW,
        )
        self.assertEqual(review.reason, "runtime_observation_invalid")
        for timestamp in (NOW - 301, NOW + 1, self.baseline.approved_at - 1):
            with self.subTest(observed_at=timestamp):
                stale = self.observation.model_copy(update={"observed_at": timestamp})
                self.assertEqual(self.review(observation=stale).reason, "runtime_observation_outside_review_window")
        expired = self.baseline.model_copy(update={"expires_at": NOW})
        self.assertEqual(self.review(baseline=expired).reason, "release_approval_inactive")

    def gateway(self, admission, budget=None):
        identity = create_autospec(WorkloadIdentityBroker, instance=True)
        identity.authenticate.return_value = load_registry(EXAMPLES / "workload-registry.json").workloads[0]
        document = load_contract_document(EXAMPLES / "task-contract.json")
        opa = create_autospec(OpaPolicy, instance=True)
        opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=document.contract.policy_sha256)
        signing_key = Ed25519PrivateKey.generate()
        gateway = PolicyGateway(
            identity, opa, signing_key, lambda receipt: None,
            mode="enforce", release_admission=admission, fleet_budget=budget,
        )
        grant = document.contract.allowed_actions[0]
        action = ActionRequest(
            agent_id=self.scope.agent_id, destination="review-service", tool=grant.tool,
            operation=grant.operation, resource=grant.resource,
        )
        return gateway, document, action, signing_key

    def test_gateway_requires_independent_enrollment_and_current_measurements(self):
        baseline = sign_approved_release(self.baseline, self.approver)
        observation = sign_runtime_release(self.observation, self.collector)
        source = Mock(return_value=(baseline, observation))
        gateway, document, action, signing_key = self.gateway(ReleaseAdmission((ReleaseEnrollment(self.verifier, source),)))
        with patch("witnesslattice.policy_gateway.time.time", return_value=NOW):
            allowed = gateway.authorize(document, action, "fixture-token")
            self.assertTrue(allowed.permitted)
            predicate = verify_statement(decode_envelope(allowed.receipt), signing_key.public_key())["predicate"]
            self.assertEqual(predicate["release_evidence"]["approval_sha256"], hashlib.sha256(baseline).hexdigest())
            self.assertEqual(predicate["release_evidence"]["observation_sha256"], hashlib.sha256(observation).hexdigest())
            new_artifacts = self.observation.artifacts.model_copy(update={"tool_inventory_sha256": "9" * 64})
            drifted = self.observation.model_copy(update={"artifacts": new_artifacts})
            source.return_value = baseline, sign_runtime_release(drifted, self.collector)
            denied = gateway.authorize(document, action, "fixture-token")
            self.assertFalse(denied.permitted)
            self.assertEqual(denied.reason, "runtime_artifact_drift")
            source.side_effect = OSError("collector unavailable")
            self.assertEqual(gateway.authorize(document, action, "fixture-token").reason, "release_evidence_unavailable")
            unknown, _, _, _ = self.gateway(ReleaseAdmission(()))
            self.assertEqual(unknown.authorize(document, action, "fixture-token").reason, "release_enrollment_missing")

    def test_release_evidence_cannot_expire_during_a_budget_reservation_and_allow_dispatch(self):
        target = self.target.model_copy(update={"maximum_observation_age": 5})
        verifier = ReleaseVerifier(target, self.approver.public_key(), self.collector.public_key())
        source = Mock(return_value=(
            sign_approved_release(self.baseline, self.approver), sign_runtime_release(self.observation, self.collector),
        ))
        budget = create_autospec(FleetBudgetLedger, instance=True)
        gateway, document, action, _ = self.gateway(ReleaseAdmission((ReleaseEnrollment(verifier, source),)), budget)
        with patch("witnesslattice.policy_gateway.time.time", return_value=NOW) as clock:
            def wait_for_storage(*args, **kwargs):
                self.assertEqual(kwargs["authority_expires_at"], NOW + 1)
                clock.return_value = NOW + 1
                return FleetCharge(True, "fleet_action_charged", 1, NOW + 60)
            budget.charge.side_effect = wait_for_storage
            result = gateway.authorize(document, action, "fixture-token")
        self.assertFalse(result.permitted)
        self.assertEqual(result.reason, "runtime_release_evidence_expired")

    def test_installed_commands_exchange_distinct_approval_and_runtime_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            target = folder / "target.json"
            target.write_text(self.target.model_dump_json(), encoding="utf-8")
            release, runtime = folder / "approval.json", folder / "runtime.json"
            roles = (
                ("sign-approved-release", self.approver, self.baseline, release),
                ("sign-runtime-release", self.collector, self.observation, runtime),
            )
            publics = []
            for index, (command, key, evidence, receipt) in enumerate(roles):
                private, public = folder / f"role-{index}-private.pem", folder / f"role-{index}-public.pem"
                private.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
                public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
                statement = folder / f"statement-{index}.json"
                statement.write_text(evidence.model_dump_json(), encoding="utf-8")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(main([
                        command, "--statement", str(statement), "--private-key", str(private), "--receipt", str(receipt),
                    ]), 0)
                publics.append(public)
            review = [
                "review-agent-release", "--target", str(target), "--approver-key", str(publics[0]),
                "--observer-key", str(publics[1]), "--approval-receipt", str(release), "--as-of", str(NOW),
            ]
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main([*review, "--observation-receipt", str(runtime)]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "verified")
            with redirect_stdout(io.StringIO()) as missing:
                self.assertEqual(main(review), 1)
            self.assertEqual(json.loads(missing.getvalue())["reason"], "runtime_observation_missing")
            with redirect_stdout(io.StringIO()) as swapped:
                self.assertEqual(main([*review, "--observation-receipt", str(release)]), 1)
            self.assertEqual(json.loads(swapped.getvalue())["reason"], "runtime_observation_invalid")
