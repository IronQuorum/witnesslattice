import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.release_integrity import (
    ApprovedRelease,
    ReleaseArtifacts,
    ReleaseScope,
    ReleaseTarget,
    ReleaseVerifier,
    RuntimeReleaseObservation,
    sign_approved_release,
    sign_runtime_release,
)


NOW = 1_800_000_000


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
