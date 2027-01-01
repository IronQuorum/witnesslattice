import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.mounted_release import MAX_MOUNTED_ARTIFACT_BYTES, MountedArtifactPaths, MountedReleaseObserver
from witnesslattice.release_integrity import (
    ApprovedRelease, ReleaseArtifacts, ReleaseScope, ReleaseTarget, ReleaseVerifier,
    RuntimeReleaseObservation, sign_approved_release, sign_runtime_release,
)


NOW = 1_800_000_000


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "Mounted measurement requires protected regular-file reads")
class MountedReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        folder = Path(directory.name)
        self.paths = MountedArtifactPaths(folder / "model.json", folder / "instructions.txt", folder / "tools.json")
        self.paths.model_manifest.write_bytes(b"fixture model manifest")
        self.paths.instructions_bundle.write_bytes(b"approved instructions")
        self.paths.tool_inventory.write_bytes(b"approved tools")
        self.scope = ReleaseScope(
            tenant="ironquorum-demo", agent_id="ci-reviewer",
            workload_id="spiffe://demo.ironquorum.test/agents/ci-reviewer", deployment="staging/reviewer",
        )
        self.image = RuntimeReleaseObservation(
            scope=self.scope, collector="kube-source", observed_at=NOW,
            artifacts=ReleaseArtifacts(runtime_image_sha256="a" * 64), source_evidence_sha256="b" * 64,
        )
        self.read_image = Mock(return_value=self.image)
        self.observer = MountedReleaseObserver(
            self.scope, "deployment-collector", self.paths, read_image=self.read_image,
            image_collector="kube-source", clock=lambda: NOW,
        )

    def test_measurement_detects_instruction_and_tool_changes_against_signed_release(self):
        observed = self.observer.collect()
        self.assertEqual(observed.artifacts.runtime_image_sha256, "a" * 64)
        self.assertEqual(observed.artifacts.model_manifest_sha256, hashlib.sha256(b"fixture model manifest").hexdigest())
        self.assertEqual(observed.source_evidence_sha256, "b" * 64)
        approver = Ed25519PrivateKey.generate()
        collector = Ed25519PrivateKey.generate()
        baseline = sign_approved_release(ApprovedRelease(
            scope=self.scope, release_id="r1", artifacts=observed.artifacts, approved_at=NOW - 60, expires_at=NOW + 60,
        ), approver)
        verifier = ReleaseVerifier(
            ReleaseTarget(scope=self.scope, active_release_id="r1", observer="deployment-collector"),
            approver.public_key(), collector.public_key(),
        )
        first = verifier.review(baseline, sign_runtime_release(observed, collector), as_of=NOW)
        self.assertEqual(first.status, "verified")
        self.paths.instructions_bundle.write_bytes(b"changed without approval")
        self.paths.tool_inventory.write_bytes(b"changed tool list")
        updated = self.observer.collect()
        review = verifier.review(baseline, sign_runtime_release(updated, collector), as_of=NOW)
        self.assertEqual(review.status, "drift")
        self.assertEqual({item.artifact for item in review.findings if item.status == "drift"}, {
            "instructions_sha256", "tool_inventory_sha256",
        })

    def test_missing_symlinked_and_oversized_files_remain_unverified(self):
        self.paths.model_manifest.unlink()
        self.paths.model_manifest.symlink_to(self.paths.tool_inventory)
        self.paths.instructions_bundle.unlink()
        with self.paths.tool_inventory.open("wb") as artifact:
            artifact.truncate(MAX_MOUNTED_ARTIFACT_BYTES + 1)
        result = self.observer.collect().artifacts
        self.assertIsNone(result.model_manifest_sha256)
        self.assertIsNone(result.instructions_sha256)
        self.assertIsNone(result.tool_inventory_sha256)
        self.assertEqual(result.runtime_image_sha256, "a" * 64)

    def test_image_binding_requires_the_expected_collector_scope_and_collection_time(self):
        another = self.scope.model_copy(update={"deployment": "production/reviewer"})
        for changes in ({"scope": another}, {"collector": "other"}, {"observed_at": NOW - 1}, {"observed_at": NOW + 1}):
            with self.subTest(changes=changes):
                self.read_image.return_value = self.image.model_copy(update=changes)
                observed = self.observer.collect()
                self.assertIsNone(observed.artifacts.runtime_image_sha256)
                self.assertIsNone(observed.source_evidence_sha256)
                self.assertIsNotNone(observed.artifacts.instructions_sha256)
