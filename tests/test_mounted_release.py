import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.cli import main
from witnesslattice.kubernetes_release import PodObservationBinding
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

    def test_collector_command_measures_files_and_signs_scoped_kubernetes_evidence(self):
        folder = self.paths.model_manifest.parent
        binding_file, token_file = folder / "binding.json", folder / "observer-token"
        key_file, receipt = folder / "observer.pem", folder / "observation.json"
        binding = PodObservationBinding(
            scope=self.scope, collector="kube-source", namespace="staging", pod_name="reviewer",
            pod_uid="fixture-pod-uid", service_account="reviewer", container="agent",
        )
        binding_file.write_text(binding.model_dump_json(), encoding="utf-8")
        token_file.write_bytes(b"fixture-read-only-token\n")
        key = Ed25519PrivateKey.generate()
        key_file.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        command = [
            "observe-agent-release", "--binding", str(binding_file), "--token-file", str(token_file),
            "--api-origin", "https://cluster.example.test", "--collector", "deployment-collector",
            "--model-manifest", str(self.paths.model_manifest), "--instructions", str(self.paths.instructions_bundle),
            "--tool-inventory", str(self.paths.tool_inventory), "--private-key", str(key_file), "--receipt", str(receipt),
        ]
        with (
            patch("witnesslattice.kubernetes_release.KubernetesPodObserver", autospec=True) as cluster,
            patch("witnesslattice.cli.time.time", return_value=NOW),
            redirect_stdout(io.StringIO()) as output,
        ):
            cluster.return_value.collect.return_value = self.image
            self.assertEqual(main(command), 0)
            cluster.return_value.collect.assert_called_once_with()
            self.assertEqual(cluster.call_args.args, (binding, "https://cluster.example.test", "fixture-read-only-token"))
        report = json.loads(output.getvalue())
        self.assertEqual(len(report["measured_artifacts"]), 4)
        statement = verify_statement(decode_envelope(receipt.read_bytes()), key.public_key())
        observed = RuntimeReleaseObservation.model_validate(statement["predicate"])
        self.assertEqual(observed.collector, "deployment-collector")
        self.assertEqual(observed.artifacts.model_manifest_sha256, hashlib.sha256(b"fixture model manifest").hexdigest())
        self.assertEqual(observed.source_evidence_sha256, self.image.source_evidence_sha256)
        self.assertNotIn("fixture-read-only-token", str(statement))
        token_file.write_bytes(b"\xff")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main([*command[:-1], str(folder / "invalid.json")]), 1)
        self.assertFalse((folder / "invalid.json").exists())
