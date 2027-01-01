import hashlib
import json
import ssl
import unittest
from copy import deepcopy

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.kubernetes_release import (
    MAX_POD_RESPONSE_BYTES, KubernetesPodObserver, PodObservationBinding, PodObservationUnavailable,
)
from witnesslattice.release_integrity import (
    ApprovedRelease, ReleaseArtifacts, ReleaseScope, ReleaseTarget, ReleaseVerifier, sign_approved_release,
    sign_runtime_release,
)


NOW = 1_800_000_000
IMAGE = "a" * 64


class KubernetesReleaseTests(unittest.TestCase):
    def setUp(self):
        self.scope = ReleaseScope(
            tenant="ironquorum-demo", agent_id="ci-reviewer",
            workload_id="spiffe://demo.ironquorum.test/agents/ci-reviewer", deployment="demo/ci-reviewer",
        )
        self.binding = PodObservationBinding(
            scope=self.scope, collector="kubernetes-api", namespace="demo", pod_name="ci-reviewer-1",
            pod_uid="expected-uid", service_account="reviewer", container="agent",
        )
        self.pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "ci-reviewer-1", "namespace": "demo", "uid": "expected-uid"},
            "spec": {
                "serviceAccountName": "reviewer", "containers": [{"name": "agent", "image": "registry.test/agent:tag"}],
            },
            "status": {"phase": "Running", "containerStatuses": [{
                "name": "agent", "ready": True, "state": {"running": {}},
                "imageID": f"docker-pullable://registry.test/agent@sha256:{IMAGE}",
            }]},
        }
        self.requests = []

    def collect_response(self, *, document=None, raw=None, status=200):
        if raw is None:
            raw = json.dumps(document if document is not None else self.pod).encode()

        def api(request):
            self.requests.append(request)
            return httpx.Response(status, content=raw)

        observer = KubernetesPodObserver(
            self.binding, "https://cluster.example.test", "fixture-read-only-token",
            transport=httpx.MockTransport(api), clock=lambda: NOW,
        )
        return observer.collect()

    def test_one_scoped_get_observes_runtime_image_and_binds_exact_api_response(self):
        raw = json.dumps(self.pod).encode()
        observation = self.collect_response(raw=raw)
        self.assertEqual(len(self.requests), 1)
        request = self.requests[0]
        self.assertEqual((request.method, request.url.path), ("GET", "/api/v1/namespaces/demo/pods/ci-reviewer-1"))
        self.assertEqual(request.headers["Authorization"], "Bearer fixture-read-only-token")
        self.assertEqual(observation.artifacts.runtime_image_sha256, IMAGE)
        self.assertEqual(observation.source_evidence_sha256, hashlib.sha256(raw).hexdigest())
        self.assertIsNone(observation.artifacts.model_manifest_sha256)
        self.assertIsNone(observation.artifacts.instructions_sha256)
        self.assertIsNone(observation.artifacts.tool_inventory_sha256)
        self.assertNotIn("fixture-read-only-token", observation.model_dump_json())

    def test_runtime_image_drift_is_visible_even_when_other_artifacts_are_unknown(self):
        approved = ApprovedRelease(
            scope=self.scope, release_id="r1", approved_at=NOW - 20, expires_at=NOW + 60,
            artifacts=ReleaseArtifacts(
                runtime_image_sha256="0" * 64, model_manifest_sha256="1" * 64,
                instructions_sha256="2" * 64, tool_inventory_sha256="3" * 64,
            ),
        )
        approver, observer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        verifier = ReleaseVerifier(
            ReleaseTarget(scope=self.scope, active_release_id="r1", observer=self.binding.collector),
            approver.public_key(), observer.public_key(),
        )
        review = verifier.review(
            sign_approved_release(approved, approver), sign_runtime_release(self.collect_response(), observer), as_of=NOW,
        )
        self.assertEqual(review.status, "drift")
        self.assertEqual(review.findings[0].observed_sha256, IMAGE)
        self.assertEqual([item.status for item in review.findings[1:]], ["unverified"] * 3)

    def test_replacement_pod_wrong_workload_and_duplicate_container_are_refused(self):
        wrong_uid, wrong_identity, duplicate, stopping = (deepcopy(self.pod) for _ in range(4))
        wrong_uid["metadata"]["uid"] = "replacement"
        wrong_identity["spec"]["serviceAccountName"] = "different-workload"
        duplicate["status"]["containerStatuses"] *= 2
        stopping["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
        for document in (wrong_uid, wrong_identity, duplicate, stopping):
            with self.assertRaises(PodObservationUnavailable):
                self.collect_response(document=document)

    def test_spec_tag_and_runtime_internal_identifier_do_not_prove_an_image_manifest(self):
        self.pod["spec"]["containers"][0]["image"] = f"registry.test/agent@sha256:{IMAGE}"
        self.pod["status"]["containerStatuses"][0]["imageID"] = f"containerd://sha256:{IMAGE}"
        self.assertIsNone(self.collect_response().artifacts.runtime_image_sha256)

    def test_unavailable_redirect_malformed_and_oversized_api_results_are_refused(self):
        for options in ({"status": 403}, {"status": 302}, {"raw": b'{"kind":"Pod","kind":"other"}'},
                        {"raw": b"x" * (MAX_POD_RESPONSE_BYTES + 1)}):
            with self.subTest(options=list(options)), self.assertRaises(PodObservationUnavailable):
                self.collect_response(**options)
        self.assertEqual(len(self.requests), 4)

    def test_tls_origin_and_hostname_verification_cannot_be_disabled_by_settings(self):
        with self.assertRaisesRegex(ValueError, "HTTPS API origin"):
            KubernetesPodObserver(self.binding, "http://cluster.example.test", "fixture-read-only-token")
        context = ssl.create_default_context()
        context.check_hostname = False
        with self.assertRaisesRegex(ValueError, "certificate and hostname"):
            KubernetesPodObserver(
                self.binding, "https://cluster.example.test", "fixture-read-only-token", tls_context=context,
            )
