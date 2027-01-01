import hashlib
import json
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.request import urlopen
from unittest.mock import create_autospec, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.opa import OpaPolicy, PolicyDecision, PolicyUnavailable
from witnesslattice.policy_gateway import ActionRequest, POLICY_PREDICATE_TYPE, PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, WorkloadIdentityError, load_registry


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
REGO = EXAMPLES / "opa" / "gateway.rego"
WORKLOAD = "spiffe://demo.ironquorum.test/agents/ci-reviewer"


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.contract = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        self.contract["policy_sha256"] = hashlib.sha256(REGO.read_bytes()).hexdigest()
        self.document = self.save_contract()
        self.identity = create_autospec(WorkloadIdentityBroker, instance=True)
        self.identity.authenticate.return_value = load_registry(EXAMPLES / "workload-registry.json").workloads[0]
        self.policy = create_autospec(OpaPolicy, instance=True)
        self.policy.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=self.contract["policy_sha256"])
        self.signer = Ed25519PrivateKey.generate()
        self.receipts = []
        self.action = ActionRequest(
            agent_id="ci-reviewer", destination="review-service", tool="github",
            operation="read-checks", resource="IronQuorum/wardlattice/pull/1",
        )

    def save_contract(self):
        path = Path(self.temp.name) / "contract.json"
        path.write_text(json.dumps(self.contract), encoding="utf-8")
        return load_contract_document(path)

    def gate(self, mode="enforce", *, policy=None, record=None):
        return PolicyGateway(
            self.identity, policy or self.policy, self.signer, record or self.receipts.append, mode=mode,
        )

    def test_records_exact_contract_and_policy_revision_without_a_token(self):
        result = self.gate().authorize(self.document, self.action, "fixture-agent-token")
        self.assertTrue(result.permitted)
        self.assertEqual(self.receipts, [result.receipt])
        evidence = verify_statement(decode_envelope(result.receipt), self.signer.public_key())
        self.assertEqual(evidence["predicateType"], POLICY_PREDICATE_TYPE)
        self.assertEqual(evidence["subject"][0]["digest"]["sha256"], self.document.sha256)
        predicate = evidence["predicate"]
        self.assertEqual(predicate["evaluated_policy_sha256"], self.contract["policy_sha256"])
        self.assertEqual(predicate["authenticated_workload"], WORKLOAD)
        self.assertEqual(predicate["action"]["resource"], self.action.resource)
        self.assertNotIn("fixture-agent-token", str(evidence))

    def test_observe_records_policy_without_releasing_authority(self):
        result = self.gate("observe").authorize(self.document, self.action, "agent-token")
        self.assertTrue(result.policy_allowed)
        self.assertFalse(result.permitted)
        self.assertEqual(len(self.receipts), 1)

    def test_denies_out_of_scope_writes_destinations_and_actions_needing_approval(self):
        write = self.action.model_copy(update={"operation": "write"})
        other = self.action.model_copy(update={"destination": "other-service"})
        self.contract["allowed_actions"][0]["requires_approval"] = True
        for request, expected in (
            (write, "outside_contract"),
            (other, "destination_not_registered"),
            (self.action, "approval_required"),
        ):
            with self.subTest(reason=expected):
                result = self.gate().authorize(self.save_contract(), request, "agent-token")
                self.assertEqual(result.reason, expected)
                self.assertFalse(result.permitted)
        self.policy.evaluate.assert_not_called()
        self.assertEqual(len(self.receipts), 3)

    def test_wrong_policy_revision_denial_and_unavailability(self):
        for allowed, revision, expected in (
            (True, "0" * 64, "policy_revision_mismatch"),
            (False, self.contract["policy_sha256"], "policy_denied"),
        ):
            with self.subTest(reason=expected):
                self.policy.evaluate.return_value = PolicyDecision(allow=allowed, policy_sha256=revision)
                result = self.gate().authorize(self.document, self.action, "agent-token")
                self.assertFalse(result.permitted)
                self.assertEqual(result.reason, expected)
        self.policy.evaluate.side_effect = PolicyUnavailable("unavailable")
        self.assertEqual(self.gate().authorize(self.document, self.action, "agent-token").reason, "policy_unavailable")
        self.assertEqual(len(self.receipts), 3)

    def test_identity_or_evidence_store_failure_cannot_release_authority(self):
        self.identity.authenticate.side_effect = WorkloadIdentityError("bad identity")
        self.assertEqual(self.gate().authorize(self.document, self.action, "agent-token").reason, "identity_denied")
        self.policy.evaluate.assert_not_called()
        self.identity.authenticate.side_effect = None

        def unavailable(receipt):
            raise OSError("evidence store unavailable")

        with self.assertRaisesRegex(OSError, "evidence store unavailable"):
            self.gate(record=unavailable).authorize(self.document, self.action, "agent-token")

    @unittest.skipUnless(shutil.which("opa"), "OPA executable required for sidecar integration")
    def test_real_opa_sidecar_allows_only_the_reference_action(self):
        metadata = Path(self.temp.name) / "data.json"
        metadata.write_text(json.dumps({"witnesslattice": {"policy_metadata": {
            "sha256": self.contract["policy_sha256"],
        }}}), encoding="utf-8")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        server = subprocess.Popen(
            ["opa", "run", "--server", "--shutdown-grace-period", "1",
             "--addr", f"127.0.0.1:{port}", str(REGO), str(metadata)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(server.wait, timeout=5)
        self.addCleanup(server.terminate)
        deadline = time.monotonic() + 5
        while True:
            try:
                with urlopen(base + "/health", timeout=0.25):
                    break
            except OSError:
                if server.poll() is not None or time.monotonic() >= deadline:
                    self.fail("OPA did not start on loopback")
                time.sleep(0.05)

        gate = self.gate(policy=OpaPolicy(base))
        self.assertTrue(gate.authorize(self.document, self.action, "fixture-svid").permitted)
        scope = self.contract["allowed_actions"][0].copy()
        scope["resource"] = "IronQuorum/wardlattice/pull/2"
        self.contract["allowed_actions"].append(scope)
        wrong_pr = self.action.model_copy(update={"resource": scope["resource"]})
        result = gate.authorize(self.save_contract(), wrong_pr, "fixture-svid")
        self.assertFalse(result.permitted)
        self.assertEqual(result.reason, "policy_denied")


class OpaTests(unittest.TestCase):
    def test_rejects_nonlocal_plaintext_and_missing_decisions(self):
        with self.assertRaisesRegex(ValueError, "HTTPS origin or a loopback"):
            OpaPolicy("http://outside.example.test")
        policy = OpaPolicy("http://127.0.0.1:8181")
        for response in (b"{}", b'{"result":{"allow":"true","policy_sha256":"bad"}}', b'{"result":null}'):
            with self.subTest(response=response):
                with patch.object(policy._opener, "open") as open_response:
                    content = open_response.return_value.__enter__.return_value
                    content.status = 200
                    content.read.return_value = response
                    with self.assertRaises(PolicyUnavailable):
                        policy.evaluate({"tenant": "demo"})


if __name__ == "__main__":
    unittest.main()
