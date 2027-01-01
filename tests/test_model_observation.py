import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.model_observation import MODEL_PREDICATE_TYPE, ModelCallDenied, ModelObserver, ModelProfile
from witnesslattice.policy_gateway import ActionRequest, GatewayDecision, PolicyGateway
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PROMPT = "Synthetic and private support ticket"
ANSWER = "Fixture summary"
LOCAL_MODEL = "Qwen/Qwen3-4B-Instruct-2507"
HOSTED_MODEL = "gpt-5.4-mini-2026-03-17"


class ModelObservationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        contract = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        contract["request_sha256"] = hashlib.sha256(PROMPT.encode()).hexdigest()
        contract["allowed_actions"] = [{
            "tool": "model", "operation": "complete", "resource": "support-summary", "requires_approval": False,
        }]
        path = Path(temp.name) / "contract.json"
        path.write_text(json.dumps(contract), encoding="utf-8")
        self.document = load_contract_document(path)
        self.action = ActionRequest(
            agent_id="support-reviewer", destination="support-model", tool="model",
            operation="complete", resource="support-summary",
        )
        self.local = ModelProfile(
            tenant=contract["tenant"], destination=self.action.destination, resource=self.action.resource,
            endpoint="http://127.0.0.1:8000/v1/chat/completions", model=LOCAL_MODEL,
            kind="local", configured_revision="cdbee75f17c01a7cc42f958dc650907174af0554",
        )
        self.hosted = ModelProfile(
            tenant=contract["tenant"], destination=self.action.destination, resource=self.action.resource,
            endpoint="https://api.openai.com/v1/chat/completions", model=HOSTED_MODEL, kind="hosted",
        )
        self.gate = create_autospec(PolicyGateway, instance=True)
        self.gate.authorize.return_value = GatewayDecision(True, True, "policy_allowed", b"policy-receipt")
        self.signer = Ed25519PrivateKey.generate()
        self.receipts = []

    def observe(self, profile, handler):
        observer = ModelObserver(profile, self.gate, self.signer, self.receipts.append, api_key="fixture-key")
        with patch.object(observer, "_client", return_value=httpx.Client(transport=httpx.MockTransport(handler))):
            return observer.invoke(self.document, self.action, "agent-token", PROMPT)

    @staticmethod
    def answer(model, *, finish_reason="stop"):
        return json.dumps({
            "model": model, "choices": [{
                "message": {"role": "assistant", "content": ANSWER}, "finish_reason": finish_reason,
            }],
        }).encode()

    def test_both_profiles_share_the_contract_and_record_only_endpoint_evidence(self):
        for profile in (self.local, self.hosted):
            with self.subTest(endpoint=profile.kind):
                requests = []
                response = self.answer(profile.model)

                def handler(request):
                    requests.append(request)
                    return httpx.Response(200, content=response)

                observed = self.observe(profile, handler)
                self.assertEqual(observed.status, "observed")
                self.assertEqual(observed.text, ANSWER)
                self.assertEqual(len(requests), 1)
                self.assertEqual(json.loads(requests[0].content)["model"], profile.model)
                statement = verify_statement(decode_envelope(observed.receipt), self.signer.public_key())
                self.assertEqual(statement["predicateType"], MODEL_PREDICATE_TYPE)
                self.assertEqual(statement["subject"][0]["digest"]["sha256"], self.document.sha256)
                evidence = statement["predicate"]
                self.assertEqual(evidence["request_sha256"], hashlib.sha256(requests[0].content).hexdigest())
                self.assertEqual(evidence["response_sha256"], hashlib.sha256(response).hexdigest())
                self.assertEqual(evidence["policy_decision_sha256"], hashlib.sha256(b"policy-receipt").hexdigest())
                for secret in (PROMPT, ANSWER, "fixture-key", "agent-token"):
                    self.assertNotIn(secret, str(statement))

    def test_changed_prompt_and_gateway_denial_prevent_model_access(self):
        observer = ModelObserver(self.local, self.gate, self.signer, self.receipts.append)
        with patch.object(observer, "_client") as create_client:
            with self.assertRaises(ModelCallDenied):
                observer.invoke(self.document, self.action, "agent-token", PROMPT + " changed")
            self.gate.authorize.assert_not_called()
            self.gate.authorize.return_value = GatewayDecision(False, False, "policy_denied", b"recorded")
            with self.assertRaises(ModelCallDenied):
                observer.invoke(self.document, self.action, "agent-token", PROMPT)
            create_client.assert_not_called()

    def test_records_invalid_and_incomplete_model_responses(self):
        scenarios = (
            (200, self.answer("substituted-model"), "invalid_response"),
            (200, self.answer(LOCAL_MODEL, finish_reason="length"), "incomplete"),
            (503, b"fixture service unavailable", "unavailable"),
        )
        for status, body, expected in scenarios:
            with self.subTest(expected=expected):
                observed = self.observe(self.local, lambda _: httpx.Response(status, content=body))
                self.assertEqual(observed.status, expected)
                self.assertIsNone(observed.text)
                evidence = verify_statement(decode_envelope(observed.receipt), self.signer.public_key())["predicate"]
                self.assertEqual(evidence["http_status"], status)
                self.assertEqual(evidence["status"], expected)

    def test_hosted_cleartext_and_unpinned_local_configuration_are_invalid(self):
        for profile, changes in (
            (self.hosted, {"endpoint": "http://api.openai.com/v1/chat/completions"}),
            (self.local, {"configured_revision": "main"}),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                ModelProfile.model_validate({**profile.model_dump(), **changes})


if __name__ == "__main__":
    unittest.main()
