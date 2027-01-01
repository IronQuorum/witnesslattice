import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.types import CallToolResult

from witnesslattice.ci_workflow import CiWorkflow
from witnesslattice.claim_receipts import verify_claims
from witnesslattice.github_checks import CiClaim, CiReview, CiVerdict, GitHubChecks
from witnesslattice.mcp_tools import McpToolAdapter
from witnesslattice.model_observation import ModelObservation, ModelObserver
from witnesslattice.policy_gateway import ActionRequest
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class CiWorkflowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.review_bytes = (EXAMPLES / "wardlattice-ci-review.json").read_bytes()
        self.review = CiReview.model_validate_json(self.review_bytes)
        self.claim = CiClaim.model_validate_json((EXAMPLES / "wardlattice-ci-claim.json").read_bytes())
        task = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        task["request_sha256"] = hashlib.sha256(self.review_bytes).hexdigest()
        task["required_outcomes"][0]["resource"] = self.review.resource
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "contract.json"
            path.write_text(json.dumps(task), encoding="utf-8")
            self.document = load_contract_document(path)
        self.tool_action = ActionRequest(
            agent_id="ci-reviewer", destination="review-service", tool="github", operation="read-checks",
            resource=self.review.resource,
        )
        self.model_action = ActionRequest(
            agent_id="ci-reviewer", destination="approved-model", tool="model", operation="complete",
            resource="ci-review-model",
        )
        self.tool = create_autospec(McpToolAdapter, instance=True)
        self.tool.invoke.return_value = CallToolResult(content=[], structuredContent=self.claim.model_dump())
        self.model = create_autospec(ModelObserver, instance=True)
        self.model.invoke.return_value = ModelObservation("observed", b"model-receipt", self.claim.model_dump_json())
        self.github = create_autospec(GitHubChecks, instance=True)
        self.github.verify.return_value = CiVerdict(
            "verified", "claim_matches_github", self.review.expected_head, self.review.expected_head, True,
        )
        self.key = Ed25519PrivateKey.generate()
        self.pilot = CiWorkflow(self.tool, self.model, self.github, self.key)

    async def run_pilot(self, review_bytes=None):
        return await self.pilot.run(
            self.document, review_bytes or self.review_bytes, self.tool_action, self.model_action,
            "fixture-agent", tool_name="read_ci",
        )

    async def test_single_tool_call_and_separate_github_read_produce_a_verified_receipt(self):
        result = await self.run_pilot()
        self.assertEqual(result.verdict, "verified")
        self.tool.invoke.assert_awaited_once_with(
            self.document, self.tool_action, "fixture-agent", "read_ci", {
                "repository": self.review.repository, "pull_number": self.review.pull_number,
                "head_sha": self.review.expected_head,
            },
        )
        self.assertEqual(self.model.invoke.call_args.args[-1], self.review_bytes.decode())
        self.assertIn(self.review.expected_head, self.model.invoke.call_args.kwargs["context"])
        self.github.verify.assert_called_once_with(self.review, self.claim)
        status = verify_claims(self.document, [result.github_receipt], {"github": self.key.public_key()})
        self.assertEqual(status[0].verdict, "verified")

    async def test_false_tool_claim_cannot_pass_even_with_a_correct_model_report(self):
        wrong = self.claim.model_copy(update={"checks_passed": False})
        self.tool.invoke.return_value = CallToolResult(content=[], structuredContent=wrong.model_dump())
        result = await self.run_pilot()
        self.assertEqual(result.verdict, "failed")
        self.assertEqual(result.reason, "mcp_claim_contradicts_github")
        self.assertIsNotNone(result.github_receipt)

    async def test_ambiguous_github_evidence_cannot_generate_a_positive_observation(self):
        self.github.verify.return_value = CiVerdict(
            "unverified", "required_check_evidence_incomplete", self.review.expected_head, self.review.expected_head,
        )
        result = await self.run_pilot()
        self.assertEqual(result.verdict, "unverified")
        self.assertIsNone(result.github_receipt)

    async def test_altered_mandate_is_rejected_before_using_an_endpoint(self):
        result = await self.run_pilot(self.review_bytes + b" ")
        self.assertEqual(result.reason, "review_outside_contract")
        self.tool.invoke.assert_not_awaited()
        self.model.invoke.assert_not_called()
        self.github.verify.assert_not_called()

    async def test_malformed_model_claim_and_wrong_tool_head_do_not_verify(self):
        self.model.invoke.return_value = ModelObservation("observed", b"model-receipt", "not a CI report")
        result = await self.run_pilot()
        self.assertEqual(result.reason, "model_claim_invalid")
        self.assertIsNone(result.github_receipt)
        self.github.verify.assert_not_called()
        wrong = self.claim.model_copy(update={"head_sha": "f" * 40})
        self.tool.invoke.return_value = CallToolResult(content=[], structuredContent=wrong.model_dump())
        self.model.invoke.reset_mock()
        result = await self.run_pilot()
        self.assertEqual(result.reason, "mcp_head_mismatch")
        self.model.invoke.assert_not_called()


if __name__ == "__main__":
    unittest.main()
