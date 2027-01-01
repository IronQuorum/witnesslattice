import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.claim_receipts import sign_observations, verify_claims
from witnesslattice.github_checks import CiClaim, CiReview, GitHubChecks, observations_for_ci
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class GitHubVerificationTests(unittest.TestCase):
    def setUp(self):
        self.review_bytes = (EXAMPLES / "wardlattice-ci-review.json").read_bytes()
        self.review = CiReview.model_validate_json(self.review_bytes)
        self.claim = CiClaim.model_validate_json((EXAMPLES / "wardlattice-ci-claim.json").read_bytes())
        self.check = {
            "id": 1, "name": "validate", "app": {"id": 15368}, "head_sha": self.review.expected_head,
            "status": "completed", "conclusion": "success",
        }
        self.urls = []
        self.pull_reads = 0

    def verify(self, runs, *, first=None, last=None, status=200, claim=None):
        def github(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.host, "api.github.com")
            self.urls.append(request.url.path)
            if "/pulls/" in request.url.path:
                self.pull_reads += 1
                replacement = first if self.pull_reads == 1 else last
                return httpx.Response(200, json={
                    "number": self.review.pull_number, "base": {"repo": {"full_name": self.review.repository}},
                    "head": {"sha": replacement or self.review.expected_head},
                })
            self.assertIn(self.review.expected_head, request.url.path)
            if status != 200:
                return httpx.Response(status)
            return httpx.Response(200, json={"total_count": len(runs), "check_runs": runs})

        verifier = GitHubChecks()
        client = httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(github))
        with patch.object(verifier, "_client", return_value=client):
            return verifier.verify(self.review, claim or self.claim)

    def test_expected_commit_check_and_producer_verify(self):
        result = self.verify([self.check])
        self.assertEqual(result.verdict, "verified")
        self.assertTrue(result.checks_passed)
        self.assertEqual(result.evidence[0].app_id, 15368)
        self.assertEqual(self.pull_reads, 2)

    def test_checks_failure_contradicts_success_claim(self):
        result = self.verify([{**self.check, "conclusion": "failure"}])
        self.assertEqual(result.verdict, "failed")
        self.assertFalse(result.checks_passed)

    def test_missing_wrong_producer_wrong_commit_and_duplicate_are_unverified(self):
        for runs in (
            [],
            [{**self.check, "app": {"id": 42}}],
            [{**self.check, "head_sha": "f" * 40}],
            [self.check, {**self.check, "id": 2}],
            [{**self.check, "status": "in_progress", "conclusion": None}],
        ):
            with self.subTest(runs=runs):
                result = self.verify(runs)
                self.assertEqual(result.verdict, "unverified")
                self.assertIsNone(result.checks_passed)

    def test_wrong_agent_head_is_rejected_before_the_network_read(self):
        wrong = self.claim.model_copy(update={"head_sha": "f" * 40})
        result = self.verify([self.check], claim=wrong)
        self.assertEqual(result.reason, "claim_head_mismatch")
        self.assertEqual(self.urls, [])

    def test_changed_head_and_source_unavailability_do_not_pass(self):
        result = self.verify([self.check], last="f" * 40)
        self.assertEqual(result.reason, "pull_head_changed")
        result = self.verify([self.check], status=503)
        self.assertEqual(result.reason, "github_evidence_unavailable")

    def test_authoritative_outcome_can_use_the_existing_signed_receipt_verifier(self):
        verdict = self.verify([self.check])
        contract = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        contract["request_sha256"] = hashlib.sha256(self.review_bytes).hexdigest()
        contract["required_outcomes"][0]["resource"] = self.review.resource
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "contract.json"
            path.write_text(json.dumps(contract), encoding="utf-8")
            document = load_contract_document(path)
        private_key = Ed25519PrivateKey.generate()
        observations = observations_for_ci(document, self.review, self.review_bytes, verdict)
        receipt = sign_observations(document, "github", observations, private_key)
        verified = verify_claims(document, [receipt], {"github": private_key.public_key()})
        self.assertEqual(verified[0].verdict, "verified")
        with self.assertRaisesRegex(ValueError, "same review"):
            observations_for_ci(document, self.review, self.review_bytes + b" ", verdict)


if __name__ == "__main__":
    unittest.main()
