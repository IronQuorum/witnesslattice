import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.action import ActionRequest
from witnesslattice.approval import sign_approval
from witnesslattice.github_checks import RequiredCheck
from witnesslattice.github_draft import DraftChange, DraftProfile, GitHubDraftReader, GitHubDraftWriter, ProtectedDraftWorkflow
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.operation_ledger import OperationLedger
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import Workload, WorkloadIdentityBroker


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
HEAD = "1" * 40
OTHER = "2" * 40
REPO = "IronQuorum/draft-sandbox"
TENANT = "ironquorum-demo"
APPROVER = "release-owner"


class DraftWorkflowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        self.profile = DraftProfile(
            tenant=TENANT, destination="sandbox-github", repository=REPO,
            head="pilot/support-change", base="main", expected_author="fixture-writer[bot]",
        )
        self.action = ActionRequest(
            agent_id="release-worker", destination=self.profile.destination, tool="github",
            operation="open-draft-pull", resource=f"{REPO}/compare/{self.profile.head}",
        )
        raw = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        raw["allowed_actions"] = [{
            "tool": self.action.tool, "operation": self.action.operation,
            "resource": self.action.resource, "requires_approval": True,
        }]
        contract = folder / "contract.json"
        contract.write_text(json.dumps(raw), encoding="utf-8")
        self.document = load_contract_document(contract)
        self.change = DraftChange(
            ticket="ticket:SUP-101", expected_head=HEAD, title="Route the support case",
            checks=(RequiredCheck(name="validate", app_id=15368),),
        )
        approver = Ed25519PrivateKey.generate()
        self.approval = sign_approval(
            self.document, self.action, self.change.arguments(self.profile), approval_id="approve-draft",
            approver=APPROVER, expires_at=int(time.time()) + 60, private_key=approver,
        )
        identity = create_autospec(WorkloadIdentityBroker, instance=True)
        identity.authenticate.return_value = Workload(
            tenant=TENANT, agent_id=self.action.agent_id, owner="release-team",
            spiffe_id="spiffe://sandbox.example.test/release", destinations=(self.profile.destination,),
        )
        opa = create_autospec(OpaPolicy, instance=True)
        opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=self.document.contract.policy_sha256)
        gateway = PolicyGateway(
            identity, opa, Ed25519PrivateKey.generate(), list().append, mode="enforce",
            approval_keys={(TENANT, APPROVER): approver.public_key()},
        )
        self.workflow = ProtectedDraftWorkflow(
            gateway, OperationLedger(folder / "ledger.sqlite3"),
            GitHubDraftWriter(self.profile, "fixture-writer"), GitHubDraftReader(self.profile, "fixture-reader"),
        )
        self.posts = 0
        self.check_reads = 0
        self.pull = None
        self.before_head = HEAD
        self.resulting_head = HEAD
        self.lose_ack = False
        self.drop_create = False
        self.app_id = 15368
        self.check_status = "completed"

    def api(self, request):
        self.assertEqual(request.url.host, "api.github.com")
        prefix = f"/repos/{REPO}"
        self.assertTrue(request.url.path.startswith(prefix))
        if request.method == "POST":
            self.assertEqual(request.headers["Authorization"], "Bearer fixture-writer")
            self.assertEqual(request.url.path, f"{prefix}/pulls")
            self.posts += 1
            body = json.loads(request.content)
            self.assertEqual((body["head"], body["base"], body["draft"]), (self.profile.head, "main", True))
            self.assertIn("ticket:SUP-101", body["body"])
            if self.drop_create:
                raise httpx.ReadTimeout("fixture failed before acceptance", request=request)
            self.pull = {
                "number": 7, "title": body["title"], "body": body["body"], "draft": True, "state": "open",
                "user": {"login": self.profile.expected_author},
                "head": {"ref": self.profile.head, "sha": self.resulting_head, "repo": {"full_name": REPO}},
                "base": {"ref": "main", "repo": {"full_name": REPO}},
            }
            if self.lose_ack:
                raise httpx.ReadTimeout("fixture lost the draft acknowledgement", request=request)
            return httpx.Response(201)

        self.assertEqual(request.method, "GET")
        self.assertEqual(request.headers["Authorization"], "Bearer fixture-reader")
        if request.url.path == f"{prefix}/branches/{self.profile.head}":
            return httpx.Response(200, json={"name": self.profile.head, "commit": {"sha": self.before_head}})
        if request.url.path == f"{prefix}/pulls":
            self.assertEqual(request.url.params["head"], f"IronQuorum:{self.profile.head}")
            self.assertEqual(request.url.params["base"], "main")
            return httpx.Response(200, json=[self.pull] if self.pull else [])
        if request.url.path == f"{prefix}/pulls/7":
            return httpx.Response(200, json=self.pull)
        self.assertEqual(request.url.path, f"{prefix}/commits/{HEAD}/check-runs")
        self.check_reads += 1
        return httpx.Response(200, json={"total_count": 1, "check_runs": [{
            "id": 9, "name": "validate", "head_sha": HEAD, "app": {"id": self.app_id},
            "status": self.check_status, "conclusion": "success" if self.check_status == "completed" else None,
        }]})

    def run_draft(self, change=None):
        client = httpx.Client

        def transport(**kwargs):
            return client(transport=httpx.MockTransport(self.api), **kwargs)

        with patch("witnesslattice.github_draft.httpx.Client", side_effect=transport):
            return self.workflow.open(
                self.document, self.action, change or self.change, operation_key="draft-1",
                workload_token="fixture-agent", approval_receipt=self.approval,
            )

    def test_lost_acknowledgement_reconciles_the_exact_draft_and_checks(self):
        self.lose_ack = True
        result = self.run_draft()
        self.assertEqual(result.operation_state, "applied")
        self.assertEqual(result.pull_number, 7)
        self.assertTrue(result.checks.checks_passed)
        self.assertEqual(self.run_draft().operation_state, "applied")
        self.assertEqual(self.posts, 1)

    def test_partial_or_wrong_producer_checks_do_not_certify_the_draft(self):
        self.app_id = 999
        first = self.run_draft()
        self.assertEqual(first.operation_state, "applied")
        self.assertEqual(first.checks.verdict, "unverified")
        self.app_id = 15368
        self.check_status = "in_progress"
        self.assertEqual(self.run_draft().checks.verdict, "unverified")
        self.assertEqual(self.posts, 1)

    def test_changed_approval_or_preflight_head_prevents_creation(self):
        result = self.run_draft(self.change.model_copy(update={"title": "A different title"}))
        self.assertEqual(result.operation_state, "denied")
        self.before_head = OTHER
        self.assertEqual(self.run_draft().reason, "head_differs_before_creation")
        self.assertEqual(self.posts, 0)

    def test_branch_race_never_repeats_the_write(self):
        self.resulting_head = OTHER
        self.assertEqual(self.run_draft().reason, "draft_conflicts_with_approval")
        self.assertEqual(self.run_draft().operation_state, "unresolved")
        self.assertEqual(self.posts, 1)
        self.assertEqual(self.check_reads, 0)

    def test_missing_draft_after_timeout_never_sends_a_second_create(self):
        self.drop_create = True
        self.assertEqual(self.run_draft().reason, "draft_evidence_missing")
        self.assertEqual(self.run_draft().operation_state, "unresolved")
        self.assertEqual(self.posts, 1)
        self.assertEqual(self.check_reads, 0)


if __name__ == "__main__":
    unittest.main()
