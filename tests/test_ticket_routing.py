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
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.operation_ledger import OperationLedger
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.ticket_routing import ProtectedTicketRouter, TicketRoute
from witnesslattice.ticket_sandbox import SandboxTicketReader, SandboxTicketWriter, TicketSandboxProfile
from witnesslattice.workload_identity import Workload, WorkloadIdentityBroker


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
TENANT = "ironquorum-demo"
RESOURCE = "ticket:SUP-101"
DESTINATION = "sandbox-tickets"
APPROVER = "support-owner"


class TicketRoutingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        raw = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        raw["allowed_actions"] = [{
            "tool": "tickets", "operation": "route", "resource": RESOURCE, "requires_approval": True,
        }]
        contract = folder / "contract.json"
        contract.write_text(json.dumps(raw), encoding="utf-8")
        self.document = load_contract_document(contract)
        self.action = ActionRequest(
            agent_id="support-worker", destination=DESTINATION, tool="tickets", operation="route", resource=RESOURCE,
        )
        self.change = TicketRoute(queue="escalations")
        approver = Ed25519PrivateKey.generate()
        self.approval = sign_approval(
            self.document, self.action, self.change.arguments(), approval_id="approve-route",
            approver=APPROVER, expires_at=int(time.time()) + 60, private_key=approver,
        )
        identity = create_autospec(WorkloadIdentityBroker, instance=True)
        identity.authenticate.return_value = Workload(
            tenant=TENANT, agent_id="support-worker", owner="support-team",
            spiffe_id="spiffe://support.example.test/worker", destinations=(DESTINATION,),
        )
        self.policy = create_autospec(OpaPolicy, instance=True)
        self.policy.evaluate.return_value = PolicyDecision(
            allow=True, policy_sha256=self.document.contract.policy_sha256,
        )
        self.gateway = PolicyGateway(
            identity, self.policy, Ed25519PrivateKey.generate(), list().append, mode="enforce",
            approval_keys={(TENANT, APPROVER): approver.public_key()},
        )
        self.ledger = OperationLedger(folder / "operations.sqlite3")
        profile = TicketSandboxProfile(
            tenant=TENANT, site="https://tickets.example.test", destination=DESTINATION,
            resources=(RESOURCE,), queues=("escalations", "standard"),
        )
        self.writer = SandboxTicketWriter(profile, "fixture-writer")
        self.reader = SandboxTicketReader(profile, "fixture-reader")
        self.router = ProtectedTicketRouter(self.gateway, self.ledger, self.writer, self.reader)
        self.operations = {}
        self.write_keys = []
        self.read_count = 0
        self.lost_acknowledgement = False
        self.dropped_requests = 0
        self.conflicting_queue = False

    def sandbox(self, request):
        self.assertEqual(request.url.host, "tickets.example.test")
        if request.method == "POST":
            self.assertEqual(request.headers["Authorization"], "Bearer fixture-writer")
            self.assertEqual(request.url.path, "/tickets/SUP-101/route")
            key = request.headers["Idempotency-Key"]
            self.write_keys.append(key)
            if self.dropped_requests:
                self.dropped_requests -= 1
                raise httpx.ReadTimeout("fixture dropped before commit", request=request)
            payload = json.loads(request.content)
            self.operations.setdefault(key, {
                "ticket": "SUP-101", "queue": payload["queue"],
                "intent_sha256": payload["intent_sha256"], "status": "applied",
            })
            if self.lost_acknowledgement:
                raise httpx.ReadTimeout("fixture lost acknowledgement after commit", request=request)
            return httpx.Response(204)

        self.assertEqual(request.method, "GET")
        self.assertEqual(request.headers["Authorization"], "Bearer fixture-reader")
        self.assertTrue(request.url.path.startswith("/tickets/SUP-101/operations/"))
        self.read_count += 1
        key = request.url.path.rsplit("/", 1)[-1]
        observed = self.operations.get(key)
        if observed is None:
            return httpx.Response(200, json={
                "ticket": "SUP-101", "status": "absent", "intent_sha256": request.url.params["intent_sha256"],
            })
        if self.conflicting_queue:
            observed = {**observed, "queue": "standard"}
        return httpx.Response(200, json=observed)

    def route(self, change=None):
        client = httpx.Client

        def sandbox_client(**kwargs):
            return client(transport=httpx.MockTransport(self.sandbox), **kwargs)

        with patch("witnesslattice.ticket_sandbox.httpx.Client", side_effect=sandbox_client):
            return self.router.route(
                self.document, self.action, change or self.change, operation_key="support-operation",
                workload_token="fixture-agent", approval_receipt=self.approval,
            )

    def test_committed_route_is_read_back_even_when_acknowledgement_is_lost(self):
        self.lost_acknowledgement = True
        result = self.route()
        self.assertEqual(result.state, "applied")
        self.assertIsNotNone(result.evidence_sha256)
        repeated = self.route()
        self.assertEqual(repeated.state, "applied")
        self.assertEqual(self.read_count, 1)
        self.assertEqual(len(self.write_keys), 1)
        self.assertEqual(len(self.operations), 1)

    def test_absence_allows_only_a_retry_of_the_same_approved_operation(self):
        self.dropped_requests = 1
        self.assertEqual(self.route().state, "unresolved")
        self.assertEqual(self.route().state, "applied")
        self.assertEqual(len(self.write_keys), 2)
        self.assertEqual(self.write_keys[0], self.write_keys[1])
        self.assertEqual(len(self.operations), 1)

    def test_changed_or_independently_denied_approval_never_reaches_the_destination(self):
        self.assertEqual(self.route(TicketRoute(queue="standard")).state, "denied")
        self.policy.evaluate.return_value = PolicyDecision(
            allow=False, policy_sha256=self.document.contract.policy_sha256,
        )
        self.assertEqual(self.route().state, "denied")
        self.assertEqual(self.write_keys, [])
        self.assertEqual(self.read_count, 0)

    def test_conflicting_destination_state_stays_unresolved_and_cannot_be_retried(self):
        self.conflicting_queue = True
        for _ in range(2):
            result = self.route()
            self.assertEqual(result.state, "unresolved")
            self.assertEqual(result.reason, "destination_state_conflict")
        self.assertEqual(len(self.write_keys), 1)


if __name__ == "__main__":
    unittest.main()
