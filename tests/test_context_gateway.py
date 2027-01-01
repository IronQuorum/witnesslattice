import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.action import ActionRequest
from witnesslattice.approval import sign_approval
from witnesslattice.context_gateway import ContextDenied, ContextGateway, context_resource
from witnesslattice.context_revisions import ContextConflict, ContextIntent, ContextRevisionStore
from witnesslattice.handoff import HandoffAction, HandoffIssuer, HandoffRoot, HandoffVerifier
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, WorkloadIdentityError, load_registry


NOW = 1_800_000_000
EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
PAYLOAD = b"Approved context snapshot"
WORKSPACE = "support"
NAME = "case-101"
DESTINATION = "review-service"


class ContextGatewayTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        raw = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        raw["allowed_actions"] = [{
            "tool": "shared-context", "operation": operation, "resource": context_resource(WORKSPACE, NAME),
            "requires_approval": operation == "publish",
        } for operation in ("publish", "read")]
        file = self.folder / "contract.json"
        file.write_text(json.dumps(raw), encoding="utf-8")
        self.document = load_contract_document(file)
        self.store = ContextRevisionStore(self.folder / "context.sqlite", self.document, WORKSPACE)
        self.clock = self.enterContext(patch("witnesslattice.approval.time.time", return_value=NOW))
        registry = load_registry(EXAMPLES / "workload-registry.json")
        self.lead = registry.workloads[0]
        self.worker = self.lead.model_copy(update={
            "agent_id": "worker", "spiffe_id": "spiffe://demo.ironquorum.test/agents/worker",
        })
        self.registry = registry.model_copy(update={"workloads": (self.lead, self.worker)})
        self.identity = create_autospec(WorkloadIdentityBroker, instance=True)
        self.identity.authenticate.side_effect = self.authenticate
        self.opa = create_autospec(OpaPolicy, instance=True)
        self.opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=self.document.contract.policy_sha256)
        self.approver = Ed25519PrivateKey.generate()
        self.receipts = []
        self.gateway = PolicyGateway(
            self.identity, self.opa, Ed25519PrivateKey.generate(), self.receipts.append, mode="enforce",
            approval_keys={(self.document.contract.tenant, "context-owner"): self.approver.public_key()},
        )
        self.access = ContextGateway(self.document, self.store, self.gateway, DESTINATION)
        self.intent = ContextIntent(
            workspace=WORKSPACE, name=NAME, expected_version=0, source_sha256="a" * 64,
            payload_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
        )
        self.approval = sign_approval(
            self.document, ActionRequest(
                agent_id=self.lead.agent_id, destination=DESTINATION, tool="shared-context", operation="publish",
                resource=context_resource(WORKSPACE, NAME),
            ), self.intent.canonical_bytes(), approval_id="context-approval", approver="context-owner",
            expires_at=NOW + 30, private_key=self.approver,
        )

    def authenticate(self, tenant, agent_id, token):
        for workload in (self.lead, self.worker):
            if (tenant, agent_id, token) == (workload.tenant, workload.agent_id, f"{workload.agent_id}-token"):
                return workload
        raise WorkloadIdentityError("invalid fixture credential")

    def publish(self, access=None, intent=None, payload=PAYLOAD):
        return (access or self.access).publish(
            intent or self.intent, payload, self.lead.agent_id, f"{self.lead.agent_id}-token", approval_receipt=self.approval,
        )

    def test_exact_approved_content_is_published_and_bound_to_authenticated_provenance(self):
        with self.assertRaisesRegex(ContextDenied, "approval_required"):
            self.access.publish(self.intent, PAYLOAD, self.lead.agent_id, f"{self.lead.agent_id}-token")
        changed = self.intent.model_copy(update={"payload_sha256": hashlib.sha256(b"changed").hexdigest()})
        with self.assertRaisesRegex(ContextDenied, "approval_invalid"):
            self.publish(intent=changed, payload=b"changed")
        reference = self.publish()
        authorization = hashlib.sha256(self.receipts[-1]).hexdigest()
        result = self.access.read(reference, self.lead.agent_id, f"{self.lead.agent_id}-token")
        self.assertEqual(result.payload, PAYLOAD)
        self.assertEqual(result.provenance.writer_workload, self.lead.spiffe_id)
        self.assertEqual(result.provenance.decision_sha256, authorization)
        self.assertEqual(result.provenance.source_sha256, self.intent.source_sha256)

    def test_workspace_substitution_and_policy_denial_do_not_read_payload(self):
        reference = self.publish()
        foreign_scope = reference.scope.model_copy(update={"workspace": "another"})
        foreign = reference.model_copy(update={"scope": foreign_scope})
        with patch.object(self.store, "read") as read:
            with self.assertRaisesRegex(ContextDenied, "different workspace"):
                self.access.read(foreign, self.lead.agent_id, f"{self.lead.agent_id}-token")
            self.opa.evaluate.return_value = PolicyDecision(allow=False, policy_sha256=self.document.contract.policy_sha256)
            with self.assertRaisesRegex(ContextDenied, "policy_denied"):
                self.access.read(reference, self.lead.agent_id, f"{self.lead.agent_id}-token")
            read.assert_not_called()

    def test_delegated_reads_require_a_current_grant_for_the_exact_resource(self):
        leader = self.lead.agent_id
        key = Ed25519PrivateKey.generate()
        verifier = HandoffVerifier(
            self.document, HandoffRoot(agent_id=leader, authority_id="handoff-owner", expires_at=NOW + 60),
            self.registry, self.identity, key.public_key(),
        )
        access = ContextGateway(self.document, self.store, self.gateway, DESTINATION, handoffs=verifier)
        reference = self.publish(access)
        grant = HandoffAction(destination=DESTINATION, grant=self.document.contract.allowed_actions[1])
        handoff = HandoffIssuer(verifier, key).issue(
            leader, f"{leader}-token", self.worker.agent_id, (grant,), expires_at=NOW + 20,
        )
        with self.assertRaisesRegex(ContextDenied, "requires a signed handoff"):
            access.read(reference, self.worker.agent_id, "worker-token")
        self.assertEqual(access.read(reference, self.worker.agent_id, "worker-token", lineage=(handoff,)).payload, PAYLOAD)
        with self.assertRaisesRegex(ContextDenied, "outside the active handoff scope"):
            access.publish(self.intent, PAYLOAD, self.worker.agent_id, "worker-token", lineage=(handoff,))
        self.clock.return_value = NOW + 20
        with self.assertRaisesRegex(ContextDenied, "lifetime"):
            access.read(reference, self.worker.agent_id, "worker-token", lineage=(handoff,))

    def test_approval_expiring_before_storage_prevents_publication(self):
        save = self.store.publish

        def after_expiry(*args, **kwargs):
            self.clock.return_value = NOW + 30
            return save(*args, **kwargs)

        with patch.object(self.store, "publish", side_effect=after_expiry), self.assertRaisesRegex(ContextConflict, "expired"):
            self.publish()
        self.clock.return_value = NOW
        self.assertEqual(self.publish().version, 1)
