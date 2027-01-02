import base64
import ipaddress
import json
import ssl
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import create_autospec

from aiohttp import ClientSession, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

from witnesslattice.action import ActionRequest
from witnesslattice.approval import sign_approval
from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.opa import OpaPolicy, PolicyDecision
from witnesslattice.policy_gateway import PolicyGateway
from witnesslattice.policy_service import create_policy_app
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import WorkloadIdentityBroker, WorkloadIdentityError, load_registry


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
TOKEN = "fixture-svid-token"
ARGUMENTS = '{"purpose":"verify-exact-head"}'


class PolicyServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name)
        source = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        source["allowed_actions"][0]["requires_approval"] = True
        path = folder / "contract.json"
        path.write_text(json.dumps(source), encoding="utf-8")
        self.document = load_contract_document(path)
        self.workload = load_registry(EXAMPLES / "workload-registry.json").workloads[0]
        self.identity = create_autospec(WorkloadIdentityBroker, instance=True)
        self.identity.authenticate.side_effect = self.authenticate
        self.opa = create_autospec(OpaPolicy, instance=True)
        self.opa.evaluate.return_value = PolicyDecision(allow=True, policy_sha256=self.document.contract.policy_sha256)
        self.key = Ed25519PrivateKey.generate()
        self.receipts = []
        approver = Ed25519PrivateKey.generate()
        self.gateway = PolicyGateway(
            self.identity, self.opa, self.key, self.receipts.append, mode="enforce",
            approval_keys={(self.workload.tenant, "fixture-operator"): approver.public_key()},
        )
        tool, operation, resource = self.document.contract.allowed_actions[0].scope
        self.action = ActionRequest(
            agent_id=self.workload.agent_id, destination="review-service", tool=tool, operation=operation, resource=resource,
        )
        approval = sign_approval(
            self.document, self.action, ARGUMENTS.encode(), approval_id="approval-1", approver="fixture-operator",
            expires_at=int(time.time()) + 60, private_key=approver,
        )
        self.payload = {
            "action": self.action.model_dump(mode="json"), "arguments": ARGUMENTS,
            "approval_receipt": base64.b64encode(approval).decode("ascii"),
        }
        self.client_tls, server_tls = self.make_tls(folder)
        self.url = await self.listen(server_tls)

    def authenticate(self, tenant, agent_id, token):
        if (tenant, agent_id, token) != (self.workload.tenant, self.workload.agent_id, TOKEN):
            raise WorkloadIdentityError("Invalid fixture workload credential")
        return self.workload

    @staticmethod
    def make_tls(folder):
        now = datetime.now(UTC)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "policy-service-fixture")])
        certificate = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256())
        )
        cert_file, key_file = folder / "server.pem", folder / "server-key.pem"
        cert_file.write_bytes(certificate.public_bytes(Encoding.PEM))
        key_file.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert_file, key_file)
        return ssl.create_default_context(cafile=cert_file), server

    async def listen(self, tls):
        app = create_policy_app(self.document, self.gateway, root_agent_id=self.workload.agent_id)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls)
        await site.start()
        scheme = "https" if tls is not None else "http"
        return f"{scheme}://127.0.0.1:{runner.addresses[0][1]}/v1/actions/authorize"

    async def test_https_checks_current_identity_and_exact_approval(self):
        headers = {"Authorization": f"Bearer {TOKEN}"}
        async with ClientSession() as client:
            async with client.post(self.url, ssl=self.client_tls, headers=headers, json=self.payload) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                data = await response.json()
                self.assertTrue(data["permitted"])
                receipt = base64.b64decode(data["receipt"])
                self.assertEqual(self.receipts, [receipt])
                proof = verify_statement(decode_envelope(receipt), self.key.public_key())
                self.assertEqual(proof["predicate"]["approval_id"], "approval-1")
                self.assertEqual(proof["predicate"]["authenticated_workload"], self.workload.spiffe_id)
                self.assertNotIn(TOKEN, str(proof))
            changed = dict(self.payload, arguments="changed")
            async with client.post(self.url, ssl=self.client_tls, headers=headers, json=changed) as response:
                self.assertEqual(response.status, 403)
                self.assertEqual((await response.json())["reason"], "approval_invalid")
            async with client.post(self.url, ssl=self.client_tls, headers={"Authorization": "Bearer unknown"},
                                   json=self.payload) as response:
                self.assertEqual(response.status, 401)
                self.assertEqual((await response.json())["reason"], "identity_denied")
        self.opa.evaluate.assert_called_once()

    async def test_cleartext_and_workload_or_contract_substitution_do_not_reach_gateway(self):
        raw = await self.listen(None)
        headers = {"Authorization": f"Bearer {TOKEN}"}
        delegated = dict(self.payload, action=dict(self.payload["action"], agent_id="other-worker"))
        client_contract = dict(self.payload, contract="caller-chosen-contract")
        async with ClientSession() as client:
            async with client.post(raw, headers=headers, json=self.payload) as response:
                self.assertEqual((response.status, (await response.json())["reason"]), (403, "tls_required"))
            for payload, expected in ((delegated, "workload_outside_root_scope"), (client_contract, "invalid_policy_request")):
                async with client.post(self.url, ssl=self.client_tls, headers=headers, json=payload) as response:
                    self.assertEqual((await response.json())["reason"], expected)
            async with client.post(self.url, ssl=self.client_tls, json=self.payload) as response:
                self.assertEqual(response.status, 401)
        self.identity.authenticate.assert_not_called()
        self.assertEqual(self.receipts, [])
