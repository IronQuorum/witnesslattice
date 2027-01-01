import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import create_autospec, patch

from spiffe import WorkloadApiClient
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.svid.jwt_svid import JwtSvid
from spiffe.workloadapi.errors import FetchJwtSvidError, ValidateJwtSvidError

from witnesslattice.cli import main
from witnesslattice.workload_identity import (
    WorkloadIdentityBroker,
    WorkloadIdentityError,
    WorkloadRegistry,
    load_registry,
)


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "workload-registry.json"
NOW = 1_800_000_000
TENANT = "ironquorum-demo"
AGENT = "ci-reviewer"
WORKLOAD = "spiffe://demo.ironquorum.test/agents/ci-reviewer"
GATEWAY = "spiffe://demo.ironquorum.test/services/witnesslattice"
DESTINATION = "spiffe://demo.ironquorum.test/services/review"


def credential(identity, audience, expiry=NOW + 90, token="fixture-token"):
    return JwtSvid(SpiffeId(identity), audience, expiry, {}, token)


class RegistryTests(unittest.TestCase):
    def test_valid_registry_and_cli(self):
        self.assertEqual(load_registry(EXAMPLE).workloads[0].owner, "platform-team")
        self.assertEqual(main(["validate-workload-registry", "--registry", str(EXAMPLE)]), 0)

    def test_refuses_untrusted_noncanonical_or_broker_identities(self):
        for identity in ("spiffe://other.test/agent", "not-a-spiffe-id", GATEWAY):
            with self.subTest(identity=identity):
                document = json.loads(EXAMPLE.read_bytes())
                document["workloads"][0]["spiffe_id"] = identity
                with self.assertRaises(ValueError):
                    WorkloadRegistry.model_validate(document)

    def test_refuses_conflicting_or_cross_tenant_registrations(self):
        for field in ("trust_domains", "workloads", "destinations"):
            with self.subTest(field=field):
                document = json.loads(EXAMPLE.read_bytes())
                document[field].append(copy.deepcopy(document[field][0]))
                with self.assertRaisesRegex(ValueError, "Duplicate"):
                    WorkloadRegistry.model_validate(document)

        document = json.loads(EXAMPLE.read_bytes())
        document["destinations"][0]["tenant"] = "other-tenant"
        with self.assertRaisesRegex(ValueError, "unregistered tenant destination"):
            WorkloadRegistry.model_validate(document)

    def test_duplicate_json_fields_are_invalid(self):
        with tempfile.TemporaryDirectory() as temp:
            registry = Path(temp) / "workloads.json"
            registry.write_text('{"version":"first","version":"second"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON"):
                load_registry(registry)


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.registry = load_registry(EXAMPLE)
        self.client = create_autospec(WorkloadApiClient, instance=True)
        self.broker = WorkloadIdentityBroker(self.client, self.registry, gateway_audience=GATEWAY)
        self.client.validate_jwt_svid.return_value = credential(WORKLOAD, {GATEWAY})
        self.client.fetch_jwt_svid.return_value = credential(GATEWAY, {DESTINATION}, token="gateway-secret")
        clock = patch("witnesslattice.workload_identity.time.time", return_value=NOW)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def resolve(self, tenant=TENANT, destination="review-service"):
        return self.broker.resolve_destination(tenant, AGENT, "agent-credential", destination)

    def test_validates_agent_and_resolves_only_the_destination_audience(self):
        self.assertEqual(self.broker.authenticate(TENANT, AGENT, "agent-credential").owner, "platform-team")
        self.client.validate_jwt_svid.reset_mock()
        result = self.resolve()
        self.client.validate_jwt_svid.assert_called_once_with("agent-credential", GATEWAY, timeout=5.0)
        self.client.fetch_jwt_svid.assert_called_once_with({DESTINATION}, subject=SpiffeId(GATEWAY), timeout=5.0)
        self.assertEqual((result.audience, result.expires_at, result.token), (DESTINATION, NOW + 90, "gateway-secret"))
        self.assertNotIn("gateway-secret", repr(result))

    def test_refuses_expired_long_lived_substituted_or_multi_audience_agent(self):
        for invalid in (
            credential(WORKLOAD, {GATEWAY}, NOW),
            credential(WORKLOAD, {GATEWAY}, NOW + 601),
            credential(GATEWAY, {GATEWAY}),
            credential(WORKLOAD, {DESTINATION}),
            credential(WORKLOAD, {GATEWAY, DESTINATION}),
        ):
            with self.subTest(identity=invalid.spiffe_id, expiry=invalid.expiry):
                self.client.validate_jwt_svid.return_value = invalid
                with self.assertRaises(WorkloadIdentityError):
                    self.resolve()
        self.client.fetch_jwt_svid.assert_not_called()

    def test_refuses_tenant_substitution_and_unregistered_destination(self):
        document = json.loads(EXAMPLE.read_bytes())
        peer = {**document["workloads"][0], "tenant": "other-tenant", "spiffe_id": WORKLOAD + "-other"}
        destination = {**document["destinations"][0], "tenant": "other-tenant", "audience": DESTINATION + "-other"}
        document["workloads"].append(peer)
        document["destinations"].append(destination)
        self.broker = WorkloadIdentityBroker(
            self.client, WorkloadRegistry.model_validate(document), gateway_audience=GATEWAY
        )
        with self.assertRaises(WorkloadIdentityError):
            self.resolve(tenant="other-tenant")
        with self.assertRaises(WorkloadIdentityError):
            self.resolve(destination="unapproved")
        self.client.fetch_jwt_svid.assert_not_called()

    def test_refuses_wrong_or_expired_destination_credential(self):
        for invalid in (
            credential(GATEWAY, {GATEWAY}),
            credential(WORKLOAD, {DESTINATION}),
            credential(GATEWAY, {DESTINATION}, NOW),
        ):
            with self.subTest(identity=invalid.spiffe_id, expiry=invalid.expiry):
                self.client.fetch_jwt_svid.return_value = invalid
                with self.assertRaises(WorkloadIdentityError):
                    self.resolve()

    def test_agent_must_still_be_authenticated_after_fetch(self):
        self.clock.side_effect = (NOW, NOW + 90)
        with self.assertRaisesRegex(WorkloadIdentityError, "expired during destination resolution"):
            self.resolve()

    def test_workload_api_errors_fail_closed_without_exposing_credentials(self):
        self.client.validate_jwt_svid.side_effect = ValidateJwtSvidError("fixture-secret")
        with self.assertRaisesRegex(WorkloadIdentityError, "^Workload credential could not be validated$"):
            self.resolve()
        self.client.fetch_jwt_svid.assert_not_called()

        self.client.validate_jwt_svid.side_effect = None
        self.client.fetch_jwt_svid.side_effect = FetchJwtSvidError("fixture-secret")
        with self.assertRaisesRegex(WorkloadIdentityError, "^Destination credential could not be obtained$"):
            self.resolve()


if __name__ == "__main__":
    unittest.main()
