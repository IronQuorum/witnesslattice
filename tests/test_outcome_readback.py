import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import create_autospec, patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.attestation import decode_envelope, verify_statement
from witnesslattice.jira_readback import JiraReadback, JiraReadbackProfile
from witnesslattice.outcome_readback import ReadbackSnapshot, ReadbackSource, ReadbackUnavailable, TrustedReader, verify_outcomes
from witnesslattice.task_contract import load_contract_document


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
TENANT = "ironquorum-demo"
SOURCE = "jira-independent"
RESOURCE = "ticket:SUP-101"


def snapshot(fields, *, tenant=TENANT, age_seconds=0):
    now = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
    return ReadbackSnapshot(
        tenant=tenant, source=SOURCE, resource=RESOURCE,
        observed_at=now.isoformat().replace("+00:00", "Z"), fields=fields,
    )


class OutcomeTests(unittest.TestCase):
    def setUp(self):
        contract = json.loads((EXAMPLES / "task-contract.json").read_bytes())
        contract["required_outcomes"] = [
            {"id": "closed", "source": SOURCE, "resource": RESOURCE, "field": "status", "equals": "Done"},
            {"id": "owner", "source": SOURCE, "resource": RESOURCE, "field": "assignee", "equals": "account-42"},
        ]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "contract.json"
            path.write_text(json.dumps(contract), encoding="utf-8")
            self.document = load_contract_document(path)
        self.source = create_autospec(ReadbackSource, instance=True)
        self.key = Ed25519PrivateKey.generate()
        self.readers = {SOURCE: TrustedReader(self.source, self.key)}

    def test_groups_fields_in_one_read_and_signs_fresh_conclusive_values(self):
        self.source.read.return_value = snapshot({"status": "Done", "assignee": "account-other", "ignored": "private"})
        result = verify_outcomes(self.document, self.readers)
        self.source.read.assert_called_once_with(TENANT, RESOURCE, ("assignee", "status"))
        self.assertEqual([item.verdict for item in result.verdicts], ["verified", "failed"])
        statement = verify_statement(decode_envelope(result.receipts[SOURCE]), self.key.public_key())
        self.assertEqual(statement["predicate"]["source"], SOURCE)
        self.assertNotIn("private", str(statement))

    def test_stale_wrong_tenant_and_unavailable_source_are_unverified(self):
        for record in (
            snapshot({"status": "Done"}, age_seconds=301),
            snapshot({"status": "Done"}, tenant="different-tenant"),
        ):
            with self.subTest(record=record):
                self.source.read.return_value = record
                result = verify_outcomes(self.document, self.readers)
                self.assertEqual([item.verdict for item in result.verdicts], ["unverified", "unverified"])
                self.assertEqual(result.receipts, {})
        self.source.read.side_effect = ReadbackUnavailable("offline")
        self.assertEqual(verify_outcomes(self.document, self.readers).receipts, {})

    def test_missing_field_remains_unverified_when_other_field_is_verified(self):
        self.source.read.return_value = snapshot({"status": "Done"})
        result = verify_outcomes(self.document, self.readers)
        self.assertEqual([item.verdict for item in result.verdicts], ["verified", "unverified"])


class JiraReadbackTests(unittest.TestCase):
    def setUp(self):
        profile = JiraReadbackProfile(
            version="witnesslattice.jira-readback/v1", tenant=TENANT, source=SOURCE,
            site="https://support.example.test", resources=(RESOURCE,),
        )
        self.reader = JiraReadback(profile, "verifier@example.test", "fixture-key")

    def test_projects_only_requested_outcome_fields_for_the_exact_issue(self):
        calls = []

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json={
                "key": "SUP-101", "fields": {"status": {"name": "Done"}, "assignee": None, "extra": "private"},
            })

        client = httpx.Client(base_url="https://support.example.test", transport=httpx.MockTransport(handler))
        with patch.object(self.reader, "_client", return_value=client):
            observed = self.reader.read(TENANT, RESOURCE, ("assignee", "status"))
        self.assertEqual(calls[0].method, "GET")
        self.assertEqual(calls[0].url.path, "/rest/api/3/issue/SUP-101")
        self.assertEqual(calls[0].url.params["fields"], "assignee,status")
        self.assertEqual(observed.fields, {"assignee": None, "status": "Done"})

    def test_cross_tenant_out_of_scope_and_wrong_destination_record_fail_closed(self):
        with patch.object(self.reader, "_client") as make_client:
            with self.assertRaises(ReadbackUnavailable):
                self.reader.read("other-tenant", RESOURCE, ("status",))
            with self.assertRaises(ReadbackUnavailable):
                self.reader.read(TENANT, "ticket:SUP-102", ("status",))
            make_client.assert_not_called()
        transport = httpx.MockTransport(lambda _: httpx.Response(200, json={"key": "SUP-102", "fields": {}}))
        with patch.object(self.reader, "_client", return_value=httpx.Client(base_url="https://support.example.test", transport=transport)):
            with self.assertRaisesRegex(ReadbackUnavailable, "different or incomplete ticket"):
                self.reader.read(TENANT, RESOURCE, ("status",))


if __name__ == "__main__":
    unittest.main()
