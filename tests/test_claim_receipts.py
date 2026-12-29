import base64
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.attestation import VerificationError, decode_envelope, sign_statement
from witnesslattice.claim_receipts import Observations, sign_observations, verify_claims
from witnesslattice.cli import main
from witnesslattice.task_contract import ContractDocument, parse_contract


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "task-contract.json"
NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)


class ClaimReceiptTests(unittest.TestCase):
    def setUp(self):
        self.document = self.make_document(EXAMPLE.read_bytes())
        self.key = Ed25519PrivateKey.generate()
        self.trust = {"github": self.key.public_key()}
        self.observations = {
            "observed_at": self.timestamp(NOW),
            "observations": [{
                "criterion_id": "required-checks-passed",
                "resource": "IronQuorum/wardlattice/pull/1",
                "field": "required_checks_passed",
                "value": True,
                "evidence_sha256": "c" * 64,
            }],
        }

    def make_document(self, data):
        return ContractDocument(parse_contract(data), hashlib.sha256(data).hexdigest())

    def timestamp(self, when):
        return when.isoformat().replace("+00:00", "Z")

    def make_receipt(self):
        return sign_observations(
            self.document, "github", Observations.model_validate(self.observations), self.key
        )

    def verify(self, receipts, trust=None, document=None, now=NOW):
        return verify_claims(
            self.document if document is None else document,
            receipts,
            self.trust if trust is None else trust,
            now=now,
        )

    def test_verifies_claim_from_independent_trust_key(self):
        result, = self.verify([self.make_receipt()])
        self.assertEqual(result.verdict, "verified")
        self.assertEqual(result.evidence_sha256, "c" * 64)

    def test_mismatched_values_fail_without_coercion(self):
        for value in (False, 1, "true"):
            with self.subTest(value=value):
                self.observations["observations"][0]["value"] = value
                result, = self.verify([self.make_receipt()])
                self.assertEqual(result.verdict, "failed")

    def test_missing_required_observation_is_unverified(self):
        data = json.loads(EXAMPLE.read_bytes())
        second = {**data["required_outcomes"][0], "id": "other-criterion"}
        data["required_outcomes"].append(second)
        self.document = self.make_document(json.dumps(data).encode())
        results = self.verify([self.make_receipt()])
        self.assertEqual([item.verdict for item in results], ["verified", "unverified"])
        self.assertIsNone(results[1].evidence_sha256)

    def test_rejects_absent_source_or_wrong_signing_key(self):
        receipt = self.make_receipt()
        with self.assertRaisesRegex(VerificationError, "no trusted key"):
            self.verify([receipt], trust={})
        with self.assertRaisesRegex(VerificationError, "trusted key"):
            self.verify([receipt], trust={"github": Ed25519PrivateKey.generate().public_key()})

    def test_rejects_stale_and_future_observations(self):
        receipt = self.make_receipt()
        for clock in (NOW + timedelta(seconds=301), NOW - timedelta(seconds=1)):
            with self.subTest(clock=clock):
                with self.assertRaisesRegex(VerificationError, "freshness window"):
                    self.verify([receipt], now=clock)

    def test_rejects_altered_or_different_run_contract(self):
        receipt = self.make_receipt()
        data = EXAMPLE.read_bytes()
        for changed in (data + b" ", data.replace(b"demo-review-1", b"demo-review-2")):
            with self.assertRaisesRegex(VerificationError, "expected task contract"):
                self.verify([receipt], document=self.make_document(changed))

    def test_rejects_tampered_payload(self):
        receipt = json.loads(self.make_receipt())
        payload = base64.b64decode(receipt["payload"])
        receipt["payload"] = base64.b64encode(payload.replace(b'"value":true', b'"value":false')).decode()
        with self.assertRaisesRegex(VerificationError, "trusted key"):
            self.verify([json.dumps(receipt).encode()])

    def test_rejects_substituted_source_even_with_same_trusted_key(self):
        statement = json.loads(decode_envelope(self.make_receipt()).payload)
        receipt = sign_statement(statement, self.key, key_id="another-source")
        with self.assertRaisesRegex(VerificationError, "contract and trusted source"):
            self.verify([receipt], trust={"another-source": self.key.public_key()})

    def test_rejects_observation_outside_criterion_scope(self):
        statement = json.loads(decode_envelope(self.make_receipt()).payload)
        statement["predicate"]["observations"][0]["resource"] = "another/resource"
        receipt = sign_statement(statement, self.key, key_id="github")
        with self.assertRaisesRegex(VerificationError, "criterion scope"):
            self.verify([receipt])

    def test_rejects_repeat_receipt_for_same_criterion(self):
        receipt = self.make_receipt()
        with self.assertRaisesRegex(VerificationError, "across receipts"):
            self.verify([receipt, receipt])

    def test_cli_signs_and_verifies_an_observation_receipt(self):
        self.observations["observed_at"] = self.timestamp(datetime.now(UTC))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            observations = root / "observations.json"
            observations.write_text(json.dumps(self.observations), encoding="utf-8")
            private = root / "key.pem"
            private.write_bytes(self.key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
            public = root / "public.pem"
            public.write_bytes(self.key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
            receipt = root / "receipt.json"
            args = ["--contract", str(EXAMPLE)]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "sign-observations", *args, "--source", "github",
                    "--observations", str(observations), "--private-key", str(private),
                    "--attestation", str(receipt),
                ]), 0)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main([
                    "verify-claims", *args, "--receipt", str(receipt),
                    "--trust-source", "github", str(public),
                ]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["claims"][0]["verdict"], "verified")
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["verify-claims", *args]), 1)
            self.assertEqual(json.loads(stdout.getvalue())["claims"][0]["verdict"], "unverified")
