import base64
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from witnesslattice.attestation import RunEvidence, VerificationError, sign, verify


class AttestationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.evidence = RunEvidence("test-1", root / "input", root / "model", root / "output")
        self.evidence.input_path.write_bytes(b"input")
        self.evidence.model_path.write_bytes(b"model")
        self.evidence.output_path.write_bytes(b"output")
        self.key = Ed25519PrivateKey.generate()
        self.envelope = sign(self.evidence, self.key)

    def verify(self, envelope=None, evidence=None, key=None):
        verify(
            self.envelope if envelope is None else envelope,
            self.evidence if evidence is None else evidence,
            self.key.public_key() if key is None else key,
        )

    def test_valid_signature_and_evidence(self):
        self.verify()

    def test_signature_is_over_dsse_pre_authenticated_encoding(self):
        record = json.loads(self.envelope)
        payload = base64.b64decode(record["payload"])
        data = b"DSSEv1 28 application/vnd.in-toto+json " + str(len(payload)).encode()
        data += b" " + payload
        signature = base64.b64decode(record["signatures"][0]["sig"])
        self.key.public_key().verify(signature, data)

    def test_rejects_untrusted_key(self):
        with self.assertRaisesRegex(VerificationError, "trusted key"):
            self.verify(key=Ed25519PrivateKey.generate().public_key())

    def test_rejects_modified_artifact(self):
        for path in (self.evidence.input_path, self.evidence.model_path, self.evidence.output_path):
            with self.subTest(artifact=path.name):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaisesRegex(VerificationError, "does not match"):
                    self.verify()
                path.write_bytes(original)

    def test_rejects_different_expected_run(self):
        with self.assertRaisesRegex(VerificationError, "does not match"):
            self.verify(evidence=replace(self.evidence, run_id="different-run"))

    def test_rejects_swapped_subjects(self):
        swapped = replace(
            self.evidence,
            input_path=self.evidence.output_path,
            output_path=self.evidence.input_path,
        )
        with self.assertRaisesRegex(VerificationError, "does not match"):
            self.verify(evidence=swapped)

    def test_rejects_modified_statement(self):
        record = json.loads(self.envelope)
        payload = base64.b64decode(record["payload"]).replace(b"test-1", b"test-2")
        record["payload"] = base64.b64encode(payload).decode("ascii")
        with self.assertRaisesRegex(VerificationError, "trusted key"):
            self.verify(json.dumps(record).encode("utf-8"))

    def test_rejects_duplicate_envelope_field(self):
        duplicate = b'{"payloadType":"other",' + self.envelope[1:]
        with self.assertRaisesRegex(VerificationError, "duplicate"):
            self.verify(duplicate)

    def test_rejects_malformed_or_oversized_input(self):
        for malformed in (b"[", b"null", b" " * 65537):
            with self.subTest(length=len(malformed)):
                with self.assertRaises(VerificationError):
                    self.verify(malformed)
