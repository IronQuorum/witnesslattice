"""An in-toto Statement v1 profile for portable AI run evidence."""

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .json_fields import DuplicateJSONFieldError, unique_fields


STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/IronQuorum/witnesslattice/predicate/ai-run/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_ENVELOPE_BYTES = 64 * 1024


class VerificationError(ValueError):
    """An attestation failed signature or evidence verification."""


@dataclass(frozen=True)
class DSSEEnvelope:
    payload: bytes
    signature: bytes
    key_id: object


@dataclass(frozen=True)
class RunEvidence:
    run_id: str
    input_path: Path
    model_path: Path
    output_path: Path

    def statement(self) -> dict:
        if not self.run_id or len(self.run_id) > 128 or not self.run_id.isprintable():
            raise ValueError("Run ID must contain 1 to 128 printable characters")
        subjects = []
        for name, path in (
            ("input", self.input_path),
            ("model", self.model_path),
            ("output", self.output_path),
        ):
            with path.open("rb") as artifact:
                digest = hashlib.file_digest(artifact, "sha256").hexdigest()
            subjects.append({"name": name, "digest": {"sha256": digest}})
        return {
            "_type": STATEMENT_TYPE,
            "subject": subjects,
            "predicateType": PREDICATE_TYPE,
            "predicate": {"runId": self.run_id},
        }


def _json_bytes(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _pae(payload: bytes) -> bytes:
    # DSSE uses byte lengths and verifies the exact bytes received.
    payload_type = PAYLOAD_TYPE.encode("ascii")
    return b" ".join((
        b"DSSEv1", str(len(payload_type)).encode("ascii"), payload_type,
        str(len(payload)).encode("ascii"), payload,
    ))


def sign_statement(
    statement: dict, private_key: Ed25519PrivateKey, *, key_id: str | None = None
) -> bytes:
    payload = _json_bytes(statement)
    signature = private_key.sign(_pae(payload))
    signature_record = {"sig": base64.b64encode(signature).decode("ascii")}
    if key_id is not None:
        signature_record["keyid"] = key_id
    return _json_bytes({
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [signature_record],
    }) + b"\n"


def sign(evidence: RunEvidence, private_key: Ed25519PrivateKey) -> bytes:
    """Bind three artifacts and a run ID to a signing key."""
    return sign_statement(evidence.statement(), private_key)


def decode_envelope(envelope: bytes) -> DSSEEnvelope:
    if len(envelope) > MAX_ENVELOPE_BYTES:
        raise VerificationError("Attestation is too large")
    try:
        record = json.loads(envelope.decode("utf-8"), object_pairs_hook=unique_fields)
    except DuplicateJSONFieldError as error:
        raise VerificationError("Attestation contains duplicate JSON fields") from error
    except (ValueError, RecursionError) as error:
        raise VerificationError("Malformed attestation") from error
    if not isinstance(record, dict):
        raise VerificationError("Malformed attestation")
    if record.get("payloadType") != PAYLOAD_TYPE:
        raise VerificationError("Unexpected DSSE payload type")
    signatures = record.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise VerificationError("Expected exactly one DSSE signature")
    try:
        signature_record = signatures[0]
        return DSSEEnvelope(
            payload=base64.b64decode(record["payload"], validate=True),
            signature=base64.b64decode(signature_record["sig"], validate=True),
            key_id=signature_record.get("keyid"),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationError("Malformed attestation") from error


def verify_statement(envelope: DSSEEnvelope, public_key: Ed25519PublicKey) -> dict:
    try:
        public_key.verify(envelope.signature, _pae(envelope.payload))
    except InvalidSignature as error:
        raise VerificationError("Signature does not match the trusted key") from error
    try:
        statement = json.loads(envelope.payload.decode("utf-8"), object_pairs_hook=unique_fields)
    except DuplicateJSONFieldError as error:
        raise VerificationError("Attestation contains duplicate JSON fields") from error
    except (ValueError, RecursionError) as error:
        raise VerificationError("Malformed attestation") from error
    if not isinstance(statement, dict):
        raise VerificationError("Expected an in-toto statement object")
    return statement


def verify(envelope: bytes, expected: RunEvidence, public_key: Ed25519PublicKey) -> None:
    """Require an independently selected trust key and expected run evidence."""
    statement = verify_statement(decode_envelope(envelope), public_key)
    if statement != expected.statement():
        raise VerificationError("Signed statement does not match the expected run and artifacts")
