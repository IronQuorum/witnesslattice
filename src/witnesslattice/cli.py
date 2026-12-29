"""Command-line interface for producing and verifying evidence."""

import argparse
import sys
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .attestation import MAX_ENVELOPE_BYTES, RunEvidence, sign, verify
from .task_contract import load_contract


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="witnesslattice")
    commands = parser.add_subparsers(dest="command", required=True)
    signer = commands.add_parser("sign", help="Sign an attestation for a run")
    signer.add_argument("--private-key", type=Path, required=True)
    verifier = commands.add_parser("verify", help="Verify a run against expected evidence")
    verifier.add_argument("--public-key", type=Path, required=True)
    for command in (signer, verifier):
        command.add_argument("--run-id", required=True)
        command.add_argument("--input", type=Path, required=True)
        command.add_argument("--model", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
        command.add_argument("--attestation", type=Path, required=True)
    contract = commands.add_parser("validate-contract", help="Validate a task contract")
    contract.add_argument("--contract", type=Path, required=True)
    contract.add_argument(
        "--action", nargs=3, metavar=("TOOL", "OPERATION", "RESOURCE"),
        help="Check whether an exact action is within the contract's scope",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "validate-contract":
            contract = load_contract(args.contract)
            if args.action is None:
                print("Task contract is valid.")
            else:
                grant = contract.match_action(*args.action)
                if grant.requires_approval:
                    print("Action matches the contract scope. Approval is required.")
                else:
                    print("Action matches the contract scope.")
            return 0

        evidence = RunEvidence(args.run_id, args.input, args.model, args.output)
        if args.command == "sign":
            key = serialization.load_pem_private_key(args.private_key.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Expected an Ed25519 private key")
            envelope = sign(evidence, key)
            with args.attestation.open("xb") as destination:
                destination.write(envelope)
            print("Signed run evidence.")
        else:
            key = serialization.load_pem_public_key(args.public_key.read_bytes())
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("Expected a trusted Ed25519 public key")
            with args.attestation.open("rb") as source:
                envelope = source.read(MAX_ENVELOPE_BYTES + 1)
            verify(envelope, evidence, key)
            print("Verified the signature, run ID, and input, model, and output digests.")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as error:
        print(f"witnesslattice: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
