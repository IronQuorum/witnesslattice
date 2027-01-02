"""Command-line interface for producing and verifying evidence."""

import argparse
import hashlib
import json
import os
import ssl
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .attestation import MAX_ENVELOPE_BYTES, RunEvidence, sign, verify
from .claim_receipts import (
    DEFAULT_MAX_AGE_SECONDS,
    load_observations,
    sign_observations,
    verify_claims,
)
from .task_contract import load_contract, load_contract_document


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

    observations = commands.add_parser("sign-observations", help="Sign task observations")
    observations.add_argument("--contract", type=Path, required=True)
    observations.add_argument("--source", required=True)
    observations.add_argument("--observations", type=Path, required=True)
    observations.add_argument("--private-key", type=Path, required=True)
    observations.add_argument("--attestation", type=Path, required=True)

    claims = commands.add_parser("verify-claims", help="Verify task claims against trusted sources")
    claims.add_argument("--contract", type=Path, required=True)
    claims.add_argument("--receipt", type=Path, action="append", default=[])
    claims.add_argument("--trust-source", nargs=2, action="append", default=[], metavar=("SOURCE", "PUBLIC_KEY"))
    claims.add_argument("--max-age-seconds", type=int, default=DEFAULT_MAX_AGE_SECONDS)

    registry = commands.add_parser("validate-workload-registry", help="Validate a workload identity registry")
    registry.add_argument("--registry", type=Path, required=True)

    ci = commands.add_parser("verify-ci", help="Verify a CI claim against the exact GitHub pull request head")
    ci.add_argument("--review", type=Path, required=True)
    ci.add_argument("--claim", type=Path, required=True)
    ci.add_argument("--contract", type=Path)
    ci.add_argument("--private-key", type=Path)
    ci.add_argument("--attestation", type=Path)

    ticket = commands.add_parser("verify-ticket-outcomes", help="Verify task outcomes through independent Jira readback")
    ticket.add_argument("--contract", type=Path, required=True)
    ticket.add_argument("--profile", type=Path, required=True)
    ticket.add_argument("--private-key", type=Path, required=True)
    ticket.add_argument("--attestation", type=Path, required=True)

    approval = commands.add_parser("sign-approval", help="Sign an approval for one exact task action")
    approval.add_argument("--contract", type=Path, required=True)
    approval.add_argument("--action", type=Path, required=True)
    approval.add_argument("--arguments", type=Path, required=True)
    approval.add_argument("--approval-id", required=True)
    approval.add_argument("--approver", required=True)
    approval.add_argument("--expires-at", type=int, required=True)
    approval.add_argument("--private-key", type=Path, required=True)
    approval.add_argument("--attestation", type=Path, required=True)
    suspend = commands.add_parser("suspend-run", help="Suspend one tenant's root run")
    revoke = commands.add_parser("revoke-handoff", help="Revoke a signed grant and its descendants")
    for command in (suspend, revoke):
        command.add_argument("--contract", type=Path, required=True)
        command.add_argument("--containment-db", type=Path, required=True)
        command.add_argument("--operator", required=True)
    revoke.add_argument("--handoff-id", required=True)
    release = commands.add_parser("sign-approved-release", help="Sign an operator's approved agent release")
    runtime = commands.add_parser("sign-runtime-release", help="Sign a collector's runtime release observation")
    for command in (release, runtime):
        command.add_argument("--statement", type=Path, required=True)
        command.add_argument("--private-key", type=Path, required=True)
        command.add_argument("--receipt", type=Path, required=True)
    review = commands.add_parser("review-agent-release", help="Compare an observed deployment with its approved release")
    for name in ("target", "approver-key", "observer-key"):
        review.add_argument(f"--{name}", type=Path, required=True)
    review.add_argument("--approval-receipt", type=Path)
    review.add_argument("--observation-receipt", type=Path)
    review.add_argument("--as-of", type=int, help="Review time in Unix seconds, defaulting to the current time")
    collector = commands.add_parser("observe-agent-release", help="Measure an enrolled pod and the launched artifact files")
    for name in ("binding", "token-file", "model-manifest", "instructions", "tool-inventory", "private-key", "receipt"):
        collector.add_argument(f"--{name}", type=Path, required=True)
    collector.add_argument("--api-origin", required=True)
    collector.add_argument("--cluster-ca", type=Path)
    collector.add_argument("--collector", required=True)
    service = commands.add_parser("serve-policy-gateway", help="Serve one enrolled workload's policy gateway over HTTPS")
    for name in ("contract", "registry", "private-key", "server-cert", "server-key", "decision-db"):
        service.add_argument(f"--{name}", type=Path, required=True)
    service.add_argument("--root-agent", required=True)
    service.add_argument("--gateway-audience", required=True)
    service.add_argument("--workload-socket")
    service.add_argument("--opa-origin", default="http://127.0.0.1:8181")
    service.add_argument("--containment-db", type=Path)
    service.add_argument("--approver-key", nargs=2, action="append", default=[], metavar=("APPROVER", "PUBLIC_KEY"))
    service.add_argument("--mode", choices=("observe", "enforce"), default="observe")
    service.add_argument("--host", default="127.0.0.1")
    service.add_argument("--port", type=int, default=8443)
    export = commands.add_parser("export-policy-receipt", help="Export a checked decision from a read-only journal")
    verify_receipt = commands.add_parser("verify-policy-receipt", help="Verify a gateway decision offline")
    for command in (export, verify_receipt):
        for name in ("contract", "public-key", "receipt"):
            command.add_argument(f"--{name}", type=Path, required=True)
    export.add_argument("--decision-db", type=Path, required=True)
    export.add_argument("--receipt-sha256", required=True)
    return parser


def _private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return key


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected a trusted Ed25519 public key")
    return key


def _read_receipt(path: Path) -> bytes:
    with path.open("rb") as source:
        return source.read(MAX_ENVELOPE_BYTES + 1)


def _write_receipt(path: Path, envelope: bytes) -> None:
    with path.open("xb") as destination:
        destination.write(envelope)


def _verify_claims_command(args: argparse.Namespace) -> int:
    document = load_contract_document(args.contract)
    keys = {}
    for source, path in args.trust_source:
        if source in keys:
            raise ValueError("Provide exactly one trusted key for each source")
        keys[source] = _public_key(Path(path))
    receipts: Iterator[bytes] = (_read_receipt(path) for path in args.receipt)
    verdicts = verify_claims(document, receipts, keys, max_age_seconds=args.max_age_seconds)
    print(json.dumps({
        "run_id": document.contract.run_id,
        "contract_sha256": document.sha256,
        "claims": [asdict(verdict) for verdict in verdicts],
    }))
    return 0 if all(verdict.verdict == "verified" for verdict in verdicts) else 1


def _verify_ci_command(args: argparse.Namespace) -> int:
    try:
        from .github_checks import (
            CiClaim, CiReview, GitHubChecks, observations_for_ci, parse_ci_document, read_ci_document,
        )
    except ModuleNotFoundError as error:
        if error.name != "httpx":
            raise
        raise ValueError("Install witnesslattice with the github extra") from None

    signing_args = (args.contract, args.private_key, args.attestation)
    if any(signing_args) and not all(signing_args):
        raise ValueError("Provide the contract, key, and attestation together to sign an observation")
    review_bytes = read_ci_document(args.review)
    review = CiReview.model_validate(parse_ci_document(review_bytes))
    claim = CiClaim.model_validate(parse_ci_document(read_ci_document(args.claim)))
    client = GitHubChecks(os.environ.get("WITNESSLATTICE_GITHUB_TOKEN"))
    result = client.verify(review, claim)
    if all(signing_args) and result.checks_passed is not None:
        document = load_contract_document(args.contract)
        observations = observations_for_ci(document, review, review_bytes, result)
        _write_receipt(args.attestation, sign_observations(document, "github", observations, _private_key(args.private_key)))
    print(json.dumps(asdict(result)))
    return 0 if result.verdict == "verified" else 1


def _verify_ticket_outcomes_command(args: argparse.Namespace) -> int:
    try:
        from .github_checks import parse_ci_document, read_ci_document
        from .jira_readback import JiraReadback, JiraReadbackProfile
        from .outcome_readback import TrustedReader, verify_outcomes
    except ModuleNotFoundError as error:
        if error.name != "httpx":
            raise
        raise ValueError("Install witnesslattice with the outcomes extra") from None

    profile = JiraReadbackProfile.model_validate(parse_ci_document(read_ci_document(args.profile)))
    reader = JiraReadback(
        profile, os.environ.get("WITNESSLATTICE_JIRA_EMAIL", ""), os.environ.get("WITNESSLATTICE_JIRA_TOKEN", ""),
    )
    report = verify_outcomes(
        load_contract_document(args.contract), {profile.source: TrustedReader(reader, _private_key(args.private_key))},
    )
    if receipt := report.receipts.get(profile.source):
        _write_receipt(args.attestation, receipt)
    print(json.dumps({"claims": [asdict(verdict) for verdict in report.verdicts]}))
    return 0 if all(verdict.verdict == "verified" for verdict in report.verdicts) else 1


def _sign_approval_command(args: argparse.Namespace) -> int:
    from .action import ActionRequest
    from .approval import sign_approval
    from .json_fields import unique_fields

    action_bytes = _read_receipt(args.action)
    if len(action_bytes) > MAX_ENVELOPE_BYTES:
        raise ValueError("Action document is too large")
    action = ActionRequest.model_validate(json.loads(action_bytes.decode(), object_pairs_hook=unique_fields))
    receipt = sign_approval(
        load_contract_document(args.contract), action, _read_receipt(args.arguments),
        approval_id=args.approval_id, approver=args.approver, expires_at=args.expires_at,
        private_key=_private_key(args.private_key),
    )
    _write_receipt(args.attestation, receipt)
    print("Signed approval for the exact action and argument bytes.")
    return 0


def _containment_command(args: argparse.Namespace) -> int:
    from .containment import ContainmentLedger

    document = load_contract_document(args.contract)
    ledger = ContainmentLedger(args.containment_db, create=False)
    result = {"tenant": document.contract.tenant, "run_id": document.contract.run_id}
    if args.command == "suspend-run":
        ledger.suspend_run(document, operator=args.operator)
        result["status"] = "suspended"
    else:
        ledger.revoke_handoff(document, args.handoff_id, operator=args.operator)
        result.update(status="revoked", handoff_id=args.handoff_id)
    print(json.dumps(result, sort_keys=True))
    return 0


def _read_release_document(path: Path) -> object:
    from .json_fields import unique_fields

    raw = _read_receipt(path)
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise ValueError("Release configuration is too large")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except RecursionError:
        raise ValueError("Release configuration is malformed") from None


def _release_command(args: argparse.Namespace) -> int:
    from .release_integrity import (
        ApprovedRelease, ReleaseTarget, ReleaseVerifier, RuntimeReleaseObservation,
        sign_approved_release, sign_runtime_release,
    )

    data = _read_release_document(args.target if args.command == "review-agent-release" else args.statement)
    if args.command == "review-agent-release":
        verifier = ReleaseVerifier(
            ReleaseTarget.model_validate(data), _public_key(args.approver_key), _public_key(args.observer_key),
        )
        review = verifier.review(
            _read_receipt(args.approval_receipt) if args.approval_receipt else None,
            _read_receipt(args.observation_receipt) if args.observation_receipt else None,
            as_of=int(time.time()) if args.as_of is None else args.as_of,
        )
        print(json.dumps(asdict(review), sort_keys=True))
        return 0 if review.status == "verified" else 1

    signing_key = _private_key(args.private_key)
    if args.command == "sign-approved-release":
        receipt = sign_approved_release(ApprovedRelease.model_validate(data), signing_key)
    else:
        receipt = sign_runtime_release(RuntimeReleaseObservation.model_validate(data), signing_key)
    _write_receipt(args.receipt, receipt)
    print("Signed agent release evidence.")
    return 0


def _observe_release_command(args: argparse.Namespace) -> int:
    try:
        from .kubernetes_release import KubernetesPodObserver, PodObservationBinding
    except ModuleNotFoundError as error:
        if error.name != "httpx":
            raise
        raise ValueError("Install witnesslattice with the outcomes extra") from None
    from .mounted_release import MountedArtifactPaths, MountedReleaseObserver
    from .release_integrity import sign_runtime_release

    binding = PodObservationBinding.model_validate(_read_release_document(args.binding))
    with args.token_file.open("rb") as token_file:
        credential = token_file.read(16 * 1024 + 1)
    if len(credential) > 16 * 1024:
        raise ValueError("Kubernetes credential exceeds the size limit")
    try:
        token = credential.decode("ascii").rstrip("\r\n")
    except UnicodeDecodeError:
        raise ValueError("Kubernetes credential must be an ASCII token") from None
    tls_context = ssl.create_default_context(cafile=args.cluster_ca) if args.cluster_ca else None
    cluster = KubernetesPodObserver(
        binding, args.api_origin, token, tls_context=tls_context, clock=time.time,
    )
    observer = MountedReleaseObserver(
        binding.scope, args.collector, MountedArtifactPaths(args.model_manifest, args.instructions, args.tool_inventory),
        read_image=cluster.collect, image_collector=binding.collector, clock=time.time,
    )
    observation = observer.collect()
    _write_receipt(args.receipt, sign_runtime_release(observation, _private_key(args.private_key)))
    measured = [name for name, value in observation.artifacts.model_dump().items() if value is not None]
    print(json.dumps({"status": "signed", "measured_artifacts": sorted(measured)}, sort_keys=True))
    return 0


def _serve_policy_gateway(args: argparse.Namespace) -> int:
    try:
        from aiohttp import web
        from spiffe import WorkloadApiClient
        from spiffe.errors import PySpiffeError
    except ModuleNotFoundError as error:
        if error.name not in ("aiohttp", "spiffe"):
            raise
        raise ValueError("Install witnesslattice with the service extra") from None
    from .containment import ContainmentLedger
    from .opa import OpaPolicy
    from .policy_gateway import PolicyGateway
    from .policy_receipts import PolicyReceiptJournal
    from .policy_service import create_policy_app
    from .workload_identity import WorkloadIdentityBroker, load_registry

    if not 1 <= args.port <= 65535:
        raise ValueError("Policy listener port is outside its supported range")
    endpoint = args.workload_socket or os.environ.get("SPIFFE_ENDPOINT_SOCKET", "")
    if endpoint.startswith("/"):
        endpoint = "unix://" + endpoint
    socket = urlsplit(endpoint)
    if socket.scheme != "unix" or socket.netloc or not socket.path.startswith("/") or socket.query or socket.fragment:
        raise ValueError("The policy gateway requires a local SPIFFE Unix socket")
    document = load_contract_document(args.contract)
    registry = load_registry(args.registry)
    tenant = document.contract.tenant
    if not any((item.tenant, item.agent_id) == (tenant, args.root_agent) for item in registry.workloads):
        raise ValueError("The root agent must be registered in the task's tenant")
    signing_key = _private_key(args.private_key)
    approvers = {}
    for name, path in args.approver_key:
        if (tenant, name) in approvers:
            raise ValueError("Provide one trusted key per approver")
        approvers[(tenant, name)] = _public_key(Path(path))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.server_cert, args.server_key)
    policy = OpaPolicy(args.opa_origin)
    containment = ContainmentLedger(args.containment_db, create=False) if args.containment_db else None
    try:
        with WorkloadApiClient(socket_path=endpoint, default_timeout=5.0) as client:
            broker = WorkloadIdentityBroker(client, registry, gateway_audience=args.gateway_audience)
            journal = PolicyReceiptJournal(args.decision_db, document, signing_key.public_key())
            gateway = PolicyGateway(
                broker, policy, signing_key, journal.record, mode=args.mode,
                approval_keys=approvers, containment=containment,
            )
            app = create_policy_app(document, gateway, root_agent_id=args.root_agent)
            web.run_app(app, host=args.host, port=args.port, ssl_context=tls, access_log=None, print=None)
    except PySpiffeError:
        raise ValueError("The trusted local SPIFFE Workload API is unavailable") from None
    return 0


def _policy_receipt_command(args: argparse.Namespace) -> int:
    from .policy_receipts import read_policy_receipt, verify_policy_receipt

    document = load_contract_document(args.contract)
    key = _public_key(args.public_key)
    if args.command == "export-policy-receipt":
        receipt = read_policy_receipt(args.decision_db, document, key, args.receipt_sha256)
        if receipt is None:
            raise ValueError("Policy receipt was not found for the exact task")
        with tempfile.NamedTemporaryFile(dir=args.receipt.parent, prefix=".policy-receipt-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(receipt)
                stream.flush()
                os.fsync(stream.fileno())
                os.link(temporary, args.receipt)
            finally:
                temporary.unlink(missing_ok=True)
        report = {"status": "exported"}
    else:
        receipt = _read_receipt(args.receipt)
        evidence = verify_policy_receipt(receipt, document, key)
        report = {
            "status": "verified", "mode": evidence.get("mode"), "permitted": evidence.get("permitted"),
            "reason": evidence.get("reason"),
        }
    report["receipt_sha256"] = hashlib.sha256(receipt).hexdigest()
    print(json.dumps(report, sort_keys=True))
    return 0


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

        if args.command == "sign-observations":
            envelope = sign_observations(
                load_contract_document(args.contract),
                args.source,
                load_observations(args.observations),
                _private_key(args.private_key),
            )
            _write_receipt(args.attestation, envelope)
            print("Signed task observations.")
            return 0

        if args.command == "verify-claims":
            return _verify_claims_command(args)

        if args.command == "verify-ci":
            return _verify_ci_command(args)

        if args.command == "verify-ticket-outcomes":
            return _verify_ticket_outcomes_command(args)

        if args.command == "sign-approval":
            return _sign_approval_command(args)
        if args.command in ("suspend-run", "revoke-handoff"):
            return _containment_command(args)
        if args.command in ("sign-approved-release", "sign-runtime-release", "review-agent-release"):
            return _release_command(args)
        if args.command == "observe-agent-release":
            return _observe_release_command(args)
        if args.command == "serve-policy-gateway":
            return _serve_policy_gateway(args)
        if args.command in ("export-policy-receipt", "verify-policy-receipt"):
            return _policy_receipt_command(args)

        if args.command == "validate-workload-registry":
            try:
                from .workload_identity import load_registry
            except ModuleNotFoundError as error:
                if error.name != "spiffe":
                    raise
                raise ValueError("Install witnesslattice with the identity extra") from None
            load_registry(args.registry)
            print("Workload registry is valid.")
            return 0

        evidence = RunEvidence(args.run_id, args.input, args.model, args.output)
        if args.command == "sign":
            _write_receipt(args.attestation, sign(evidence, _private_key(args.private_key)))
            print("Signed run evidence.")
        else:
            verify(_read_receipt(args.attestation), evidence, _public_key(args.public_key))
            print("Verified the signature, run ID, and input, model, and output digests.")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as error:
        print(f"witnesslattice: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
