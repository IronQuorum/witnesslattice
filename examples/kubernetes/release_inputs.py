"""Generate disposable signed release evidence for the Kubernetes smoke test."""

import base64
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from witnesslattice.release_integrity import (
    ApprovedRelease, ReleaseArtifacts, ReleaseScope, ReleaseTarget, RuntimeReleaseObservation,
    sign_approved_release, sign_runtime_release,
)


def main() -> None:
    now = int(time.time())
    scope = ReleaseScope(
        tenant="sandbox", agent_id="review-agent", workload_id="spiffe://pilot.example.test/reviewer",
        deployment="sandbox/reviewer",
    )
    target = ReleaseTarget(scope=scope, active_release_id="pilot-r1", observer="sandbox-collector")
    artifacts = ReleaseArtifacts(
        runtime_image_sha256="a" * 64, model_manifest_sha256="b" * 64,
        instructions_sha256="c" * 64, tool_inventory_sha256="d" * 64,
    )
    approval = ApprovedRelease(scope=scope, release_id="pilot-r1", artifacts=artifacts, approved_at=now, expires_at=now + 600)
    observation = RuntimeReleaseObservation(
        scope=scope, collector=target.observer, artifacts=artifacts, observed_at=now,
    )
    approver = Ed25519PrivateKey.generate()
    observer = Ed25519PrivateKey.generate()
    evidence = {
        "target.json": target.model_dump_json().encode(),
        "approval.json": sign_approved_release(approval, approver),
        "runtime.json": sign_runtime_release(observation, observer),
        "approver.pem": approver.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
        "observer.pem": observer.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
    }
    print(json.dumps({
        "apiVersion": "v1", "kind": "Secret", "metadata": {"name": "witnesslattice-release-review"},
        "data": {name: base64.b64encode(value).decode() for name, value in evidence.items()},
    }))


if __name__ == "__main__":
    main()
