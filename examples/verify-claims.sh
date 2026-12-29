#!/bin/sh
set -eu
umask 077

example_dir="$(CDPATH= cd "$(dirname "$0")" && pwd)"
contract="$example_dir/task-contract.json"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

openssl genpkey -algorithm Ed25519 -out "$work/signer.pem"
openssl pkey -in "$work/signer.pem" -pubout -out "$work/trusted.pem"

python - "$work/observations.json" <<'PY'
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

fixture = b'{"required_checks_passed":true}'
observations = {
    "observed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    "observations": [{
        "criterion_id": "required-checks-passed",
        "resource": "IronQuorum/wardlattice/pull/1",
        "field": "required_checks_passed",
        "value": json.loads(fixture)["required_checks_passed"],
        "evidence_sha256": hashlib.sha256(fixture).hexdigest(),
    }],
}
Path(sys.argv[1]).write_text(json.dumps(observations), encoding="utf-8")
PY

witnesslattice sign-observations --contract "$contract" --source github \
  --observations "$work/observations.json" --private-key "$work/signer.pem" \
  --attestation "$work/claims.dsse.json"

witnesslattice verify-claims --contract "$contract" --receipt "$work/claims.dsse.json" \
  --trust-source github "$work/trusted.pem"
