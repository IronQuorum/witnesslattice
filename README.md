# Witnesslattice

**Independently verifiable evidence for AI runs.**

Witnesslattice is an IronQuorum project. Its first release candidate is a command-line tool for signing an AI run's evidence and verifying it offline. The verifier supplies a trusted public key, the expected run ID, and the input, model artifact, and output to check. The signed attestation contains their SHA-256 digests and run ID. The files stay with the parties that already hold them.

See the [roadmap](ROADMAP.md) for planned task verification, independent tool observation, runtime attestation, and inference verification.
The [use-case guide](USE_CASES.md) covers enterprise workflows and independent verification for multi-agent fleets.
The [implementation queue](IMPLEMENTATION_QUEUE.md) maps each roadmap item and use case to a planned PR.

## Quickstart

Requires Python 3.11 or later. This demo also uses OpenSSL to create a throwaway Ed25519 key. It uses sample artifacts and makes no AI service calls.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .

(
  set -eu
  work="$(mktemp -d)"
  trap 'rm -rf -- "$work"' EXIT
  umask 077
  openssl genpkey -algorithm Ed25519 -out "$work/signer.pem"
  openssl pkey -in "$work/signer.pem" -pubout -out "$work/trusted.pem"
  printf '%s\n' '{"request":"Summarize this example"}' > "$work/input.json"
  printf '%s\n' '{"model":"example-model","version":"1"}' > "$work/model.json"
  printf '%s\n' '{"result":"Example response"}' > "$work/output.json"

  witnesslattice sign --private-key "$work/signer.pem" \
    --run-id demo-1 --input "$work/input.json" --model "$work/model.json" \
    --output "$work/output.json" --attestation "$work/run.dsse.json"

  witnesslattice verify --public-key "$work/trusted.pem" \
    --run-id demo-1 --input "$work/input.json" --model "$work/model.json" \
    --output "$work/output.json" --attestation "$work/run.dsse.json"
)
```

## Trust model

- A trusted observer should capture the artifacts and control the signing key independently of the AI process. The sample CLI signs the files it is given. Runtime capture and hardware-backed key custody are future integrations.
- Verifiers obtain the public key through a separate trusted channel and choose the run ID and artifacts they expect. If the model file is a manifest, verification covers the manifest bytes. Verifying model weights requires using the weights as the model artifact.
- A successful verification establishes who signed the evidence, given a trusted key, and that the supplied bytes match the signed record. Runtime identity, completeness, trusted timestamps, and inference correctness require separate evidence. Systems that need freshness should issue and track run IDs outside the workload.
- The attestation stores digests and a run ID. Digests of predictable inputs can reveal a match to known content. Share attestations according to the sensitivity of the underlying run.

## Format and tests

Run evidence uses an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) in a [DSSE envelope](https://github.com/dsse-lf/dsse/blob/master/protocol.md). The profile uses one Ed25519 signature, three ordered subjects named `input`, `model`, and `output`, and a witnesslattice AI-run predicate with the run ID.

```sh
python -m unittest discover -s tests -v
```

Licensed under Apache-2.0. See [LICENSE](LICENSE).
