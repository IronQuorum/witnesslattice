#!/bin/sh
set -eu
umask 077

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
openssl genpkey -algorithm Ed25519 -out "$work/signer.pem"
openssl pkey -in "$work/signer.pem" -pubout -out "$work/trusted.pem"
printf '%s\n' '{"request":"Summarize this example"}' > "$work/input.json"
printf '%s\n' '{"model":"example-model","version":"1"}' > "$work/model.json"
printf '%s\n' '{"result":"Example response"}' > "$work/output.json"

witnesslattice sign --private-key "$work/signer.pem" \
  --run-id demo-1 --input "$work/input.json" --model "$work/model.json" \
  --output "$work/output.json" --attestation "$work/run.dsse.json"

verify_run() {
  witnesslattice verify --public-key "$work/trusted.pem" \
    --run-id demo-1 --input "$work/input.json" --model "$work/model.json" \
    --output "$work/output.json" --attestation "$work/run.dsse.json"
}

verify_run

printf '%s\n' '{"result":"Changed after signing"}' > "$work/output.json"
status=0
verify_run >"$work/tamper.log" 2>&1 || status=$?
if [ "$status" -ne 1 ] || ! grep -Fq 'Signed statement does not match' "$work/tamper.log"; then
  cat "$work/tamper.log" >&2
  printf '%s\n' "Expected verification to reject the changed output with status 1." >&2
  exit 1
fi
printf '%s\n' "Verified that an altered output is rejected."
