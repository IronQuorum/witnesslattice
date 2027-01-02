#!/usr/bin/env bash
set -euo pipefail

kind_bin=$1
image=$2
fixture_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cluster="witness-review-$(date +%s)-$$"
temp_dir=$(mktemp -d)
namespace=witnesslattice-pilot

cleanup() {
    KUBECONFIG="$temp_dir/kubeconfig" "$kind_bin" delete cluster --name "$cluster"
    rm -f "$temp_dir/kubeconfig"
    rmdir "$temp_dir"
}
trap cleanup EXIT

"$kind_bin" create cluster --name "$cluster" --kubeconfig "$temp_dir/kubeconfig" --wait 90s \
    --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
node=$("$kind_bin" get nodes --name "$cluster")

cluster_kubectl() {
    docker exec -i "$node" kubectl --kubeconfig=/etc/kubernetes/admin.conf --namespace="$namespace" "$@"
}

docker tag "$image" witnesslattice:pilot
"$kind_bin" load docker-image --name "$cluster" witnesslattice:pilot
cluster_kubectl create namespace "$namespace"
docker run --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
    --mount type=bind,source="$fixture_dir",target=/fixture,readonly \
    --entrypoint python "$image" /fixture/release_inputs.py | cluster_kubectl apply -f -
cluster_kubectl apply -f - < "$fixture_dir/release-review.yaml"
cluster_kubectl wait --for=condition=complete job/witnesslattice-release-review --timeout=90s
cluster_kubectl logs job/witnesslattice-release-review | python3 -c 'import json, sys; assert json.load(sys.stdin)["status"] == "verified"'
printf '%s\n' 'Verified signed release evidence in the disposable Kubernetes cluster.'
