package witnesslattice.gateway

import rego.v1

default allow := false

allow if {
    input.tenant == "ironquorum-demo"
    input.workload == "spiffe://demo.ironquorum.test/agents/ci-reviewer"
    input.action.agent_id == "ci-reviewer"
    input.action.tool == "github"
    input.action.operation == "read-checks"
    input.action.resource == "IronQuorum/wardlattice/pull/1"
    input.action.destination == "review-service"
}

decision := {
    "allow": allow,
    "policy_sha256": data.witnesslattice.policy_metadata.sha256,
}
