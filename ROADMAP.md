# Witnesslattice roadmap

Witnesslattice should let an independent verifier determine what an AI system was asked to do, which actions it took, whether the requested outcome happened, and what evidence supports each conclusion. The same verification contract should work with a local model, an agent framework, a hosted LLM, or tools exposed through MCP.

See the [use-case guide](USE_CASES.md) for enterprise examples and a multi-agent acceptance test.
See the [implementation queue](IMPLEMENTATION_QUEUE.md) for the planned PRs, dependencies, and acceptance criteria.

## Phase 0 — Signed run artifacts

**Available today.** The CLI signs an in-toto Statement v1 in a DSSE envelope. A verifier checks the signature against a trusted public key and compares the run ID and the SHA-256 digests of the input, model artifact, and output. The offline demo uses sample files. Each phase should preserve verification support for these receipts.

## Phase 1 — Task contracts and claim verification

The offline CLI validates task contracts, signs portable observations, and reports a verdict for each required outcome. The signed fixture demo exercises verification against pinned observer keys.

- [ ] Define a versioned task contract with a verifier-issued run ID, request digest, allowed tools and resources, rules for approval, and explicit success criteria. Bind the contract to the requesting identity and to a versioned verification policy.
- [ ] Extend the existing in-toto and DSSE format with typed claims and references to their evidence. Keep source identity and evidence coverage explicit. Sign receipts outside the agent and keep the verifier's trust configuration under independent control.
- [x] Return a verdict for each claim. Use **verified** when accepted evidence supports it, **failed** when evidence contradicts it or violates policy, and **unverified** when adequate evidence is unavailable. Make required unverified claims block a successful task verdict.
- [x] Use Python and Pydantic for the contract and verifier. Add a CLI command and a runnable fixture that checks a complete run offline.

**Acceptance test.** Accept a complete receipt for a known task. Reject a wrong run ID, a tampered contract, an untrusted signer, and evidence copied from another run. Mark missing evidence as unverified.

## Phase 2 — Independent model and MCP observation

- [x] Add a tenant-scoped workload identity registry and gateway-side SPIFFE JWT-SVID resolution. Exercise expiry, identity substitution, audience binding, and tenant boundaries with component tests.
- [x] Evaluate exact contract scope and the approved policy revision through OPA. Record a signed decision in observation and enforcement modes.
- [x] Gate a reviewed HTTPS MCP endpoint, tool manifest, and exact arguments before tool invocation. Exercise the approval and denial paths through the official SDK in a local harness.
- [ ] Build a gateway outside the agent. Give the gateway scoped credentials and enforce network access so the pilot agent can invoke tools only through it. Use the official MCP Python SDK for tool calls and OPA for policy decisions.
- [ ] Check the tool server identity, tool name, schema version, and arguments before invoking the call. Record policy outcome and revision, argument and result digests, and any execution error. Keep credentials and sensitive raw payloads out of receipts and logs.
- [x] Add a shared request and response observer for local vLLM and hosted Chat Completions endpoints. Bind the exact prompt to the task contract, pass the policy gate, and minimize receipt content. Exercise both endpoint profiles with transport fixtures.
- [ ] Run the pinned Qwen reference deployment and approved hosted model against the same live task. Keep runtime and inference verdicts separate from endpoint observations.
- [x] Verify reported Wardlattice CI outcomes with an independent GitHub read for the exact commit, expected check names, and registered check producers. Sign conclusive observations in the existing receipt format.
- [x] Compose one approved MCP read, one model observation, and the independent exact-commit check in a reference CI workflow. Exercise success, false claims, and incomplete evidence offline.
- [ ] Run the same Wardlattice CI question with a live model through one approved GitHub MCP tool and compare the response with the independent verifier.

**Acceptance test.** Run the same PR task through the local and hosted model adapters. Reject a result tied to the wrong commit, a missing required check, or an unapproved tool call. Demonstrate that the reference agent cannot reach the GitHub tool directly.

## Phase 3 — Verify real outcomes

- [x] Check exact status and assignee criteria through an independently scoped Jira reader. Sign fresh conclusive observations, fail contradictory states, and keep unavailable or stale evidence unverified.
- [x] Validate tenant-trusted, expiring approvals for the exact contract, action, and argument bytes. Recheck identity and policy when a paused action is authorized again.
- [x] Persist one reservation per operation and approval and reconcile uncertain outcomes against scoped readback. Exercise duplicate sends, restart recovery, and bounded retry authorization with synthetic destination evidence.
- [x] Route one sandbox support ticket under a verified approval and confirm the requested queue through an independent read. Exercise duplicate requests, a missing acknowledgement, and conflicting destination state.
- [x] Open one approved draft from an existing branch. Independently verify the operation marker, author, exact head, and required checks with separate fixture credentials.
- [x] Sign and verify narrowed authority across an agent handoff lineage. Bind the exact contract, credential scope, parent receipt, recipient, destination, and expiry before checking current policy.
- [x] Authorize actions from A2A 1.0 handoffs using an opaque receipt reference, gateway-held grants, and a fresh receiver credential. Test route substitution and expiry with SDK messages.
- [x] Enforce a durable action and elapsed-time budget across root and delegated gateway decisions on one node. Bind each charge to the run, decision, workload, and handoff digest.
- [x] Reconcile fleet charges with signed gateway decisions. Accept duplicate and out-of-order receipts, distinguish missing and contradictory evidence, and surface signed permission without a matching charge.
- [x] Review the original handoff lineage for charged worker permissions at their recorded authorization time. Surface missing parents, unscoped workers, and grant contradictions.
- [x] Compare a deployment's observed image, model manifest, instruction bundle, and tools against an approved active release using separate signing roles. Report observed drift and missing evidence independently.
- [x] Require fresh, matching release evidence at the policy gateway for enrolled workloads. Refuse missing enrollments and record the exact release evidence used for each decision.
- [x] Read the control-plane image status for an exact Kubernetes pod and container through a separate read-only credential. Treat ambiguous identifiers and unmeasured release artifacts as unverified.
- [x] Measure the model manifest, approved instructions, and tool inventory from operator-controlled mounts. Combine measured files with scoped image evidence and test that a changed instruction or tool inventory causes drift.
- [x] Provide installed commands for separate approver, runtime collector, and reviewer roles to exchange and verify signed release evidence.
- [x] Run the Kubernetes status observer and mounted-file measurements from the installed collector command with a scoped token and verified TLS.
- [x] Persist versioned shared context with contract and workspace scoping, source and writer provenance, and optimistic checks against concurrent updates.
- [x] Gate context reads and writes with workload identity, exact task scope, current policy, approval when required, and delegated authority when enabled. Bind the approved payload or version to the action.
- [x] Enforce independently recorded run suspension and ancestor grant revocation at the policy gateway. Keep existing signed evidence available and fail closed when the containment journal is unavailable.
- [x] Apply containment before issuing new handoffs. Provide operator commands that record a run suspension or grant revocation in an initialized journal.
- [x] Build and smoke test a non-root pilot image with the installed CLI and gateway libraries. Mount customer configuration and evidence at runtime.
- [x] Run the offline release verifier as a least-privilege Kubernetes Job and validate it in a disposable cluster with synthetic signed evidence.
- [x] Expose the independently configured policy gateway over HTTPS for one root workload and task contract. Validate workload credentials and approval before returning a signed decision.
- [x] Start the installed HTTPS gateway with a trusted Workload API, OPA, and a durable task-scoped decision journal. Use observation mode as the startup default.
- [ ] Add deterministic criteria for structured outputs, cited facts, and observable state changes. Verify claims against an authoritative source with credentials independent of the agent and the tool that performed the change.
- [ ] Add a sandbox support-ticket workflow. Authorize a specific queue change, record the MCP call, then independently read the ticket's state and compare it with the approved request. Use an idempotency control for retries and require human approval for writes outside preapproved scope.
- [ ] For open-ended work, report the individual claims checked and send ambiguous or subjective criteria for human review. Preserve the outcome of that review in the run evidence.

**Acceptance test.** Confirm an approved ticket change through independent readback. Fail on a wrong destination. Treat an unavailable readback as unverified, and keep retries from applying the change twice.

## Phase 4 — Runtime attestation on CPU

- [ ] Run an ONNX support-ticket classifier with ONNX Runtime inside an AWS Nitro Enclave. Maintain approved reference measurements for the enclave image and an immutable manifest for the model, preprocessing, and runtime configuration.
- [ ] Generate the receipt-signing key inside the enclave. Bind its public key and a fresh verifier challenge to the Nitro attestation. Verify the platform signature and certificate chain, expected measurements, challenge freshness, and receipt signature with that key.
- [ ] Have the measured workload verify the model artifact before loading it and sign evidence for the input, model, and output from the same execution. Bind the receipt to the task contract and run ID. Document which parts of the system the attestation covers.

**Acceptance test.** Have a second machine verify a live test run. Reject a modified image or model artifact, reused challenge, or receipt from a different signing key.

## Phase 5 — Independent inference replay

- [ ] Add a replay verifier for the CPU classifier. Pin the model, preprocessing, runtime, precision, and input encoding. Declare the comparison rule in the contract before running the model. Require an exact match for discrete outputs and use a fixed, justified tolerance where numeric outputs require it.
- [ ] Add an LLM replay pilot for a pinned local model. Capture the tokenizer, chat template, decoding settings, runtime, hardware, and seed where applicable. State the reproducibility conditions and treat results outside them as unverified.
- [ ] Combine the classifier, replay verifier, and MCP ticket workflow into one demo. Report runtime identity, inference agreement, policy compliance, and ticket state as separate claims.

**Acceptance test.** Reproduce a known result on an independent verifier. Reject a substituted output or model, and distinguish a computation match from a failed ticket update.

## Phase 6 — Confidential GPU inference

- [ ] Deploy the reference LLM runtime in a supported confidential VM with an attested GPU. Use the platform's documented CPU and GPU attestation tooling and bind both sets of evidence to the same workload and inference session.
- [ ] Validate approved measurements, freshness, and receipt-signing key binding. Have the attested inference service verify the model weights, tokenizer, and configuration it loads. Keep the report explicit about which hardware and software produced each claim.

**Acceptance test.** Verify the runtime for a model run with linked CPU and GPU evidence. Withhold the GPU runtime claim when GPU evidence is missing, stale, or belongs to a different workload.

## Phase 7 — Proof of inference without rerunning the model

- [ ] Evaluate an established proof framework such as EZKL on a small supported ONNX model. Pin the quantized computation, the model and input/output commitments, and the verification key or parameters used by the verifier.
- [ ] Compare proof generation time, verification time, proof size, and fidelity to the reference model. Document the computation covered by the proof and report task completion separately.

**Acceptance test.** Verify a proof on a second machine without rerunning inference. Reject proof verification when the model, input commitment, or output is substituted. Record the reproducible benchmark and supported model limits.

## Enterprise delivery milestones

Start with change control for software delivery. Build the first pilot on phases 1–3, with evidence reconciliation alongside it. Advance hardware attestation and inference proofs as separate workstreams sized to customer requirements.

### E1 — Pilot an approval-gated change workflow

- [x] Validate the installed policy gateway against a disposable SPIRE trust domain and OPA sidecar, including JWT audience checks and offline decision review.
- [ ] Package a documented customer-hosted AWS/EKS deployment with an isolated agent, an independently administered gateway and verifier, and short-lived workload identities. Integrate GitHub and one ticketing system.
- [ ] Start in observe-only mode and document which repositories, agents, and action types are covered. Enable enforcement for one bounded workflow after the customer confirms the expected behavior.
- [ ] Bind each authorized write to a ticket, the exact proposed change, a scoped identity, and the approval and policy version. Independently verify the resulting PR, its head commit, and the required checks for that commit. Give security operators a separate way to suspend writes and revoke access.

**Acceptance test.** Demonstrate an approved change, a denied change, and a change with incomplete verification evidence. Show that an auditor can distinguish all three without relying on the agent's summary. Measure review time and verification coverage against the customer's baseline.

### E2 — Measure evidence coverage and export audit records

- [x] Give evidence operators a read-only export for an exact policy decision digest and an offline verifier for the corresponding signed task scope.
- [ ] Reconcile gateway receipts with destination state and independently collected audit events where available. Correlate identities, action IDs, and revisions. Flag destination events with no matching receipt, missing or delayed events, and integrations that stop reporting. Present coverage by action and source so a successful check for one repository cannot stand in for another.
- [ ] Store evidence in an append-only, tamper-evident audit store under customer control. Enforce retention and redaction rules, separate sensitive artifacts from signed metadata, and preserve the provenance of each evidence item.
- [ ] Provide a searchable run timeline, alerts for gaps, and portable evidence bundles with an offline verifier. Document which conclusion can be reproduced from the bundle alone and which requires authenticated evidence from the customer's systems.

**Acceptance test.** Surface an unmatched destination change, a delayed audit event, and a missing required record. Keep claims with inadequate evidence unverified. Show that a reviewer can validate an exported bundle on a separate machine and detect a modified record.

### E3 — Operate and support production deployments

- [ ] Add enterprise SSO, scoped roles for operators, approvers, and auditors, and audited changes to policy and access. Enforce isolation between workspaces and support customer-controlled signing keys, rotation, revocation, and verification of historical receipts under the applicable trust policy.
- [ ] Define and test service behavior during outages. Block new protected writes when authorization or required evidence capture is unavailable. Preserve pending verifications, retry safely, and show when a connector is degraded. Document recovery objectives, upgrade and rollback procedures, and test backup restoration.
- [ ] Publish deployment and incident runbooks, a security architecture and data-flow description, and a vulnerability reporting process. Export verification and coverage events to one SIEM with access controls and sensitive fields removed. Package onboarding and supported upgrade paths.

**Acceptance test.** Run a pilot deployment through a connector outage, key rotation, and a backup restore. Confirm that unauthorized writes remain blocked, in-scope records remain verifiable, and the customer can investigate the incident from exported evidence.

### E4 — Package the paid offering

- [ ] Keep receipt formats, the standalone verifier, and the reference implementation open. Package supported customer-hosted deployment, policy and approval administration, continuous reconciliation, and enterprise integrations as the paid offering.
- [ ] Define a fixed-scope pilot for one protected workflow, with agreed measures for evidence coverage, review time, and failure handling. Offer an annual production subscription for additional protected workflows and operating support once the pilot meets its exit criteria.

## Reference implementations and standards

- [In-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [DSSE](https://github.com/dsse-lf/dsse/blob/master/protocol.md)
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [OPA](https://www.openpolicyagent.org/docs), and [vLLM serving](https://docs.vllm.ai/en/latest/serving/openai_compatible_server/)
- [AWS Nitro Enclaves attestation](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) and [NVIDIA GPU attestation](https://docs.nvidia.com/confidential-computing/virtual-machines/dev/deployment-guide/attest)
- [ONNX Runtime](https://onnxruntime.ai/docs/get-started/with-python.html) and [EZKL](https://docs.ezkl.xyz/)
