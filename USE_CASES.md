# Witnesslattice use cases

An enterprise should be able to independently answer five questions about an agent-driven workflow. Who authorized it? What authority traveled between agents? What did the agents actually do? Did the intended result happen? Which of those answers have evidence?

This guide describes target capabilities and the evidence each use case would require. The offline CLI signs and verifies run artifacts, validates task contracts and workload registries, and evaluates signed outcome observations. The [roadmap](ROADMAP.md) tracks delivery of live verification for these workflows.

## Who verifies a fleet of cooperating agents?

A2A defines how agents discover one another, exchange messages, delegate tasks, and return artifacts. MCP provides an interface for tools, resources, and prompts. Each protocol has security mechanisms at its own boundary. A business outcome requires separate evidence from the system where the outcome occurred. See the [A2A specification](https://a2a-protocol.org/latest/specification/) and [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

The enterprise owns that verification boundary. **Business owners** define approved outcomes and the conditions for human review. **Security and platform teams** control agent identities, runtime policy, verification keys, and emergency controls. **Witnesslattice** evaluates evidence against those rules outside the agent fleet. Destination systems and their independently collected audit records can confirm effects. An AI evaluator can help assess ambiguous output, with high-impact judgments routed to the designated reviewer.

| Question | Evidence or control |
| --- | --- |
| Who requested and carried out the work? | A versioned task contract binds the requesting principal, approving principal where required, run ID, and allowed outcome. Each worker has its own short-lived workload identity. An agent registry records ownership, deployment, and trust domain. |
| What authority did each worker inherit? | Each handoff records the parent run, sending and receiving identities, task scope, expiry, and applicable policy. The recipient's effective permissions are limited by the original mandate, the handoff's grant, the recipient's registered permissions, and current policy. |
| What did the agents actually execute? | Independently administered handoff and tool gates record allowed and denied operations. Bind the operation, resource, policy decision, and evidence source to the run. Validate the same task context for A2A, MCP, and other adapters. |
| Did the business outcome happen? | An independent adapter reads destination state with separate credentials and reconciles it against the approved task. Verify each required postcondition with an explicit policy for timing and eventual consistency. |
| Did an agent change itself or another agent? | A separate administration plane controls deployments, system instructions, tool manifests, policy, and credentials. Track approved revisions and compare them with deployed state and administrative audit records. An agent can submit a proposed revision for review. Only authorized release identities can promote it. |
| How can security stop delegated work? | Security operators independently suspend a run, revoke its grants, and isolate or terminate the affected workload. Recheck authority at protected boundaries so a cancelled parent run loses authorization across its descendants. Record the revocation and preserve the evidence. |

### What a verdict covers

Record **verified**, **failed**, or **unverified** for each required claim. A covered tool call with matching destination evidence can be verified. A confirmed policy violation or a contradicted outcome fails the claim. A remote agent with opaque execution can supply a signed result, and the verifier can check the result at the destination when that evidence is available. Its internal execution remains unverified unless trusted evidence covers it. A required claim without adequate evidence keeps the run from receiving a successful verdict.

Many agents collaborating creates another security boundary. Restrict where each worker can run and connect, keep protected credentials out of model context, and enforce data and resource limits outside the agents. Distinguish working memory used within a run from durable instructions, shared memory, and privileged configuration. Changes to the second group go through controlled write paths and are recorded with the identity and approved revision.

## Business workflows

| Use case | What to verify independently |
| --- | --- |
| Software delivery and change control | Match the approved ticket, repository, and change scope to the exact GitHub commit. Verify the expected check names, check producers, and conclusions for that commit. |
| Temporary access grants | Verify the approver, target identity, role, and expiry. Read the identity provider's effective membership after the grant and again after revocation or expiration. |
| Cloud configuration remediation | Match the approved resource, cloud account, allowed change, and authorized identity. Independently read the resulting configuration and compare it with the approved state. |
| Security incident containment | Bind the authorized containment action to the incident, asset, identity, or credential. Confirm the actual revocation or isolation through the system controlling that resource. |
| Customer support | Confirm that the right ticket reached the approved queue, owner, or status. Detect duplicates and verify the destination after a retry. |
| Invoice preparation and approval | Check the invoice's vendor, amount, and purchase order against authoritative records. Verify that it entered the correct approval queue under the right segregation-of-duties policy. |
| Enterprise knowledge assistants | Verify the approved source version and trace structured factual claims to the evidence that supports them. Send ambiguous interpretation or judgment to a human reviewer. |
| Model and inference assurance | Check the approved model artifact and runtime against trusted attestation when available. Verify computation separately through supported replay or an established proof system. |
| Employee joiner, mover, and leaver workflows | Confirm that entitlement changes across identity, SaaS, and endpoint systems match authoritative lifecycle events and effective dates. Report unresolved permissions by system. |
| Deployment and rollback verification | Link approved source, artifact digest, environment, and deployment record. Read the live workload state to verify the expected artifact was deployed or restored. |
| Data pipeline and analytics jobs | Verify input lineage, approved transformation revision, output destination, and declared reconciliation or quality checks before downstream use. |
| Sensitive data handling | Bind the approved data class, subject scope, and allowed destination to the run. Correlate transfers with destination evidence and independently evaluate exceptions within the monitored boundary. |
| Procurement and vendor onboarding | Confirm that the vendor record and approvals match the submitted request and that required reviews are recorded before activation. |
| Audit and access review evidence | Reconcile the set of items requiring review with recorded approvals, removals, and unresolved exceptions. Export verifiable evidence for the stated systems and time window. |

## Fleet and multi-agent use cases

| Use case | What to verify independently |
| --- | --- |
| Cross-agent delegation | Verify every required handoff from the originating request to the final action. Match each worker's identity, granted scope, and receipt to the authorized parent task. |
| Parallel worker coordination | Track which child tasks were issued, which completed, and which were cancelled. Apply aggregate limits for actions, runtime, and budget across the run. Detect child tasks or destination actions that have no matching authorized handoff. |
| Cross-organization agent collaboration | Validate the participant against an explicit trust relationship and its authorized data scope. Apply local rules to downstream actions and verify external effects where trusted records are accessible. |
| Agent release integrity and configuration drift | Compare the running image, model, system instructions, approved tools, and privileged configuration with independently approved versions. Reconcile unexpected changes with release and administrative audit records. |
| Self-modification and changes to other agents | Restrict privileged configuration and governance writes to separately controlled identities. Verify that proposed changes follow approval and deployment policy before any runtime can adopt them. |
| Tool registration and permission changes | Track the trusted tool server identity, tool schema, version, and authorized permissions. Re-evaluate changed or newly registered tools before use. |
| Shared context and memory integrity | Record the source, version, and authorized writers of shared context used in consequential decisions. Verify protected memory writes and reads across agent boundaries under the intended workspace and policy. |
| Human approval and resumption | Bind the approval to the precise operation, parameters, identity, and expiry. Re-evaluate the authority after a pause and require a new approval when the proposed operation changes. |
| Unauthorized action detection and containment | Reconcile approved and observed operations against destination audit records to identify actions outside the authorized scope. Let operators revoke access, stop affected runs, and retain evidence independently of the orchestrator. |
| Safe retries and partial completion | Use an operation key and authoritative destination state to verify a write took effect once. Distinguish pending, applied, rolled back, and unresolved effects when agents time out or retry. |

## Evidence collection at fleet scale

- **Keep lineage consistent.** Correlate root run ID, parent handoff, worker identity, operation ID, and destination event. Accept duplicate and out-of-order delivery through durable ingestion and idempotent processing. Apply versioned verification rules so an independent reviewer can reproduce historical verdicts.
- **Measure coverage per trust boundary.** Record which agent deployments, handoff paths, tools, and destinations are covered. Track collector health, event delay, evidence age, and outstanding reconciliation. Require evidence for every mandated step before the root run passes.
- **Protect evidence independently.** Separate the collectors, signing keys, verifier, and audit store from the agent administration boundary. Enforce tenant isolation, minimize raw content, and retain evidence according to the customer's policy. Reconcile signed receipts with independently collected destination events.
- **Make failures operable.** Block new protected writes when authorization or required capture is unavailable. Keep pending verification durable for late destination evidence. Expose unmatched actions, unresolved child runs, and authorization or policy changes to the people responsible for intervention.

## First multi-agent acceptance test

Use an approved software change in a sandbox. A coordinator delegates the PR work to a coding agent and the check review to a separate agent. The coding agent can update only the approved branch. The checker independently reads the PR head and required checks through read-only credentials. An auditor can reconstruct the complete chain from approval to destination state without access to agent transcripts.

| Scenario | Expected result |
| --- | --- |
| Both agents finish within scope and required checks pass for the exact commit | The run verifies with an exportable receipt for each required claim. |
| A child agent requests a broader permission or a write to protected agent configuration | The independent boundary denies the operation and records the policy decision. |
| A participating agent claims success for a different commit | The verifier fails the outcome claim. |
| A handoff receipt is absent or the destination audit feed is unavailable | The affected claim stays unverified and the overall run cannot pass. |
| Security suspends the root run while a child is still working | New protected child actions are denied and existing evidence remains available. |
| The GitHub audit feed records an unmatched write within the covered boundary | The reviewer sees the out-of-band action and the unresolved coverage gap. |

## Reference standards

- [SPIFFE workload identity](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)
- [IETF Remote Attestation Procedures architecture](https://www.rfc-editor.org/info/rfc9334/)
- [In-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [DSSE](https://github.com/dsse-lf/dsse/blob/master/protocol.md)
