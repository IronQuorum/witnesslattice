# Witnesslattice implementation queue

This queue turns the [roadmap](ROADMAP.md) and [24 use cases](USE_CASES.md) into planned engineering PRs. The `PR-01` labels identify work in this queue. GitHub assigns a separate number when a pull request opens.

**Start with PR-01.** The first sequence establishes contracts and independent verification. Next it delivers one observable workflow, proves that authority stays bounded across a team of agents, and packages the result for an enterprise pilot. Additional adapters and deeper model verification build on those foundations.

Dependencies are entry points for implementation. Work with satisfied dependencies can proceed in parallel. Each PR should record how it was verified, distinguish synthetic fixtures from live integration evidence, and link back to its queue entry.

## 1. Verification foundation and first protected workflow

| Planned PR | Depends on | Deliverable and merge acceptance |
| --- | --- | --- |
| PR-01 — Versioned task contracts | Existing v1 CLI | Add Python/Pydantic schemas for the requester, run ID, allowed actions, approval conditions, and required outcomes. Add CI for the existing v1 tests and reject invalid contracts, unknown versions, and out-of-scope requests. |
| PR-02 — Portable claims and verifier | PR-01 | Add a versioned in-toto/DSSE claim format, bounded evidence input, trusted signers, contract/run binding, and per-claim verdicts. The CLI verifies v1 receipts and rejects stale, altered, cross-run, or untrusted evidence. Missing required evidence yields an unverified claim. |
| PR-03 — Workload identity and ownership | PR-01 | Register agent owners, workload identities, and trust domains. Resolve short-lived, audience-bound credentials outside the agent for approved destinations. Test expiry, identity substitution, and tenant separation. |
| PR-04 — Independent policy gateway | PR-02, PR-03 | Enforce resource and action scope with OPA outside the agent. Bind each decision to the current policy version and record it in a signed receipt. Demonstrate observation mode and enforce denial of an unapproved write. |
| PR-05 — MCP adapter and tool catalog | PR-04 | Add the official MCP Python SDK adapter and require approved server identity, tool name, schema, and arguments. A changed tool manifest requires review and an unapproved call never reaches the tool in the test harness. |
| PR-06 — Local and hosted model adapters | PR-02, PR-04 | Add a pinned Qwen3-4B-Instruct-2507/vLLM reference path and one hosted LLM path. Record the observed request and response using minimized evidence. The same task contract works on both adapters and internal runtime claims remain unverified without supporting evidence. |
| PR-07 — Read-only Wardlattice CI verification | PR-05, PR-06 | Run the agent through one approved GitHub MCP tool and independently obtain the required checks for the exact PR head. Reject a different commit, check producer, or missing required check. Record live adapter and model evidence separately from fixtures. |
| PR-08 — Independent outcome checks | PR-02, PR-03 | Add source adapters and deterministic postconditions for structured results and state changes. Independently scope the verifier's credentials. Verify correct state, fail conflicting state, and leave unavailable or stale observations unverified. |
| PR-09 — Approval and resumption | PR-04, PR-08 | Bind a human approval to the precise operation, arguments, signer, and expiration. Require a new approval for a changed operation and recheck current authority when a paused task resumes. |
| PR-10 — Safe retries and partial completion | PR-08, PR-09 | Give protected writes an idempotency key and track pending, applied, rolled-back, and unresolved outcomes. Reconcile a timeout after the destination committed before retrying. Verify that the test workflow applies the write once. |
| PR-11 — Support-ticket routing | PR-05, PR-10 | Add one sandbox ticketing integration with an approved queue change and independent readback. Test wrong destinations, duplicate submissions, and temporarily unavailable destination state. |
| PR-12 — Protected GitHub change | PR-07, PR-09, PR-10, PR-11 | Bind a ticket and approval to a scoped GitHub write. Independently verify the resulting PR, exact commit, and expected checks. Demonstrate approved, denied, and unverified outcomes in one sandbox workflow. |

## 2. Multi-agent verification and enterprise pilot

| Planned PR | Depends on | Deliverable and merge acceptance |
| --- | --- | --- |
| PR-13 — A2A handoff verification | PR-03, PR-04, PR-09 | Add an A2A adapter and protocol-neutral handoff receipts binding parent, issuer, recipient, scope, and expiry. Require each worker to stay within the root mandate, parent grant, and current policy even across retries and resumption. |
| PR-14 — Fleet lineage and execution limits | PR-10, PR-13 | Correlate root runs, child grants, operations, and evidence across fan-out. Enforce aggregate action/time budgets and process duplicate, delayed, and out-of-order events. Exercise thousands of synthetic workers and surface missing or orphaned handoffs. |
| PR-15 — Agent release integrity and drift | PR-03, PR-04, PR-05 | Verify deployed image, configured model, durable instructions, and tools against an approved release. Separate proposal and promotion roles. Test attempted self-modification, changes to another agent, and drift detected through independent admin records. |
| PR-16 — Shared context and memory controls | PR-13, PR-15 | Bind consequential shared context to a recorded version, source, workspace, and authorized writer. Enforce protected read/write scopes and reject an unapproved instruction change or a cross-workspace reference. |
| PR-17 — Independent containment controls | PR-13, PR-14 | Give operators a separate way to suspend a root run, revoke grants, and isolate or stop the runtime. Demonstrate that a descendant cannot start a protected operation after revocation and that retained evidence remains available. |
| PR-18 — Customer-hosted AWS/EKS pilot | PR-12, PR-15, PR-17 | Package the gateway, verifier, and isolated agent deployment with short-lived credentials, egress restrictions, and observation mode. Reproduce installation and verify that the reference agent cannot reach covered tools directly. |
| PR-19 — Independent evidence store | PR-02, PR-08, PR-14 | Persist per-tenant receipts and evidence metadata under customer-controlled retention with append-only records and integrity checks. Test reordered ingestion, access isolation, retention, and tamper detection. |
| PR-20 — Destination reconciliation and coverage gaps | PR-12, PR-19 | Match signed actions with independently collected GitHub and ticketing evidence. Surface unmatched writes, late or missing records, degraded connectors, and the exact scope covered. Keep incomplete runs unverified. |
| PR-21 — Multi-agent change-control demonstration | PR-12, PR-14, PR-15, PR-17, PR-18, PR-20 | Demonstrate a coordinator, coding agent, and independent checker. Run all six scenarios in the [multi-agent acceptance test](USE_CASES.md#first-multi-agent-acceptance-test), including out-of-band changes and containment. |

## 3. Enterprise evidence, operations, and packaging

| Planned PR | Depends on | Deliverable and merge acceptance |
| --- | --- | --- |
| PR-22 — Portable audit export | PR-02, PR-19, PR-20 | Export a redacted evidence bundle with source provenance, policy version, and explicit coverage. A second machine verifies the export offline, detects a modified record, and identifies claims that require a live authenticated source. |
| PR-23 — Reviewer timeline and SIEM export | PR-20, PR-22 | Expose a searchable run timeline, unmatched-action alerts, and one SIEM export. Test least-privilege access, sensitive-field redaction, and delivery retry without silently dropping required events. |
| PR-24 — Enterprise identity and administration | PR-03, PR-18, PR-19 | Add SSO and separate policy administrator, approver, operator, and auditor roles. Audit access and policy changes and exercise isolation of tenants, evidence, and administration. |
| PR-25 — Customer-controlled signing key lifecycle | PR-02, PR-19, PR-24 | Integrate a customer-controlled signing backend with rotation and revocation. Reject new receipts from retired keys and verify historical receipts under the appropriate policy and trusted evidence of issuance time. |
| PR-26 — Production resilience and operations | PR-18, PR-21, PR-23, PR-24, PR-25 | Test protected-write refusal during policy or capture outages, durable pending verification, backup restore, upgrades, and rollback. Publish deployment and incident runbooks, security/data flows, vulnerability reporting, and pilot-scale throughput and lag measurements. |
| PR-27 — Paid pilot and production packaging | PR-21, PR-22, PR-26 | Publish a fixed-scope pilot with measured evidence coverage, audit-review time, and failure handling. Document paid supported deployment and annual expansion, with an open receipt format and offline verifier. Rehearse onboarding and the exit test before making a production claim. |

## 4. Additional enterprise workflows

| Planned PR | Depends on | Deliverable and merge acceptance |
| --- | --- | --- |
| PR-28 — Temporary access grants | PR-09, PR-10, PR-20 | Verify the approved user, role, resource, and expiry in one identity provider. Independently confirm effective access after grant and revocation or expiration. |
| PR-29 — Joiner, mover, and leaver reconciliation | PR-22, PR-28 | Verify approved lifecycle changes in the identity provider and one connected system. Export an access review of the expected population, unresolved access, and recorded approvals or removals. |
| PR-30 — Cloud configuration remediation | PR-09, PR-10, PR-20 | Add one approved cloud configuration change with independent readback. Reject cross-account or cross-resource changes and flag a resulting value that differs from the approved state. |
| PR-31 — Deployment and rollback verification | PR-22, PR-30 | Link approved source, build artifact, and rollout to the live workload. Verify a deployment and a separately approved rollback against the expected artifact digest. |
| PR-32 — Security incident containment workflow | PR-17, PR-20, PR-28 | Support one authorized defensive credential revocation linked to an incident. Independently confirm the exact credential is revoked and reject a request outside the approved incident scope. |
| PR-33 — Invoice preparation and approval | PR-09, PR-10, PR-22 | Independently compare vendor, amount, and purchase order records. Verify that the invoice reached the correct approval queue and preserve disputed or incomplete outcomes for review. |
| PR-34 — Procurement and vendor onboarding | PR-10, PR-22, PR-33 | Match vendor identity and required approvals to the onboarding request. Verify that activation follows the recorded reviews, and surface missing or mismatched approval evidence. |
| PR-35 — Grounded knowledge answers | PR-06, PR-08, PR-22 | Verify approved document versions and source support for structured factual claims. Record ambiguity and any human review separately from verified evidence. |
| PR-36 — Data pipeline lineage | PR-08, PR-20, PR-22 | Verify input lineage, approved transform revision, output destination, and declared quality checks for one job. Detect a different output destination or stale reconciliation evidence. |
| PR-37 — Sensitive data handling | PR-04, PR-16, PR-20 | Enforce an approved data class, subject scope, and destination at the gateway. Demonstrate that prohibited disclosure is denied and covered transfers reconcile to independent records. |
| PR-38 — Cross-organization agent federation | PR-13, PR-22, PR-24, PR-25 | Validate a partner's identity and receipt trust against an explicit grant. Exercise restricted handoff and artifact sharing between two trust domains and mark opaque remote execution unverified. |

## 5. Runtime attestation and inference correctness

| Planned PR | Depends on | Deliverable and merge acceptance |
| --- | --- | --- |
| PR-39 — Nitro Enclave runtime attestation | PR-02, PR-15 | Run a small ONNX classifier in a measured enclave. Verify the platform signature, approved measurements, fresh challenge, workload-bound signing key, and model binding. Reject stale challenges, incorrect measurements, and substituted keys. |
| PR-40 — Independent ONNX replay | PR-08, PR-11, PR-39 | Replay the classifier with pinned model, runtime, and preprocessing, and compare results under the declared rule. Demonstrate separate verdicts for runtime identity, computation, and the ticket's destination state. |
| PR-41 — Bounded local LLM replay | PR-06, PR-40 | Pin tokenizer, model weights, template, decoding settings, hardware, and runtime for one local LLM. Replay a fixed workload and mark runs outside the documented reproduction boundary unverified. |
| PR-42 — Confidential GPU inference | PR-39, PR-41 | Link CPU and GPU evidence to the same measured inference workload and session, and verify the loaded model manifest. Reject missing, stale, or unrelated GPU evidence. |
| PR-43 — Proof of inference | PR-02, PR-40 | Evaluate an established proof framework such as EZKL on a supported small ONNX model. Independently verify the exact pinned computation without replay, reject substituted public commitments, and publish proof cost and model fidelity measurements. |

## Roadmap coverage

| Roadmap item | Planned delivery |
| --- | --- |
| Phase 0 — Signed run artifacts | Shipped v1 CLI. PR-01 and PR-02 preserve compatibility. |
| Phase 1 — Task contracts and claim verification | PR-01, PR-02, PR-08 |
| Phase 2 — Independent model and MCP observation | PR-03 through PR-07 |
| Phase 3 — Verify real outcomes | PR-08 through PR-12, PR-35 |
| Phase 4 — Runtime attestation on CPU | PR-39 |
| Phase 5 — Independent inference replay | PR-40, PR-41 |
| Phase 6 — Confidential GPU inference | PR-42 |
| Phase 7 — Proof of inference without rerunning the model | PR-43 |
| E1 — Pilot an approval-gated change workflow | PR-07, PR-09, PR-11, PR-12, PR-17, PR-18, PR-21 |
| E2 — Measure evidence coverage and export audit records | PR-19 through PR-23 |
| E3 — Operate and support production deployments | PR-18, PR-23 through PR-26 |
| E4 — Package the paid offering | PR-27 |

## Use-case coverage

The entries below name the PRs that deliver or exercise each case. Shared dependencies apply through the queue.

| Use case | Planned delivery |
| --- | --- |
| Software delivery and change control | PR-07, PR-12, PR-21 |
| Temporary access grants | PR-28 |
| Cloud configuration remediation | PR-30 |
| Security incident containment | PR-17, PR-32 |
| Customer support | PR-11 |
| Invoice preparation and approval | PR-33 |
| Enterprise knowledge assistants | PR-35 |
| Model and inference assurance | PR-06, PR-39 through PR-43 |
| Employee joiner, mover, and leaver workflows | PR-29 |
| Deployment and rollback verification | PR-31 |
| Data pipeline and analytics jobs | PR-36 |
| Sensitive data handling | PR-37 |
| Procurement and vendor onboarding | PR-34 |
| Audit and access review evidence | PR-20, PR-22, PR-29 |
| Cross-agent delegation | PR-13, PR-21 |
| Parallel worker coordination | PR-14, PR-21 |
| Cross-organization agent collaboration | PR-38 |
| Agent release integrity and configuration drift | PR-15, PR-39, PR-42 |
| Self-modification and changes to other agents | PR-15, PR-16, PR-21 |
| Tool registration and permission changes | PR-05, PR-15 |
| Shared context and memory integrity | PR-16 |
| Human approval and resumption | PR-09, PR-13 |
| Unauthorized action detection and containment | PR-17, PR-20, PR-21, PR-32 |
| Safe retries and partial completion | PR-10, PR-11, PR-26 |
