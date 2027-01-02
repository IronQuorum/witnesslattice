# Witnesslattice

**Independently verifiable evidence for AI runs.**

Witnesslattice is an IronQuorum project. Its first release candidate is a command-line tool for signing an AI run's evidence and verifying it offline. The verifier supplies a trusted public key, the expected run ID, and the input, model artifact, and output to check. The signed attestation contains their SHA-256 digests and run ID. The files stay with the parties that already hold them.

See the [roadmap](ROADMAP.md) for planned task verification, independent tool observation, runtime attestation, and inference verification.
The [use-case guide](USE_CASES.md) covers enterprise workflows and independent verification for multi-agent fleets.
The [implementation queue](IMPLEMENTATION_QUEUE.md) maps each roadmap item and use case to a planned PR.

## Quickstart

Requires Python 3.11 or later and OpenSSL. From a checkout of this repository, run the offline demo to sign sample artifacts, verify them, and confirm verification rejects an altered file.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .

sh examples/verify-run.sh
```

## Task contracts

The [example task contract](examples/task-contract.json) binds a run to a requester, tenant, request digest, policy digest, exact action scopes, and required outcomes. Validate the contract and check a proposed action locally.

```sh
witnesslattice validate-contract --contract examples/task-contract.json \
  --action github read-checks IronQuorum/wardlattice/pull/1
```

The CLI returns an error for malformed contracts or actions outside their declared scope. A successful check establishes schema validity and scope membership. Sender authentication, approval validation, and execution enforcement are separate roadmap work.

## Signed outcome observations

Run the offline claims demo with `sh examples/verify-claims.sh`. It signs a sample observation and then verifies it with an explicitly trusted key. The demo uses fixture data and a disposable key.

The `sign-observations` command creates an in-toto/DSSE receipt bound to the exact contract bytes, tenant, run ID, source, and observation timestamp. The verifier uses its own `--trust-source SOURCE PUBLIC_KEY` pins and accepts observations up to 300 seconds old by default. `--max-age-seconds` adjusts that limit. A signer is responsible for its reported timestamp and evidence digest.

The `verify-claims` command reports one verdict per required outcome. A matching observation from a trusted source is `verified`. A trusted observation that contradicts the expected value is `failed`. An outcome with no signed observation is `unverified`. The CLI exits successfully only if all required outcomes verify. Live source collection and artifact reconciliation are separate roadmap work.

## Workload identity

Install the optional SPIFFE integration and validate the example registry offline.

```sh
python -m pip install '.[identity]'
witnesslattice validate-workload-registry --registry examples/workload-registry.json
```

The registry binds a tenant and agent ID to its owner, exact SPIFFE ID, and allowed destinations. A gateway process can use `WorkloadIdentityBroker` with a `spiffe.WorkloadApiClient` connected to a trusted local Workload API. The broker verifies the agent's JWT-SVID for the configured gateway audience and fetches a separate gateway credential for the exact destination audience.

Configure the Workload API endpoint and registry in the gateway's administration boundary. Use returned destination credentials only inside that process and exclude them from responses and logs. The destination validates the gateway identity and its own audience. Release CI starts a disposable SPIRE server and agent to check the installed gateway against freshly issued JWT-SVIDs. Customer workload registration and egress isolation remain deployment steps.

## Independent policy decisions

`PolicyGateway` combines the authenticated workload, exact task contract scope, and a decision from an administrator-controlled OPA sidecar. The signed in-toto decision binds the action and decision mode to the contract digest and the policy revision OPA returned. Attach a receipt writer that raises on failure. The gateway records the decision before returning permission.

The gateway starts in observation mode, which records what policy would allow. Enforcement mode also checks exact contract scope and validates any required approval. The OPA sidecar must load policy and trusted policy digest metadata together. The [reference rule](examples/opa/gateway.rego) allows one read-only action.

With OPA on `PATH` and the identity extra installed, run `python -m unittest discover -s tests -p test_policy_gateway.py -v`. The integration test starts a loopback OPA process and uses synthetic workload credentials. The gateway evaluates policy and records evidence. Tool invocation and deployment isolation are later integration steps.

Use the `service` extra to mount `create_policy_app` on an HTTPS listener for one configured root workload and task contract. `POST /v1/actions/authorize` accepts a bearer JWT-SVID and a bounded action document. An optional UTF-8 argument string and base64 approval receipt bind a protected action to its original approval. The response contains the signed policy decision. Keep actual execution behind the operator's protected gateway boundary.

Start the installed gateway with a local Workload API socket, an independent OPA sidecar, TLS material, and a customer-owned decision journal. The listener starts in observation mode.

```sh
witnesslattice serve-policy-gateway --contract task.json --registry workloads.json \
  --root-agent ci-reviewer --gateway-audience witnesslattice-gateway \
  --workload-socket /run/spire/sockets/agent.sock --opa-origin http://127.0.0.1:8181 \
  --private-key gateway-signing.pem --server-cert gateway-tls.pem --server-key gateway-tls-key.pem \
  --decision-db state/policy.sqlite
```

Configure `--approver-key` for trusted human approvals and `--containment-db` to connect independent suspension and revocation controls. The gateway stores each signed decision in the scoped journal before returning authority. Set `--mode enforce` for an approved pilot after validating the workload, network, and policy boundaries.

The HTTPS response includes the signed receipt's SHA-256 digest. An evidence operator can export one receipt by that digest using a read-only journal connection. The reviewer verifies the exported signature and decision scope with a trusted copy of the exact contract and the gateway public key.

```sh
witnesslattice export-policy-receipt --contract task.json --public-key gateway-public.pem \
  --decision-db state/policy.sqlite --receipt-sha256 "$RECEIPT_SHA256" --receipt decision.json
witnesslattice verify-policy-receipt --contract task.json --public-key gateway-public.pem --receipt decision.json
```

The review reports the recorded authorization decision. Verify whether the action happened using evidence collected from the destination.

On a disposable Linux host with OPA and the wheel's `service` extra installed, run `python examples/spire/verify_policy_gateway.py --spire-bin /path/to/spire/bin`. The fixture verifies a valid workload, rejects a different audience and out-of-policy action, and checks that an independent CLI verifies the exported decision offline. [SPIRE Linux quickstart](https://spiffe.io/docs/latest/try/getting-started-linux-macos-x/)

## Reviewed MCP tools

Install `'.[mcp]'` to use the MCP SDK adapter. A gateway administrator reviews an exact HTTPS endpoint, destination audience, tool manifest, operation scope, and argument object. Use `tool_manifest_sha256` to pin the reviewed metadata. The adapter checks the task through `PolicyGateway`, resolves the credential inside the gateway, and compares the server's current manifest before issuing a call.

The test harness uses an in-memory MCP SDK server. It exercises the approved read operation and denies altered arguments, a changed manifest, and failed authorization before tool invocation. A live GitHub MCP demonstration is tracked separately in the implementation queue.

## Local and hosted model observations

Install the adapter with `python -m pip install '.[models]'`. Configure a gateway-owned `ModelProfile` for a local vLLM instance or an approved hosted Chat Completions endpoint such as the `gpt-5.4-mini-2026-03-17` snapshot. Use the same logical model resource and prompt digest in the task contract. Approve each endpoint destination under its gateway policy.

The local reference profile uses the pinned Qwen model revision below. Run it in an isolated environment with vLLM and compute that supports the model.

```sh
vllm serve Qwen/Qwen3-4B-Instruct-2507 \
  --revision cdbee75f17c01a7cc42f958dc650907174af0554 \
  --served-model-name Qwen/Qwen3-4B-Instruct-2507 \
  --host 127.0.0.1
```

`ModelObserver` checks the exact prompt digest and policy verdict before sending a request. Its receipt binds request and decoded response digests to the task contract and the policy decision. It records the configured version and the model label reported by the endpoint. Runtime and inference verification require additional evidence. The adapter tests exercise both reference profiles with fixture responses.

## Verify an exact GitHub CI claim

Install the read-only verifier with `python -m pip install '.[github]'`. Set the expected repository, pull request, commit, checks, and trusted GitHub App IDs independently of the agent. The bundled examples refer to a public Wardlattice pull request.

```sh
witnesslattice verify-ci --review examples/wardlattice-ci-review.json --claim examples/wardlattice-ci-claim.json
```

The verifier reads the PR head and check runs from GitHub. It requires complete evidence for the exact commit, check name, and producer before treating the check as passed. The verdict describes whether the claim agrees with GitHub. The `checks_passed` field separately reports the observed check outcome. Supply a separately administered read-only credential through `WITNESSLATTICE_GITHUB_TOKEN` when required.

To sign the observed outcome, supply `--contract`, `--private-key`, and `--attestation`. The contract request digest must match the exact review file bytes and contain the GitHub `required_checks_passed` criterion for that pull request. A missing or ambiguous observation stays unverified.

`CiWorkflow` integrates this verifier with one approved MCP read and one observed model call. The gate authorizes the actions under the same contract. The workflow gives the model the structured tool observation and compares both claims with a separate GitHub read. Its offline test covers the full decision path with synthetic endpoints. Running the pilot live requires an approved MCP server and model endpoint, independent credentials, and deployed gateway controls.

## Independently read back a ticket outcome

Install `'.[outcomes]'` and configure a verifier-owned Jira read-only service account. A `witnesslattice.jira-readback/v1` profile specifies the tenant, the trusted source name, the approved HTTPS site, and exact ticket resources such as `ticket:SUP-101`. Provide the account through `WITNESSLATTICE_JIRA_EMAIL` and `WITNESSLATTICE_JIRA_TOKEN` in the verifier process.

```sh
witnesslattice verify-ticket-outcomes --contract task.json --profile readback-profile.json \
  --private-key verifier-key.pem --attestation ticket-observation.json
```

Write explicit status or assignee criteria in the task contract. The reader fetches only those supported fields, confirms the ticket identity, and signs conclusive observed values under the configured source. A trusted conflicting value fails the criterion. Stale, unavailable, and missing values stay unverified. Handle signed values according to the customer's retention policy.

## Human approval and resumption

Use `sign-approval` in a separately administered approval process. Give it the task contract, exact action document, exact operation argument bytes, tenant-approved signer identity and key, and a short expiry. Configure trusted keys on the gateway using the tenant and approver. The receipt binds the exact contract, operation, identity, destination, and argument digest.

When a paused task resumes, the gateway authenticates the workload again and checks the approval against current policy and time. Changing the operation or arguments requires another approval. This gate returns signed decision evidence.

Use `OperationLedger` in the protected dispatcher after authorization. It reserves one sender for an exact operation and approval in a customer-controlled SQLite file. The sender must propagate the same derived destination key on every attempt. Independent readback can confirm an applied or rolled-back operation. An uncertain operation stays unresolved unless fresh readback establishes the outcome or an idempotent destination confirms it is absent. A retry uses new evidence and consumes a bounded attempt. Authenticate and check current policy before dispatching the reserved attempt. The reference is single-node and the tests use a synthetic destination.

## Route one sandbox support ticket

`ProtectedTicketRouter` combines an exact human-approved queue change, an independently recorded gateway decision, the operation ledger, and separate writer and verifier accounts. The reference sandbox supports a route endpoint with the derived idempotency key and a read-only endpoint for the operation and current queue. The tests cover a correct route, a lost acknowledgement, a conflicting queue, and repeated submissions.

Bind the sandbox profile to an exact tenant, destination, ticket, and set of approved queues. Use separate gateway-managed credentials for `SandboxTicketWriter` and `SandboxTicketReader`. A missing acknowledgement triggers readback before any retry. The reference endpoint must report absence explicitly and return the stored intent digest for an operation it already observed. The customer Jira adapter supports live reads independently of this reference write interface.

## Open and verify an approved draft PR

`ProtectedDraftWorkflow` accepts an approved ticket, an existing head branch and exact commit, a base branch, and required check producers. It preflights the head with a separate reader before opening one draft. The read-only verifier then checks the stamped operation, author, branches, exact head, and CI. It reports the observed draft and check verdict separately.

Use a dedicated sandbox repository and separately scoped writer and reader credentials. The draft workflow exercises a fixture with split roles. A lost response triggers readback without an automatic second create request. GitHub accepts a ref for draft creation, so a concurrent branch move can occur between the preflight and creation. The verifier reports a conflicting draft and leaves downstream changes pending.

## Verify delegated task authority

An independently controlled `HandoffIssuer` issues signed grants to registered workloads. It binds each child to the exact root contract, parent receipt, sender, recipient, and expiry. A child can narrow its parent's allowed actions and destinations. The original approval requirement still applies.

`HandoffVerifier` uses a pinned public key and the current identity registry. It checks the lineage and authenticated recipient before sending an action to the normal policy gateway. Store the original receipt bytes so a reviewer can verify the parent references. The component tests use synthetic identities.

Install `'.[a2a]'` to use `A2AHandoffStore` with A2A 1.0 messages. The message carries a receipt digest and route identifiers. The independently controlled gateway holds the signed grant chain and checks the expected context, fresh recipient credential, action scope, and current policy on each authorization. The reference store keeps pending routes in memory. A protected write still uses the gateway's approval and idempotency flow.

Use `FleetBudgetLedger` with an enforcement-mode gateway to cap the total authorized dispatch attempts and elapsed time across a run. Register the exact contract and limits from operator configuration before admitting root or delegated workers. Gateways on one node that use the same local ledger draw from one budget. Once a decision is charged, a failed or interrupted dispatch can still consume that charge. The charge records an authorization attempt. Destination evidence independently establishes execution.

To review budget coverage, take the ledger's `snapshot` for the exact contract and pass it to `reconcile_fleet_budget` with the signed decisions and a pinned gateway verification key. The review joins decisions by ID, tolerates reordered and repeated delivery, and surfaces a missing receipt or a signed permission with no corresponding charge. Audit running or recently completed work again after delayed receipts arrive.

Supply a `HandoffArchive` with the original signed grant receipts and the independently archived registry, root configuration, and authority key for the run. For each charged worker permission, the reviewer checks the complete lineage, exact recipient and action, and the recorded authorization time. An omitted parent or a worker permission without a handoff appears as unverified.

## Review deployed agent releases

An operator can sign an `ApprovedRelease` that pins the runtime image, model manifest, instruction bundle, and tool inventory for a registered deployment. An independently administered observer signs the digests it can inspect. `ReleaseVerifier` checks the expected active release and both pinned keys, detects artifact drift, and reports unavailable or stale runtime evidence.

Configure `ReleaseAdmission` on the gateway to require matching, fresh runtime evidence before returning permission. Bind each enrollment to the gateway's authenticated workload and a credentialed evidence reader controlled by the operator. The gateway includes the exact approval and observation receipt digests in its signed decision.

`KubernetesPodObserver` uses the `outcomes` extra to read the runtime image reported for one configured pod UID, service account, and running container. Give its separate Kubernetes account `get` permission on the named pod. Sign the observation from the collector's boundary with `sign_runtime_release`. The observation covers control-plane status and its API response digest. Model, instructions, and tool measurements remain unverified until independently observed. [Kubernetes Pod status](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/#PodStatus) · [Kubernetes resource-scoped RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

Use `MountedReleaseObserver` to combine that control-plane image evidence with independently measured model manifests, instructions, and tool inventories. Configure the regular files that the trusted launcher mounts for the same deployment. The observer reads those bytes and leaves unavailable or unstable measurements unverified. The evidence covers the measured files and the configured pod's reported image. Connectors that need to prove the loaded model weights or applied instructions require separate runtime evidence.

The approver and runtime collector can sign their independently obtained JSON records from the installed wheel. The reviewer supplies the registered deployment and active release from trusted configuration.

```sh
witnesslattice sign-approved-release --statement approved.json --private-key approver-private.pem \
  --receipt approval.json
witnesslattice sign-runtime-release --statement observed.json --private-key observer-private.pem \
  --receipt runtime.json
witnesslattice review-agent-release --target target.json --approver-key approver-public.pem \
  --observer-key observer-public.pem --approval-receipt approval.json --observation-receipt runtime.json
```

The approval, observation, and target files use the `ApprovedRelease`, `RuntimeReleaseObservation`, and `ReleaseTarget` schemas. The review emits JSON findings and returns success only when all approved artifacts match fresh observed evidence.

From an independently administered collector, build the signed observation directly from the enrolled pod and the launcher's mounted artifacts. Set the Kubernetes credential file to a short-lived token for the read-only observer role and use the cluster's trusted CA.

```sh
witnesslattice observe-agent-release --binding pod-binding.json --api-origin https://kubernetes.default.svc \
  --cluster-ca cluster-ca.pem --token-file observer-token --collector deployment-observer \
  --model-manifest mounts/model.json --instructions mounts/instructions.txt --tool-inventory mounts/tools.json \
  --private-key observer-private.pem --receipt runtime.json
```

The binding uses the `PodObservationBinding` schema. The collector lists the measurements in the receipt so a missing artifact remains visible during review.

## Preserve shared context versions

`ContextRevisionStore` lets a trusted gateway append bounded context payloads to an operator-held workspace for one exact task contract. A write identifies its prior version and payload digest. Each revision records its source digest, writer, and gateway decision reference. A read resolves the exact workspace, task, version, and digest.

Use `ContextGateway` as the workload-facing access boundary. Grant the `shared-context` tool's exact `publish` or `read` action for a resource from `context_resource(workspace, name)`. Human approvals bind the exact revision proposal or reference. With a handoff verifier configured, a delegated worker must provide its active signed grant before the normal policy checks run. Keep the database and direct store interface inside the gateway boundary.

## Suspend an agent run or revoke a handoff

Attach an operator-owned `ContainmentLedger` to each gateway that protects the run. The operator can suspend the exact tenant and root run or revoke a signed handoff by its grant ID. The gateway rechecks containment before releasing permission, and a revoked ancestor blocks descendant grants. The journal keeps stops across restarts and leaves the earlier evidence available. Runtime termination and cancellation of already dispatched work use separate controls.

Configure the same journal on `HandoffIssuer` so suspension and ancestor revocation also stop new grants. Operators with separate write access can apply a stop to the initialized journal from the gateway host.

```sh
witnesslattice suspend-run --contract task.json --containment-db state/containment.sqlite --operator secops
witnesslattice revoke-handoff --contract task.json --containment-db state/containment.sqlite \
  --operator secops --handoff-id APPROVED_GRANT_ID
```

## Trust model

- A trusted observer should capture the artifacts and control the signing key independently of the AI process. The sample CLI signs the files it is given. Runtime capture and hardware-backed key custody are future integrations.
- Verifiers obtain the public key through a separate trusted channel and choose the run ID and artifacts they expect. If the model file is a manifest, verification covers the manifest bytes. Verifying model weights requires using the weights as the model artifact.
- A successful verification establishes who signed the evidence, given a trusted key, and that the supplied bytes match the signed record. Runtime identity, completeness, trusted timestamps, and inference correctness require separate evidence. Systems that need freshness should issue and track run IDs outside the workload.
- The attestation stores digests and a run ID. Digests of predictable inputs can reveal a match to known content. Share attestations according to the sensitivity of the underlying run.

## Build the customer-hosted pilot image

Build `witnesslattice:pilot` from the repository. The image contains the CLI and gateway libraries on a digest-pinned Python base and runs as UID and GID 65532. Create separate runtime mounts for the customer configuration, state, and any credentials required by the command. [Python base image](https://hub.docker.com/layers/library/python/3.12-slim)

```sh
docker build --tag witnesslattice:pilot .
docker run --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,source="$PWD/examples",target=/examples,readonly \
  witnesslattice:pilot validate-contract --contract /examples/task-contract.json
```

The release workflow builds the image and runs the offline smoke test. It also runs the [release review Job](examples/kubernetes/release-review.yaml) in a disposable Kubernetes cluster. The Job mounts signed evidence and public verification keys, uses a read-only root filesystem, and has no service-account token. Its network policy denies traffic on clusters that enforce Kubernetes network policy.

On a customer cluster, supply the Job's named Secret with `target.json`, `approval.json`, `runtime.json`, `approver.pem`, and `observer.pem`. Use your registry's approved image digest in the Job. The pilot roadmap also covers hosting the policy gateway and isolating agent egress. [kind setup](https://kind.sigs.k8s.io/docs/user/quick-start/)

## Format and tests

Run evidence uses an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) in a [DSSE envelope](https://github.com/dsse-lf/dsse/blob/master/protocol.md). The profile uses one Ed25519 signature, three ordered subjects named `input`, `model`, and `output`, and a witnesslattice AI-run predicate with the run ID.

```sh
python -m pip install '.[identity,mcp,models,github,outcomes,a2a,service]'
python -m unittest discover -s tests -v
```

GitHub Actions builds the source distribution and wheel, installs the wheel, and runs the tests and offline demo on Python 3.11 through 3.14.

Licensed under Apache-2.0. See [LICENSE](LICENSE).
