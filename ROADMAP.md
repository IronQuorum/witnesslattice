# Witnesslattice roadmap

Witnesslattice should let an independent verifier determine what an AI system was asked to do, which actions it took, whether the requested outcome happened, and what evidence supports each conclusion. The same verification contract should work with a local model, an agent framework, a hosted LLM, or tools exposed through MCP.

## Phase 0 — Signed run artifacts

**Available today.** The CLI signs an in-toto Statement v1 in a DSSE envelope. A verifier checks the signature against a trusted public key and compares the run ID and the SHA-256 digests of the input, model artifact, and output. The offline demo uses sample files. Each phase should preserve verification support for these receipts.

## Phase 1 — Task contracts and claim verification

- [ ] Define a versioned task contract with a verifier-issued run ID, request digest, allowed tools and resources, rules for approval, and explicit success criteria. Bind the contract to the requesting identity and to a versioned verification policy.
- [ ] Extend the existing in-toto and DSSE format with typed claims and references to their evidence. Keep source identity and evidence coverage explicit. Sign receipts outside the agent and keep the verifier's trust configuration under independent control.
- [ ] Return a verdict for each claim. Use **verified** when accepted evidence supports it, **failed** when evidence contradicts it or violates policy, and **unverified** when adequate evidence is unavailable. Make required unverified claims block a successful task verdict.
- [ ] Use Python and Pydantic for the contract and verifier. Add a CLI command and a runnable fixture that checks a complete run offline.

**Acceptance test.** Accept a complete receipt for a known task. Reject a wrong run ID, a tampered contract, an untrusted signer, and evidence copied from another run. Mark missing evidence as unverified.

## Phase 2 — Independent model and MCP observation

- [ ] Build a gateway outside the agent. Give the gateway scoped credentials and enforce network access so the pilot agent can invoke tools only through it. Use the official MCP Python SDK for tool calls and OPA for policy decisions.
- [ ] Check the tool server identity, tool name, schema version, and arguments before invoking the call. Record policy outcome and revision, argument and result digests, and any execution error. Keep credentials and sensitive raw payloads out of receipts and logs.
- [ ] Add a self-hosted adapter using a pinned Qwen3-4B-Instruct-2507 model on vLLM and a hosted LLM adapter. Capture what each endpoint receives and returns. Treat a hosted provider's runtime and computation claims as unverified until the provider supplies evidence the verifier can validate.
- [ ] Ship a read-only Wardlattice demo. Ask the agent whether the required checks passed for a specific PR commit, allow one GitHub MCP tool, and have the verifier independently query GitHub for the exact commit and the expected check names and sources.

**Acceptance test.** Run the same PR task through the local and hosted model adapters. Reject a result tied to the wrong commit, a missing required check, or an unapproved tool call. Demonstrate that the reference agent cannot reach the GitHub tool directly.

## Phase 3 — Verify real outcomes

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

## Reference implementations and standards

- [In-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [DSSE](https://github.com/dsse-lf/dsse/blob/master/protocol.md)
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [OPA](https://www.openpolicyagent.org/docs), and [vLLM serving](https://docs.vllm.ai/en/latest/serving/openai_compatible_server/)
- [AWS Nitro Enclaves attestation](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html) and [NVIDIA GPU attestation](https://docs.nvidia.com/confidential-computing/virtual-machines/dev/deployment-guide/attest)
- [ONNX Runtime](https://onnxruntime.ai/docs/get-started/with-python.html) and [EZKL](https://docs.ezkl.xyz/)
