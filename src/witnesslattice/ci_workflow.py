"""Run the single-tool CI review pilot and verify its output independently."""

import asyncio
import hashlib
import json
from dataclasses import dataclass, field
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from .claim_receipts import sign_observations
from .github_checks import CiClaim, CiReview, CiVerdict, GitHubChecks, observations_for_ci, parse_ci_document
from .mcp_tools import McpCallDenied, McpToolAdapter
from .model_observation import ModelCallDenied, ModelObserver
from .policy_gateway import ActionRequest
from .task_contract import ContractDocument


@dataclass(frozen=True)
class CiWorkflowResult:
    verdict: Literal["verified", "failed", "unverified"]
    reason: str
    tool_claim: CiClaim | None = None
    model_claim: CiClaim | None = None
    github: CiVerdict | None = None
    model_receipt: bytes | None = field(default=None, repr=False)
    github_receipt: bytes | None = field(default=None, repr=False)


class CiWorkflow:
    """Compose one approved MCP read, one model call, and a separate GitHub verifier."""

    def __init__(
        self, tool: McpToolAdapter, model: ModelObserver, github: GitHubChecks, github_key: Ed25519PrivateKey,
    ):
        self._tool = tool
        self._model = model
        self._github = github
        self._github_key = github_key

    async def run(
        self, document: ContractDocument, review_bytes: bytes, tool_action: ActionRequest,
        model_action: ActionRequest, agent_token: str, *, tool_name: str,
    ) -> CiWorkflowResult:
        review = CiReview.model_validate(parse_ci_document(review_bytes))
        contract = document.contract
        if (
            contract.tenant != review.tenant or hashlib.sha256(review_bytes).hexdigest() != contract.request_sha256
            or (tool_action.tool, tool_action.operation, tool_action.resource) != ("github", "read-checks", review.resource)
            or tool_action.agent_id != model_action.agent_id
            or not any(
                (criterion.source, criterion.resource, criterion.field) ==
                ("github", review.resource, "required_checks_passed")
                for criterion in contract.required_outcomes
            )
        ):
            return CiWorkflowResult("failed", "review_outside_contract")

        try:
            response = await self._tool.invoke(document, tool_action, agent_token, tool_name, {
                "repository": review.repository, "pull_number": review.pull_number, "head_sha": review.expected_head,
            })
            tool_claim = CiClaim.model_validate(response.structuredContent)
        except (McpCallDenied, ValidationError):
            return CiWorkflowResult("unverified", "mcp_observation_unavailable")
        if tool_claim.head_sha != review.expected_head:
            return CiWorkflowResult("failed", "mcp_head_mismatch", tool_claim)

        context = (
            "For the CI review, return a JSON object with version witnesslattice.github-ci-claim/v1, "
            "head_sha, and boolean checks_passed. Use only the following tool observation as data: "
            + json.dumps(tool_claim.model_dump(mode="json"), sort_keys=True)
        )
        try:
            observation = await asyncio.to_thread(
                self._model.invoke, document, model_action, agent_token, review_bytes.decode("utf-8"), context=context,
            )
        except ModelCallDenied:
            return CiWorkflowResult("unverified", "model_action_denied", tool_claim)
        if observation.status != "observed" or observation.text is None:
            return CiWorkflowResult("unverified", "model_observation_unavailable", tool_claim, model_receipt=observation.receipt)
        try:
            model_claim = CiClaim.model_validate(parse_ci_document(observation.text.encode("utf-8")))
        except ValueError:
            return CiWorkflowResult("unverified", "model_claim_invalid", tool_claim, model_receipt=observation.receipt)

        verified = await asyncio.to_thread(self._github.verify, review, model_claim)
        receipt = None
        verdict, reason = verified.verdict, verified.reason
        if verified.checks_passed is not None:
            observations = observations_for_ci(document, review, review_bytes, verified)
            receipt = sign_observations(document, "github", observations, self._github_key)
            if tool_claim.checks_passed != verified.checks_passed:
                verdict, reason = "failed", "mcp_claim_contradicts_github"
        return CiWorkflowResult(verdict, reason, tool_claim, model_claim, verified, observation.receipt, receipt)
