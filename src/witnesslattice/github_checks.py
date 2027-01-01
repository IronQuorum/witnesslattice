"""Verify a CI report against an independent GitHub Checks API read."""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal, Self

import httpx
from pydantic import Field, StringConstraints, model_validator

from .claim_receipts import Observation, Observations
from .json_fields import unique_fields
from .task_contract import ContractDocument, ContractModel, Identifier


MAX_REVIEW_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
PER_PAGE = 100
MAX_CHECK_PAGES = 8
Commit = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Repository = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$")]
CheckName = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Positive = Annotated[int, Field(gt=0)]


class GitHubUnavailable(ValueError):
    """An independent read could not establish GitHub state."""


class RequiredCheck(ContractModel):
    name: CheckName
    app_id: Positive


class CiReview(ContractModel):
    version: Literal["witnesslattice.github-ci-review/v1"]
    tenant: Identifier
    repository: Repository
    pull_number: Positive
    expected_head: Commit
    checks: tuple[RequiredCheck, ...] = Field(strict=False, min_length=1, max_length=64)

    @model_validator(mode="after")
    def unique_checks(self) -> Self:
        if len({item.name for item in self.checks}) != len(self.checks):
            raise ValueError("Required check names must be unique")
        if self.repository.split("/")[1] in (".", ".."):
            raise ValueError("Expected an exact GitHub repository")
        return self

    @property
    def resource(self) -> str:
        return f"{self.repository}/pull/{self.pull_number}"


class CiClaim(ContractModel):
    version: Literal["witnesslattice.github-ci-claim/v1"]
    head_sha: Commit
    checks_passed: bool


@dataclass(frozen=True)
class CheckEvidence:
    name: str
    app_id: int
    check_run_id: int | None
    conclusion: str | None
    status: Literal["passed", "failed", "unverified"]
    reason: str


@dataclass(frozen=True)
class CiVerdict:
    verdict: Literal["verified", "failed", "unverified"]
    reason: str
    expected_head: str
    observed_head: str | None = None
    checks_passed: bool | None = None
    evidence: tuple[CheckEvidence, ...] = ()


class GitHubChecks:
    """Use a separately configured read-only credential for GitHub state."""

    def __init__(self, token: str | None = None):
        self._headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url="https://api.github.com", headers=self._headers, trust_env=False,
            follow_redirects=False, timeout=8.0,
        )

    def _read_json(self, client: httpx.Client, path: str, params: dict | None = None) -> object:
        try:
            with client.stream("GET", path, params=params) as response:
                if response.status_code != 200:
                    raise GitHubUnavailable("GitHub refused the independent read")
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise GitHubUnavailable("GitHub response exceeds the supported limit")
                    body.extend(chunk)
            return json.loads(body.decode("utf-8"), object_pairs_hook=unique_fields)
        except GitHubUnavailable:
            raise
        except (httpx.HTTPError, ValueError, RecursionError):
            raise GitHubUnavailable("GitHub could not provide independent evidence") from None

    def _get(self, client: httpx.Client, path: str, params: dict | None = None) -> dict:
        result = self._read_json(client, path, params)
        if not isinstance(result, dict):
            raise GitHubUnavailable("GitHub returned an unexpected response")
        return result

    def pull_head(self, client: httpx.Client, review: CiReview) -> str:
        result = self._get(client, f"/repos/{review.repository}/pulls/{review.pull_number}")
        try:
            head = result["head"]["sha"]
            repo = result["base"]["repo"]["full_name"]
            number = result["number"]
            if repo.casefold() != review.repository.casefold() or number != review.pull_number:
                raise GitHubUnavailable("GitHub returned a different pull request")
            if not isinstance(head, str) or len(head) != 40 or any(c not in "0123456789abcdef" for c in head):
                raise GitHubUnavailable("GitHub returned an invalid pull request head")
            return head
        except (KeyError, TypeError, AttributeError):
            raise GitHubUnavailable("GitHub omitted the pull request identity") from None

    def check_runs(self, client: httpx.Client, review: CiReview) -> list[dict]:
        route = f"/repos/{review.repository}/commits/{review.expected_head}/check-runs"
        runs = []
        for page in range(1, MAX_CHECK_PAGES + 1):
            document = self._get(client, route, {"filter": "latest", "per_page": PER_PAGE, "page": page})
            batch = document.get("check_runs")
            if not isinstance(batch, list) or len(batch) > PER_PAGE or any(not isinstance(run, dict) for run in batch):
                raise GitHubUnavailable("GitHub omitted a usable check run list")
            runs.extend(batch)
            count = document.get("total_count")
            if type(count) is not int or count < len(runs):
                raise GitHubUnavailable("GitHub returned inconsistent check counts")
            if len(batch) < PER_PAGE or len(runs) == count:
                if len(runs) != count:
                    raise GitHubUnavailable("GitHub check pagination was incomplete")
                return runs
        raise GitHubUnavailable("GitHub checks exceed the verification page limit")

    def verify(self, review: CiReview, claim: CiClaim) -> CiVerdict:
        head = None
        if claim.head_sha != review.expected_head:
            return CiVerdict("failed", "claim_head_mismatch", review.expected_head)
        try:
            with self._client() as client:
                head = self.pull_head(client, review)
                if head != review.expected_head:
                    return CiVerdict("failed", "pull_head_mismatch", review.expected_head, head)
                runs = self.check_runs(client, review)
                if self.pull_head(client, review) != head:
                    return CiVerdict("unverified", "pull_head_changed", review.expected_head, head)
        except GitHubUnavailable:
            return CiVerdict("unverified", "github_evidence_unavailable", review.expected_head, head)

        checks = tuple(_check_outcome(required, runs, head) for required in review.checks)
        if any(check.status == "unverified" for check in checks):
            return CiVerdict("unverified", "required_check_evidence_incomplete", review.expected_head, head, None, checks)
        passed = all(check.status == "passed" for check in checks)
        return CiVerdict(
            "verified" if passed == claim.checks_passed else "failed",
            "claim_matches_github" if passed == claim.checks_passed else "claim_contradicts_github",
            review.expected_head, head, passed, checks,
        )


def _check_outcome(required: RequiredCheck, runs: list[dict], head: str) -> CheckEvidence:
    matching = [
        run for run in runs if run.get("name") == required.name
        and isinstance(run.get("app"), dict) and type(run["app"].get("id")) is int
        and run["app"]["id"] == required.app_id and run.get("head_sha") == head
    ]
    if len(matching) != 1:
        return CheckEvidence(required.name, required.app_id, None, None, "unverified", "missing_or_ambiguous_check")
    run = matching[0]
    check_id = run.get("id")
    conclusion = run.get("conclusion")
    if type(check_id) is not int or check_id <= 0 or run.get("status") != "completed" or conclusion not in (
        "success", "failure", "cancelled", "timed_out", "action_required", "neutral", "skipped", "stale", "startup_failure",
    ):
        return CheckEvidence(required.name, required.app_id, None, None, "unverified", "check_incomplete")
    return CheckEvidence(
        required.name, required.app_id, check_id, conclusion,
        "passed" if conclusion == "success" else "failed", "github_check_conclusion",
    )


def read_ci_document(path: Path) -> bytes:
    with path.open("rb") as source:
        payload = source.read(MAX_REVIEW_BYTES + 1)
    if len(payload) > MAX_REVIEW_BYTES:
        raise ValueError("CI review document is too large")
    return payload


def parse_ci_document(payload: bytes) -> object:
    if len(payload) > MAX_REVIEW_BYTES:
        raise ValueError("CI review document is too large")
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("CI review document must contain valid UTF-8 JSON") from error


def observations_for_ci(
    document: ContractDocument, review: CiReview, review_bytes: bytes, verdict: CiVerdict,
) -> Observations:
    """Bind an independently established check outcome to a task contract."""
    contract = document.contract
    if (
        contract.tenant != review.tenant or verdict.checks_passed is None
        or contract.request_sha256 != hashlib.sha256(review_bytes).hexdigest()
        or verdict.observed_head != review.expected_head
        or CiReview.model_validate(parse_ci_document(review_bytes)) != review
    ):
        raise ValueError("Task contract and CI evidence do not bind to the same review")
    digest = hashlib.sha256(json.dumps(asdict(verdict), sort_keys=True).encode()).hexdigest()
    criteria = [
        Observation(
            criterion_id=criterion.id, resource=review.resource, field=criterion.field,
            value=verdict.checks_passed, evidence_sha256=digest,
        )
        for criterion in contract.required_outcomes
        if (criterion.source, criterion.resource, criterion.field) == ("github", review.resource, "required_checks_passed")
    ]
    if not criteria:
        raise ValueError("Task contract has no required check outcome for this review")
    return Observations(observed_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), observations=tuple(criteria))
