"""Open one approved draft PR and verify it through separate GitHub reads."""

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Annotated, Self
from urllib.parse import quote

import httpx
from pydantic import Field, StringConstraints, model_validator

from .action import ActionRequest
from .github_checks import CiClaim, CiReview, CiVerdict, Commit, GitHubChecks, GitHubUnavailable, Repository, RequiredCheck
from .operation_ledger import OperationIntent, OperationLedger, OperationReadback, Reservation
from .policy_gateway import PolicyGateway
from .task_contract import ContractDocument, ContractModel, Identifier


Branch = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,119}$")]
Ticket = Annotated[str, StringConstraints(pattern=r"^ticket:[A-Z][A-Z0-9-]{1,31}-[1-9][0-9]{0,12}$")]
Login = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9-]{1,64}(\[bot\])?$")]
Title = Annotated[str, StringConstraints(min_length=1, max_length=180)]


class DraftConflict(GitHubUnavailable):
    """The observed PR conflicts with the approved draft request."""


def _valid_branch(branch: str) -> bool:
    return ".." not in branch and all(
        part and not part.startswith(".") and not part.endswith((".", ".lock")) for part in branch.split("/")
    )


class DraftProfile(ContractModel):
    tenant: Identifier
    destination: Identifier
    repository: Repository
    head: Branch
    base: Branch
    expected_author: Login

    @model_validator(mode="after")
    def validate_repository_and_refs(self) -> Self:
        if (
            self.repository.split("/")[1] in (".", "..") or self.head == self.base
            or not _valid_branch(self.head) or not _valid_branch(self.base)
        ):
            raise ValueError("Configure exact repository and distinct branch refs")
        return self


class DraftChange(ContractModel):
    ticket: Ticket
    expected_head: Commit
    title: Title
    checks: tuple[RequiredCheck, ...] = Field(strict=False, min_length=1, max_length=64)

    @model_validator(mode="after")
    def validate_title_and_checks(self) -> Self:
        if not self.title.strip() or not self.title.isprintable():
            raise ValueError("Draft title must be printable text")
        if len({check.name for check in self.checks}) != len(self.checks):
            raise ValueError("Required check names must be unique")
        return self

    def arguments(self, profile: DraftProfile) -> bytes:
        return json.dumps({
            "repository": profile.repository,
            "head": profile.head,
            "base": profile.base,
            "draft": True,
            **self.model_dump(mode="json"),
        }, sort_keys=True, separators=(",", ":")).encode()


def _marker(intent: OperationIntent) -> str:
    return f"<!-- witnesslattice:{intent.destination_key}:{intent.sha256} -->"


def _body(change: DraftChange, intent: OperationIntent) -> str:
    return f"Approved task {change.ticket}\n\nExpected head `{change.expected_head}`.\n\n{_marker(intent)}"


class GitHubDraftWriter:
    """Submit a draft with the writer credential and leave verification to a reader."""

    def __init__(self, profile: DraftProfile, token: str):
        if not token:
            raise ValueError("Configure a credential scoped to creating sandbox PRs")
        self._profile = profile
        self._token = token

    @property
    def profile(self) -> DraftProfile:
        return self._profile

    def _client(self) -> httpx.Client:
        return httpx.Client(
            base_url="https://api.github.com", trust_env=False, follow_redirects=False, timeout=8.0,
            headers={"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )

    def create(self, change: DraftChange, intent: OperationIntent) -> None:
        profile = self.profile
        if (
            intent.tenant != profile.tenant or intent.action.destination != profile.destination
            or (intent.action.tool, intent.action.operation, intent.action.resource) != (
                "github", "open-draft-pull", f"{profile.repository}/compare/{profile.head}",
            )
            or hashlib.sha256(change.arguments(profile)).hexdigest() != intent.arguments_sha256
        ):
            raise GitHubUnavailable("Draft request is outside the approved operation")
        try:
            with self._client() as client, client.stream(
                "POST", f"/repos/{profile.repository}/pulls",
                json={"title": change.title, "head": profile.head, "base": profile.base,
                      "body": _body(change, intent), "draft": True},
            ) as response:
                if response.status_code != 201:
                    raise GitHubUnavailable("GitHub did not acknowledge draft creation")
        except httpx.HTTPError:
            raise GitHubUnavailable("Draft creation acknowledgement is unavailable") from None


class GitHubDraftReader(GitHubChecks):
    """Read branch and draft metadata using separately scoped read-only credentials."""

    def __init__(self, profile: DraftProfile, token: str):
        if not token:
            raise ValueError("Configure a separate read-only GitHub credential")
        super().__init__(token)
        self._profile = profile

    @property
    def profile(self) -> DraftProfile:
        return self._profile

    def head_commit(self) -> str:
        profile = self.profile
        path = f"/repos/{profile.repository}/branches/{quote(profile.head, safe='')}"
        with self._client() as client:
            branch = self._get(client, path)
        try:
            if branch["name"] != profile.head:
                raise DraftConflict("Observed branch differs from the approved head")
            return branch["commit"]["sha"]
        except (KeyError, TypeError):
            raise GitHubUnavailable("GitHub omitted the branch commit") from None

    def observed_pr(self, change: DraftChange, intent: OperationIntent) -> tuple[int, OperationReadback] | None:
        profile = self.profile
        owner = profile.repository.split("/")[0]
        path = f"/repos/{profile.repository}/pulls"
        with self._client() as client:
            entries = self._read_json(client, path, {
                "state": "all", "head": f"{owner}:{profile.head}", "base": profile.base, "per_page": 20,
            })
            if not isinstance(entries, list) or len(entries) >= 20:
                raise GitHubUnavailable("The scoped PR search is incomplete")
            matches = [
                row for row in entries if isinstance(row, dict)
                and isinstance(row.get("body"), str) and _marker(intent) in row["body"]
            ]
            if not matches:
                return None
            if len(matches) != 1 or type(matches[0].get("number")) is not int or matches[0]["number"] <= 0:
                raise DraftConflict("GitHub returned ambiguous draft evidence")
            number = matches[0]["number"]
            pull = self._get(client, f"{path}/{number}")

        try:
            head, base = pull["head"], pull["base"]
            same_pr = (
                pull["number"] == number and pull["draft"] is True and pull["state"] == "open"
                and pull["title"] == change.title and pull["body"] == _body(change, intent)
                and pull["user"]["login"].casefold() == profile.expected_author.casefold()
                and head["ref"] == profile.head and base["ref"] == profile.base
                and head["sha"] == change.expected_head
                and head["repo"]["full_name"].casefold() == profile.repository.casefold()
                and base["repo"]["full_name"].casefold() == profile.repository.casefold()
            )
        except (KeyError, TypeError, AttributeError):
            raise GitHubUnavailable("GitHub omitted draft provenance") from None
        if not same_pr:
            raise DraftConflict("Observed draft differs from the approved commit, refs, or author")
        evidence = json.dumps({
            "number": number, "repository": profile.repository, "head": head["sha"], "author": pull["user"]["login"],
            "operation": intent.sha256, "draft": True,
        }, sort_keys=True, separators=(",", ":")).encode()
        return number, OperationReadback(
            tenant=intent.tenant, operation_key=intent.operation_key, intent_sha256=intent.sha256,
            status="applied", observed_at=time.time(), evidence_sha256=hashlib.sha256(evidence).hexdigest(),
        )


@dataclass(frozen=True)
class DraftResult:
    operation_state: str
    reason: str
    policy_receipt: bytes = field(repr=False)
    pull_number: int | None = None
    checks: CiVerdict | None = None


class ProtectedDraftWorkflow:
    """Authorize draft creation once and independently verify its exact commit."""

    def __init__(
        self, gateway: PolicyGateway, ledger: OperationLedger, writer: GitHubDraftWriter, reader: GitHubDraftReader,
    ):
        if writer.profile != reader.profile:
            raise ValueError("Writer and reader must use the same approved draft scope")
        self._gateway = gateway
        self._ledger = ledger
        self._writer = writer
        self._reader = reader

    def open(
        self, document: ContractDocument, action: ActionRequest, change: DraftChange, *,
        operation_key: str, workload_token: str, approval_receipt: bytes,
    ) -> DraftResult:
        profile = self._writer.profile
        if (
            document.contract.tenant != profile.tenant or action.destination != profile.destination
            or (action.tool, action.operation, action.resource) != (
                "github", "open-draft-pull", f"{profile.repository}/compare/{profile.head}",
            )
        ):
            return DraftResult("denied", "draft_scope_mismatch", b"")
        permission = self._gateway.authorize(
            document, action, workload_token, arguments=change.arguments(profile), approval_receipt=approval_receipt,
        )
        approval = permission.approval
        if not permission.permitted or approval is None:
            return DraftResult("denied", "approval_or_policy_denied", permission.receipt)
        intent = OperationIntent(
            tenant=profile.tenant, operation_key=operation_key, run_id=document.contract.run_id,
            contract_sha256=document.sha256, action=action, arguments_sha256=approval.arguments_sha256,
            approver=approval.approver, approval_id=approval.approval_id,
        )
        reservation = self._ledger.reserve(intent)
        if reservation.attempt_token is not None:
            try:
                head = self._reader.head_commit()
            except GitHubUnavailable:
                return self._unresolved(intent, reservation, "head_evidence_unavailable", permission.receipt)
            if head != change.expected_head:
                return self._unresolved(intent, reservation, "head_differs_before_creation", permission.receipt)
            if approval.expires_at <= time.time():
                return self._unresolved(intent, reservation, "approval_expired_before_creation", permission.receipt)
            try:
                self._writer.create(change, intent)
            except GitHubUnavailable:
                pass
        elif reservation.state == "pending":
            return DraftResult("pending", "creation_in_progress", permission.receipt)

        try:
            observed = self._reader.observed_pr(change, intent)
        except DraftConflict:
            return self._unresolved(intent, reservation, "draft_conflicts_with_approval", permission.receipt)
        except GitHubUnavailable:
            return self._unresolved(intent, reservation, "draft_evidence_unavailable", permission.receipt)
        if observed is None:
            return self._unresolved(intent, reservation, "draft_evidence_missing", permission.receipt)
        number, evidence = observed
        if reservation.attempt_token is not None:
            state = self._ledger.record_attempt(intent, reservation.attempt_token, evidence)
        else:
            state = self._ledger.reconcile(intent, evidence)

        review = CiReview(
            version="witnesslattice.github-ci-review/v1", tenant=profile.tenant, repository=profile.repository,
            pull_number=number, expected_head=change.expected_head, checks=change.checks,
        )
        verdict = self._reader.verify(review, CiClaim(
            version="witnesslattice.github-ci-claim/v1", head_sha=change.expected_head, checks_passed=True,
        ))
        return DraftResult(state.state, "draft_observed", permission.receipt, number, verdict)

    def _unresolved(self, intent: OperationIntent, reservation: Reservation, reason: str, receipt: bytes) -> DraftResult:
        if reservation.attempt_token is not None:
            self._ledger.record_attempt(intent, reservation.attempt_token, None)
        return DraftResult("unresolved", reason, receipt)
