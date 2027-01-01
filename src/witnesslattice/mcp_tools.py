"""Invoke a single reviewed tool through a gateway-owned MCP session."""

import asyncio
import hashlib
import json
import time
from contextlib import asynccontextmanager
from datetime import timedelta
from urllib.parse import urlsplit

import httpx
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
from mcp.types import CallToolResult, PaginatedRequestParams, Tool
from pydantic import JsonValue, field_validator
from referencing import Registry
from referencing.exceptions import Unresolvable

from .policy_gateway import ActionRequest, PolicyGateway
from .task_contract import ContractDocument, ContractModel, Identifier, SHA256
from .workload_identity import WorkloadIdentityBroker, WorkloadIdentityError


MAX_ARGUMENT_BYTES = 16 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_TOOL_PAGES = 8
MAX_TOOLS_PER_PAGE = 128


class McpCallDenied(ValueError):
    """The gateway could not establish approval for this MCP call."""


def _canonical_json(value: object, limit: int) -> bytes:
    try:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise McpCallDenied("Invalid MCP JSON") from None
    if len(payload) > limit:
        raise McpCallDenied("MCP JSON exceeds the approved size")
    return payload


def tool_manifest_sha256(tool: Tool) -> str:
    """Hash the tool metadata as represented by the reviewed MCP SDK."""
    return hashlib.sha256(
        _canonical_json(tool.model_dump(mode="json", by_alias=True, exclude_none=True), MAX_MANIFEST_BYTES)
    ).hexdigest()


class ReviewedTool(ContractModel):
    tenant: Identifier
    destination: Identifier
    endpoint: str
    audience: Identifier
    tool: Identifier
    operation: Identifier
    resource: Identifier
    mcp_name: Identifier
    manifest_sha256: SHA256
    arguments: dict[str, JsonValue]

    @field_validator("endpoint")
    @classmethod
    def require_https_endpoint(cls, url: str) -> str:
        parts = urlsplit(url)
        if (
            parts.scheme != "https" or not parts.hostname or not parts.path
            or parts.username is not None or parts.password is not None or parts.query or parts.fragment
            or len(url) > 2048 or any(character.isspace() for character in url)
        ):
            raise ValueError("MCP endpoint must be an administrator-configured HTTPS URL")
        return url

    @property
    def scope(self) -> tuple[str, ...]:
        return self.destination, self.tool, self.operation, self.resource


async def _find_tool(session: ClientSession, name: str) -> Tool:
    cursor = None
    seen_cursors = set()
    match = None
    for _ in range(MAX_TOOL_PAGES):
        page = await session.list_tools(params=PaginatedRequestParams(cursor=cursor))
        if len(page.tools) > MAX_TOOLS_PER_PAGE:
            raise McpCallDenied("MCP catalog page exceeds the reviewed limit")
        for tool in page.tools:
            if tool.name == name:
                if match is not None:
                    raise McpCallDenied("MCP catalog returned a duplicate tool")
                match = tool
        cursor = page.nextCursor
        if cursor is None:
            if match is None:
                raise McpCallDenied("Reviewed MCP tool is missing")
            return match
        if not cursor or len(cursor) > 2048 or cursor in seen_cursors:
            raise McpCallDenied("Invalid MCP catalog cursor")
        seen_cursors.add(cursor)
    raise McpCallDenied("MCP catalog exceeds the reviewed page limit")


class McpToolAdapter:
    """Bind the authorized operation to an HTTPS origin, tool manifest, and arguments."""

    def __init__(
        self, gateway: PolicyGateway, broker: WorkloadIdentityBroker, reviewed: ReviewedTool,
    ):
        self._gateway = gateway
        self._broker = broker
        self._reviewed = reviewed
        self._approved_arguments = _canonical_json(reviewed.arguments, MAX_ARGUMENT_BYTES)

    @asynccontextmanager
    async def _session(self, token: str):
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {token}"}, follow_redirects=False, trust_env=False,
            timeout=httpx.Timeout(8.0),
        ) as transport:
            async with streamable_http_client(self._reviewed.endpoint, http_client=transport) as (read, write, _):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=8)) as session:
                    await session.initialize()
                    yield session

    async def invoke(
        self, document: ContractDocument, action: ActionRequest, agent_token: str,
        tool_name: str, arguments: dict[str, JsonValue],
    ) -> CallToolResult:
        if (
            document.contract.tenant != self._reviewed.tenant
            or (action.destination, action.tool, action.operation, action.resource) != self._reviewed.scope
            or tool_name != self._reviewed.mcp_name
            or _canonical_json(arguments, MAX_ARGUMENT_BYTES) != self._approved_arguments
        ):
            raise McpCallDenied("MCP server, action, tool, or arguments are outside the reviewed scope")
        decision = await asyncio.to_thread(self._gateway.authorize, document, action, agent_token)
        if not decision.permitted:
            raise McpCallDenied("Independent gateway refused the MCP action")
        try:
            credential = await asyncio.to_thread(
                self._broker.resolve_destination,
                document.contract.tenant, action.agent_id, agent_token, action.destination,
            )
        except WorkloadIdentityError:
            raise McpCallDenied("MCP destination credential is unavailable") from None
        if credential.audience != self._reviewed.audience:
            raise McpCallDenied("MCP destination credential has the wrong audience")

        approved_arguments = json.loads(self._approved_arguments)
        try:
            async with asyncio.timeout(20):
                async with self._session(credential.token) as session:
                    try:
                        return await self._call_reviewed(session, tool_name, approved_arguments, credential.expires_at)
                    except McpCallDenied as error:
                        # Close the SDK task group before returning the policy refusal.
                        refusal = error
        except (ExceptionGroup, McpError, httpx.HTTPError, TimeoutError):
            raise McpCallDenied("MCP session could not complete the approved request") from None
        raise refusal

    async def _call_reviewed(
        self, session: ClientSession, tool_name: str, arguments: dict[str, JsonValue], expires_at: int,
    ) -> CallToolResult:
        tool = await _find_tool(session, tool_name)
        if tool_manifest_sha256(tool) != self._reviewed.manifest_sha256:
            raise McpCallDenied("MCP tool manifest changed and requires review")
        try:
            Draft202012Validator.check_schema(tool.inputSchema)
            validator = Draft202012Validator(tool.inputSchema, registry=Registry())
            valid = validator.is_valid(arguments)
        except (SchemaError, Unresolvable, RecursionError):
            raise McpCallDenied("MCP tool declared an unusable argument schema") from None
        if not valid:
            raise McpCallDenied("MCP arguments do not match the reviewed schema")
        if expires_at <= time.time():
            raise McpCallDenied("MCP destination credential expired before invocation")
        result = await session.call_tool(tool_name, arguments)
        if result.isError:
            raise McpCallDenied("MCP tool reported a failed call")
        return result
