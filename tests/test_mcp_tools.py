import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import create_autospec

from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import TextContent, Tool

from witnesslattice.mcp_tools import McpCallDenied, McpToolAdapter, ReviewedTool, tool_manifest_sha256
from witnesslattice.policy_gateway import ActionRequest, GatewayDecision, PolicyGateway
from witnesslattice.task_contract import load_contract_document
from witnesslattice.workload_identity import DestinationCredential, WorkloadIdentityBroker


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DESTINATION = "spiffe://demo.ironquorum.test/services/review"
ARGS = {"repository": "IronQuorum/wardlattice", "pull": 1}


class McpApprovalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.document = load_contract_document(EXAMPLES / "task-contract.json")
        self.tool = Tool(
            name="list_required_checks", description="Read checks for one reviewed pull request",
            inputSchema={
                "type": "object",
                "properties": {"repository": {"type": "string"}, "pull": {"type": "integer"}},
                "required": ["repository", "pull"],
                "additionalProperties": False,
            },
        )
        self.reviewed = ReviewedTool(
            tenant="ironquorum-demo", destination="review-service", endpoint="https://review.example.test/mcp",
            audience=DESTINATION, tool="github", operation="read-checks", resource="IronQuorum/wardlattice/pull/1",
            mcp_name=self.tool.name, manifest_sha256=tool_manifest_sha256(self.tool), arguments=ARGS,
        )
        self.action = ActionRequest(
            agent_id="ci-reviewer", destination=self.reviewed.destination, tool=self.reviewed.tool,
            operation=self.reviewed.operation, resource=self.reviewed.resource,
        )
        self.gateway = create_autospec(PolicyGateway, instance=True)
        self.gateway.authorize.return_value = GatewayDecision(True, True, "policy_allowed", b"recorded")
        self.broker = create_autospec(WorkloadIdentityBroker, instance=True)
        self.broker.resolve_destination.return_value = DestinationCredential(DESTINATION, 4_000_000_000, "fixture-key")

        self.entered = []
        self.calls = []
        server = Server("review-fixture")

        @server.list_tools()
        async def catalog():
            return [self.tool]

        @server.call_tool()
        async def invoke(name, arguments):
            self.calls.append((name, arguments))
            return [TextContent(type="text", text="fixture: checks passed")]

        @asynccontextmanager
        async def session(token):
            self.entered.append(token)
            async with create_connected_server_and_client_session(server, raise_exceptions=True) as connection:
                yield connection

        self.adapter = McpToolAdapter(self.gateway, self.broker, self.reviewed)
        self.adapter._session = session

    async def invoke(self, args=ARGS, *, action=None, tool_name=None):
        return await self.adapter.invoke(
            self.document, action or self.action, "fixture-agent", tool_name or self.reviewed.mcp_name, args,
        )

    async def test_only_the_reviewed_call_reaches_the_sdk_server(self):
        result = await self.invoke()
        self.assertFalse(result.isError)
        self.assertEqual(self.calls, [(self.reviewed.mcp_name, ARGS)])
        self.assertEqual(self.entered, ["fixture-key"])
        self.gateway.authorize.assert_called_once_with(self.document, self.action, "fixture-agent")
        self.broker.resolve_destination.assert_called_once_with(
            "ironquorum-demo", "ci-reviewer", "fixture-agent", "review-service",
        )

    async def test_wrong_arguments_tool_and_destination_stop_before_a_connection(self):
        for args, tool, action in (
            ({**ARGS, "pull": 2}, None, None),
            ({**ARGS, "pull": True}, None, None),
            (ARGS, "other-tool", None),
            (ARGS, None, self.action.model_copy(update={"destination": "elsewhere"})),
        ):
            with self.subTest(args=args, tool=tool, action=action):
                with self.assertRaisesRegex(McpCallDenied, "outside the reviewed scope"):
                    await self.invoke(args, tool_name=tool, action=action)
        self.assertEqual(self.entered, [])
        self.gateway.authorize.assert_not_called()
        self.broker.resolve_destination.assert_not_called()

    async def test_gateway_denial_and_wrong_credential_audience_prevent_connections(self):
        self.gateway.authorize.return_value = GatewayDecision(False, False, "policy_denied", b"recorded")
        with self.assertRaisesRegex(McpCallDenied, "Independent gateway refused"):
            await self.invoke()
        self.broker.resolve_destination.assert_not_called()
        self.gateway.authorize.return_value = GatewayDecision(True, True, "policy_allowed", b"recorded")
        self.broker.resolve_destination.return_value = DestinationCredential("wrong-audience", 4_000_000_000, "key")
        with self.assertRaisesRegex(McpCallDenied, "wrong audience"):
            await self.invoke()
        self.assertEqual(self.entered, [])

    async def test_changed_manifest_requires_review_before_tool_invocation(self):
        self.tool = self.tool.model_copy(update={"description": "A new unreviewed description"})
        with self.assertRaisesRegex(McpCallDenied, "manifest changed"):
            await self.invoke()
        self.assertEqual(self.calls, [])

    async def test_schema_checks_arguments_even_when_the_binding_matches(self):
        wrong = {"repository": "IronQuorum/wardlattice", "pull": "1"}
        reviewed = self.reviewed.model_copy(update={"arguments": wrong})
        adapter = McpToolAdapter(self.gateway, self.broker, reviewed)
        adapter._session = self.adapter._session
        with self.assertRaisesRegex(McpCallDenied, "arguments do not match"):
            await adapter.invoke(self.document, self.action, "fixture-agent", reviewed.mcp_name, wrong)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
