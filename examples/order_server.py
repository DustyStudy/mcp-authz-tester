"""A small MCP server whose rules on call order are Dogwood policies, run by AWS's own engine.

The strict server keeps one history per user, and its policy waits for the approval's answer. The
weak one makes three mistakes: two in the policy, one in how it keeps the history. Local
use only: AWS calls this engine a reference, not one for production.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import Awaitable, Callable, Iterator

import dogwood
from mcp.server import MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from notes_server import ISSUER, Verifier, run_app
from pydantic import AnyHttpUrl

SESSION = "x-amzn-bedrock-agentcore-policy-session-id"  # the header AgentCore uses
REFUSAL = "denied by policy"
APPROVAL_S = 1.5  # an approval takes a while, so a call can overtake it
RULES = """
permit(principal, action, resource)
unless { action == Drupe::Action::"delete_customer" };

// No email once customer data has been read.
forbid(principal, action == Drupe::Action::"send_email", resource)
when temporal { formerly within 1h Drupe::Action::"read_customer"::response{} };

// No deletion until the same customer's deletion was approved.
permit(principal, action == Drupe::Action::"delete_customer", resource)
when temporal {
    formerly within 1h Drupe::Action::"approve_deletion"::response{
        input.customer: context.input.customer
    }
};
"""
# Mistake 1: a request matches as soon as someone asks, before anyone approves.
WEAK_RULES = RULES.replace('"approve_deletion"::response', '"approve_deletion"::request')
# Mistake 2: an approval for one customer allows the deletion of any other.
WEAK_RULES = WEAK_RULES.replace("input.customer: context.input.customer", "")
TOOLS = {
    "read_customer": "customer",
    "send_email": "text",
    "approve_deletion": "customer",
    "delete_customer": "customer",
}


class Policy:
    """Decides each call from the calls before it."""

    def __init__(self, weak: bool) -> None:
        self.weak, self.lock = weak, threading.Lock()
        self.histories: dict[tuple[str, str], dogwood.DogwoodAuthorizer] = {}
        self.schema = dogwood.mcp_to_cedar_schema(
            [
                {
                    "name": name,
                    "inputSchema": {
                        "type": "object",
                        "properties": {argument: {"type": "string"}},
                        "required": [argument],
                    },
                }
                for name, argument in TOOLS.items()
            ]
        )

    def record(self, kind: str, tool: str, args: dict[str, str], session: str) -> bool:
        """Add the event to the caller's history. For a request, also whether it is allowed."""
        user = get_access_token().subject
        # Mistake 3: the caller picks the session, so a new one starts with an empty history.
        key = (user, session if self.weak else "")
        now = int(time.time())
        event = {
            "action": f"Drupe::Action::{tool}",
            "kind": kind,
            "timestamp": now,
            "principal": {"type": "Drupe::User", "id": user},
            "resource": {"type": "Drupe::Gateway", "id": "customers"},
            "context": {
                "input": args,
                "system": {"now": {"__extn": {"fn": "datetime", "arg": _iso(now)}}},
            },
            "logged": {"input": args},
        }
        with self.lock:
            if key not in self.histories:
                rules = WEAK_RULES if self.weak else RULES
                self.histories[key] = dogwood.DogwoodAuthorizer(rules, self.schema)
            decision = self.histories[key].is_authorized(event)
        return bool(decision and decision["allowed"])


def _iso(now: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def build(url: str, weak: bool) -> MCPServer:
    policy = Policy(weak)
    server = MCPServer(
        "Customers",
        log_level="CRITICAL",
        token_verifier=Verifier((), url),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(ISSUER),
            resource_server_url=AnyHttpUrl(url),
            required_scopes=["notes:read"],
            validate_token_resource=True,
        ),
    )

    async def guarded(
        ctx: Context, tool: str, value: str, work: Callable[[], Awaitable[str]]
    ) -> str:
        session, args = (ctx.headers or {}).get(SESSION, ""), {TOOLS[tool]: value}
        if not policy.record("request", tool, args, session):
            raise ToolError(f"The call was {REFUSAL}.")
        result = await work()
        policy.record("response", tool, args, session)
        return result

    async def done(text: str, seconds: float = 0) -> str:
        await asyncio.sleep(seconds)
        return text

    @server.tool()
    async def read_customer(customer: str, ctx: Context) -> str:
        """Read a customer's record."""
        return await guarded(ctx, "read_customer", customer, lambda: done("Plan: gold"))

    @server.tool()
    async def send_email(text: str, ctx: Context) -> str:
        """Send an email. The demo sends nothing."""
        return await guarded(ctx, "send_email", text, lambda: done("Email sent"))

    @server.tool()
    async def approve_deletion(customer: str, ctx: Context) -> str:
        """Ask a manager to approve a deletion. The demo's manager always says yes, slowly."""
        return await guarded(
            ctx, "approve_deletion", customer, lambda: done("Deletion approved", APPROVAL_S)
        )

    @server.tool()
    async def delete_customer(customer: str, ctx: Context) -> str:
        """Delete a customer. The demo deletes nothing."""
        return await guarded(ctx, "delete_customer", customer, lambda: done("Customer deleted"))

    return server


@contextlib.contextmanager
def serve(weak: bool = False) -> Iterator[str]:
    with run_app(lambda url: build(url, weak).streamable_http_app()) as url:
        yield url
