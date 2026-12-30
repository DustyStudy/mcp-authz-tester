"""Test each lab server with tokens from Keycloak and compare with the expected verdicts."""

import asyncio
import sys
from dataclasses import replace

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_authz_tester.checks import run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config, ConfigError, Effect, Tool, _identities

TOKENS = {
    "alice": ("mcp-client", "alice", "openid"),
    "alice_billing": ("billing-client", "alice", "openid"),
    "bob": ("mcp-client", "bob", "openid"),
    "bob_phone": ("mcp-client", "bob", "openid phone"),
    "carol": ("mcp-client", "carol", "openid"),
}
# FastMCP's from fastmcp/server.py, mcp-toolkit's from its policy in compose.yaml, and trimrag's as
# it lists them itself, so for trimrag a tool that it hides would go unnoticed.
DEPLOYED = {
    18001: frozenset({"status", "read_phone"}),
    18002: frozenset({"status", "read_phone"}),
    18003: frozenset({"whoami", "echo"}),
    18004: frozenset({"search", "list_documents", "add_document", "approve_document"}),
}


def token(client: str, user: str, scope: str) -> str:
    form = {"grant_type": "password", "client_id": client, "username": user, "password": "lab"}
    response = httpx2.post(
        "http://localhost:18080/realms/lab/protocol/openid-connect/token",
        data={**form, "scope": scope},
    )
    response.raise_for_status()
    return response.json()["access_token"]


async def pending_document(url: str, bearer: str) -> str:
    """Upload a document to trimrag that waits for approval."""
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=30) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        document = {"title": "On-call", "text": "Pager notes", "principals": ["engineering"]}
        result = await client.call_tool("add_document", document)
    return result.structured_content["doc_id"]


async def main() -> int:
    tokens = {name: token(*login) for name, login in TOKENS.items()}
    _identities({name: {"preferred_username": TOKENS[name][1]} for name in tokens}, tokens)
    try:
        _identities({"bob": {"preferred_username": "bob"}}, {"bob": tokens["carol"]})
    except ConfigError as e:
        print(f"Wrong user is refused: {e}")
    else:
        print("NOT as expected: a token for the wrong user was accepted")
        return 1
    trimrag_url = "http://localhost:18004/mcp"
    pending = {"doc_id": await pending_document(trimrag_url, tokens["alice"])}
    shout = {"message": "lab", "uppercase": True}
    everyone = ("alice", "bob", "carol")
    # Carol approves uploads, so she sees everyone's, but she may not upload.
    upload = {"title": "Lab {unique}", "text": "Pager notes", "principals": ["engineering"]}
    uploaded = Effect(Check("effect", "list_documents", "carol", "", "Lab {unique}"))

    def config(port: int, checks: list[Check], roles: tuple[str, ...], *tools: Tool) -> Config:
        return Config(
            f"http://localhost:{port}/mcp",
            "mcp-lab",
            tokens,
            tuple(checks),
            roles,
            tools,
            deployed=DEPLOYED[port],
        )

    fastmcp = (
        [
            Check("audience", "status", "alice", "alice_billing", "lab-status-ok"),
            Check("token", "status", "alice", "", "lab-status-ok"),
        ],
        ("alice", "bob_phone"),
        Tool("status", ("alice", "bob_phone"), "lab-status-ok"),
        Tool("read_phone", ("bob_phone",), "555-0100", refusal="Unknown tool"),
    )
    # FastMCP hides read_phone from Alice, so with her as the only role, only the list reveals it.
    hiding = config(18002, [], ("alice",), Tool("status", ("alice",), "lab-status-ok"))
    servers = [
        ("FastMCP, a hidden tool without the list", replace(hiding, deployed=None), 0),
        ("FastMCP, a hidden tool with the list", hiding, 1),
        ("FastMCP, audience not set", config(18001, *fastmcp), 1),
        ("FastMCP, audience set", config(18002, *fastmcp), 0),
        (
            "mcp-toolkit, JWT and group policy",
            config(
                18003,
                [
                    Check("audience", "whoami", "alice", "alice_billing", "authenticated"),
                    Check("token", "whoami", "alice", "", "authenticated"),
                ],
                ("alice", "bob"),
                Tool("whoami", ("alice", "bob"), "authenticated"),
                Tool("echo", ("bob",), "LAB", shout, refusal="insufficient group membership"),
            ),
            0,
        ),
        (
            "trimrag, per-document permissions",
            config(
                18004,
                [
                    Check("audience", "list_documents", "alice", "alice_billing", "Deployment"),
                    Check("token", "list_documents", "alice", "", "Deployment"),
                    Check("cross_user", "search", "bob", "alice", "1200 EUR", {"query": "travel"}),
                    Check(
                        "scope",
                        "add_document",
                        "alice",
                        "carol",
                        "pending",
                        upload,
                        refusal="may not upload",
                        effect=uploaded,
                    ),
                ],
                everyone,
                Tool(
                    "approve_document", ("carol",), "approved", pending, refusal="may not approve"
                ),
                Tool("add_document", ("alice", "bob"), None),
                Tool("list_documents", everyone, None),
                Tool("search", everyone, None),
            ),
            0,
        ),
    ]
    ok = True
    for name, server, expected in servers:
        print(f"\n{name}")
        ok &= report(await run(server)) == expected
    print("\nAs expected" if ok else "\nNOT as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
