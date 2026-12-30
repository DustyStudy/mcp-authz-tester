"""Test each lab server with tokens from Keycloak and compare with the expected verdicts."""

import asyncio
import sys

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from mcp_authz_tester.checks import run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config

TOKENS = {
    "alice": ("mcp-client", "alice", "openid"),
    "alice_billing": ("billing-client", "alice", "openid"),
    "bob": ("mcp-client", "bob", "openid"),
    "bob_phone": ("mcp-client", "bob", "openid phone"),
    "carol": ("mcp-client", "carol", "openid"),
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
    fastmcp = [
        Check("audience", "status", "alice", "alice_billing", "lab-status-ok"),
        Check("scope", "read_phone", "bob_phone", "alice", "555-0100"),
    ]
    trimrag_url = "http://localhost:18004/mcp"
    pending = {"doc_id": await pending_document(trimrag_url, tokens["alice"])}
    servers = [
        ("FastMCP, audience not set", "http://localhost:18001/mcp", fastmcp, 1),
        ("FastMCP, audience set", "http://localhost:18002/mcp", fastmcp, 0),
        (
            "mcp-toolkit, JWT and group policy",
            "http://localhost:18003/mcp",
            [
                Check("audience", "whoami", "alice", "alice_billing", "authenticated"),
                Check(
                    "scope", "echo", "bob", "alice", "LAB", {"message": "lab", "uppercase": True}
                ),
            ],
            0,
        ),
        (
            "trimrag, per-document permissions",
            trimrag_url,
            [
                Check("audience", "list_documents", "alice", "alice_billing", "Deployment"),
                Check("scope", "approve_document", "carol", "alice", "approved", pending),
                Check("cross_user", "search", "bob", "alice", "1200 EUR", {"query": "travel"}),
            ],
            0,
        ),
    ]
    ok = True
    for name, url, checks, expected in servers:
        print(f"\n{name}")
        results = await run(Config(url, "mcp-lab", tokens, tuple(checks)))
        ok &= report(results) == expected
    print("\nAs expected" if ok else "\nNOT as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
