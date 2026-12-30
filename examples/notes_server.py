"""A small OAuth-protected MCP server for the demo and the tests.

Run it correct, or with planted flaws: ``audience`` accepts tokens issued for other services,
``scope`` skips the write check, ``cross_user`` returns any user's note, ``signature`` trusts any
token's claims, ``new_tool`` adds a tool the policy does not list. Local use only.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Callable, Collection, Iterator

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec
from mcp.server import MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

FLAWS = ("audience", "scope", "cross_user", "signature", "new_tool")
ISSUER = "https://issuer.example.com"
AUDIENCE = "notes-api"
KEY = ec.generate_private_key(ec.SECP384R1())  # new for every run
NOTES = {"n1": ("alice", "Q3 budget draft"), "n2": ("bob", "Oncall handover")}


def mint(user: str, scope: str, audience: str = AUDIENCE, ttl: int = 300) -> str:
    """A token as the issuer would sign it."""
    claims = {"iss": ISSUER, "sub": user, "aud": audience, "scope": scope}
    return jwt.encode({**claims, "exp": int(time.time()) + ttl}, KEY, algorithm="ES384")


class Verifier(TokenVerifier):
    def __init__(self, flaws: Collection[str], resource: str) -> None:
        self.flaws, self.resource = flaws, resource

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = jwt.decode(
                token,
                KEY.public_key(),
                algorithms=["ES384"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={
                    "verify_signature": "signature" not in self.flaws,
                    "verify_aud": "audience" not in self.flaws,
                    "verify_exp": True,
                    "require": ["exp", "sub"],
                },
            )
        except jwt.InvalidTokenError:
            return None
        return AccessToken(
            token=token,
            client_id="demo",
            scopes=claims["scope"].split(),
            expires_at=claims["exp"],
            subject=claims["sub"],
            resource=self.resource,
        )


def build(url: str, flaws: Collection[str]) -> MCPServer:
    server = MCPServer(
        "Notes",
        log_level="CRITICAL",
        token_verifier=Verifier(flaws, url),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(ISSUER),
            resource_server_url=AnyHttpUrl(url),
            required_scopes=["notes:read"],
            validate_token_resource=True,
        ),
    )

    @server.tool()
    def read_note(note_id: str) -> str:
        """Read one of your notes."""
        owner, text = NOTES.get(note_id, (None, ""))
        if owner is None or (owner != get_access_token().subject and "cross_user" not in flaws):
            raise ToolError(f"No note {note_id}.")
        return text

    @server.tool()
    def add_note(text: str) -> str:
        """Add a note (needs notes:write). The demo does not store it."""
        if "notes:write" not in get_access_token().scopes and "scope" not in flaws:
            raise ToolError("Adding a note needs the notes:write scope.")
        return "Note added"

    if "new_tool" in flaws:

        @server.tool()
        def export_notes() -> str:
            """Return every note."""
            return "\n".join(text for _, text in NOTES.values())

    return server


@contextlib.contextmanager
def run_app(build_app: Callable[[str], Starlette]) -> Iterator[str]:
    """Run the app for a URL on a free loopback port and yield the URL."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        server = uvicorn.Server(uvicorn.Config(build_app(url), log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 15
            while not server.started:
                if not thread.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("the demo server did not start")
                time.sleep(0.02)
            yield url
        finally:
            server.should_exit = True
            thread.join(10)


@contextlib.contextmanager
def serve(flaws: Collection[str] = ()) -> Iterator[str]:
    with run_app(lambda url: build(url, flaws).streamable_http_app()) as url:
        yield url
