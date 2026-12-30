"""FastMCP behind Keycloak, set up like its own example, plus one tool that needs a scope."""

import os

from fastmcp import FastMCP
from fastmcp.server.auth import require_scopes
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.auth.providers.keycloak import KeycloakAuthProvider

REALM = "http://localhost:18080/realms/lab"

# The provider's own default verifier, except that it fetches keys over the lab network.
verifier = JWTVerifier(
    jwks_uri="http://keycloak:8080/realms/lab/protocol/openid-connect/certs",
    issuer=REALM,
    algorithm="RS256",
    required_scopes=["openid"],
    audience=os.environ["AUDIENCE"] or None,
)
mcp = FastMCP(
    "Lab",
    auth=KeycloakAuthProvider(
        realm_url=REALM, base_url="http://localhost:8000", token_verifier=verifier
    ),
)


@mcp.tool
def status() -> str:
    """Open to every signed-in user."""
    return "lab-status-ok"


@mcp.tool(auth=require_scopes("phone"))
def read_phone() -> str:
    """Needs the phone scope, one of Keycloak's built-in optional scopes."""
    return "555-0100"


mcp.run(transport="http", host="0.0.0.0", port=8000)  # noqa: S104 - published on loopback only
