"""Write realm.json: three users, a client for the MCP servers and one for another service."""

import json
from pathlib import Path


def mapper(name: str, kind: str, **config: str) -> dict:
    return {
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": kind,
        "config": {"access.token.claim": "true", **config},
    }


def client(name: str, audience: str) -> dict:
    return {
        "clientId": name,
        "publicClient": True,
        "directAccessGrantsEnabled": True,
        "standardFlowEnabled": False,
        "defaultClientScopes": ["basic", "profile", "email", "roles"],
        "optionalClientScopes": ["phone"],
        "protocolMappers": [
            mapper("audience", "oidc-audience-mapper", **{"included.custom.audience": audience}),
            mapper(
                "groups",
                "oidc-usermodel-realm-role-mapper",
                **{"claim.name": "groups", "jsonType.label": "String", "multivalued": "true"},
            ),
        ],
    }


def user(name: str, role: str) -> dict:
    return {
        "username": name,
        "enabled": True,
        "email": f"{name}@example.com",
        "emailVerified": True,
        "firstName": name.title(),
        "lastName": "Lab",
        "credentials": [{"type": "password", "value": "lab", "temporary": False}],
        "realmRoles": [role],
    }


ROLES = {"alice": "engineering", "bob": "finance", "carol": "kb-admin"}
realm = {
    "realm": "lab",
    "enabled": True,
    "roles": {"realm": [{"name": role} for role in ROLES.values()]},
    "clients": [client("mcp-client", "mcp-lab"), client("billing-client", "billing-api")],
    "users": [user(name, role) for name, role in ROLES.items()],
}
Path(__file__).with_name("realm.json").write_text(json.dumps(realm, indent=2) + "\n", "utf-8")
