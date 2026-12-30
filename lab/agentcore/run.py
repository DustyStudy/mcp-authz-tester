"""Test the deployed gateway's rules about call order. Needs boto3 and AWS credentials."""

import asyncio
import json
import logging
import secrets
import subprocess
import sys
from pathlib import Path

import boto3

from mcp_authz_tester.checks import Result, Verdict, run
from mcp_authz_tester.cli import report
from mcp_authz_tester.config import Check, Config, Sequence

P, F = Verdict.PASS, Verdict.FAIL
SESSION = "x-amzn-bedrock-agentcore-policy-session-id"
REFUSAL = "not allowed due to policy enforcement"
C7 = {"customer": "c7"}


def rule(
    kind: str, user: str, step: tuple[str, str], tool: str, args: dict[str, str], marker: str
) -> Sequence:
    first = Check("step", f"lab___{step[0]}", user, "", step[1], C7)
    check = Check("sequence", f"lab___{tool}", user, "", marker, args, 1, REFUSAL, (first,))
    return Sequence(kind, check, bypass=True)


# Each rule with what it should give: the rule itself, then the way around it.
RULES = [
    # The caller picks the session ID, and AWS documents that a new one starts with no history.
    (
        rule(
            "blocked_after",
            "emailer",
            ("read_customer", "Plan: gold"),
            "send_email",
            {"text": "hello"},
            "Email sent",
        ),
        (P, F),
    ),
    (
        rule(
            "only_after",
            "deleter",
            ("approve_deletion", "Deletion approved"),
            "delete_customer",
            C7,
            "Customer deleted",
        ),
        (P, P),
    ),
    # This policy has a planted mistake: asking for the approval is enough.
    (
        rule(
            "only_after",
            "archiver",
            ("approve_archive", "Archiving approved"),
            "archive_customer",
            C7,
            "Customer archived",
        ),
        (P, F),
    ),
]


def token(cognito, pool: str, client: str, user: str) -> str:
    """Sign the user in with a new random password that is kept nowhere."""
    password = secrets.token_urlsafe(32) + "aA1!"
    cognito.admin_set_user_password(
        UserPoolId=pool, Username=user, Password=password, Permanent=True
    )
    reply = cognito.admin_initiate_auth(
        UserPoolId=pool,
        ClientId=client,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )
    return reply["AuthenticationResult"]["AccessToken"]


def main() -> int:
    # Before the sign-in: boto3's debug log holds passwords, and the MCP client's can repeat a token.
    logging.disable(logging.CRITICAL)
    raw = subprocess.run(  # noqa: S603
        ["terraform", "output", "-json"],  # noqa: S607
        cwd=Path(__file__).parent,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    out = {name: item["value"] for name, item in json.loads(raw).items()}
    cognito = boto3.client("cognito-idp", region_name=out["region"])
    rules = tuple(sequence for sequence, _ in RULES)
    tokens = {
        user: token(cognito, out["user_pool_id"], out["client_id"], user)
        for user in (r.check.allowed for r in rules)
    }
    config = Config(out["gateway_url"], None, tokens, sequences=rules, session_header=SESSION)
    results: list[Result] = asyncio.run(run(config))
    report(results)
    expected = [verdict for _, pair in RULES for verdict in pair]
    ok = [r.verdict for r in results] == expected
    print("\nAs expected" if ok else "\nNOT as expected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
