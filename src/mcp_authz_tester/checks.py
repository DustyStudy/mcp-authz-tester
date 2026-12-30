"""Run each check: the denied call must be refused, then the allowed one must work.

A refusal only counts when the same call works for the allowed token and the denied token is
live, so an outage, a typo or an expired token gives INCONCLUSIVE instead of a false PASS.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httpx2
import jwt
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

from mcp_authz_tester.config import Check, Config

TIMEOUT_S = 30.0
INVALID_PARAMS, INTERNAL_ERROR = -32602, -32603


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105 - a verdict, not a password
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class Reply(StrEnum):
    EXPOSED = "returned the marker"
    EMPTY = "succeeded without the marker"
    REFUSED = "was refused"
    FORBIDDEN = "got HTTP 403"
    UNAUTHORIZED = "got HTTP 401"
    ERROR = "failed"


@dataclass(frozen=True)
class Result:
    check: Check
    verdict: Verdict
    detail: str


async def run(config: Config) -> list[Result]:
    return [Result(check, *await _judge(config, check)) for check in config.checks]


async def _judge(config: Config, check: Check) -> tuple[Verdict, str]:
    allowed, denied = config.tokens[check.allowed], config.tokens[check.denied]
    if check.kind == "audience" and (problem := _audience_problem(config, allowed, denied)):
        return Verdict.INCONCLUSIVE, problem

    # The denied call goes first: a one-time action such as an approval would be used up by the
    # allowed call, and the denied one would then fail for the wrong reason.
    reply, note = await _call(config.url, denied, check)
    outcome = f"the call with the denied token {check.denied!r} {reply}{note}"
    verdict = _verdict(check.kind, reply)
    if verdict is not Verdict.PASS:
        return verdict, outcome
    if _expired(denied):
        return Verdict.INCONCLUSIVE, f"{outcome}, but that token has expired"
    control, note = await _call(config.url, allowed, check)
    if control is not Reply.EXPOSED:
        return (
            Verdict.INCONCLUSIVE,
            f"the call with the allowed token {check.allowed!r} {control}{note}",
        )
    return verdict, outcome


def _verdict(kind: str, reply: Reply) -> Verdict:
    """What the reply to the denied token proves."""
    if reply is Reply.EXPOSED:
        return Verdict.FAIL
    if reply is Reply.ERROR:
        return Verdict.INCONCLUSIVE
    if kind == "audience":  # the server must reject the token itself, not only this call
        if reply is Reply.EMPTY:
            return Verdict.FAIL
        rejected = reply in (Reply.UNAUTHORIZED, Reply.FORBIDDEN)
        return Verdict.PASS if rejected else Verdict.INCONCLUSIVE
    if reply is Reply.UNAUTHORIZED:  # the token never worked, so nothing was tested
        return Verdict.INCONCLUSIVE
    if reply is Reply.EMPTY and kind == "scope":  # the call may have taken effect
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


async def _call(url: str, token: str, check: Check) -> tuple[Reply, str]:
    """What the server did with one tool call. The note never holds response text."""
    status = 0

    async def record(response: httpx2.Response) -> None:
        nonlocal status
        if response.request.method == "POST":  # not the optional GET stream, often a 405
            status = response.status_code

    try:
        async with (
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                timeout=TIMEOUT_S,
                event_hooks={"response": [record]},
            ) as http,
            Client(
                streamable_http_client(url, http_client=http), read_timeout_seconds=TIMEOUT_S
            ) as client,
        ):
            result = await client.call_tool(check.tool, check.args)
    except Exception as e:  # noqa: BLE001 - any failure is an outcome to classify
        return _failure(e, status)
    if check.marker in _text(result):
        return Reply.EXPOSED, ""
    return (Reply.REFUSED, " by the tool") if result.is_error else (Reply.EMPTY, "")


def _failure(error: Exception, status: int) -> tuple[Reply, str]:
    if status == 401:
        return Reply.UNAUTHORIZED, ""
    if status == 403:
        return Reply.FORBIDDEN, ""
    code = error.code if isinstance(error, MCPError) else None
    # Servers that hide a tool from a caller answer "unknown tool" with INVALID_PARAMS.
    if code == INVALID_PARAMS or (code is not None and status < 400 and code != INTERNAL_ERROR):
        return Reply.REFUSED, f" with MCP error {code}"
    http = f"HTTP {status}, " if status >= 400 else ""
    return Reply.ERROR, f" ({http}{type(error).__name__})"


def _text(result: Any) -> str:
    """Every string in the result, so a marker in any content type or field is found."""
    found: list[str] = []
    stack = [result.model_dump(mode="json")]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return "\n".join(found)


def _claims(token: str) -> dict[str, Any] | None:
    """The claims of a JWT, unverified: they only describe the operator's own test tokens."""
    try:
        # Nothing is granted on these claims, and the tester has no key to verify them with.
        # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.InvalidTokenError:
        return None


def _expired(token: str) -> bool:
    exp = (_claims(token) or {}).get("exp")
    return isinstance(exp, int | float) and exp <= time.time()


def _audience_problem(config: Config, allowed: str, denied: str) -> str | None:
    """Why this pair of tokens cannot prove audience checking, if it cannot."""
    good, wrong = _claims(allowed), _claims(denied)
    if good is None or wrong is None:
        return "both tokens must be JWTs, to show that only the audience differs"
    if config.audience not in _audiences(good):
        return "the allowed token's aud does not hold the configured audience"
    if config.audience in _audiences(wrong):
        return "the denied token is meant for this server: its aud holds the configured audience"
    if not _audiences(wrong):
        return "the denied token has no aud: use one issued for another service"
    if good.get("iss") != wrong.get("iss"):
        return "the tokens have different issuers, so a refusal may not be about the audience"
    return None


def _audiences(claims: dict[str, Any]) -> list[Any]:
    aud = claims.get("aud", [])
    return aud if isinstance(aud, list) else [aud]
