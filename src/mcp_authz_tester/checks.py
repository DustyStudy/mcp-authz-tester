"""Run each check: the denied call must be refused, then the allowed one must work.

A refusal only counts when the server took the denied token far enough to answer the call and
the same call works for the allowed token. An outage, a typo or an expired JWT gives INCONCLUSIVE.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httpx2
import jwt
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

from mcp_authz_tester.config import Check, Config

TIMEOUT_S = 30.0  # for one tool call, with connecting and closing
INVALID_PARAMS = -32602


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105 - a verdict, not a password
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class Reply(StrEnum):
    EXPOSED = "returned the marker"
    LEAKED = "returned the marker in an error"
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
    if _not_live(denied):
        return Verdict.INCONCLUSIVE, f"{outcome}, but that token has expired or is not valid yet"
    if check.kind == "audience" and _missing_scopes(allowed, denied):
        return Verdict.INCONCLUSIVE, (
            f"{outcome}, but maybe for its scopes: it needs every scope the allowed token has"
        )
    control, note = await _call(config.url, allowed, check)
    if control is not Reply.EXPOSED:
        return (
            Verdict.INCONCLUSIVE,
            f"the call with the allowed token {check.allowed!r} {control}{note}",
        )
    return verdict, outcome


def _verdict(kind: str, reply: Reply) -> Verdict:
    """What the reply to the denied token proves."""
    if reply in (Reply.EXPOSED, Reply.LEAKED):
        return Verdict.FAIL
    if reply is Reply.ERROR:
        return Verdict.INCONCLUSIVE
    if kind == "audience":  # the server must reject the token itself, not only this call
        if reply is Reply.EMPTY:
            return Verdict.FAIL
        # A 403 means the token was accepted but lacks a permission.
        return Verdict.PASS if reply is Reply.UNAUTHORIZED else Verdict.INCONCLUSIVE
    if reply is Reply.UNAUTHORIZED:  # the token never worked, so nothing was tested
        return Verdict.INCONCLUSIVE
    if reply is Reply.EMPTY and kind == "scope":  # the call may have taken effect
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


async def _call(url: str, token: str, check: Check) -> tuple[Reply, str]:
    """What the server did with one tool call. The note never holds response text."""
    connecting = called = 0  # HTTP status of the newest reply before, and to, the tool call
    connected = False
    outcome: tuple[Reply, str] | None = None

    async def record(response: httpx2.Response) -> None:
        nonlocal connecting, called
        if response.request.method != "POST":  # the optional GET stream is often a 405
            return
        if b'"tools/call"' in response.request.content:
            called = response.status_code
        else:
            connecting = response.status_code

    try:
        async with (
            asyncio.timeout(TIMEOUT_S),  # the client's own timeouts restart with every byte
            httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {token}"},
                timeout=TIMEOUT_S,
                event_hooks={"response": [record]},
            ) as http,
            Client(
                streamable_http_client(url, http_client=http),
                read_timeout_seconds=TIMEOUT_S,
                # Validation lists the tools after the call. A refused list would hide the result.
                validate_tool_results=False,
            ) as client,
        ):
            connected = True
            try:
                outcome = _reply(await client.call_tool(check.tool, check.args), check.marker)
            except Exception as e:  # noqa: BLE001 - any failure is an outcome to classify
                outcome = _failure(e, called, check.marker)
    except Exception as e:  # noqa: BLE001
        if outcome is None:  # otherwise only closing the connection failed
            if connected:
                return Reply.ERROR, f" during the tool call ({type(e).__name__})"
            if connecting == 401:
                return Reply.UNAUTHORIZED, ""
            http_status = f"HTTP {connecting}, " if connecting >= 400 else ""
            return Reply.ERROR, f" before the tool was called ({http_status}{type(e).__name__})"
    return outcome or (Reply.ERROR, "")


def _reply(result: Any, marker: str) -> tuple[Reply, str]:
    # Left out: protocol fields and the server's own name, which a marker could match.
    fields = {
        "result_type": True,
        "content": {"__all__": {"type"}},
        "meta": {"io.modelcontextprotocol/serverInfo"},
    }
    found = marker in _text(result.model_dump(mode="json", exclude=fields))
    if result.is_error:
        return (Reply.LEAKED, "") if found else (Reply.REFUSED, " by the tool")
    return (Reply.EXPOSED if found else Reply.EMPTY), ""


def _failure(error: Exception, status: int, marker: str) -> tuple[Reply, str]:
    """What a failed tool call means. status is 0 when the server sent no reply to it."""
    if isinstance(error, MCPError) and marker in _text([error.message, error.data]):
        return Reply.LEAKED, ""
    if status == 401:
        return Reply.UNAUTHORIZED, ""
    if status == 403:
        return Reply.FORBIDDEN, ""
    code = error.code if isinstance(error, MCPError) else None
    # Servers that hide a tool from a caller answer "unknown tool" with INVALID_PARAMS. No other
    # code counts, because the client makes up its own for timeouts, bad JSON and lost connections.
    if code == INVALID_PARAMS and 0 < status < 500:
        return Reply.REFUSED, f" with MCP error {code}"
    http = f"HTTP {status}, " if status >= 400 else ""
    mcp = f" {code}" if code is not None else ""
    return Reply.ERROR, f" ({http}{type(error).__name__}{mcp})"


def _text(value: Any) -> str:
    """Every string in the value, so a marker in any content type or field is found."""
    found: list[str] = []
    stack = [value]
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


def _not_live(token: str) -> bool:
    claims, now = _claims(token) or {}, time.time()
    exp, nbf = claims.get("exp"), claims.get("nbf")
    return (isinstance(exp, int | float) and exp <= now) or (
        isinstance(nbf, int | float) and nbf > now
    )


def _missing_scopes(allowed: str, denied: str) -> set[str]:
    def scopes(token: str) -> set[str]:
        claims = _claims(token) or {}
        value = claims.get("scope") or claims.get("scp")
        if isinstance(value, str):
            return set(value.split())
        return set(map(str, value)) if isinstance(value, list) else set()

    return scopes(allowed) - scopes(denied)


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
